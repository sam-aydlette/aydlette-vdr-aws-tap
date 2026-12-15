"""The AWS findings collector: Security Hub, GuardDuty and Access Analyzer findings, as the findings the method reads,
and GuardDuty's detected threats as observed exploitation.

A derived collector, like the observer. Its input is aws_core's finding nodes and their `CONCERNS_RESOURCE` edges, not
AWS. It calls no AWS API and needs no credential, so it is only as fresh as the last
aws_core sweep. Run it after every sweep. The rules are in `findings.py`.
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any

from django.apps import apps
from tap_cares import NOT_CONFIGURABLE
from tap_cares.collectors import CollectorBase

from tap_grid.grift.upgrade import build_header
from tap_grid.gryphon import read_scope
from tap_grid.models import BaseModel

from ...findings import ANALYZER_FIELDS, FINDING, GUARDDUTY_FIELDS, MARK_PREFIX, ROW_FIELDS, SOURCE, build_findings

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

SECURITYHUB_FINDING = "aws_core__aws_securityhub_finding"
GUARDDUTY_FINDING = "aws_core__aws_guardduty_finding"
ANALYZER_FINDING = "aws_core__aws_access_analyzer_finding"
CONCERNS_RESOURCE = "CONCERNS_RESOURCE__aws_core"
DECLARES = "DECLARES_COMPONENT__aydlette_vdr"
CARRIES = "CARRIES_COMPLIANCE_FINDING__compliance_core"

_SITE_STARTED = "a1f7"
_SITE_DONE = "a1f8"
_SITE_NOTHING = "a1f9"


def _rows(entity_type: str, fields: tuple[str, ...], *, db_alias: str) -> list[dict[str, Any]]:
    """Every live aws_core node of one type, as the fields the conversion reads plus its entity id."""
    models = [
        m
        for m in apps.get_app_config("aws_core").get_models()
        if issubclass(m, BaseModel) and getattr(m, "ENTITY_TYPE", None) == entity_type
    ]
    return [
        {"entity_id": str(r.entity_id), **{f: getattr(r, f) for f in fields}}
        for model in models
        for r in read_scope.node_relation(read_scope.DEFAULT_SCOPE, model, db_alias=db_alias)
    ]


def _concerns(ids: set[str], *, db_alias: str) -> dict[str, list[str]]:
    concerns: dict[str, list[str]] = defaultdict(list)
    rel = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias).filter(edge_type=CONCERNS_RESOURCE)
    for a, b in rel.values_list("from_entity_id", "to_entity_id"):
        if str(a) in ids:
            concerns[str(a)].append(str(b))
    return concerns


def load_findings(*, db_alias: str = "default") -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Every Security Hub finding on the grid, and the resources each one concerns."""
    rows = _rows(SECURITYHUB_FINDING, ROW_FIELDS, db_alias=db_alias)
    return rows, _concerns({r["entity_id"] for r in rows}, db_alias=db_alias)


def load_other_sources(*, db_alias: str = "default") -> tuple[dict[str, list[str]], dict[str, Any]]:
    """GuardDuty's and Access Analyzer's findings with the resources they concern, and what the exploitation signal
    reads: the resources of each declared component, the findings other sources wrote on each resource, and the marks
    an earlier run wrote. Returned as the concerns to add and the keyword arguments of `build_findings`."""
    from tap_plugin.aydlette_vdr.models import FindingFacts

    scope = read_scope.DEFAULT_SCOPE
    guardduty = _rows(GUARDDUTY_FINDING, GUARDDUTY_FIELDS, db_alias=db_alias)
    analyzer = _rows(ANALYZER_FINDING, ANALYZER_FIELDS, db_alias=db_alias)
    concerns = _concerns({r["entity_id"] for r in guardduty + analyzer}, db_alias=db_alias)

    edges = read_scope.edge_relation(scope, db_alias=db_alias)
    members: dict[str, list[str]] = defaultdict(list)
    for decl, resource in edges.filter(edge_type=DECLARES).values_list("from_entity_id", "to_entity_id"):
        members[str(decl)].append(str(resource))
    siblings = {r: group for group in members.values() for r in group}

    # The findings this adapter wrote are marked by key in the batch itself, so only the others are listed here.
    (finding_model,) = [
        m
        for m in apps.get_app_config("compliance_core").get_models()
        if issubclass(m, BaseModel) and getattr(m, "ENTITY_TYPE", None) == FINDING
    ]
    foreign = {
        str(pk)
        for pk in read_scope.node_relation(scope, finding_model, db_alias=db_alias)
        .exclude(source=SOURCE)
        .values_list("entity_id", flat=True)
    }
    carried: dict[str, list[str]] = defaultdict(list)
    for resource, finding in edges.filter(edge_type=CARRIES).values_list("from_entity_id", "to_entity_id"):
        if str(finding) in foreign:
            carried[str(resource)].append(str(finding))

    marks = read_scope.node_relation(scope, FindingFacts, db_alias=db_alias).filter(
        source=SOURCE, facts_key__startswith=MARK_PREFIX
    )
    earlier = {k: str(e) for k, e in marks.values_list("facts_key", "entity_id")}
    return concerns, {
        "guardduty": guardduty, "analyzer": analyzer, "siblings": siblings, "carried": dict(carried),
        "earlier_marks": earlier,
    }  # fmt: skip


class AwsFindingsCollector(CollectorBase):
    """Turns aws_core's Security Hub, GuardDuty and Access Analyzer findings into the findings the method evaluates."""

    # No settings and no secret: the plugin seeds this collector's one run configuration
    # (grift/run-configuration.grift.json).
    RUN_CONFIGURATION = NOT_CONFIGURABLE
    # One run at a time: overlapping runs would race the same grid writes.
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    def run(self, ctx: CollectionContext) -> None:
        report = ctx.report
        # A derived run: it reads the grid, not an account, surface or stream of a source system, so it declares no
        # scopes (req-tap-cares-run-conclusion-2).
        report.declare_no_scopes()
        report.info(
            _SITE_STARTED, "RUN_STARTED", "Reading aws_core's Security Hub, GuardDuty and Access Analyzer findings."
        )
        ctx.declare_no_surfaces()
        rows, concerns = load_findings()
        more_concerns, others = load_other_sources()
        if not (rows or others["guardduty"] or others["analyzer"] or others["earlier_marks"]):
            summary = "No Security Hub, GuardDuty or Access Analyzer findings on the grid: nothing to convert."
            report.set_summary(summary)
            report.info(_SITE_NOTHING, "NOTHING_TO_DO", summary)
            return
        doc, counts = build_findings(rows, {**concerns, **more_concerns}, **others)
        doc["metadata"] = build_header(doc)  # the versions this grid is at; the builder is pure and states none
        ctx.submit_grift(doc)
        summary = (
            f"{counts['open']} open and {counts['resolved']} resolved findings over {counts['checks']} controls "
            f"(open: {counts['securityhub_open']} Security Hub, {counts['guardduty_open']} GuardDuty, "
            f"{counts['analyzer_open']} Access Analyzer); "
            f"{counts['open_without_resource']} open with no resource on the grid (unresolved, the worst case); "
            f"{counts['suppressed_kept_open']} suppressed in Security Hub and {counts['archived_kept_open']} archived, "
            f"kept open; {counts['skipped_other_product']} forwarded into Security Hub by other products skipped; "
            f"{counts['threatened_resources']} resources under a GuardDuty threat, {counts['exploitation_marks']} "
            f"findings marked exploitation observed, {counts['marks_retired']} earlier marks deleted."
        )
        report.set_summary(summary)
        report.info(_SITE_DONE, "BATCH_SUBMITTED", summary, message_data=counts)
