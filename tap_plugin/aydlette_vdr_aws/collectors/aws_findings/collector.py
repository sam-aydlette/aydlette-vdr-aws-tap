"""The AWS findings collector: Security Hub control findings, as the findings the method reads.

A derived collector, like the observer. Its input is aws_core's `aws_securityhub_finding` nodes and their
`CONCERNS_RESOURCE` edges, not AWS. It calls no AWS API and needs no credential, so it is only as fresh as the last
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

from ...findings import ROW_FIELDS, build_findings

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

SECURITYHUB_FINDING = "aws_core__aws_securityhub_finding"
CONCERNS_RESOURCE = "CONCERNS_RESOURCE__aws_core"

_SITE_STARTED = "a1f7"
_SITE_DONE = "a1f8"
_SITE_NOTHING = "a1f9"


def load_findings(*, db_alias: str = "default") -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Every Security Hub finding on the grid, and the resources each one concerns."""
    scope = read_scope.DEFAULT_SCOPE
    (model,) = [
        m
        for m in apps.get_app_config("aws_core").get_models()
        if issubclass(m, BaseModel) and getattr(m, "ENTITY_TYPE", None) == SECURITYHUB_FINDING
    ]
    rows = [
        {"entity_id": str(r.entity_id), **{f: getattr(r, f) for f in ROW_FIELDS}}
        for r in read_scope.node_relation(scope, model, db_alias=db_alias)
    ]
    ids = {r["entity_id"] for r in rows}
    concerns: dict[str, list[str]] = defaultdict(list)
    rel = read_scope.edge_relation(scope, db_alias=db_alias).filter(edge_type=CONCERNS_RESOURCE)
    for a, b in rel.values_list("from_entity_id", "to_entity_id"):
        if str(a) in ids:
            concerns[str(a)].append(str(b))
    return rows, concerns


class AwsFindingsCollector(CollectorBase):
    """Turns aws_core's Security Hub findings into the findings the method evaluates."""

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
        report.info(_SITE_STARTED, "RUN_STARTED", "Reading aws_core's Security Hub findings.")
        ctx.declare_no_surfaces()
        rows, concerns = load_findings()
        if not rows:
            summary = "No Security Hub findings on the grid: nothing to convert."
            report.set_summary(summary)
            report.info(_SITE_NOTHING, "NOTHING_TO_DO", summary)
            return
        doc, counts = build_findings(rows, concerns)
        doc["metadata"] = build_header(doc)  # the versions this grid is at; the builder is pure and states none
        ctx.submit_grift(doc)
        summary = (
            f"{counts['open']} open and {counts['resolved']} resolved findings over {counts['checks']} controls; "
            f"{counts['open_without_resource']} open with no resource on the grid (unresolved, the worst case); "
            f"{counts['suppressed_kept_open']} suppressed in Security Hub and kept open; "
            f"{counts['skipped_other_product']} from other products skipped."
        )
        report.set_summary(summary)
        report.info(_SITE_DONE, "BATCH_SUBMITTED", summary, message_data=counts)
