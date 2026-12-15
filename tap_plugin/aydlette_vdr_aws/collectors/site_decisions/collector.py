"""The decision reader: a provider's decision register, as the method's dispositions.

Its input is one JSON document fetched over HTTPS (the register's public URL) and this adapter's own open findings on
the grid. It calls no AWS API and needs no credential. Run it after `aws_findings`, so the findings a decision covers
exist. The rules are in `decisions.py`. A register that cannot be fetched or read fails the run and changes nothing.
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any, ClassVar

from django.apps import apps
from tap_cares.collectors import CollectorBase

from tap_grid.grift.upgrade import build_header
from tap_grid.gryphon import read_scope
from tap_grid.models import BaseModel

from tap_plugin.aydlette_vdr.registers import fetch_register

from ...decisions import DISPOSES, FIELDS, FINDING_ATTRIBUTES, build_dispositions
from ...findings import CONCERNS, FINDING, SOURCE, VULNERABILITY

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

CONFIG_SCHEMA: dict[str, Any] = {
    "$id": "https://github.com/sam-aydlette/aydlette-vdr-aws-tap/schemas/site-decisions.config.v1.json",
    "title": "aydlette_vdr_aws decision register",
    "description": "Where the provider's decision register is published.",
    "type": "object",
    "additionalProperties": False,
    "required": ["register_url"],
    "properties": {
        "register_url": {
            "type": "string",
            "pattern": "^https://",
            "title": "Decision register URL",
            "description": "The HTTPS URL of the register's JSON, for example a raw file of a public repository.",
        },
        "field_names": {
            "type": "object",
            "additionalProperties": False,
            "properties": {f: {"type": "string", "minLength": 1, "maxLength": 128} for f in FIELDS},
            "title": "Field names",
            "description": "The register's own name for a field, where it differs, e.g. reason: justification.",
        },
        "kinds": {
            "type": "object",
            "additionalProperties": {"type": "string", "maxLength": 64},
            "title": "Disposition words",
            "description": "The register's word for a disposition, and the method's kind it means. Omitted: accepted "
            "and risk-accepted are risk_accepted, false-positive is false_positive.",
        },
        "in_force": {
            "type": "array",
            "items": {"type": "string", "maxLength": 64},
            "title": "In-force status values",
            "description": "The status values that mean a decision applies. Omitted: in-force.",
        },
        "match": {
            "type": "array",
            "maxItems": 32,
            "title": "What a decision covers",
            "description": "Rules that say which finding a value in the record names. Omitted: applies_to.check_ids "
            "equals the finding's vuln_id, and applies_to.findings its source_key.",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["field", "finding"],
                "properties": {
                    "field": {"type": "string", "minLength": 1, "maxLength": 128},
                    "pattern": {"type": "string", "minLength": 1, "maxLength": 256},
                    "finding": {"enum": list(FINDING_ATTRIBUTES)},
                    "equals": {"type": "string", "minLength": 1, "maxLength": 512},
                    "normalize": {"type": "boolean"},
                    "not_after": {"type": "string", "minLength": 1, "maxLength": 64},
                },
            },
        },
    },
}
_SITE_STARTED = "a1fa"
_SITE_DONE = "a1fb"
_SITE_NOTHING = "a1fc"


def _model(app: str, entity_type: str) -> type[BaseModel]:
    (model,) = [
        m
        for m in apps.get_app_config(app).get_models()
        if issubclass(m, BaseModel) and getattr(m, "ENTITY_TYPE", None) == entity_type
    ]
    return model


def load_grid(*, db_alias: str = "default") -> dict[str, Any]:
    """This adapter's open findings with their check ids, and the dispositions and links an earlier run wrote."""
    from tap_plugin.aydlette_vdr.models import Disposition

    scope = read_scope.DEFAULT_SCOPE
    edges = read_scope.edge_relation(scope, db_alias=db_alias)
    vuln_ids = dict(
        read_scope.node_relation(scope, _model("compliance_core", VULNERABILITY), db_alias=db_alias).values_list(
            "entity_id", "vuln_id"
        )
    )
    mine = {
        str(pk): (key, detected)
        for pk, key, detected in read_scope.node_relation(scope, _model("compliance_core", FINDING), db_alias=db_alias)
        .filter(source=SOURCE, status="open")
        .values_list("entity_id", "source_key", "first_detected_at")
    }
    checks: dict[str, list[str]] = defaultdict(list)
    for finding, vuln in edges.filter(edge_type=CONCERNS).values_list("from_entity_id", "to_entity_id"):
        if str(finding) in mine and vuln in vuln_ids:
            checks[str(finding)].append(str(vuln_ids[vuln]))
    findings = [
        {"source_key": key, "vuln_ids": sorted(checks.get(pk, [])),
         "first_detected_at": detected.isoformat() if hasattr(detected, "isoformat") else detected}
        for pk, (key, detected) in mine.items()
    ]  # fmt: skip
    written = {
        str(pk): key
        for pk, key in read_scope.node_relation(scope, Disposition, db_alias=db_alias)
        .filter(source=SOURCE)
        .values_list("entity_id", "disposition_key")
    }
    all_keys = dict(
        read_scope.node_relation(scope, _model("compliance_core", FINDING), db_alias=db_alias)
        .filter(source=SOURCE)
        .values_list("entity_id", "source_key")
    )
    links = {
        (written[str(d)], str(all_keys[f])): str(e)
        for e, d, f in edges.filter(edge_type=DISPOSES).values_list("entity_id", "from_entity_id", "to_entity_id")
        if str(d) in written and f in all_keys
    }
    return {"findings": findings, "earlier": {key: pk for pk, key in written.items()}, "earlier_links": links}


class SiteDecisionsCollector(CollectorBase):
    """Turns a provider's decision register into dispositions on the findings it covers."""

    # Configurable: where the register is, no secret. Its configurations are the operator's.
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 1
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = CONFIG_SCHEMA
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    def run(self, ctx: CollectionContext) -> None:
        report = ctx.report
        report.declare_no_scopes()
        url = self.config.settings["register_url"]  # required by the schema
        report.info(_SITE_STARTED, "RUN_STARTED", f"Reading the decision register at {url}.")
        ctx.declare_no_surfaces()
        register = fetch_register(url)
        grid = load_grid()
        settings = self.config.settings
        doc, counts = build_dispositions(
            register, grid["findings"], earlier=grid["earlier"], earlier_links=grid["earlier_links"], origin=url,
            field_names=settings.get("field_names"), kinds=settings.get("kinds"), in_force=settings.get("in_force"),
            match=settings.get("match"),
        )  # fmt: skip
        summary = (
            f"{counts['records']} decisions in the register, {counts['in_force']} in force; {counts['written']} written "
            f"as dispositions on {counts['findings_covered']} of {counts['findings']} open findings; "
            f"{counts['covers_nothing']} cover no finding here; {counts['skipped_kind']} of a kind the method has no "
            f"disposition for; {counts['retired']} earlier dispositions and {counts['links_retired']} links deleted."
        )
        report.set_summary(summary)
        if not (counts["written"] or counts["retired"] or counts["links_retired"]):
            report.info(_SITE_NOTHING, "NOTHING_TO_DO", summary, message_data=counts)
            return
        doc["metadata"] = build_header(doc)
        ctx.submit_grift(doc)
        report.info(_SITE_DONE, "BATCH_SUBMITTED", summary, message_data=counts)
