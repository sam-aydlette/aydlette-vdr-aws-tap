"""The decision reader: a provider's decision register, as the method's dispositions.

Its input is one JSON document fetched over HTTPS (the register's public URL) and this adapter's own open findings on
the grid. It calls no AWS API and needs no credential. Run it after `aws_findings`, so the findings a decision covers
exist. The rules are in `decisions.py`. A register that cannot be fetched or read fails the run and changes nothing.
"""

from __future__ import annotations

import json
import urllib.request
from collections import defaultdict
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import urlsplit

from django.apps import apps
from tap_cares.collectors import CollectorBase

from tap_grid.grift.upgrade import build_header
from tap_grid.gryphon import read_scope
from tap_grid.models import BaseModel

from ...decisions import DISPOSES, RegisterError, build_dispositions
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
            "description": "The HTTPS URL of the register's JSON, for example the raw data/decisions.json of a "
            "public repository.",
        },
    },
}
MAX_BYTES = 4 * 1024 * 1024
TIMEOUT_SECONDS = 20
_SITE_STARTED = "a1fa"
_SITE_DONE = "a1fb"
_SITE_NOTHING = "a1fc"


def fetch_register(url: str) -> Any:
    """The register at `url`. HTTPS only, no redirect to another scheme, and a size cap."""
    if urlsplit(url).scheme != "https":
        raise RegisterError("the register URL is not https")
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "aydlette-vdr-aws-tap"})  # noqa: S310 (https checked above)
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        if urlsplit(response.geturl()).scheme != "https":
            raise RegisterError("the register URL redirected away from https")
        body = response.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise RegisterError(f"the register is larger than {MAX_BYTES} bytes")
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise RegisterError(f"the register is not JSON: {exc}") from exc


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
        doc, counts = build_dispositions(register, grid["findings"], earlier=grid["earlier"],
                                         earlier_links=grid["earlier_links"], origin=url)  # fmt: skip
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
