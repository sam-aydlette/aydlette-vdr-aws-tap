"""`aydlette-aws-coverage`: the AWS side of coverage (coverage.py). Reads the grid; writes nothing."""

from __future__ import annotations

from collections import Counter
from typing import Any

from tap_plugin.aydlette_vdr.searches.pain import load_reconcile_inputs

from tap_grid.models import Search

from .. import coverage
from ..collectors.aws_observer.collector import load_resources
from ..observe import AWS

INPUT_SCHEMA: dict[str, Any] = {"type": "object", "additionalProperties": False, "required": [], "properties": {}}
NAME = "Aydlette VDR AWS: coverage"
DESCRIPTION = (
    "Per aws_core resource type: resources, how many an observer covers, how many carry the method's tags and each tag; "
    "and which AWS sources that can feed the method are on in the account."
)


def aydlette_aws_coverage(
    search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full"
) -> dict[str, Any]:
    if inputs:
        raise ValueError(f"unknown input {', '.join(sorted(inputs))}")
    resources, _ = load_resources(db_alias=db_alias)
    _, observations, _ = load_reconcile_inputs({}, db_alias=db_alias)
    observed = {o.target for o in observations} | {o.source for o in observations if o.source}
    rows = coverage.tag_rows(resources, observed)
    counts = Counter(r.entity_type.removeprefix(AWS) for r in resources)
    in_scope = [r for r in rows if r["observed"]]
    totals = {
        "resource_types_observed": len(in_scope),
        "resources_observed": sum(r["observed"] for r in in_scope),
        "resources_declaring": sum(r["declaring"] for r in rows),
        "tags": {k: sum(r["tags"][k] for r in rows) for k in coverage.TAG_KEYS},
    }
    return {
        "nodes": [],
        "edges": [],
        "rows": rows,
        "info": {"totals": totals, "aws_sources": coverage.source_rows(counts), "tag_fields": coverage.TAG_KEYS},
        "warnings": {},
    }
