"""`aydlette-aws-coverage`: the AWS side of coverage (coverage.py). Reads the grid; writes nothing."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from django.apps import apps
from tap_plugin.aydlette_vdr.method import reconcile as rc
from tap_plugin.aydlette_vdr.searches.pain import load_reconcile_inputs

from tap_grid.gryphon import read_scope
from tap_grid.models import BaseModel, Search

from .. import coverage
from ..collectors.aws_observer.collector import load_resources, load_tag_schema
from ..observe import AWS

INPUT_SCHEMA: dict[str, Any] = {"type": "object", "additionalProperties": False, "required": [], "properties": {}}
NAME = "Aydlette VDR AWS: coverage"
DESCRIPTION = (
    "Per aws_core resource type: resources, how many an observer covers, how many carry the method's tags and each tag; "
    "and which AWS sources that can feed the method are on in the account."
)


def node_counts(*, db_alias: str) -> Counter[str]:
    """How many nodes the grid holds of each aws_core type. Every type counts: a service's own node (a Security Hub hub,
    a Config recorder) often has no `configuration` field, so it is not among the resources the observer loads."""
    counts: Counter[str] = Counter()
    for model in apps.get_app_config("aws_core").get_models():
        etype = getattr(model, "ENTITY_TYPE", None)
        if etype and issubclass(model, BaseModel):
            counts[etype.removeprefix(AWS)] = read_scope.node_relation(
                read_scope.DEFAULT_SCOPE, model, db_alias=db_alias
            ).count()
    return counts


def aydlette_aws_coverage(
    search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full"
) -> dict[str, Any]:
    if inputs:
        raise ValueError(f"unknown input {', '.join(sorted(inputs))}")
    resources, _ = load_resources(db_alias=db_alias)
    merged, observations, flows = load_reconcile_inputs({}, db_alias=db_alias)
    observed = {o.target for o in observations} | {o.source for o in observations if o.source}
    intents = rc.observed_intents(observed, merged, observations, flows, now=datetime.now(UTC))
    schema, schema_warnings = load_tag_schema(db_alias=db_alias)
    rows = coverage.tag_rows(resources, observed, schema)
    counts = node_counts(db_alias=db_alias)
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
        "info": {
            "totals": totals,
            "aws_sources": coverage.source_rows(counts, coverage.inspector_regions(resources)),
            "tag_fields": coverage.TAG_KEYS,
            # Proposals for a person to complete and put in the resource's IaC: never a declaration as they stand.
            "tag_proposals": coverage.tag_proposals(resources, intents, observed, schema),
            "tag_schema": {"keys": dict(schema.keys), "values": {k: dict(v) for k, v in schema.values.items()}},
        },
        "warnings": {"tag_schema": schema_warnings} if schema_warnings else {},
    }
