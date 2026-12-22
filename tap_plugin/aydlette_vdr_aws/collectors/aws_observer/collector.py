"""The AWS observer collector: declarations from tags, inside-out observations and configured flows, from aws_core.

A derived collector. Its input is aws_core's nodes on the grid, not AWS. It calls no AWS API and needs no credential, so
it is only as fresh as the last aws_core sweep: each inside-out observation's `observed_at` is the oldest time aws_core
last read the resources it rests on (the grid's `last_observed_at`), so a stale sweep reads as stale (G7). Run it after
every aws_core sweep.

It writes one GRIFT batch:

* a component declaration for each set of tagged resources (by `Component` tag, else per resource), pointing at every
  resource it declares (`DECLARES_COMPONENT`);
* an inside-out `internet-path` observation for each resource a rule covers (observe.py), keyed by the resource, so a
  rerun overwrites it and the node history keeps the trail;
* a `flow` observation for each configured flow, from its sender to its receiver;
* an `access` observation for each holder of an IAM role or customer-managed policy whose holders can be resolved, from
  the holder to the role or policy, or one with no holder for a policy attached to nothing;
* a declared flow for each `ReceivesFrom` entry, from every resource of the sending component to every resource of the
  receiving one (`FLOW_SOURCE`, `FLOW_TARGET`).

Resources no rule covers are counted in the run summary and left unobserved, so the gap shows as G7.

Configurable, with one optional setting, `tag_schema`: the provider's own tag names and values (`tags.TagSchema`), so
the tags it already has declare its components. Settings `{}` read the tag schema's own names. The observer reads every
account on the grid in one run, so a grid needs exactly one configuration of it: two would each delete the
declarations the other wrote, so with more than one it refuses to run.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, ClassVar

from django.apps import apps
from tap_cares.collectors import CollectorBase

from tap_grid.grift.upgrade import build_header
from tap_grid.gryphon import read_scope
from tap_grid.models import BaseModel, Entity

from ... import observe, tags
from ...build import SOURCE, build_document

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

EDGE_TYPES = (
    "INVOKES_LAMBDA__aws_core",
    "DEPLOYS_API__aws_core",
    "AUTHENTICATES_VIA_USER_POOL__aws_core",
    "ASSUMES_ROLE__aws_core",
    "ATTACHES_POLICY__aws_core",
    "MEMBER_OF_IAM_GROUP__aws_core",
    "HOLDS_INLINE_POLICY__aws_core",
    "LISTENS_ON_LOAD_BALANCER__aws_core",
    "EVALUATES_LISTENER_RULE__aws_core",
    "FORWARDS_TO_TARGET_GROUP__aws_core",
    "ROUTES_TO_TARGET__aws_core",
    "ROUTES_TRAFFIC__aws_core",
)

#: The registry key the observer runs under, by which the coverage Search finds its configuration.
REGISTRY_KEY = "aydlette_vdr_aws:aws_observer"
_NAMES: dict[str, Any] = {"type": "string", "minLength": 1, "maxLength": 128}
CONFIG_SCHEMA: dict[str, Any] = {
    "$id": "https://github.com/sam-aydlette/aydlette-vdr-aws-tap/schemas/aws-observer.config.v1.json",
    "title": "aydlette_vdr_aws AWS observer",
    "description": "How the provider's tags name the method's declaration fields. Empty: the tag schema's own names "
    "(the README's tag table). One configuration per grid.",
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "tag_schema": {
            "type": "object",
            "additionalProperties": False,
            "title": "Tag schema",
            "description": "The provider's tag key for a schema key, and its values for one, each to the schema's value.",
            "properties": {
                "keys": {
                    "type": "object",
                    "title": "Tag keys",
                    "description": "Schema key to the provider's tag key, e.g. DataSensitivity: data-classification.",
                    "propertyNames": {"enum": list(tags.DECLARING_KEYS)},
                    "additionalProperties": _NAMES,
                },
                "values": {
                    "type": "object",
                    "title": "Tag values",
                    "description": "Schema key to a map of the provider's values to the schema's, e.g. "
                    "DataSensitivity: {Confidential: pii}. A value not in the map is read as it stands.",
                    "propertyNames": {"enum": list(tags.DECLARING_KEYS)},
                    "additionalProperties": {"type": "object", "additionalProperties": _NAMES},
                },
            },
        }
    },
}
_SITE_STARTED = "a1f0"
_SITE_DONE = "a1f1"
_SITE_NOTHING = "a1f2"


def _arn(row: Any, cfg: dict[str, Any]) -> str | None:
    for name in (f.name for f in row._meta.fields):
        if name.endswith("_arn") and getattr(row, name):
            return str(getattr(row, name))
    for key in ("Arn", "ARN", "FunctionArn", "SecurityGroupArn"):
        if cfg.get(key):
            return str(cfg[key])
    return None


def load_resources(*, db_alias: str = "default") -> tuple[list[observe.Resource], list[observe.Edge]]:
    """Every aws_core node with its fields, configuration and tags, and the aws_core edges the rules read.

    Only types with a `configuration` field are loaded. The rules decide from a resource's settings, so a type
    without them could never be answered, and loading it would only inflate the count of resources no rule covers. A
    service's own marker node (a Security Hub hub, a Config recorder) is such a type, which is why the coverage Search
    counts nodes itself instead of counting these. The edge list is closed for the same reason as the rules: each edge
    type here is one a rule reads, so adding a rule that follows a new relationship means adding its edge here."""
    scope = read_scope.DEFAULT_SCOPE
    out: list[observe.Resource] = []
    for model in apps.get_app_config("aws_core").get_models():
        etype = getattr(model, "ENTITY_TYPE", None)
        if not etype or not issubclass(model, BaseModel) or not hasattr(model, "configuration"):
            continue
        for row in read_scope.node_relation(scope, model, db_alias=db_alias):
            cfg = row.configuration if isinstance(row.configuration, dict) else {}
            fields = {
                f.name: getattr(row, f.name) for f in row._meta.fields if f.name not in ("configuration", "flip_map")
            }
            out.append(observe.Resource(
                entity_id=str(row.entity_id), entity_type=etype, name=getattr(row, "name", "") or "",
                arn=_arn(row, cfg), fields=fields, configuration=cfg,
                tags=getattr(row, "tags", None) if isinstance(getattr(row, "tags", None), dict) else None,
            ))  # fmt: skip
    # When aws_core last read each node: the batch that last observed it, else the grid's last write.
    read = {
        str(pk): seen or written
        for pk, seen, written in Entity.objects.using(db_alias)
        .filter(pk__in=[r.entity_id for r in out])
        .values_list("pk", "last_observed_at", "updated_at")
    }
    out = [replace(r, observed_at=read.get(r.entity_id)) for r in out]
    rel = read_scope.edge_relation(scope, db_alias=db_alias).filter(edge_type__in=EDGE_TYPES)
    edges = [
        observe.Edge(t, str(a), str(b)) for t, a, b in rel.values_list("edge_type", "from_entity_id", "to_entity_id")
    ]
    return out, edges


ANALYZER_FINDING = "aws_core__aws_access_analyzer_finding"
CONCERNS_RESOURCE = "CONCERNS_RESOURCE__aws_core"
_ANALYZER_FIELDS = ("finding_id", "finding_type", "status", "is_public", "resource_arn", "analyzed_at")


def load_analyzer(*, db_alias: str = "default") -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Every IAM Access Analyzer finding on the grid, and the resources each one concerns."""
    scope = read_scope.DEFAULT_SCOPE
    models = [
        m
        for m in apps.get_app_config("aws_core").get_models()
        if issubclass(m, BaseModel) and getattr(m, "ENTITY_TYPE", None) == ANALYZER_FINDING
    ]
    rows = [
        {"entity_id": str(r.entity_id), **{f: getattr(r, f) for f in _ANALYZER_FIELDS}}
        for model in models
        for r in read_scope.node_relation(scope, model, db_alias=db_alias)
    ]
    ids = {r["entity_id"] for r in rows}
    concerns: dict[str, list[str]] = {}
    rel = read_scope.edge_relation(scope, db_alias=db_alias).filter(edge_type=CONCERNS_RESOURCE)
    for a, b in rel.values_list("from_entity_id", "to_entity_id"):
        if str(a) in ids:
            concerns.setdefault(str(a), []).append(str(b))
    return rows, concerns


ANALYZER = "aws_core__aws_access_analyzer"
ARCHIVE_RULE = "aws_core__aws_access_analyzer_archive_rule"
_ANALYZER_OWN = ("analyzer_arn", "analyzer_name", "analyzer_type", "status", "active_finding_counts_complete",
                 "active_findings_truncated")  # fmt: skip


def load_analyzers(*, db_alias: str = "default") -> tuple[list[dict[str, Any]], set[str]]:
    """Every IAM Access Analyzer on the grid with when aws_core last read it, and the ARNs of those with an archive rule."""
    scope = read_scope.DEFAULT_SCOPE
    by_type = {
        getattr(m, "ENTITY_TYPE", None): m
        for m in apps.get_app_config("aws_core").get_models()
        if issubclass(m, BaseModel)
    }
    rows = [
        {"entity_id": str(r.entity_id), **{f: getattr(r, f) for f in _ANALYZER_OWN}}
        for r in (read_scope.node_relation(scope, by_type[ANALYZER], db_alias=db_alias) if ANALYZER in by_type else [])
    ]
    read = {
        str(pk): seen or written
        for pk, seen, written in Entity.objects.using(db_alias)
        .filter(pk__in=[r["entity_id"] for r in rows])
        .values_list("pk", "last_observed_at", "updated_at")
    }
    rows = [{**r, "observed_at": read.get(r["entity_id"])} for r in rows]
    ruled = (
        {
            str(arn)
            for arn in read_scope.node_relation(scope, by_type[ARCHIVE_RULE], db_alias=db_alias).values_list(
                "analyzer_arn", flat=True
            )
            if arn
        }
        if ARCHIVE_RULE in by_type
        else set()
    )
    return rows, ruled


def load_earlier_access(*, db_alias: str = "default") -> dict[str, str]:
    """The access observations this observer wrote earlier and that are still live, by observation key."""
    from tap_plugin.aydlette_vdr.models import Observation

    rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, Observation, db_alias=db_alias)
    return {k: str(e) for k, e in rel.filter(source=SOURCE, kind="access").values_list("observation_key", "entity_id")}


def load_earlier_declared(
    *, db_alias: str = "default"
) -> tuple[dict[str, str], dict[str, str], dict[tuple[str, str], str]]:
    """The declarations and declared flows this observer wrote earlier and that are still live, by key, and each
    declaration's `DECLARES_COMPONENT` edges, by (declaration key, resource entity id)."""
    from tap_plugin.aydlette_vdr.models import ComponentDeclaration, DeclaredFlow

    scope = read_scope.DEFAULT_SCOPE
    decls = {
        k: str(e)
        for k, e in read_scope.node_relation(scope, ComponentDeclaration, db_alias=db_alias)
        .filter(source=SOURCE)
        .values_list("declaration_key", "entity_id")
    }
    flows = {
        k: str(e)
        for k, e in read_scope.node_relation(scope, DeclaredFlow, db_alias=db_alias)
        .filter(source=SOURCE)
        .values_list("flow_key", "entity_id")
    }
    key_of = {e: k for k, e in decls.items()}
    rel = read_scope.edge_relation(scope, db_alias=db_alias).filter(
        edge_type="DECLARES_COMPONENT__aydlette_vdr", from_entity_id__in=list(key_of)
    )
    members = {
        (key_of[str(a)], str(b)): str(e) for e, a, b in rel.values_list("entity_id", "from_entity_id", "to_entity_id")
    }
    return decls, flows, members


def load_configurations(*, collector_entity_id: Any = None, db_alias: str = "default") -> list[dict[str, Any]]:
    """The settings of every live configuration of the observer: of the Collector node given, else of the one registered
    under `REGISTRY_KEY`."""
    from tap_cares.models import Collector, RunConfiguration

    scope = read_scope.DEFAULT_SCOPE
    collector = read_scope.node_relation(scope, Collector, db_alias=db_alias)
    collector = (
        collector.filter(entity_id=collector_entity_id)
        if collector_entity_id is not None
        else collector.filter(collector_registry=REGISTRY_KEY)
    )
    configured = read_scope.edge_relation(scope, db_alias=db_alias).filter(
        edge_type="CONFIGURES", to_entity_id__in=collector.values("entity_id")
    )
    return list(
        read_scope.node_relation(scope, RunConfiguration, db_alias=db_alias)
        .filter(entity_id__in=configured.values("from_entity_id"))
        .values_list("settings", flat=True)
    )


def load_tag_schema(*, db_alias: str = "default") -> tuple[tags.TagSchema, list[str]]:
    """The tag schema the observer's configuration names, as a reader of the grid finds it, and a warning when there is
    not exactly one configuration (none: the schema's own names)."""
    settings = load_configurations(db_alias=db_alias)
    if len(settings) == 1:
        return tags.TagSchema.from_settings(settings[0]), []
    return tags.TagSchema(), [
        f"the AWS observer has {len(settings)} configurations, not one: tags are read under the schema's own names"
    ]


class ConfigurationsRefused(Exception):
    """The observer has more than one configuration, so it does not run: each run would delete the other's
    declarations."""


def load_repositories(*, db_alias: str = "default") -> dict[str, observe.Resource]:
    """The GitHub repositories on the grid whose code scanning and Dependabot alerts were both read, by lower-case full
    name; none when github_core is not installed. One whose alerts were not read is left out: naming it as a holder
    would let its silence pass for a clean answer."""
    if not apps.is_installed("tap_plugin.github_core"):
        return {}
    model: Any = apps.get_app_config("github_core").get_model("GithubRepository")
    rows = read_scope.node_relation(read_scope.DEFAULT_SCOPE, model, db_alias=db_alias).filter(
        code_scanning_observability="observed", dependabot_observability="observed"
    )
    found = {str(r.entity_id): r.full_name for r in rows}
    read = Entity.objects.using(db_alias).filter(pk__in=found).values_list("pk", "last_observed_at", "updated_at")
    return {
        found[str(pk)].lower(): observe.Resource(
            entity_id=str(pk), entity_type=model.ENTITY_TYPE, name=found[str(pk)], arn=None, fields={},
            configuration={}, tags=None, observed_at=seen or written,
        )
        for pk, seen, written in read
    }  # fmt: skip


INLINE_POLICIES = "HOLDS_INLINE_POLICY__aws_core"
AWS_CORE_COLLECTOR = "aws_core:boto3"


def load_inline_listed(*, db_alias: str = "default") -> frozenset[str]:
    """The users, roles and groups whose inline policies aws_core listed to the end, by entity id.

    A principal with no inline policy and one whose listing failed look alike on the grid, so the answer is read from
    the completeness statement aws_core's run records on its lifecycle batch: one surface per principal for
    `HOLDS_INLINE_POLICY`, counted when TAP derived it `reconcilable` (authorized, read to the end, admitted and
    committed). Only the last run of each run configuration is read, one per account. A last run that recorded no
    statement, or no surface for a principal, leaves that principal unread: an older run's answer is not carried over."""
    from tap_cares.services import LIFECYCLE_BATCH_SOURCE

    from tap_grid.completeness import completeness_of
    from tap_grid.models import Batch

    batches: Any = Batch.objects  # django-stubs sees the BaseModel manager, without the batch fields
    runs = batches.using(db_alias).filter(
        source=LIFECYCLE_BATCH_SOURCE, metadata__collector__registry_key=AWS_CORE_COLLECTOR
    )
    last: dict[str, Any] = {}
    for batch in runs.order_by("started_at"):
        last[str((batch.metadata.get("run_configuration") or {}).get("entity_id"))] = batch
    return frozenset(
        str(surface["subject"])
        for batch in last.values()
        for surface in (completeness_of(batch) or {}).get("surfaces", [])
        if surface.get("edge_type") == INLINE_POLICIES and surface.get("reconcilable") is True
    )


class AwsObserverCollector(CollectorBase):
    """Turns aws_core's facts into the method's declarations and inside-out observations."""

    # Configurable, no secret: the operator's one configuration names the provider's tag schema, or is empty.
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 1
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = CONFIG_SCHEMA
    # One run at a time: overlapping runs would race the same grid writes.
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    def run(self, ctx: CollectionContext) -> None:
        report = ctx.report
        # A derived run: it reads the grid, not an account, surface or stream of a source system, so it declares no
        # scopes (req-tap-cares-run-conclusion-2).
        report.declare_no_scopes()
        configured = len(load_configurations(collector_entity_id=self.config.collector_entity_id))
        if configured > 1:
            raise ConfigurationsRefused(
                f"the AWS observer has {configured} configurations and runs with exactly one: each run would delete "
                "the declarations the other wrote. Delete all but one."
            )
        report.info(_SITE_STARTED, "RUN_STARTED", "Reading aws_core nodes.")
        ctx.declare_no_surfaces()
        resources, edges = load_resources()
        if not resources:
            summary = "No aws_core nodes on the grid: nothing to observe."
            report.set_summary(summary)
            report.info(_SITE_NOTHING, "NOTHING_TO_DO", summary)
            return
        analysed = load_analyzer()
        earlier_declarations, earlier_flows, earlier_members = load_earlier_declared()
        doc, counts = build_document(
            resources, edges, datetime.now(UTC), earlier_access=load_earlier_access(),
            analyzer=observe.analyzer_paths(*analysed) + observe.analyzer_clear(resources, *load_analyzers(), *analysed),
            inline_listed=load_inline_listed(),
            repositories=load_repositories(),
            earlier_declarations=earlier_declarations, earlier_flows=earlier_flows, earlier_members=earlier_members,
            schema=tags.TagSchema.from_settings(self.config.settings),
        )  # fmt: skip
        doc["metadata"] = build_header(doc)  # the versions this grid is at; the builder is pure and states none
        ctx.submit_grift(doc)
        summary = (
            f"{counts.get('declarations', 0)} declarations over {counts.get('declared_resources', 0)} tagged resources; "
            f"{counts.get('paths_found', 0)} internet paths, {counts.get('no_path', 0)} without; {counts.get('flows', 0)} flows; "
            f"Access Analyzer: {counts.get('analyzer_paths', 0)} public, {counts.get('analyzer_no_path', 0)} not public, "
            f"{counts.get('analyzer_clear', 0)} with no finding; "
            f"{counts.get('access_holders', 0)} access holders, {counts.get('access_no_holder', 0)} policies nobody holds, "
            f"{counts.get('access_withheld', 0)} roles and policies withheld "
            f"({len(counts.get('access_unread', []))} principals whose permissions were not all read), "
            f"{counts.get('access_retired', 0)} earlier access answers deleted; "
            f"{counts.get('declarations_retired', 0)} declarations, {counts.get('flows_retired', 0)} declared flows and "
            f"{counts.get('members_retired', 0)} memberships no tag gives any more deleted; "
            f"{counts.get('declared_flows', 0)} declared flows ({counts.get('flows_unresolved_sender', 0)} ReceivesFrom senders "
            f"not found); {counts.get('declared_but_no_rule', 0)} declared resources no rule covers (unobserved, G7)."
        )
        report.set_summary(summary)
        report.info(_SITE_DONE, "BATCH_SUBMITTED", summary, message_data=counts)
