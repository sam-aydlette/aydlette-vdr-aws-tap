"""The AWS observer's GRIFT batch, built from aws_core resources. Pure: no Django, no TAP import, so it is unit-tested.

Identities are stable across runs: a declaration is keyed by its `Component` tag (else the resource ARN), an observation
by (resource, kind) or (sender, receiver), a declared flow by (sender, receiver). A rerun therefore updates the same
nodes, and each node's history is the evidence trail.
"""

from __future__ import annotations

import uuid
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime
from types import MappingProxyType
from typing import Any

from . import observe, tags

SOURCE = "aydlette_vdr_aws"
DECLARATION = "aydlette_vdr__declaration"
OBSERVATION = "aydlette_vdr__observation"
FLOW = "aydlette_vdr__declared_flow"
DIMS = {"fedramp.rule": "vdr"}
BATCH_SOURCE = "plugins.aydlette_vdr_aws.collectors.aws_observer"


def _highest(values: list[str | None], order: tuple[str, ...]) -> str | None:
    """The highest of the members' values in `order` (lowest first), or None when any member states none."""
    if not values or None in values:
        return None
    return max((v for v in values if v is not None), key=order.index)


def build_document(
    resources: list[observe.Resource],
    edges: list[observe.Edge],
    now: datetime,
    schema: tags.TagSchema | None = None,
    earlier_access: dict[str, str] | None = None,
    analyzer: list[observe.Found] | None = None,
    inline_listed: frozenset[str] = frozenset(),
    repositories: Mapping[str, observe.Resource] = MappingProxyType({}),
    earlier_declarations: Mapping[str, str] = MappingProxyType({}),
    earlier_flows: Mapping[str, str] = MappingProxyType({}),
    earlier_members: Mapping[tuple[str, str], str] = MappingProxyType({}),
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The GRIFT batch and the run's counts. Pure apart from the inputs. `earlier_access` maps the observation key of
    each access observation an earlier run wrote to its entity id: one this run does not write again is deleted.
    `earlier_declarations` and `earlier_flows` do the same for declarations (by declaration key) and declared flows (by
    flow key), and `earlier_members` maps (declaration key, resource entity id) to the id of the `DECLARES_COMPONENT`
    edge an earlier run wrote: a tag or resource that is gone takes its declaration, flow or membership with it.
    `analyzer` is IAM Access Analyzer's answers (`observe.analyzer_paths`), written beside the rules' own.
    `inline_listed` is the principals whose inline policies aws_core listed to the end (`observe.access_unread`).
    `repositories` is the GitHub repositories on the grid whose alerts were read, by lower-case full name. `schema` is
    the provider's own tag names and values (`tags.TagSchema`); by default the tag schema's own."""
    schema = schema or tags.TagSchema()
    stamp = now.isoformat()
    nodes: list[dict[str, Any]] = []
    out_edges: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()

    def edge(from_key: dict[str, Any], to_id: str, etype: str) -> None:
        out_edges.append({
            "entity": {"ref": f"e{len(out_edges)}", "entity_type": "edge", "name": etype, "dimensions": dict(DIMS)},
            "edge": {"from_key": from_key, "to_entity_id": to_id, "edge_type": etype, "properties": {}},
        })  # fmt: skip

    # Declarations from tags, one per Component (REQ-IRV-7) or per resource.
    groups: dict[str, list[observe.Resource]] = defaultdict(list)
    parsed: dict[str, tags.TagDeclaration] = {}
    for r in resources:
        mapped, read_through = schema.apply(r.tags)
        if not tags.declares(mapped):
            continue
        d = tags.parse(mapped, "", r.entity_type)
        d.notes.extend(read_through)
        parsed[r.entity_id] = d
        groups[d.component or r.arn or r.entity_id].append(r)
    # Where the resources of one component disagree, each field takes the answer that cannot lower a rating. An intent or
    # data class they disagree on is left empty, so the declaration fails G5 and its findings stay worst case: picking
    # one member's value would be the adapter guessing, and a wrong "internal" is the one guess that lengthens a deadline. The
    # tier is the highest any member states and the scope the widest; a member that states none leaves it unstated, which
    # the method reads as critical and many agencies. Tag problems
    # and the notes on what was read from a legacy tag go into the declaration's note, so a reader of the grid sees why a
    # field is empty without rerunning the parser.
    for key, members in sorted(groups.items()):
        ds = [parsed[m.entity_id] for m in members]
        first = ds[0]
        disagree = [f for f in ("exposure_intent", "data", "criticality", "agency_scope")
                    if any(getattr(d, f) != getattr(first, f) for d in ds)]  # fmt: skip
        problems = sorted({p for d in ds for p in d.problems}) + (
            [f"resources sharing Component={key} disagree on {', '.join(disagree)}"] if disagree else []
        )
        notes = sorted({n for d in ds for n in d.notes})
        node_key = {"source": SOURCE, "declaration_key": key}
        nodes.append({
            "entity": {"ref": f"d{len(nodes)}", "entity_type": DECLARATION, "name": f"Declaration {key}"[:255],
                       "dimensions": dict(DIMS)},
            "node": {**node_key,
                     "exposure_intent": None if disagree else first.exposure_intent,
                     "exposure_rationale": first.exposure_rationale,
                     "data": [] if disagree else first.data,
                     "criticality": _highest([d.criticality for d in ds], tags.TIERS[::-1]),
                     "agency_scope": _highest([d.agency_scope for d in ds], tags.SCOPES),
                     "classified_by": first.classified_by, "criticality_judged_by": first.criticality_judged_by,
                     "note": "; ".join([f"From AWS tags on {len(members)} resource(s)."] + problems + notes)},
        })  # fmt: skip
        for m in members:
            edge({"entity_type": DECLARATION, "key": node_key}, m.entity_id, "DECLARES_COMPONENT__aydlette_vdr")
        counts["declarations"] += 1
        counts["declared_resources"] += len(members)

    # Declared flows from ReceivesFrom: the sender is a Component value, else an ARN.
    by_arn = {r.arn: r for r in resources if r.arn}
    for _key, members in sorted(groups.items()):
        for m in members:
            d = parsed[m.entity_id]
            for inbound in d.receives_from:
                senders = groups.get(inbound.sender) or ([by_arn[inbound.sender]] if inbound.sender in by_arn else [])
                if not senders:
                    counts["flows_unresolved_sender"] += 1
                    continue
                for snd in senders:
                    flow_key = {"source": SOURCE, "flow_key": f"{snd.arn or snd.entity_id}>{m.arn or m.entity_id}"}
                    nodes.append({
                        "entity": {"ref": f"f{len(nodes)}", "entity_type": FLOW, "dimensions": dict(DIMS),
                                   "name": f"Flow {snd.name or snd.entity_id} > {m.name or m.entity_id}"[:255]},
                        "node": {**flow_key, "carries": list(inbound.carries),
                                 "metadata_reason": d.flow_metadata_reason if inbound.metadata else None},
                    })  # fmt: skip
                    fk = {"entity_type": FLOW, "key": flow_key}
                    edge(fk, snd.entity_id, "FLOW_SOURCE__aydlette_vdr")
                    edge(fk, m.entity_id, "FLOW_TARGET__aydlette_vdr")
                    counts["declared_flows"] += 1

    # Context the rules need.
    by_id = {r.entity_id: r for r in resources}
    ctx: dict[str, Any] = {
        "function_urls": {r.fields.get("function_arn"): r.fields.get("function_url")
                          for r in resources if r.entity_type == observe.AWS + "lambda_function_url"},
        "function_url_auth": {r.fields.get("function_arn"): r.fields.get("auth_type")
                              for r in resources if r.entity_type == observe.AWS + "lambda_function_url"},
        "invokers": defaultdict(list),
        "api_pools": defaultdict(list),
        # Security groups by id: an instance names its groups in its own configuration (aws_core's
        # REFERENCES_SECURITY_GROUP runs from a group rule to a group, not from an instance).
        "security_groups": {r.configuration.get("GroupId"): r.configuration for r in resources
                            if isinstance(r.configuration, dict) and r.configuration.get("GroupId")
                            and r.configuration.get("IpPermissions") is not None},
        "stage_api": {e.source: by_id[e.target] for e in edges if e.edge_type == "DEPLOYS_API__aws_core" and e.target in by_id},
    }  # fmt: skip
    for e in edges:
        if e.edge_type == "INVOKES_LAMBDA__aws_core" and e.source in by_id:
            ctx["invokers"][e.target].append(by_id[e.source])
        if e.edge_type == "AUTHENTICATES_VIA_USER_POOL__aws_core" and e.target in by_id:
            ctx["api_pools"][e.source].append(by_id[e.target])

    def read_at(found: observe.Found) -> str:
        """The oldest time aws_core read the resources the observation rests on; the run's time only when no resource
        carries one (a loader that supplies none, as in unit tests). An answer that states its own time keeps it."""
        if found.extra.get("observed_at"):
            return str(found.extra["observed_at"])
        times = [by_id[i].observed_at for i in (found.target, found.source) if i in by_id and by_id[i].observed_at]
        return min(t for t in times if t is not None).isoformat() if times else stamp

    def observation(found: observe.Found, key: str) -> None:
        node_key = {"source": SOURCE, "observation_key": key}
        nodes.append({
            "entity": {"ref": f"o{len(nodes)}", "entity_type": OBSERVATION, "name": f"inside-out {found.kind} {key}"[:255],
                       "dimensions": dict(DIMS)},
            "node": {**node_key, "observer": "inside-out", "kind": found.kind, "path_found": found.path_found,
                     "observed_at": read_at(found), "allowlisted": None, "method": found.method, "evidence": found.evidence},
        })  # fmt: skip
        k = {"entity_type": OBSERVATION, "key": node_key}
        edge(k, found.target, "OBSERVES_COMPONENT__aydlette_vdr")
        if found.source:
            edge(k, found.source, "OBSERVES_SENDER__aydlette_vdr")

    uncovered: Counter[str] = Counter()
    for r in resources:
        found = observe.internet_path(r, ctx)
        if found is None:
            if r.entity_id in parsed:
                uncovered[r.entity_type] += 1
            continue
        observation(found, f"{r.arn or r.entity_id}|internet-path")
        counts["paths_found" if found.path_found else "no_path"] += 1
    # Access Analyzer's answers are keyed apart from the rules', so both stand and reconciliation reads either: a path
    # from one is a path.
    for found in analyzer or []:
        target = by_id.get(found.target)
        observation(found, f"{(target.arn if target else None) or found.extra.get('arn') or found.target}"
                           "|internet-path|access-analyzer")  # fmt: skip
        counts[
            "analyzer_paths" if found.path_found
            else "analyzer_clear" if found.method == "access-analyzer-no-finding"
            else "analyzer_no_path"
        ] += 1  # fmt: skip
    for r in resources:
        found = observe.unauth_ingress(r, ctx)
        if found is not None:
            observation(found, f"{r.arn or r.entity_id}|unauth-ingress")
            counts["unauth_ingress" if found.path_found else "authenticated_ingress"] += 1
    for found in observe.configured_flows(resources, edges):
        src, dst = by_id.get(found.source or ""), by_id.get(found.target)
        observation(
            found,
            f"{(src.arn if src else found.source) or found.source}>{(dst.arn if dst else found.target) or found.target}|flow",
        )
        counts["flows"] += 1

    # No access answer while a principal's permissions were not all read: the run says how many roles and policies
    # that leaves unanswered, and why.
    access_unread = observe.access_unread(resources, edges, inline_listed)
    if access_unread:
        counts["access_withheld"] = sum(
            1 for r in resources if r.entity_type in (observe.AWS + "iam_role", observe.AWS + "iam_policy")
        )
    access = observe.access_holders(resources, edges, inline_listed, repositories)
    # Every observation on a target carries the oldest read among all its holders: they go stale together. Were one
    # holder's to age out first, the rest would read as the complete list.
    read_by = {r.entity_id: r.observed_at for r in (*resources, *repositories.values())}
    oldest: dict[str, datetime] = {}
    for found in access:
        for at in (read_by.get(found.target), read_by.get(found.source or "")):
            if at is not None:
                oldest[found.target] = min(at, oldest.get(found.target, at))
    for found in access:
        if found.target in oldest:
            found = replace(found, extra={**found.extra, "observed_at": oldest[found.target].isoformat()})
        dst, holder = by_id.get(found.target), by_id.get(found.source or "")
        target_key = (dst.arn if dst else None) or found.target
        holder_key = ((holder.arn if holder else None) or found.source) if found.source else ""
        observation(found, f"{target_key}|access|{holder_key}")
        counts["access_holders" if found.path_found else "access_no_holder"] += 1
    # An access answer an earlier run gave and this one does not is deleted, not left to age out: once answers are
    # withheld, an old one could still let a decided credential record clear a finding (REQ-LEV-11).
    written = {n["node"]["observation_key"] for n in nodes if n["entity"]["entity_type"] == OBSERVATION}
    retired = [
        {"entity_id": eid, "entity_type": OBSERVATION, "reason": "the observer no longer gives this access answer"}
        for key, eid in sorted((earlier_access or {}).items())
        if key not in written
    ]
    counts["access_retired"] = len(retired)
    # Declarations, declared flows and memberships the tags no longer give are deleted too (a deleted node takes its
    # edges with it). Without this a removed tag would keep declaring its component until someone cleaned the grid.
    declared = {n["node"]["declaration_key"] for n in nodes if n["entity"]["entity_type"] == DECLARATION}
    flowed = {n["node"]["flow_key"] for n in nodes if n["entity"]["entity_type"] == FLOW}
    retired += [
        {"entity_id": eid, "entity_type": DECLARATION, "reason": "no resource carries these declaring tags any more"}
        for key, eid in sorted(earlier_declarations.items())
        if key not in declared
    ] + [
        {"entity_id": eid, "entity_type": FLOW, "reason": "no ReceivesFrom tag declares this flow any more"}
        for key, eid in sorted(earlier_flows.items())
        if key not in flowed
    ]
    memberships = {(e["from_key"]["key"]["declaration_key"], e["to_entity_id"])
               for e in (x["edge"] for x in out_edges) if e["edge_type"] == "DECLARES_COMPONENT__aydlette_vdr"}  # fmt: skip
    left = [
        {"entity_id": eid, "entity_type": "edge", "reason": "the resource no longer belongs to this component"}
        for (key, rid), eid in sorted(earlier_members.items())
        if key in declared and (key, rid) not in memberships
    ]
    counts["declarations_retired"] = sum(1 for r in retired if r["entity_type"] == DECLARATION)
    counts["flows_retired"] = sum(1 for r in retired if r["entity_type"] == FLOW)
    counts["members_retired"] = len(left)

    counts["declared_but_no_rule"] = sum(uncovered.values())
    title = f"AWS observer ({counts['declarations']} declarations, {counts['paths_found'] + counts['no_path']} paths, {counts['flows']} flows)"
    doc: dict[str, Any] = {
        "metadata": {},
        "_reserved": {},
        "batches": [
            {
                "batch_entity": {
                    "entity_id": str(uuid.uuid4()),
                    "entity_type": "batch",
                    "name": title,
                    "dimensions": {},
                },
                "batch_node": {
                    "source": BATCH_SOURCE,
                    "name": title,
                    "description": "Declarations from AWS tags, inside-out internet-path, unauth-ingress and access "
                    "observations, IAM Access Analyzer's verdicts and configured flows, derived from aws_core's nodes "
                    "(no AWS call).",
                    "description_json": {
                        "format": "tap.aydlette_vdr_aws.run-v0",
                        "data": {**counts, "uncovered_declared_types": dict(uncovered), "access_unread": access_unread},
                    },
                },
                "nodes": nodes,
                "edges": out_edges,
            }
        ],
    }
    if retired or left:
        doc["batches"][0]["deletes"] = {
            "on_missing": "ignore",
            "on_tombstoned": "ignore",
            "edges": left,
            "nodes": retired,
        }
    return doc, {**counts, "uncovered_declared_types": dict(uncovered), "access_unread": access_unread}


OUTSIDE_IN_BATCH_SOURCE = "plugins.aydlette_vdr_aws.collectors.outside_in"


def build_outside_in(
    resources: list[observe.Resource], found: list[observe.Found], now: datetime, *, allowlisted: bool
) -> dict[str, Any]:
    """The outside-in run's GRIFT batch: one observation per answered resource, keyed apart from inside-out's. A probe
    is dated by the run; an answer that states its own time (nothing to probe: aws_core's read) keeps it."""
    by_id = {r.entity_id: r for r in resources}
    stamp = now.isoformat()
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for f in found:
        r = by_id.get(f.target)
        key = {"source": SOURCE, "observation_key": f"{(r.arn if r else None) or f.target}|internet-path|outside-in"}
        nodes.append({
            "entity": {"ref": f"o{len(nodes)}", "entity_type": OBSERVATION, "dimensions": dict(DIMS),
                       "name": f"outside-in internet-path {key['observation_key']}"[:255]},
            "node": {**key, "observer": "outside-in", "kind": "internet-path", "path_found": f.path_found,
                     "observed_at": str(f.extra.get("observed_at") or stamp), "allowlisted": allowlisted,
                     "method": f.method, "evidence": f.evidence},
        })  # fmt: skip
        edges.append({
            "entity": {"ref": f"e{len(edges)}", "entity_type": "edge", "name": "OBSERVES_COMPONENT__aydlette_vdr",
                       "dimensions": dict(DIMS)},
            "edge": {"from_key": {"entity_type": OBSERVATION, "key": key}, "to_entity_id": f.target,
                     "edge_type": "OBSERVES_COMPONENT__aydlette_vdr", "properties": {}},
        })  # fmt: skip
    title = f"AWS outside-in probe ({sum(f.path_found for f in found)} paths, {sum(not f.path_found for f in found)} without)"
    return {"metadata": {}, "_reserved": {}, "batches": [{
        "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
        "batch_node": {"source": OUTSIDE_IN_BATCH_SOURCE, "name": title,
                       "description": "One TLS connection and one GET per internet endpoint aws_core knows; "
                                      f"probe source allowlisted: {allowlisted} (REQ-IRV-11)."},
        "nodes": nodes, "edges": edges}]}  # fmt: skip
