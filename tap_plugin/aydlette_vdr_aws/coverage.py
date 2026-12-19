"""AWS coverage: which resources carry the method's tags, which the observers can see, and which AWS sources are on.
Pure: resources and counts in, rows out.

aydlette_vdr's `aydlette-coverage` Search grades the method's prerequisites on what the grid shows it. This module adds
what only the AWS side knows:

* **Tags by resource type.** For each aws_core type: how many resources there are, how many an observer rule covers
  (only those reach the method's inventory), how many carry declaring tags, and how many carry each tag. A tag the method
  reads but no resource carries is a gap the core Search cannot see, because the adapter fills a default: a missing
  `AgencyScope` is declared `many`, for instance.
* **AWS sources.** Whether each AWS service that can feed the method is on in the account (aws_core holds a node for it)
  and whether this adapter reads it yet. A service being on is a prerequisite; reading it is this adapter's work.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from . import tags
from .observe import AWS, Resource

#: Tag -> the method field it fills. Alternatives the parser also reads are listed with `|`.
TAG_KEYS: dict[str, str] = {
    "ExposureIntent|InternetReachable": "exposure_intent",
    "DataSensitivity": "data",
    "MissionCriticality|MissionCritical": "criticality",
    "AgencyScope": "agency_scope",
    "DataClassifiedBy": "classified_by",
    "CriticalityJudgedBy": "criticality_judged_by",
    "Component": "component (shared declaration)",
    "ReceivesFrom": "declared flows",
}


@dataclass(frozen=True)
class Source:
    key: str
    name: str
    types: tuple[str, ...]  # aws_core entity types (without the aws_core__aws_ prefix) whose nodes mean it is on
    gives: str  # what it gives the method
    read: bool  # whether this adapter reads it yet


SOURCES: tuple[Source, ...] = (
    Source("config_recorder", "AWS Config recorder", ("config_recorder",),
           "A complete resource inventory to check this one against; required-tags rules and managed conformance "
           "packs run on it.", False),
    Source("conformance_packs", "AWS Config conformance packs", ("config_conformance_pack",),
           "Compliance findings with AWS-maintained control mappings (managed packs: NIST 800-53 Rev 5 and others).",
           False),
    Source("access_analyzer", "IAM Access Analyzer", ("access_analyzer",),
           "An AWS-computed public verdict on resource policies: a second inside-out observer, read by the "
           "aws_observer collector, which also reads its silence as no path for KMS keys and DynamoDB tables. Its findings are also findings the method rates (aws_findings).", True),
    Source("security_hub", "Security Hub", ("securityhub_hub", "securityhub_hub_v2"),
           "Control findings, read by the aws_findings collector. Resource criticality, a review signal for "
           "MissionCriticality, is not read yet.", True),
    Source("guardduty", "GuardDuty", ("guardduty_detector",),
           "Threat findings: exploitation observed, which makes a finding LEV. Read by the aws_findings "
           "collector, which also rates each GuardDuty finding itself.", True),
    Source("inspector", "Amazon Inspector", ("inspector2_finding",),
           "CVE findings for Lambda, ECR and EC2: the advisory feed's source. aws_core projects them into "
           "compliance_core itself (its inspector_compliance_findings option), so they reach the method with no "
           "adapter step. On when a region's Inspector status is ENABLED.", False),
    Source("flow_logs", "VPC Flow Logs", ("ec2_flow_log",),
           "Observed flows: a telemetry observer (REQ-IRV-8).", False),
    Source("network_access_analyzer", "Network Access Analyzer", ("ec2_network_insights_access_scope_analysis",),
           "Every path from the internet into a VPC: an inside-out observer for VPC resources.", False),
    Source("tag_policies", "Organizations tag policies", ("organizations_policy",),
           "Enforced tag values, so a typo cannot reach a declaration. (Any Organizations policy counts as a node.)",
           False),
)  # fmt: skip


def _has(tagset: dict[str, str] | None, keys: str) -> bool:
    return bool(tagset) and any(tags._get(tagset or {}, k, "") for k in keys.split("|"))


def tag_rows(
    resources: Iterable[Resource], observed: set[str], schema: tags.TagSchema | None = None
) -> list[dict[str, Any]]:
    """One row per resource type that an observer covers or a resource of which carries declaring tags. Tags are read
    through the provider's `schema`, as the observer reads them, and counted under the schema's own key names."""
    schema = schema or tags.TagSchema()
    by_type: dict[str, list[Resource]] = defaultdict(list)
    for r in resources:
        by_type[r.entity_type].append(r)
    mapped = {r.entity_id: schema.apply(r.tags)[0] for rs in by_type.values() for r in rs}
    rows = []
    for etype, rs in sorted(by_type.items()):
        seen = [r for r in rs if r.entity_id in observed]
        declaring = [r for r in rs if tags.declares(mapped[r.entity_id])]
        declared_ids = {r.entity_id for r in declaring}
        if not seen and not declaring:
            continue
        problems = sorted(
            {f"{r.name}: {p}" for r in declaring for p in tags.parse(mapped[r.entity_id], "", etype).problems}
        )
        rows.append({
            "entity_type": etype.removeprefix(AWS),
            "resources": len(rs),
            "observed": len(seen),
            "declaring": len(declaring),
            "tags": {k: sum(1 for r in rs if _has(mapped[r.entity_id], k)) for k in TAG_KEYS},
            "undeclared": sorted(r.name or r.entity_id for r in seen if r.entity_id not in declared_ids),
            "unobserved_but_declared": sorted(r.name or r.entity_id for r in declaring if r.entity_id not in observed),
            "problems": problems,
        })  # fmt: skip
    return rows


#: The tags a person must decide, with the values each takes: a proposal never fills these in. The choices are separated
#: by spaces, which AWS tag values allow, so a placeholder applied unedited reaches the parser and is refused there.
TO_DECIDE: dict[str, str] = {
    "DataSensitivity": "public internal pii cui pii+cui",
    "MissionCriticality": "critical high moderate low",
    "AgencyScope": "none one many",
}
#: Free-text tags a person must also set. The parser takes any text for them, so a placeholder would read as an answer:
#: a proposal names them and leaves them out.
ALSO_SET: dict[str, str] = {
    "ExposureRationale": "one sentence on why the resource has this exposure",
    "DataClassifiedBy": "the role that classified the data",
    "CriticalityJudgedBy": "the role that judged criticality",
}


def _hcl_key(key: str) -> str:
    """A Terraform map key: bare where HCL allows it, quoted otherwise (a provider's tag key may hold any character)."""
    return key if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", key) else json.dumps(key)


def tag_proposals(resources: Iterable[Resource], intents: Mapping[str, str], observed: set[str],
                  schema: tags.TagSchema | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """One proposal per resource an observer looked at that carries no declaring tags: the `ExposureIntent` the fresh
    observations alone show (aydlette_vdr's `observed_intents`), or none when they show none, and every tag a person
    must decide, left as a placeholder naming its values; the free-text tags are named under `also_set` and left
    out. The proposed intent is the one the method already reads for a
    resource nothing declares (REQ-IRV-1), so copying it lowers nothing. A placeholder is not a value the tag parser
    accepts, so one copied unedited is dropped and reported: a missing data class fails G5, and a missing tier or
    agency scope reads as the worst case. Each tag is named as the provider's `schema` names it, and every value is in
    the method's own vocabulary, which the observer reads under any schema."""
    schema = schema or tags.TagSchema()
    out = []
    for r in sorted(resources, key=lambda r: (r.entity_type, r.name or "", r.entity_id)):
        if r.entity_id not in observed or tags.declares(schema.apply(r.tags)[0]):
            continue
        intent = intents.get(r.entity_id)
        proposed = {
            "ExposureIntent": intent or "TODO: public-edge public-backed internal",
            **{k: f"TODO: {v}" for k, v in TO_DECIDE.items()},
        }
        out.append({
            "arn": r.arn, "name": r.name, "entity_type": r.entity_type.removeprefix(AWS),
            "observed_intent": intent,
            "basis": "what the fresh observations alone show" if intent else
                     "the observations do not show an exposure: both observers must cover a resource to show it internal",
            "tags": {schema.keys.get(k, k): v for k, v in proposed.items()},
            "also_set": {schema.keys.get(k, k): v for k, v in ALSO_SET.items()},
            "terraform": "tags = {\n"
            + "".join(f'  {_hcl_key(schema.keys.get(k, k))} = "{v}"\n' for k, v in proposed.items()) + "}",
        })  # fmt: skip
    return out


def inspector_regions(resources: Iterable[Resource]) -> dict[str, str]:
    """Inspector's status by region, from aws_core's account-region nodes. A region aws_core did not ask is absent."""
    return {
        str(r.fields.get("region_code") or r.name): str(r.fields["inspector2_status"])
        for r in resources
        if r.entity_type == AWS + "account_region" and r.fields.get("inspector2_status")
    }


def source_rows(counts: Mapping[str, int], inspector: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """Each AWS source: on (aws_core holds a node for it), the node count, and whether this adapter reads it.

    Inspector has no node of its own, and its findings exist only once it finds something. It is on when any region's
    status is ENABLED, off when every region aws_core asked says otherwise, and unknown when none was asked."""
    rows: list[dict[str, Any]] = [
        {"source": s.key, "name": s.name, "on": any(counts.get(t, 0) for t in s.types) if s.types else None,
         "nodes": sum(counts.get(t, 0) for t in s.types), "modeled_by_aws_core": bool(s.types),
         "read_by_adapter": s.read, "gives": s.gives}
        for s in SOURCES
    ]  # fmt: skip
    for row in rows:
        if row["source"] == "inspector":
            row["on"] = any(v == "ENABLED" for v in inspector.values()) if inspector else None
            row["regions"] = dict(sorted((inspector or {}).items()))
    return rows
