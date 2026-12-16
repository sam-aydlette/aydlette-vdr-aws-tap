"""AWS-native findings as the method's findings. Pure: rows in, a GRIFT batch out.

The method reads `compliance_core` findings. aws_core stores what Security Hub, GuardDuty and IAM Access Analyzer
report as its own nodes, with a `CONCERNS_RESOURCE` edge to each resource. This turns each one into:

    compliance_finding (source aydlette_vdr_aws, source_key = the service's own finding id)
      -CONCERNS_COMPLIANCE_VULNERABILITY-> compliance_vulnerability (vuln_id = <service>:<check>)
    <resource> -CARRIES_COMPLIANCE_FINDING-> compliance_finding
    finding_facts (scanner_severity = the severity label) -DESCRIBES_FINDING-> compliance_finding

| Source | Check id | Open when | Severity | Detected |
|---|---|---|---|---|
| Security Hub control finding | `aws-securityhub:<control id>` | the control failed, the record is active and the workflow is not resolved | its label | first observed |
| GuardDuty finding | `aws-guardduty:<finding type>` | always: GuardDuty has no resolved state | its label | first seen |
| Access Analyzer finding | `aws-access-analyzer:<finding type>` | its status is not RESOLVED | none: the worst case | created |

A state that acknowledges a finding without fixing it stays open: SUPPRESSED in Security Hub, archived in GuardDuty or
Access Analyzer. Each is a decision made in AWS with no named decider or review date, and the method closes a finding
only through its own dispositions.

Only findings Security Hub itself produced are read from it (`product_name` "Security Hub"). What Inspector, GuardDuty
and Access Analyzer forward into Security Hub is read from its own source, so nothing is counted twice.

GuardDuty is also the adapter's exploitation signal (REQ-LEV-1). A GuardDuty finding whose type is not a `Policy:` type
is a detected threat. Every finding carried by the resource it concerns, or by another resource of the same declared
component, gets a facts node saying exploitation was observed, which makes it LEV. That covers this adapter's own
findings and those other sources wrote (aws_core's Inspector projection). A `Policy:` type reports a setting or a use of
credentials, not an attack, so it is a finding and no signal. Archiving does not silence the signal, for the same reason
it does not close a finding. A mark an earlier run wrote and this one does not is deleted.

The vulnerability record carries the check id and no CVSS vector: a check is not a flaw with a score, and a governed
check record (`aydlette_vdr__check_record`) keyed by the same id supplies its precondition and may supply a vector. The
adapter seeds one proposal per Security Hub control it has seen (grift/check-records.grift.json); none is in force until
someone decides it. A GuardDuty or Access Analyzer check has no seeded record, so its findings are LEV.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

SOURCE = "aydlette_vdr_aws"
PRODUCT = "Security Hub"
FINDING = "compliance_core__compliance_finding"
VULNERABILITY = "compliance_core__compliance_vulnerability"
FACTS = "aydlette_vdr__finding_facts"
CARRIES = "CARRIES_COMPLIANCE_FINDING__compliance_core"
CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"
DESCRIBES = "DESCRIBES_FINDING__aydlette_vdr"
DIMS = {"fedramp.rule": "vdr"}
BATCH_SOURCE = "plugins.aydlette_vdr_aws.collectors.aws_findings"
#: The stored fields the conversion reads from each Security Hub finding.
ROW_FIELDS = (
    "finding_id", "product_name", "title", "description", "severity_label", "workflow_status", "record_state",
    "compliance_status", "security_control_id", "first_observed_at",
)  # fmt: skip
#: The same for a GuardDuty finding and an Access Analyzer finding.
GUARDDUTY_FIELDS = (
    "finding_arn", "finding_type", "title", "description", "severity_label", "first_seen", "archived",
)  # fmt: skip
ANALYZER_FIELDS = ("finding_id", "finding_type", "status", "is_public", "resource_arn", "resource_type", "created_at")
#: A GuardDuty type under this prefix reports a setting or a use of credentials, not a detected threat.
POLICY_PREFIX = "Policy:"
#: The facts nodes that say exploitation was observed are keyed apart from a scanner's own facts.
MARK_PREFIX = "exploitation|"


def is_open(row: Mapping[str, Any]) -> bool:
    return (
        row.get("compliance_status") == "FAILED"
        and row.get("record_state") == "ACTIVE"
        and row.get("workflow_status") != "RESOLVED"
    )


def check_id(row: Mapping[str, Any]) -> str | None:
    control = str(row.get("security_control_id") or "").strip()
    return f"aws-securityhub:{control}"[:128] if control else None


def is_threat(row: Mapping[str, Any]) -> bool:
    """A GuardDuty finding that reports a detected threat, not a setting."""
    kind = str(row.get("finding_type") or "")
    return bool(kind) and not kind.startswith(POLICY_PREFIX)


def build_findings(
    rows: Iterable[Mapping[str, Any]],
    concerns: Mapping[str, Sequence[str]],
    *,
    guardduty: Iterable[Mapping[str, Any]] = (),
    analyzer: Iterable[Mapping[str, Any]] = (),
    siblings: Mapping[str, Sequence[str]] | None = None,
    carried: Mapping[str, Sequence[str]] | None = None,
    earlier_marks: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, int]]:
    """The GRIFT batch and the run's counts.

    `rows`, `guardduty` and `analyzer` are the three services' findings, each with its `entity_id`; `concerns` maps a
    finding's entity id to the entity ids of the resources it concerns. For the exploitation signal: `siblings` maps a
    resource to every resource of its declared component, `carried` maps a resource to the entity ids of the findings
    other sources wrote that it carries, and `earlier_marks` maps the facts key of each mark an earlier run wrote to its
    entity id."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    checks: set[str] = set()
    guardduty = sorted(guardduty, key=lambda r: str(r.get("finding_arn") or ""))

    def edge(etype: str, ends: dict[str, Any], dimensions: dict[str, str]) -> None:
        edges.append({
            "entity": {"ref": f"e{len(edges)}", "entity_type": "edge", "name": etype, "dimensions": dimensions},
            "edge": {**ends, "edge_type": etype, "properties": {}},
        })  # fmt: skip

    # The resources under a detected threat, each with the GuardDuty types that say so: the resource a threat finding
    # concerns and every other resource of its declared component.
    threats: dict[str, set[str]] = {}
    for row in guardduty:
        if row.get("finding_arn") and is_threat(row):
            for resource in concerns.get(str(row.get("entity_id")), ()):
                for member in {resource, *(siblings or {}).get(resource, ())}:
                    threats.setdefault(member, set()).add(str(row["finding_type"]))

    def mark(facts_key: str, finding: dict[str, Any], kinds: set[str]) -> None:
        key = {"source": SOURCE, "facts_key": facts_key[:512]}
        name = f"Exploitation observed: GuardDuty {', '.join(sorted(kinds))}"[:255]
        nodes.append({
            "entity": {"ref": f"m{len(nodes)}", "entity_type": FACTS, "name": name, "dimensions": dict(DIMS)},
            "node": {**key, "exploitation_observed": True},
        })  # fmt: skip
        edge(DESCRIBES, {"from_key": {"entity_type": FACTS, "key": key}, **finding}, dict(DIMS))
        counts["exploitation_marks"] += 1

    def emit(
        source: str, fid: str, entity_id: Any, *, title: Any, summary: Sequence[Any], description: Any, opened: bool,
        detected: Any, vid: str | None, severity: Any,
    ) -> list[str]:  # fmt: skip
        """One finding with its carriers, check record key and severity. Returns its carriers."""
        # Resolved findings are written too, under the same key as when they were open. That is how a finding closes:
        # the rerun updates the node it wrote before, and the node's history shows when the control started passing.
        # Writing only open ones would leave a fixed finding open on the grid for good.
        key = {"source": SOURCE, "source_key": fid[:512]}
        name = str(title or fid)[:255]
        fields: dict[str, Any] = {
            **key,
            "name": name,
            "summary": " ".join(str(p) for p in summary if p)[:255],
            "description": str(description or ""),
            "status": "open" if opened else "resolved",
        }
        if detected:
            fields["first_detected_at"] = str(detected)
        nodes.append({
            "entity": {"ref": f"f{len(nodes)}", "entity_type": FINDING, "name": name, "dimensions": {}},
            "node": fields,
        })  # fmt: skip
        to_finding = {"to_key": {"entity_type": FINDING, "key": key}}
        from_finding = {"from_key": {"entity_type": FINDING, "key": key}}
        # The carrier is whatever aws_core linked the finding to, and nothing else. A finding whose resource is not on
        # the grid (an API route, say) gets no carrier and is rated worst case; matching it to a likely parent by name
        # would attach that parent's declaration, and its reductions, to a finding nobody showed belongs there.
        carriers = sorted(set(concerns.get(str(entity_id), ())))
        for carrier in carriers:
            edge(CARRIES, {"from_entity_id": carrier, **to_finding}, {})
        if vid:
            if vid not in checks:
                checks.add(vid)
                nodes.append({
                    "entity": {"ref": f"v{len(nodes)}", "entity_type": VULNERABILITY, "name": vid, "dimensions": {}},
                    "node": {"vuln_id": vid},
                })  # fmt: skip
            edge(CONCERNS, {**from_finding, "to_key": {"entity_type": VULNERABILITY, "key": {"vuln_id": vid}}}, {})
        # The severity goes on the method's own facts node, not on the finding: the finding is compliance_core's type
        # and every method reads it, while a scanner's severity word is one input this method chooses to use for impact.
        if severity:
            facts_key = {"source": SOURCE, "facts_key": fid[:512]}
            nodes.append({
                "entity": {"ref": f"x{len(nodes)}", "entity_type": FACTS, "name": f"Facts {name}"[:255],
                           "dimensions": dict(DIMS)},
                "node": {**facts_key, "scanner_severity": str(severity).lower()},
            })  # fmt: skip
            edge(DESCRIBES, {"from_key": {"entity_type": FACTS, "key": facts_key}, **to_finding}, dict(DIMS))
        kinds = set().union(*(threats.get(c, set()) for c in carriers)) if carriers else set()
        if kinds:
            mark(f"{MARK_PREFIX}{fid}", to_finding, kinds)
        counts["open" if opened else "resolved"] += 1
        counts[f"{source}_open"] += opened
        counts["open_without_resource"] += opened and not carriers
        return carriers

    for row in sorted(rows, key=lambda r: str(r.get("finding_id") or "")):
        fid = str(row.get("finding_id") or "")
        if not fid or row.get("product_name") != PRODUCT:
            counts["skipped_other_product"] += 1
            continue
        opened = is_open(row)
        emit(
            "securityhub", fid, row.get("entity_id"), title=row.get("title"),
            summary=(row.get("severity_label"), row.get("security_control_id"), row.get("title")),
            description=row.get("description"), opened=opened, detected=row.get("first_observed_at"),
            vid=check_id(row), severity=row.get("severity_label"),
        )  # fmt: skip
        counts["suppressed_kept_open"] += opened and row.get("workflow_status") == "SUPPRESSED"

    for row in guardduty:
        fid = str(row.get("finding_arn") or "")
        if not fid:
            continue
        kind = str(row.get("finding_type") or "").strip()
        emit(
            "guardduty", fid, row.get("entity_id"), title=row.get("title") or kind,
            summary=(row.get("severity_label"), kind, row.get("title")), description=row.get("description"),
            opened=True, detected=row.get("first_seen"), vid=f"aws-guardduty:{kind}"[:128] if kind else None,
            severity=row.get("severity_label"),
        )  # fmt: skip
        counts["archived_kept_open"] += bool(row.get("archived"))

    for row in sorted(analyzer, key=lambda r: str(r.get("finding_id") or "")):
        fid = str(row.get("finding_id") or "")
        if not fid:
            continue
        kind = str(row.get("finding_type") or "").strip()
        opened = row.get("status") != "RESOLVED"
        what = f"{kind or 'Access Analyzer finding'} on {row.get('resource_arn') or row.get('resource_type') or fid}"
        emit(
            "analyzer", f"aws-access-analyzer:{fid}", row.get("entity_id"), title=what,
            summary=("public" if row.get("is_public") else "not public", what),
            description=f"IAM Access Analyzer {kind} finding {fid}; status {row.get('status')}; "
            f"{'public' if row.get('is_public') else 'not public'}.",
            opened=opened, detected=row.get("created_at"),
            vid=f"aws-access-analyzer:{kind}"[:128] if kind else None, severity=None,
        )  # fmt: skip
        counts["archived_kept_open"] += opened and row.get("status") == "ARCHIVED"

    # The findings other sources wrote, on the same resources.
    for resource in sorted(threats):
        for finding_id in sorted(set((carried or {}).get(resource, ()))):
            key = f"{MARK_PREFIX}{finding_id}"
            if not any(n["node"].get("facts_key") == key for n in nodes):
                mark(key, {"to_entity_id": finding_id}, threats[resource])
    written = {n["node"]["facts_key"] for n in nodes if n["entity"]["entity_type"] == FACTS}
    retired = [
        {"entity_id": eid, "entity_type": FACTS, "reason": "GuardDuty no longer reports a threat on this component"}
        for key, eid in sorted((earlier_marks or {}).items())
        if key not in written
    ]

    out = {k: counts.get(k, 0) for k in ("open", "resolved", "open_without_resource", "suppressed_kept_open",
                                         "skipped_other_product", "securityhub_open", "guardduty_open",
                                         "analyzer_open", "archived_kept_open", "exploitation_marks")}  # fmt: skip
    out["checks"] = len(checks)
    out["threatened_resources"] = len(threats)
    out["marks_retired"] = len(retired)
    title = f"aydlette_vdr_aws findings ({out['open']} open, {out['resolved']} resolved)"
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
                    "description": "Security Hub, GuardDuty and Access Analyzer findings as compliance_core findings, "
                    "each carried by the resources it concerns, and GuardDuty's detected threats as observed "
                    "exploitation, derived from aws_core's nodes (no AWS call).",
                    "description_json": {"format": "tap.aydlette_vdr_aws.findings-v0", "data": out},
                },
                "nodes": nodes,
                "edges": edges,
            }
        ],
    }
    if retired:
        doc["batches"][0]["deletes"] = {
            "on_missing": "ignore",
            "on_tombstoned": "ignore",
            "edges": [],
            "nodes": retired,
        }
    return doc, out
