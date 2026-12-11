"""Security Hub control findings as the method's findings. Pure: rows in, a GRIFT batch out.

The method reads `compliance_core` findings. aws_core stores what Security Hub reports as its own
`aws_securityhub_finding` nodes, with a `CONCERNS_RESOURCE` edge to each resource. This turns each control finding into:

    compliance_finding (source aydlette_vdr_aws, source_key = the Security Hub finding id)
      -CONCERNS_COMPLIANCE_VULNERABILITY-> compliance_vulnerability (vuln_id = aws-securityhub:<control id>)
    <resource> -CARRIES_COMPLIANCE_FINDING-> compliance_finding
    finding_facts (scanner_severity = the severity label) -DESCRIBES_FINDING-> compliance_finding

A finding is open when its control failed, its record is active and its workflow is not resolved. Everything else is
resolved. A workflow status of SUPPRESSED stays open: suppression is a decision made in Security Hub with no named
decider or review date, and the method closes a finding only through its own dispositions.

Only findings Security Hub itself produced are read (`product_name` "Security Hub"). Inspector and GuardDuty findings
forwarded into Security Hub are left to their own sources, so nothing is counted twice.

The vulnerability record carries the control id and no CVSS vector: a control is a check, and a governed check record
(`aydlette_vdr__check_record`) keyed by the same id supplies its precondition and may supply a vector. The adapter seeds
one proposal per control it has seen (grift/check-records.grift.json); none is in force until someone decides it.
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


def is_open(row: Mapping[str, Any]) -> bool:
    return (
        row.get("compliance_status") == "FAILED"
        and row.get("record_state") == "ACTIVE"
        and row.get("workflow_status") != "RESOLVED"
    )


def check_id(row: Mapping[str, Any]) -> str | None:
    control = str(row.get("security_control_id") or "").strip()
    return f"aws-securityhub:{control}"[:128] if control else None


def build_findings(
    rows: Iterable[Mapping[str, Any]], concerns: Mapping[str, Sequence[str]]
) -> tuple[dict[str, Any], dict[str, int]]:
    """The GRIFT batch and the run's counts. `rows` are Security Hub findings, each with its `entity_id`; `concerns`
    maps a finding's entity id to the entity ids of the resources it concerns."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    checks: set[str] = set()

    def edge(etype: str, ends: dict[str, Any], dimensions: dict[str, str]) -> None:
        edges.append({
            "entity": {"ref": f"e{len(edges)}", "entity_type": "edge", "name": etype, "dimensions": dimensions},
            "edge": {**ends, "edge_type": etype, "properties": {}},
        })  # fmt: skip

    for row in sorted(rows, key=lambda r: str(r.get("finding_id") or "")):
        fid = str(row.get("finding_id") or "")
        if not fid or row.get("product_name") != PRODUCT:
            counts["skipped_other_product"] += 1
            continue
        # Resolved findings are written too, under the same key as when they were open. That is how a finding closes:
        # the rerun updates the node it wrote before, and the node's history shows when the control started passing.
        # Writing only open ones would leave a fixed finding open on the grid for good.
        opened = is_open(row)
        key = {"source": SOURCE, "source_key": fid[:512]}
        name = str(row.get("title") or fid)[:255]
        fields: dict[str, Any] = {
            **key,
            "name": name,
            "summary": " ".join(
                str(p) for p in (row.get("severity_label"), row.get("security_control_id"), row.get("title")) if p
            )[:255],
            "description": str(row.get("description") or ""),
            "status": "open" if opened else "resolved",
        }
        if row.get("first_observed_at"):
            fields["first_detected_at"] = str(row["first_observed_at"])
        nodes.append({
            "entity": {"ref": f"f{len(nodes)}", "entity_type": FINDING, "name": name, "dimensions": {}},
            "node": fields,
        })  # fmt: skip
        to_finding = {"to_key": {"entity_type": FINDING, "key": key}}
        from_finding = {"from_key": {"entity_type": FINDING, "key": key}}
        # The carrier is whatever aws_core linked the finding to, and nothing else. A finding whose resource is not on
        # the grid (an API route, say) gets no carrier and is rated worst case; matching it to a likely parent by name
        # would attach that parent's declaration, and its reductions, to a finding nobody showed belongs there.
        carriers = sorted(set(concerns.get(str(row.get("entity_id")), ())))
        for carrier in carriers:
            edge(CARRIES, {"from_entity_id": carrier, **to_finding}, {})
        vid = check_id(row)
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
        if row.get("severity_label"):
            facts_key = {"source": SOURCE, "facts_key": fid[:512]}
            nodes.append({
                "entity": {"ref": f"x{len(nodes)}", "entity_type": FACTS, "name": f"Facts {name}"[:255],
                           "dimensions": dict(DIMS)},
                "node": {**facts_key, "scanner_severity": str(row["severity_label"]).lower()},
            })  # fmt: skip
            edge(DESCRIBES, {"from_key": {"entity_type": FACTS, "key": facts_key}, **to_finding}, dict(DIMS))
        counts["open" if opened else "resolved"] += 1
        counts["open_without_resource"] += opened and not carriers
        counts["suppressed_kept_open"] += opened and row.get("workflow_status") == "SUPPRESSED"

    out = {k: counts.get(k, 0) for k in ("open", "resolved", "open_without_resource", "suppressed_kept_open",
                                         "skipped_other_product")}  # fmt: skip
    out["checks"] = len(checks)
    title = f"aydlette_vdr_aws findings ({out['open']} open, {out['resolved']} resolved)"
    doc = {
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
                    "description": "Security Hub control findings as compliance_core findings, each carried by the "
                    "resources it concerns, derived from aws_core's nodes (no AWS call).",
                    "description_json": {"format": "tap.aydlette_vdr_aws.findings-v0", "data": out},
                },
                "nodes": nodes,
                "edges": edges,
            }
        ],
    }
    return doc, out
