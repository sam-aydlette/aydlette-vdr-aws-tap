"""A decision register as the method's dispositions. Pure: the register and the grid's findings in, a GRIFT batch out.

The register is the JSON file samaydlette.com keeps its finding decisions in (`data/decisions.json`): one record per
decision with an id, a disposition, a status, a justification, who decided, when, a review date and what it applies
to. Each in-force record with a disposition the method knows becomes one `aydlette_vdr__disposition`, keyed by the
record's id, pointing at every open finding it covers.

| Register disposition | Method kind |
|---|---|
| `accepted`, `risk-accepted` | `risk_accepted`: a real weakness, accepted (FedRAMP's accepted vulnerability) |
| `false-positive` | `false_positive`: the scanner is wrong |

Any other disposition (`remediated`, say) and any record that is not in force is skipped: a fixed finding closes at its
source, not by a decision. Nothing is filled in. A record with no `decided_by` is written without one, and the method
publishes it as not in force.

What a record covers, by this adapter's own findings:

| Finding | Covered when |
|---|---|
| Security Hub control | its control id is in `applies_to.check_ids` |
| Access Analyzer | `access-analyzer-<finding id>` is in `applies_to.vuln_ids` |
| GuardDuty | `guardduty-<type, punctuation as hyphens>-<date>` is in `applies_to.vuln_ids` and the finding was first seen on or before that date |

A record that covers no open finding is counted, not written. A disposition or a link an earlier run wrote and this one
does not is deleted, so a decision that is withdrawn, relabelled or narrowed stops applying on the next run.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from .findings import DIMS, FINDING, SOURCE

DISPOSITION = "aydlette_vdr__disposition"
DISPOSES = "DISPOSES_FINDING__aydlette_vdr"
BATCH_SOURCE = "plugins.aydlette_vdr_aws.collectors.site_decisions"
KINDS: dict[str, str] = {
    "accepted": "risk_accepted",
    "risk-accepted": "risk_accepted",
    "false-positive": "false_positive",
}
IN_FORCE = "in-force"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class RegisterError(ValueError):
    """A register the reader refuses: the run fails and nothing on the grid changes."""


def records(register: Any) -> list[dict[str, Any]]:
    """The register's records, or `RegisterError` naming the first thing wrong with its shape."""
    if not isinstance(register, dict) or not isinstance(register.get("decisions"), list):
        raise RegisterError("the register is not an object with a decisions list")
    seen: set[str] = set()
    for r in register["decisions"]:
        if not isinstance(r, dict) or not isinstance(r.get("id"), str) or not r["id"].strip():
            raise RegisterError("a decision has no id")
        if r["id"] in seen:
            raise RegisterError(f"decision {r['id']} appears twice")
        seen.add(r["id"])
        applies = r.get("applies_to")
        if not isinstance(applies, dict) or any(
            not isinstance(applies.get(k, []), list) or any(not isinstance(v, str) for v in applies.get(k, []))
            for k in ("check_ids", "vuln_ids")
        ):
            raise RegisterError(f"{r['id']}: applies_to must hold lists of strings")
        for k in ("decided_on", "review_by"):
            if r.get(k) is not None and not (isinstance(r[k], str) and _DATE.match(r[k])):
                raise RegisterError(f"{r['id']}: {k} is not a date")
    return list(register["decisions"])


def _slug(kind: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", kind).strip("-")


def covers(record: Mapping[str, Any], finding: Mapping[str, Any]) -> bool:
    """Whether a record applies to one of this adapter's findings (`source_key`, `vuln_ids`, `first_detected_at`)."""
    applies = record["applies_to"]
    checks, named = set(applies.get("check_ids", [])), set(applies.get("vuln_ids", []))
    key = str(finding.get("source_key") or "")
    for vid in finding.get("vuln_ids") or ():
        service, _, check = str(vid).partition(":")
        if service == "aws-securityhub" and check in checks:
            return True
        if service == "aws-access-analyzer" and key.replace("aws-access-analyzer:", "access-analyzer-", 1) in named:
            return True
        if service == "aws-guardduty":
            prefix = f"guardduty-{_slug(check)}-"
            first = str(finding.get("first_detected_at") or "")[:10]
            if any(
                n.startswith(prefix) and _DATE.match(n[len(prefix) :]) and first and first <= n[len(prefix) :]
                for n in named
            ):
                return True
    return False


def build_dispositions(
    register: Any,
    findings: Iterable[Mapping[str, Any]],
    *,
    earlier: Mapping[str, str] | None = None,
    earlier_links: Mapping[tuple[str, str], str] | None = None,
    origin: str = "",
) -> tuple[dict[str, Any], dict[str, int]]:
    """The GRIFT batch and the run's counts.

    `findings` are this adapter's open findings. `earlier` maps the key of each disposition an earlier run wrote to its
    entity id, and `earlier_links` maps (disposition key, finding source key) to the entity id of the link."""
    findings = sorted(findings, key=lambda f: str(f.get("source_key") or ""))
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    counts = {"records": 0, "in_force": 0, "written": 0, "links": 0, "skipped_kind": 0, "covers_nothing": 0,
              "findings": len(findings), "findings_covered": 0}  # fmt: skip
    covered: set[str] = set()
    links: set[tuple[str, str]] = set()
    for r in sorted(records(register), key=lambda r: r["id"]):
        counts["records"] += 1
        if r.get("status") != IN_FORCE:
            continue
        counts["in_force"] += 1
        kind = KINDS.get(str(r.get("disposition")))
        if kind is None:
            counts["skipped_kind"] += 1
            continue
        mine = [f for f in findings if covers(r, f)]
        if not mine:
            counts["covers_nothing"] += 1
            continue
        key = {"source": SOURCE, "disposition_key": r["id"][:512]}
        title = str(r.get("title") or "")
        reason = " ".join(p for p in (title, str(r.get("justification") or "")) if p)
        nodes.append({
            "entity": {"ref": f"d{len(nodes)}", "entity_type": DISPOSITION, "name": f"{r['id']} {title}"[:255],
                       "dimensions": dict(DIMS)},
            "node": {**key, "kind": kind, "reason": (f"{reason} (register: {origin})" if origin else reason)[:2000] or None,
                     "decided_by": r.get("decided_by") or None, "decided_on": r.get("decided_on") or None,
                     "review_by": r.get("review_by") or None},
        })  # fmt: skip
        for f in mine:
            fkey = str(f["source_key"])
            edges.append({
                "entity": {"ref": f"e{len(edges)}", "entity_type": "edge", "name": DISPOSES, "dimensions": dict(DIMS)},
                "edge": {"from_key": {"entity_type": DISPOSITION, "key": key},
                         "to_key": {"entity_type": FINDING, "key": {"source": SOURCE, "source_key": fkey}},
                         "edge_type": DISPOSES, "properties": {}},
            })  # fmt: skip
            covered.add(fkey)
            links.add((r["id"], fkey))
        counts["written"] += 1
    counts["links"] = len(links)
    counts["findings_covered"] = len(covered)
    written = {n["node"]["disposition_key"] for n in nodes}
    gone = [
        {"entity_id": eid, "entity_type": DISPOSITION, "reason": "the register no longer holds this decision in force"}
        for key, eid in sorted((earlier or {}).items())
        if key not in written
    ]
    cut = [
        {"entity_id": eid, "entity_type": "edge", "reason": "the decision no longer covers this finding"}
        for link, eid in sorted((earlier_links or {}).items())
        if link not in links and link[0] in written
    ]
    counts["retired"], counts["links_retired"] = len(gone), len(cut)
    title = f"aydlette_vdr_aws decisions ({counts['written']} dispositions on {counts['findings_covered']} findings)"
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
                    "description": "A decision register's in-force records as dispositions on the findings they cover.",
                    "description_json": {
                        "format": "tap.aydlette_vdr_aws.decisions-v0",
                        "data": {**counts, "origin": origin},
                    },
                },
                "nodes": nodes,
                "edges": edges,
            }
        ],
    }
    if gone or cut:
        doc["batches"][0]["deletes"] = {"on_missing": "ignore", "on_tombstoned": "ignore", "edges": cut, "nodes": gone}
    return doc, counts
