"""A decision register as the method's dispositions. Pure: the register and the grid's findings in, a GRIFT batch out.

The register is one JSON document a provider keeps its finding decisions in: `{"decisions": [...]}`, one record per
decision. Each in-force record with a disposition the method knows becomes one `aydlette_vdr__disposition`, keyed by
the record's id, pointing at every open finding it covers.

| Field | Meaning |
|---|---|
| `id` | the decision's identity |
| `disposition` | what was decided, in the provider's words (see `kinds`) |
| `status` | whether the decision is in force (see `in_force`) |
| `title`, `reason` | what it is and why |
| `decided_by`, `decided_on`, `review_by` | who decided, when, and when it lapses |

How a provider's register maps to the method is settings, not code:

* `field_names` maps a field above to the register's own name for it (`{"reason": "justification"}`).
* `kinds` maps the register's disposition words to the method's kinds. The default reads `accepted` and
  `risk-accepted` as `risk_accepted` (FedRAMP's accepted vulnerability: a real weakness, accepted) and
  `false-positive` as `false_positive` (the scanner is wrong). A word with no mapping is counted and not written.
* `in_force` lists the `status` values that mean a decision applies. The default is `in-force`.
* `match` says what a decision covers. Each rule reads one field of the record, a list of values or one value, and
  says which finding a value names:

  | Key | Meaning |
  |---|---|
  | `field` | the record's field, dotted for a nested one (`applies_to.check_ids`) |
  | `pattern` | a regular expression the whole value must match; its named groups feed `equals`. Default: the whole value, as `value` |
  | `finding` | which attribute of the finding to compare: `vuln_id` or `source_key` |
  | `equals` | the attribute's expected value, with `{group}` filled from the pattern |
  | `normalize` | compare with every run of punctuation read as one hyphen, for a register that writes ids as slugs |
  | `not_after` | a group holding a date: the finding must have been first detected on or before it |

  The default rules compare `applies_to.check_ids` with the finding's `vuln_id` and `applies_to.findings` with its
  `source_key`, both exactly.

Nothing is filled in. A record with no `decided_by` is written without one, and the method publishes it as not in
force. A record that covers no open finding is counted, not written. A disposition or a link an earlier run wrote and
this one does not is deleted, so a decision that is withdrawn, relabelled or narrowed stops applying on the next run.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from tap_plugin.aydlette_vdr.method.evaluate import KINDS as METHOD_KINDS
from tap_plugin.aydlette_vdr.registers import RegisterError, field

from .findings import DIMS, FINDING, SOURCE

DISPOSITION = "aydlette_vdr__disposition"
DISPOSES = "DISPOSES_FINDING__aydlette_vdr"
BATCH_SOURCE = "plugins.aydlette_vdr_aws.collectors.site_decisions"
FIELDS = ("id", "title", "disposition", "status", "reason", "decided_by", "decided_on", "review_by")
DEFAULT_KINDS: dict[str, str] = {
    "accepted": "risk_accepted",
    "risk-accepted": "risk_accepted",
    "false-positive": "false_positive",
}
DEFAULT_IN_FORCE: tuple[str, ...] = ("in-force",)
DEFAULT_MATCH: tuple[dict[str, Any], ...] = (
    {"field": "applies_to.check_ids", "finding": "vuln_id", "equals": "{value}"},
    {"field": "applies_to.findings", "finding": "source_key", "equals": "{value}"},
)
FINDING_ATTRIBUTES = ("vuln_id", "source_key")
MAX_VALUE = 512
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_GROUP = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
__all__ = ["RegisterError", "build_dispositions", "covers", "records", "rules"]


class Rule:
    """One compiled `match` rule."""

    def __init__(self, raw: Mapping[str, Any]) -> None:
        self.field = str(raw.get("field") or "")
        self.attribute = str(raw.get("finding") or "")
        self.equals = str(raw.get("equals") or "{value}")
        self.normalize = bool(raw.get("normalize"))
        self.not_after = raw.get("not_after")
        if not self.field or self.attribute not in FINDING_ATTRIBUTES:
            raise RegisterError(f"a match rule needs a field and a finding of {' or '.join(FINDING_ATTRIBUTES)}")
        try:
            self.pattern = re.compile(str(raw.get("pattern") or r"(?P<value>.+)"), re.DOTALL)
        except re.error as exc:
            raise RegisterError(f"a match rule's pattern does not compile: {exc}") from exc
        needed = set(_GROUP.findall(self.equals)) | ({str(self.not_after)} if self.not_after else set())
        missing = sorted(needed - set(self.pattern.groupindex))
        if missing:
            raise RegisterError(f"a match rule uses {', '.join(missing)}, which its pattern does not capture")

    def names(self, value: str, finding: Mapping[str, Any]) -> bool:
        """Whether one value of the record's field names this finding."""
        got = self.pattern.fullmatch(value[:MAX_VALUE])
        if got is None:
            return False
        groups = got.groupdict()
        want = _GROUP.sub(lambda g: groups.get(g.group(1)) or "", self.equals)
        if self.attribute == "source_key":
            have = [str(finding.get("source_key") or "")]
        else:
            have = [str(v) for v in finding.get("vuln_ids") or ()]
        if self.normalize:
            want, have = _slug(want), [_slug(h) for h in have]
        if want not in have:
            return False
        if self.not_after:
            first, limit = str(finding.get("first_detected_at") or "")[:10], groups.get(str(self.not_after)) or ""
            return bool(first and _DATE.match(limit) and first <= limit)
        return True


def rules(match: Iterable[Mapping[str, Any]] | None = None) -> list[Rule]:
    """The compiled `match` rules, the defaults when none are given, or `RegisterError` for one that cannot work."""
    return [Rule(r) for r in (DEFAULT_MATCH if match is None else match)]


def records(register: Any, field_names: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """The register's records, each with the method's fields under `_`, or `RegisterError` naming the first thing wrong."""
    if not isinstance(register, dict) or not isinstance(register.get("decisions"), list):
        raise RegisterError("the register is not an object with a decisions list")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for r in register["decisions"]:
        if not isinstance(r, dict):
            raise RegisterError("a decision is not an object")
        own = {f: field(r, f, field_names) for f in FIELDS}
        if not isinstance(own["id"], str) or not own["id"].strip():
            raise RegisterError("a decision has no id")
        if own["id"] in seen:
            raise RegisterError(f"decision {own['id']} appears twice")
        seen.add(own["id"])
        for k in ("decided_on", "review_by"):
            if own[k] is not None and not (isinstance(own[k], str) and _DATE.match(own[k])):
                raise RegisterError(f"{own['id']}: {k} is not a date")
        out.append({**r, "_": own})
    return out


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")


def _values(record: Mapping[str, Any], rule: Rule) -> list[str]:
    value = field(record, rule.field)
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return value
    raise RegisterError(f"{record.get('_', {}).get('id') or 'a decision'}: {rule.field} must be text or a list of text")


def covers(record: Mapping[str, Any], finding: Mapping[str, Any], match: Sequence[Rule] | None = None) -> bool:
    """Whether a record applies to a finding (`source_key`, `vuln_ids`, `first_detected_at`) under the match rules."""
    return any(rule.names(v, finding) for rule in (rules() if match is None else match) for v in _values(record, rule))


def build_dispositions(
    register: Any,
    findings: Iterable[Mapping[str, Any]],
    *,
    earlier: Mapping[str, str] | None = None,
    earlier_links: Mapping[tuple[str, str], str] | None = None,
    origin: str = "",
    field_names: Mapping[str, str] | None = None,
    kinds: Mapping[str, str] | None = None,
    in_force: Iterable[str] | None = None,
    match: Iterable[Mapping[str, Any]] | None = None,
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
    kind_of = dict(DEFAULT_KINDS if kinds is None else kinds)
    unknown = sorted(set(kind_of.values()) - set(METHOD_KINDS))
    if unknown:
        raise RegisterError(f"kinds maps to {', '.join(unknown)}, which the method has no disposition for")
    applies = set(DEFAULT_IN_FORCE if in_force is None else in_force)
    compiled = rules(match)
    for full in sorted(records(register, field_names), key=lambda r: r["_"]["id"]):
        r = full["_"]
        counts["records"] += 1
        if r["status"] not in applies:
            continue
        counts["in_force"] += 1
        kind = kind_of.get(str(r["disposition"]))
        if kind is None:
            counts["skipped_kind"] += 1
            continue
        mine = [f for f in findings if covers(full, f, compiled)]
        if not mine:
            counts["covers_nothing"] += 1
            continue
        key = {"source": SOURCE, "disposition_key": r["id"][:512]}
        title = str(r["title"] or "")
        reason = " ".join(p for p in (title, str(r["reason"] or "")) if p)
        nodes.append({
            "entity": {"ref": f"d{len(nodes)}", "entity_type": DISPOSITION, "name": f"{r['id']} {title}"[:255],
                       "dimensions": dict(DIMS)},
            "node": {**key, "kind": kind, "reason": (f"{reason} (register: {origin})" if origin else reason)[:2000] or None,
                     "decided_by": r["decided_by"] or None, "decided_on": r["decided_on"] or None,
                     "review_by": r["review_by"] or None},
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
