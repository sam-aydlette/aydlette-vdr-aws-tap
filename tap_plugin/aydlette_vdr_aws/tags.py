"""The tag schema: how an AWS resource declares itself to the method (REQ-IRV-1, REQ-PAI-3, REQ-IRV-7). Pure.

Declarations live where AWS teams already manage resources: as tags, set in the same Terraform or CloudFormation that
creates the resource. The keys extend the classification tags samaydlette.com already uses (DataSensitivity, AgencyScope)
and MissionCriticality) with the one the method needs and those tags cannot say: ExposureIntent.

| Tag | Values | Method field |
|---|---|---|
| ExposureIntent | public-edge, public-backed, internal | exposure_intent (required; no default, G5) |
| InternetReachable | true, false | exposure_intent when ExposureIntent is absent (see below) |
| ExposureRationale | one sentence | exposure_rationale |
| DataSensitivity | public, internal, pii, cui, or pii+cui | data (required; G5) |
| MissionCriticality | critical, high, moderate, low | criticality (missing = critical) |
| MissionCritical | true, false | criticality when MissionCriticality is absent (see below) |
| AgencyScope | none, one, many (single, multi read as one, many) | agency_scope (missing = many) |
| DataClassifiedBy | a role | classified_by (missing = not recorded) |
| CriticalityJudgedBy | a role | criticality_judged_by (missing = not recorded) |
| Component | an inventory component id | one declaration shared by every resource that carries it (REQ-IRV-7) |
| ReceivesFrom | space-separated `sender:flags` | the flows into this component and what each carries (REQ-IRV-8, REQ-PAI-5) |
| FlowMetadataReason | one sentence | why the `metadata` flows into this component carry no data flags |

`ReceivesFrom` names each sender by its `Component` value (or its ARN) and the data flags the flow carries, joined with
`+`, or `metadata`: `ReceivesFrom = "site-cdn:public api-gw:pii+cui scheduler:metadata"`. AWS tag values allow no commas
or semicolons, hence the spaces. A sender with no flags states nothing about what it carries and fails G5, as does a
`metadata` flow without `FlowMetadataReason`: every declared flow states what it carries.

`InternetReachable` is the tag samaydlette.com already uses: whether the internet is meant to reach the resource. The
observers check it like any declaration. It is read as the intent when `ExposureIntent` is absent: `false` is
`internal`. `true` does not say which of Figure 6's two public intents is meant, so the resource type decides. A type
that is itself an internet front door (CloudFront, an API Gateway API, stage or custom domain, a load balancer, a Cognito
user pool, a Lambda function URL) is `public-edge`; anything else is `public-backed`, reached through a front door. The
declaration's note says so.

When both tags are set, `ExposureIntent` is the statement and `InternetReachable` is checked against it. Two pairs
contradict, and leave the declaration with no intent (G5): `false` with `public-edge`, because an edge is where internet
traffic lands, and `true` with `internal`. `false` with `public-backed` is consistent: a backed component has no direct
path of its own (Figure 6), which is what an inventory that tags direct reachability says of a bucket only its CDN can
read. Accepting it cannot lower a rating, since public-backed claims more exposure than internal does.

`MissionCriticality` names the criticality tier. The older `MissionCritical` flag is read only when it is absent:
`true` is `critical`, and `false` states no tier, which the method reads as critical (the worst case), because "not
critical" does not say which lower tier a person meant. Either way the declaration's note says so. `AgencyScope` values
`single` and `multi`, which samaydlette.com already uses, are read as `one` and `many`, and the note says so too.

A value outside the vocabulary is dropped and reported, never coerced, so the gap shows as G5.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

EXPOSURE = ("public-edge", "public-backed", "internal")
DATA = ("public", "internal", "pii", "cui")
SCHEMA_KEYS = (
    "ExposureIntent", "ExposureRationale", "DataSensitivity", "MissionCriticality", "AgencyScope", "DataClassifiedBy",
    "CriticalityJudgedBy", "Component", "ReceivesFrom", "FlowMetadataReason",
)  # fmt: skip
#: A resource carrying any of these declares itself a component; InternetReachable and MissionCritical are older keys,
#: read when the schema's own key is absent.
DECLARING_KEYS = (*SCHEMA_KEYS, "InternetReachable", "MissionCritical")
TIERS = ("critical", "high", "moderate", "low")
SCOPES = ("none", "one", "many")
SCOPE_ALIASES = {"single": "one", "multi": "many"}
#: Types that are themselves where internet traffic lands: InternetReachable=true on one is public-edge.
FRONT_DOOR_TYPES = frozenset({
    "cloudfront_distribution", "apigateway_http_api", "apigateway_rest_api", "apigateway_stage",
    "apigateway_domain_name", "alb", "elb", "cognito_user_pool", "lambda_function_url",
})  # fmt: skip


@dataclass(frozen=True)
class TagSchema:
    """A provider's own tag names and values for the schema's keys, so the tags it already has declare its components
    without retagging. `keys` maps a schema key to the provider's tag key; `values` maps a schema key to the provider's
    values for it, each to the schema's value. A provider value is matched without regard to case or surrounding space.

    A key the schema does not map is read under its own name. A value it does not map is read as it stands, so the
    schema's own vocabulary always works, and anything else reaches the parser, which drops and reports it (G5). A
    mapped value is never guessed at: a provider value missing from the map is not matched to the nearest one. Every
    key or value read through the schema is named in the declaration's note."""

    keys: Mapping[str, str] = field(default_factory=dict)
    values: Mapping[str, Mapping[str, str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        unknown = sorted((set(self.keys) | set(self.values)) - set(DECLARING_KEYS))
        if unknown:
            raise ValueError(f"not schema keys: {', '.join(unknown)}")

    @classmethod
    def from_settings(cls, settings: Mapping[str, object] | None) -> TagSchema:
        """The schema a run configuration's `tag_schema` setting states; none is the schema itself."""
        given = (settings or {}).get("tag_schema")
        if not isinstance(given, Mapping):
            return cls()
        keys, values = given.get("keys"), given.get("values")
        return cls(keys=dict(keys) if isinstance(keys, Mapping) else {},
                   values={k: dict(v) for k, v in values.items()} if isinstance(values, Mapping) else {})  # fmt: skip

    def apply(self, tags: Mapping[str, str] | None) -> tuple[dict[str, str], list[str]]:
        """The resource's tags under the schema's keys and values, and a note for each one read through the mapping.
        Tags that are not the schema's are left out."""
        out: dict[str, str] = {}
        notes: list[str] = []
        t = tags or {}
        for key in DECLARING_KEYS:
            theirs = self.keys.get(key, key)
            raw = t.get(theirs)
            if not isinstance(raw, str):
                continue
            mapped = {k.strip().lower(): v for k, v in (self.values.get(key) or {}).items()}.get(raw.strip().lower())
            out[key] = mapped if mapped is not None else raw
            if theirs != key or mapped is not None:
                notes.append(f"{key} read from tag {theirs}={raw}" + (f" as {mapped}" if mapped is not None else ""))
        return out, notes


@dataclass(frozen=True)
class Inbound:
    sender: str  # a Component value or an ARN
    carries: tuple[str, ...] = ()
    metadata: bool = False


@dataclass
class TagDeclaration:
    exposure_intent: str | None = None
    exposure_rationale: str | None = None
    data: list[str] = field(default_factory=list)
    criticality: str | None = None
    agency_scope: str | None = None
    classified_by: str | None = None
    criticality_judged_by: str | None = None
    component: str | None = None
    receives_from: list[Inbound] = field(default_factory=list)
    flow_metadata_reason: str | None = None
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _flags(raw: str) -> tuple[str, ...] | None:
    """`pii+cui` as a flag set, or None when it is not one."""
    flags = [x.strip().lower() for x in raw.split("+") if x.strip()]
    if not flags or any(x not in DATA for x in flags):
        return None
    if ("public" in flags or "internal" in flags) and len(flags) > 1:
        return None
    return tuple(sorted(set(flags)))


def parse_receives_from(raw: str) -> tuple[list[Inbound], list[str]]:
    out: list[Inbound] = []
    problems: list[str] = []
    for token in raw.split():
        sender, sep, tail = token.rpartition(":")
        if sep and tail.lower() == "metadata" and sender:
            out.append(Inbound(sender, (), True))
        elif sep and sender and (flags := _flags(tail)) is not None:
            out.append(Inbound(sender, flags))
        else:  # no flags (an ARN's own colons are not flags)
            out.append(Inbound(token))
            problems.append(f"ReceivesFrom names {token} without what the flow carries")
    return out, problems


def _get(tags: dict[str, str], key: str, prefix: str) -> str | None:
    value = tags.get(prefix + key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def declares(tags: dict[str, str] | None, prefix: str = "") -> bool:
    """Whether a resource's tags make it a declared component.

    One key is enough, on purpose. A resource that carries part of the schema has been claimed by someone, so it gets a
    declaration, and whatever is missing or malformed shows as a G5 failure the owner can fix. Requiring the full set
    here would leave a half-tagged resource undeclared, and its findings would then read as unresolved with no hint of
    which tag is missing. A resource with none of the keys is left alone: the method never invents a declaration
    (REQ-IRV-1), so its findings take the worst case until someone declares it."""
    t = tags or {}
    return any(prefix + k in t for k in DECLARING_KEYS)


def intent_from_reachable(value: str, entity_type: str | None) -> str | None:
    """`InternetReachable` as an exposure intent: false is internal; true is public-edge for a front-door type and
    public-backed for anything else. None for a value that is not true or false."""
    v = value.strip().lower()
    if v == "false":
        return "internal"
    if v != "true":
        return None
    short = (entity_type or "").removeprefix("aws_core__aws_")
    return "public-edge" if short in FRONT_DOOR_TYPES else "public-backed"


def parse(tags: dict[str, str] | None, prefix: str = "", entity_type: str | None = None) -> TagDeclaration:
    t = tags or {}
    d = TagDeclaration()
    intent = _get(t, "ExposureIntent", prefix)
    reachable = _get(t, "InternetReachable", prefix)
    implied = intent_from_reachable(reachable, entity_type) if reachable else None
    if reachable and implied is None:
        d.problems.append(f"InternetReachable={reachable!r} is not true or false")
    if intent in EXPOSURE:
        # The two pairs that cannot both be true (see the module docstring). Every other pair lets ExposureIntent stand.
        contradicts = {"internal": "public-edge"}.get(implied or "", "internal")  # false: an edge; true: internal
        if implied is not None and intent == contradicts:
            d.problems.append(f"ExposureIntent={intent} and InternetReachable={reachable} disagree")
        else:
            d.exposure_intent = intent
    elif intent:
        d.problems.append(f"ExposureIntent={intent!r} is not one of {', '.join(EXPOSURE)}")
    elif implied is not None:
        d.exposure_intent = implied
        kind = "an internet front door" if implied == "public-edge" else "not a front door"
        d.notes.append(
            f"exposure intent {implied} read from InternetReachable={reachable}"
            + (f" (the resource type is {kind})" if implied != "internal" else "")
        )
    elif not reachable:
        d.problems.append("no ExposureIntent or InternetReachable tag")
    d.exposure_rationale = _get(t, "ExposureRationale", prefix)

    raw = _get(t, "DataSensitivity", prefix)
    if raw:
        flags = [x.strip().lower() for x in raw.replace(",", "+").split("+") if x.strip()]
        bad = [x for x in flags if x not in DATA]
        if bad or ("public" in flags and len(flags) > 1) or ("internal" in flags and len(flags) > 1):
            d.problems.append(f"DataSensitivity={raw!r} is not public, internal, pii, cui or pii+cui")
        else:
            d.data = sorted(set(flags))
    else:
        d.problems.append("no DataSensitivity tag")

    tier = _get(t, "MissionCriticality", prefix)
    if tier is not None:
        if tier.lower() in TIERS:
            d.criticality = tier.lower()
        else:
            d.problems.append(f"MissionCriticality={tier!r} is not critical, high, moderate or low")
    else:
        legacy = _get(t, "MissionCritical", prefix)
        if legacy is not None and legacy.lower() == "true":
            d.criticality = "critical"
            d.notes.append("criticality read as critical from MissionCritical=true (no MissionCriticality tag)")
        elif legacy is not None and legacy.lower() == "false":
            d.notes.append("MissionCritical=false states no tier: read as critical (no MissionCriticality tag)")
        elif legacy is not None:
            d.problems.append(f"MissionCritical={legacy!r} is not true or false")

    scope = _get(t, "AgencyScope", prefix)
    if scope and scope.lower() in SCOPES:
        d.agency_scope = scope.lower()
    elif scope and scope.lower() in SCOPE_ALIASES:
        d.agency_scope = SCOPE_ALIASES[scope.lower()]
        d.notes.append(f"AgencyScope={scope} read as {d.agency_scope}")
    elif scope:
        d.problems.append(f"AgencyScope={scope!r} is not none, one or many")
    d.classified_by = _get(t, "DataClassifiedBy", prefix)
    d.criticality_judged_by = _get(t, "CriticalityJudgedBy", prefix)
    d.component = _get(t, "Component", prefix)
    inbound = _get(t, "ReceivesFrom", prefix)
    if inbound:
        d.receives_from, flow_problems = parse_receives_from(inbound)
        d.problems.extend(flow_problems)
    d.flow_metadata_reason = _get(t, "FlowMetadataReason", prefix)
    if any(i.metadata for i in d.receives_from) and not d.flow_metadata_reason:
        d.problems.append("a metadata flow in ReceivesFrom has no FlowMetadataReason")
    return d
