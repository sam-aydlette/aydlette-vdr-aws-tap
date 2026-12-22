"""The inside-out AWS observer, as rules over aws_core's facts. Pure: resources and edges in, observations out.

Each rule answers one question for one resource type: can a request from the internet reach this resource directly? A
rule that cannot answer emits nothing, so the resource stays unobserved and the gap shows as G7. A guess is never
emitted. Every answer names its rule (`method`) and the facts it read (`evidence`).

Internet paths (kind ``internet-path``):

| Resource | Path when | Rule |
|---|---|---|
| CloudFront distribution | enabled | cloudfront-enabled |
| API Gateway HTTP or WebSocket API | the default execute-api endpoint is not disabled; no answer when it is, since a custom domain's mappings are not read | apigw-execute-api-endpoint |
| API Gateway REST API | the endpoint type is not PRIVATE | apigw-rest-endpoint-type |
| Lambda function URL | it exists (auth type is recorded: IAM auth limits callers, not reach) | lambda-function-url |
| Lambda function | it has a function URL; otherwise it is reached only through what invokes it | lambda-url-or-invoker |
| Cognito user pool | always: its auth endpoints are public by design | cognito-public-endpoints |
| Load balancer | scheme internet-facing | lb-scheme |
| EC2 instance | a public IPv4 or IPv6 address and a security group (named in its configuration) open to 0.0.0.0/0 or ::/0; no answer when a group is not on the grid | ec2-public-ip-open-sg |
| S3 bucket | block public access off, and AWS evaluates the policy as public or a statement allows any principal without a condition; no answer when the policy read failed or ACLs are not ignored (ACLs are not collected) | s3-public-policy |
| Any resource with a resource policy | the policy allows any principal without a condition | public-resource-policy |
| API Gateway stage | the answer for the API it deploys (`DEPLOYS_API`) | apigw-stage-of-api |
| IAM user | a console password (login profile): the AWS sign-in page is on the internet | iam-console-password |
| IAM role | its trust policy lets any AWS principal assume it without a condition | iam-role-public-trust |
| A type in POLICY_NOT_COLLECTED | no answer from these rules: its resource policy is not collected. A KMS key or DynamoDB table can still get "no path" from IAM Access Analyzer's silence (`analyzer_clear`) | (none) |
| A type in NO_PUBLIC_ENDPOINT | no path, unless its resource policy is public | aws-api-only |

A second answer, from AWS's own evaluation (`analyzer_paths`): IAM Access Analyzer reports each resource whose policy
grants access from outside the account, and says whether that access is public. A resource with such a finding gets
its own observation: a path when any of its findings is public, no path when none is. A resource with no finding gets
nothing, because the absence of a finding does not show the analyzer covers the resource. Rule: access-analyzer-external-access.

Configured flows (kind ``flow``): a CloudFront origin to its S3 bucket or API Gateway API, an `INVOKES_LAMBDA` edge
(API Gateway or EventBridge to Lambda), and a load balancer to each instance, function or load balancer it routes to
(`load_balancer_flows`). These are what make a component public-backed.

A load balancer's flow runs from the load balancer itself, through its listeners, rules and target groups, and through
a load balancer behind it, so what it serves is backed by the front door and not by a step in between. Rule conditions,
weights and target health are not read, which can only add flows. A target registered by IP address gets no flow:
aws_core draws no edge to it.

Unauthenticated ingress (kind ``unauth-ingress``): can a request reach this resource without authenticating? It backs
the method's Modified Privileges Required. Answered only for resources reached by requests the observer can see:

| Resource | Unauthenticated when | Rule |
|---|---|---|
| API Gateway HTTP API (or a stage of one) | any route's authorization type is NONE | apigw-route-auth |
| Lambda function | its function URL's auth type is not AWS_IAM, or an HTTP API that invokes it has a NONE route | lambda-ingress-auth |

No answer when the route authorization types were not read, when a REST API invokes the function (its method
authorization is not read), or when only AWS services invoke it: a scheduled function's input is what it fetches, which
no ingress rule speaks to. A function's resource policy is read with the other resource policies.

Access (kind ``access``): who holds access to an IAM role or a customer-managed policy, for a check whose precondition
is a credential (`access_holders`). A holder can change the target or act through it; reading it is not holding it. One
observation per holder, the holder as its source; a policy nobody holds gets one observation with no holder. A role is
held by every principal its trust policy names: a user or role named by ARN, or a service whose resources aws_core shows
assuming the role (`ASSUMES_ROLE`) from a type that edge covers. A policy is held by the users, roles and groups it is
attached to (`ATTACHES_POLICY`), and a group by its members (`MEMBER_OF_IAM_GROUP`). A role, user, group or policy is
also held by every user, role or group one of whose identity policies (an attached customer-managed policy or an inline
policy) allows an IAM or STS action that changes it or acts through it (`identity_grant`). Holders are closed over: whoever
holds a holder holds what it holds. Conditions, Deny statements, permissions boundaries and service control policies
are not read, which can only add holders.

Only a complete answer is emitted. No access answer at all is given while any user's, role's or group's permissions
were not all read (`access_unread`): its attached policies not read, a policy it carries that is AWS-managed (aws_core
collects no AWS-managed document) or has no document, its inline policies not listed to the end or one without a
document, or a group whose members were not all read. That is the case on an aws_core before 0.11.1, which collects
none of these. With everything read, a target still gets nothing, so its findings stay LEV, when its trust policy names
an identity provider, an account, a wildcard, a `NotPrincipal` or a service with no such resource on the grid (every
service-linked role), when a holder on the way is such a role, or when a policy's attachments do not match its
AttachmentCount.

What this observer does not see (an outside-in probe, flow telemetry, or Network Access Analyzer findings) is the job
of other observers.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any
from urllib.parse import unquote

AWS = "aws_core__aws_"

#: Types reachable only through the AWS API with IAM credentials: no internet path unless a resource policy says otherwise.
NO_PUBLIC_ENDPOINT: frozenset[str] = frozenset(
    AWS + t
    for t in (
        "dynamodb_table", "kms_key", "secrets_manager_secret", "sqs_queue", "sns_topic", "cloudwatch_log_group",
        "cloudtrail_trail", "iam_role", "iam_policy", "iam_user", "iam_group", "eventbridge_rule", "eventbridge_event_bus",
        "acm_certificate", "ssm_parameter", "ecr_repository", "kinesis_stream", "scheduler_schedule", "cloudwatch_alarm",
        "route53_hosted_zone", "iam_oidc_provider",
    )
)  # fmt: skip


@dataclass(frozen=True)
class Resource:
    entity_id: str
    entity_type: str
    name: str
    arn: str | None
    fields: dict[str, Any]
    configuration: dict[str, Any]
    tags: dict[str, str] | None
    # When aws_core last read the resource from AWS (the grid's last_observed_at). An observation built on it is as old
    # as the oldest resource it rests on, not as new as the adapter's run (REQ-IRV-3).
    observed_at: datetime | None = None


@dataclass(frozen=True)
class Edge:
    edge_type: str
    source: str
    target: str


@dataclass
class Found:
    target: str
    kind: str
    path_found: bool
    method: str
    evidence: str
    source: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


#: Types that can carry a resource policy aws_core does not collect. Their policy could open a path, so the observer
#: cannot say "no path" for them and gives no answer: the resource stays unobserved and the gap shows as G7.
POLICY_NOT_COLLECTED: frozenset[str] = frozenset(
    AWS + t for t in ("kms_key", "dynamodb_table", "secrets_manager_secret", "kinesis_stream", "ecr_repository")
)


def _slot(cfg: dict[str, Any], name: str) -> dict[str, Any] | None:
    """One hydrated read aws_core stored (`status` ok, absent, denied or error), or None when it made none."""
    hydrate = cfg.get("_hydrate") or {}
    slot = hydrate.get(name) if isinstance(hydrate, dict) else None
    return slot if isinstance(slot, dict) else None


def _read(slot: dict[str, Any] | None) -> bool:
    """Whether a hydrated read answered: it returned the setting, or AWS said there is none."""
    return slot is not None and slot.get("status") in ("ok", "absent")


def _policy_docs(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Every resource-policy document aws_core stored in a resource's configuration (hydrated or inline)."""
    docs: list[dict[str, Any]] = []

    def take(value: Any) -> None:
        if isinstance(value, str) and '"Statement"' in value:
            try:
                parsed = json.loads(value)
            except ValueError:
                return
            if isinstance(parsed, dict):
                docs.append(parsed)
        elif isinstance(value, dict) and "Statement" in value:
            docs.append(value)

    for key in ("Policy", "policy", "ResourcePolicy"):
        take(cfg.get(key))
    attributes = cfg.get("Attributes")  # SNS keeps its topic policy among the topic's attributes
    if isinstance(attributes, dict):
        take(attributes.get("Policy"))
    hydrate = cfg.get("_hydrate") or {}
    if isinstance(hydrate, dict):
        for entry in hydrate.values():
            data = entry.get("data") if isinstance(entry, dict) else None
            if isinstance(data, dict):
                for key in ("Policy", "policy", "ResourcePolicy"):
                    take(data.get(key))
    return docs


def public_statements(cfg: dict[str, Any]) -> list[str]:
    """The Sids (or indexes) of Allow statements that grant any principal with no condition.

    A statement with any Condition is not counted. The observer does not evaluate conditions: the usual ones
    (aws:SourceArn, aws:SourceAccount) are what keeps a service-to-service grant private, and counting them would call
    every CloudFront-fed bucket public. The cost is that a condition which restricts nothing is missed here. The
    outside-in probe is the check on that, for the resources it can address by hostname."""
    out = []
    for doc in _policy_docs(cfg):
        statements = doc.get("Statement")
        for n, st in enumerate(statements if isinstance(statements, list) else [statements]):
            if not isinstance(st, dict) or st.get("Effect") != "Allow" or st.get("Condition"):
                continue
            principal = st.get("Principal")
            anyone = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"]))
            if anyone:
                out.append(str(st.get("Sid") or n))
    return out


def _open_to_internet(sg_cfg: dict[str, Any]) -> list[str]:
    rules = []
    for perm in sg_cfg.get("IpPermissions") or []:
        cidrs = [r.get("CidrIp") for r in perm.get("IpRanges") or []] + [
            r.get("CidrIpv6") for r in perm.get("Ipv6Ranges") or []
        ]
        if "0.0.0.0/0" in cidrs or "::/0" in cidrs:
            rules.append(f"{perm.get('IpProtocol')}:{perm.get('FromPort', '*')}-{perm.get('ToPort', '*')}")
    return rules


def internet_path(r: Resource, ctx: dict[str, Any]) -> Found | None:
    """The answer for one resource, or None when no rule covers its type."""
    t, cfg, f = r.entity_type, r.configuration or {}, r.fields
    # The policy check runs before any type rule: a public resource policy opens a path whatever the type's own
    # settings say, including for the NO_PUBLIC_ENDPOINT types at the bottom.
    public_policy = public_statements(cfg)
    if public_policy:
        return Found(
            r.entity_id,
            "internet-path",
            True,
            "public-resource-policy",
            f"resource policy allows any principal without a condition (statements {', '.join(public_policy)})",
        )
    if t == AWS + "cloudfront_distribution":
        enabled = bool(f.get("enabled", cfg.get("Enabled")))
        aliases = (cfg.get("Aliases") or {}).get("Items") or []
        return Found(
            r.entity_id,
            "internet-path",
            enabled,
            "cloudfront-enabled",
            f"distribution {f.get('domain_name') or r.name} enabled={enabled}; aliases {', '.join(aliases) or 'none'}",
        )
    if t in (AWS + "apigateway_http_api",):
        disabled = bool(cfg.get("DisableExecuteApiEndpoint"))
        if disabled:
            # The default endpoint is off, which usually means a custom domain serves the API. Its mappings are not
            # read, so the observer cannot say "no path".
            return None
        return Found(
            r.entity_id,
            "internet-path",
            not disabled,
            "apigw-execute-api-endpoint",
            f"{cfg.get('ProtocolType') or 'HTTP'} API endpoint {f.get('api_endpoint') or cfg.get('ApiEndpoint')} "
            f"DisableExecuteApiEndpoint={disabled}",
        )
    if t == AWS + "apigateway_rest_api":
        types = (cfg.get("endpointConfiguration") or cfg.get("EndpointConfiguration") or {}).get("types") or []
        private = types == ["PRIVATE"]
        return Found(
            r.entity_id,
            "internet-path",
            not private,
            "apigw-rest-endpoint-type",
            f"endpoint types {types or 'unknown'}",
        )
    if t == AWS + "lambda_function_url":
        return Found(
            r.entity_id,
            "internet-path",
            True,
            "lambda-function-url",
            f"function URL {f.get('function_url')} auth_type={f.get('auth_type')}",
        )
    if t == AWS + "lambda":
        # A function behind an API has no path of its own: the request lands on the API. This rule answers "direct",
        # and the invoking API shows up as a flow observation instead. That is what public-backed means: reached
        # through a front door, with no direct path.
        url = ctx.get("function_urls", {}).get(f.get("function_arn") or r.arn or "")
        if url:
            return Found(r.entity_id, "internet-path", True, "lambda-url-or-invoker", f"function URL {url}")
        return Found(
            r.entity_id,
            "internet-path",
            False,
            "lambda-url-or-invoker",
            "no function URL; reached only through what invokes it",
        )
    if t == AWS + "cognito_user_pool":
        return Found(
            r.entity_id,
            "internet-path",
            True,
            "cognito-public-endpoints",
            f"user pool {f.get('pool_id') or r.name}: the Cognito auth endpoints are public; domain {f.get('domain') or 'none'}",
        )
    if t in (AWS + "alb", AWS + "elb"):
        scheme = f.get("scheme") or cfg.get("Scheme")
        if scheme is None:
            return None
        return Found(r.entity_id, "internet-path", scheme == "internet-facing", "lb-scheme", f"scheme {scheme}")
    if t == AWS + "ec2_instance":
        named = [g.get("GroupId") for g in cfg.get("SecurityGroups") or [] if isinstance(g, dict)]
        groups = [str(g) for g in named if g]
        if len(groups) != len(named):
            return None  # a group without an id: no answer
        by_group = ctx.get("security_groups", {})
        if not groups or any(g not in by_group for g in groups):
            return None  # the instance's groups, or one of them, are not on the grid: no answer
        open_rules = [rule for g in groups for rule in _open_to_internet(by_group[g])]
        ipv6 = [a.get("Ipv6Address") for ni in cfg.get("NetworkInterfaces") or [] if isinstance(ni, dict)
                for a in ni.get("Ipv6Addresses") or [] if isinstance(a, dict)]  # fmt: skip
        public = bool(f.get("public_ip") or cfg.get("PublicIpAddress")) or bool(ipv6)
        return Found(
            r.entity_id,
            "internet-path",
            public and bool(open_rules),
            "ec2-public-ip-open-sg",
            f"public_ip={f.get('public_ip') or cfg.get('PublicIpAddress') or 'none'}; ipv6={ipv6 or 'none'}; "
            f"groups {', '.join(groups)}; rules open to the internet: {open_rules or 'none'}",
        )
    if t == AWS + "s3_bucket":
        blocked = f.get("public_access_blocked")
        if blocked is True:
            return Found(r.entity_id, "internet-path", False, "s3-public-policy", "block public access is on")
        if blocked is None:
            return None  # the block state was not read: no answer
        status = _slot(cfg, "policy_status")
        if status is not None and status.get("status") == "ok":
            if ((status.get("data") or {}).get("PolicyStatus") or {}).get("IsPublic") is True:
                return Found(r.entity_id, "internet-path", True, "s3-public-policy",
                             "AWS evaluates the bucket policy as public (GetBucketPolicyStatus IsPublic)")  # fmt: skip
        if not _read(_slot(cfg, "policy")):
            return None  # the bucket policy read failed or was not made: no answer
        bpa = ((_slot(cfg, "public_access_block") or {}).get("data") or {}).get("PublicAccessBlockConfiguration") or {}
        if bpa.get("IgnorePublicAcls") is not True:
            return None  # ACLs can grant public access and are not collected: no answer
        return Found(
            r.entity_id,
            "internet-path",
            False,
            "s3-public-policy",
            "block public access is off, but public ACLs are ignored and no statement grants any principal without a "
            "condition",
        )
    if t == AWS + "apigateway_stage":
        api = ctx.get("stage_api", {}).get(r.entity_id)
        if api is None:
            return None
        inner = internet_path(api, ctx)
        if inner is None:
            return None
        return Found(
            r.entity_id,
            "internet-path",
            inner.path_found,
            "apigw-stage-of-api",
            f"stage of {api.name}: {inner.evidence}",
        )
    if t == AWS + "iam_user":
        console = f.get("login_profile_exists")
        if console is None:
            return None  # the login profile was not read: no answer
        if console:
            return Found(
                r.entity_id,
                "internet-path",
                True,
                "iam-console-password",
                f"user {r.name} has a console password (login profile); the AWS sign-in page is on the internet",
            )
    if t == AWS + "iam_role":
        trust = _trust_document(cfg)
        if trust is None:
            return None  # the trust policy was not read: no answer
        anyone = [
            str(st.get("Sid") or n)
            for n, st in enumerate(_as_list(trust.get("Statement")))
            if isinstance(st, dict) and st.get("Effect") == "Allow" and not st.get("Condition")
            and (st.get("Principal") == "*" or (isinstance(st.get("Principal"), dict)
                                                and st["Principal"].get("AWS") in ("*", ["*"])))
        ]  # fmt: skip
        if anyone:
            return Found(
                r.entity_id,
                "internet-path",
                True,
                "iam-role-public-trust",
                f"trust policy lets any AWS principal assume role {r.name} without a condition (statements "
                f"{', '.join(anyone)})",
            )
    if t in POLICY_NOT_COLLECTED:
        return None  # its resource policy is not collected: no answer
    if t in NO_PUBLIC_ENDPOINT:
        return Found(
            r.entity_id,
            "internet-path",
            False,
            "aws-api-only",
            "reachable only through the AWS API with IAM credentials; no public resource policy",
        )
    return None


def _api_route_auth(api: Resource, ctx: dict[str, Any]) -> Found | None:
    routes = api.fields.get("route_authorization_types")
    if not isinstance(routes, dict) or not routes:
        return None  # not read: no answer
    open_ = sorted(k for k, v in routes.items() if v == "NONE")
    listed = ", ".join(f"{k}={v}" for k, v in sorted(routes.items()))
    text = f"HTTP API {api.name}: routes {listed}; unauthenticated: {', '.join(open_) or 'none'}"
    if not open_ and "JWT" in routes.values():
        # A token is a barrier only when not just anyone can get one.
        pools = ctx.get("api_pools", {}).get(api.entity_id, [])
        admin_only = [
            (p.configuration.get("AdminCreateUserConfig") or {}).get("AllowAdminCreateUserOnly") for p in pools
        ]
        if not pools or any(a is None for a in admin_only):
            return None  # the issuer is not a user pool on the grid, or its sign-up setting was not read: no answer
        self_signup = sorted(p.name for p, a in zip(pools, admin_only, strict=True) if not a)
        if self_signup:
            text += f"; user pool {', '.join(self_signup)} lets anyone sign up for a token"
            return Found(api.entity_id, "unauth-ingress", True, "apigw-route-auth", text)
        text += f"; tokens from user pool {', '.join(sorted(p.name for p in pools))}, admin-only sign-up"
    return Found(api.entity_id, "unauth-ingress", bool(open_), "apigw-route-auth", text)


def unauth_ingress(r: Resource, ctx: dict[str, Any]) -> Found | None:
    """Whether a request can reach this resource without authenticating, or None when no rule answers (see above)."""
    t, f = r.entity_type, r.fields
    if t == AWS + "apigateway_http_api":
        return _api_route_auth(r, ctx)
    if t == AWS + "apigateway_stage":
        api = ctx.get("stage_api", {}).get(r.entity_id)
        inner = (
            _api_route_auth(api, ctx) if api is not None and api.entity_type == AWS + "apigateway_http_api" else None
        )
        if inner is None:
            return None
        return Found(r.entity_id, "unauth-ingress", inner.path_found, "apigw-route-auth", f"stage of {inner.evidence}")
    if t != AWS + "lambda":
        return None
    arn = f.get("function_arn") or r.arn or ""
    parts: list[str] = []
    # One unauthenticated way in is enough, so the answers are OR-ed. `by_request` records that at least one way in is a
    # request the observer can read the authorization of; without one there is nothing to answer about.
    unauthenticated, by_request = False, False
    url_auth = ctx.get("function_url_auth", {})
    if arn in url_auth:
        if url_auth[arn] is None:
            return None  # a function URL whose auth type was not read: no answer
        by_request = True
        unauthenticated |= url_auth[arn] != "AWS_IAM"
        parts.append(f"function URL auth_type={url_auth[arn]}")
    for src in ctx.get("invokers", {}).get(r.entity_id, []):
        if src.entity_type == AWS + "apigateway_http_api":
            answer = _api_route_auth(src, ctx)
            if answer is None:
                return None
            by_request = True
            unauthenticated |= answer.path_found
            parts.append(answer.evidence)
        elif src.entity_type == AWS + "apigateway_rest_api":
            return None  # REST method authorization is not read
        else:
            parts.append(f"{src.entity_type.removeprefix(AWS)} {src.name}: an AWS service invoke, not a request")
    if not by_request:
        return None
    parts.append("the function's resource policy is not read (aws_core does not collect it)")
    return Found(r.entity_id, "unauth-ingress", unauthenticated, "lambda-ingress-auth", "; ".join(parts))


_S3_ORIGIN = re.compile(r"^([a-z0-9.\-]+)\.s3[.\-]")
_APIGW_ORIGIN = re.compile(r"^([a-z0-9]+)\.execute-api\.")

_LOAD_BALANCERS = (AWS + "alb", AWS + "elb")
#: What a load balancer's flow ends at. The steps on the way (listener, rule, target group) get no flow of their own.
_SERVED = (AWS + "ec2_instance", AWS + "lambda", *_LOAD_BALANCERS)
#: aws_core's edges from a load balancer towards its targets. ROUTES_TRAFFIC is the direct edge aws_core keeps when it
#: could not read a load balancer's listeners.
_ROUTE_STEPS = frozenset(
    {
        "EVALUATES_LISTENER_RULE__aws_core",
        "FORWARDS_TO_TARGET_GROUP__aws_core",
        "ROUTES_TO_TARGET__aws_core",
        "ROUTES_TRAFFIC__aws_core",
    }
)
_UNDATED = datetime.max.replace(tzinfo=UTC)


def load_balancer_flows(resources: list[Resource], edges: list[Edge]) -> list[Found]:
    """One flow from each load balancer to each resource it routes to, over every step between them."""
    by_id = {r.entity_id: r for r in resources}
    steps: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        if e.edge_type == "LISTENS_ON_LOAD_BALANCER__aws_core":
            steps[e.target].add(e.source)  # drawn from the listener to its load balancer
        elif e.edge_type in _ROUTE_STEPS:
            steps[e.source].add(e.target)
        elif e.edge_type == "INVOKES_LAMBDA__aws_core":
            source = by_id.get(e.source)
            if source is not None and source.entity_type == AWS + "target_group":
                steps[e.source].add(e.target)

    def read_at(entity_id: str) -> datetime:
        r = by_id.get(entity_id)
        return (r.observed_at if r is not None else None) or _UNDATED

    out: list[Found] = []
    for lb in resources:
        if lb.entity_type not in _LOAD_BALANCERS:
            continue
        # A route is as old as its oldest step. Of several routes to one target the freshest dates the flow, so a
        # stale route never ages out one that still stands.
        reached = {lb.entity_id: read_at(lb.entity_id)}
        todo = [lb.entity_id]
        while todo:
            here = todo.pop()
            for step in steps.get(here, ()):
                at = min(reached[here], read_at(step))
                if step not in reached or at > reached[step]:
                    reached[step] = at
                    todo.append(step)
        scheme = lb.fields.get("scheme") or (lb.configuration or {}).get("Scheme") or "unknown"
        for target, at in sorted(reached.items()):
            r = by_id.get(target)
            if r is None or r.entity_type not in _SERVED or target == lb.entity_id:
                continue
            out.append(
                Found(
                    target,
                    "flow",
                    True,
                    "load-balancer-target",
                    f"load balancer {lb.name} (scheme {scheme}) routes to {r.name}",
                    source=lb.entity_id,
                    extra={} if at == _UNDATED else {"observed_at": at.isoformat()},
                )
            )
    return out


def configured_flows(resources: list[Resource], edges: list[Edge]) -> list[Found]:
    """Flows the configuration sets up: CloudFront origins, INVOKES_LAMBDA and load balancer targets."""
    by_bucket = {r.fields.get("name") or r.name: r for r in resources if r.entity_type == AWS + "s3_bucket"}
    by_api = {
        r.fields.get("api_id"): r
        for r in resources
        if r.entity_type in (AWS + "apigateway_http_api", AWS + "apigateway_rest_api")
    }
    out: list[Found] = []
    for r in resources:
        if r.entity_type != AWS + "cloudfront_distribution":
            continue
        for origin in ((r.configuration or {}).get("Origins") or {}).get("Items") or []:
            domain = str(origin.get("DomainName") or "")
            target = None
            m = _S3_ORIGIN.match(domain)
            if m and m.group(1) in by_bucket:
                target = by_bucket[m.group(1)]
            m = _APIGW_ORIGIN.match(domain)
            if m and m.group(1) in by_api:
                target = by_api[m.group(1)]
            if target is not None:
                access = (r.fields.get("origin_access") or {}).get(origin.get("Id"))
                out.append(
                    Found(
                        target.entity_id,
                        "flow",
                        True,
                        "cloudfront-origin",
                        f"origin {origin.get('Id')} ({domain}), origin access {access or 'unknown'}",
                        source=r.entity_id,
                    )
                )
    for e in edges:
        if e.edge_type == "INVOKES_LAMBDA__aws_core":
            out.append(
                Found(e.target, "flow", True, "invokes-lambda", "INVOKES_LAMBDA edge on the grid", source=e.source)
            )
    return out + load_balancer_flows(resources, edges)


#: Service principals whose use of a role aws_core records as an `ASSUMES_ROLE` edge, and the type that edge starts at.
SERVICE_HOLDERS: dict[str, str] = {
    "lambda.amazonaws.com": AWS + "lambda",
    "events.amazonaws.com": AWS + "eventbridge_rule",
    "codepipeline.amazonaws.com": AWS + "codepipeline_pipeline",
    "codebuild.amazonaws.com": AWS + "codebuild_project",
}
_USER, _ROLE, _GROUP = AWS + "iam_user", AWS + "iam_role", AWS + "iam_group"
_POLICY, _INLINE = AWS + "iam_policy", AWS + "iam_inline_policy"
_PRINCIPALS = (_USER, _ROLE)
#: What can carry an identity policy, and so what `ATTACHES_POLICY` and `HOLDS_INLINE_POLICY` start at.
_CARRIERS = (_USER, _ROLE, _GROUP)


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _trust_document(cfg: dict[str, Any]) -> dict[str, Any] | None:
    doc = cfg.get("AssumeRolePolicyDocument")
    if isinstance(doc, str):
        try:
            doc = json.loads(unquote(doc))
        except ValueError:
            return None
    return doc if isinstance(doc, dict) and doc.get("Statement") is not None else None


GITHUB_ISSUER = "token.actions.githubusercontent.com"
#: The condition operators that fail when the claim is absent or different. The IfExists and ForAllValues forms pass
#: when it is absent, so they limit nothing.
_LIMITS = ("stringequals", "stringequalsignorecase", "stringlike")


def trusted_repositories(provider: Any, statement: dict[str, Any]) -> frozenset[str]:
    """The GitHub repositories (`owner/name`, lower case) a trust statement limits GitHub's identity provider to, or
    none when it does not name them.

    Only the token's `sub` (`repo:owner/name:...`) and `repository` claims name the repository the workflow runs in.
    `job_workflow_ref` names where the workflow file lives, and another repository can call it. Every value has to name
    a repository in full: one wildcard in the name and the statement names nobody. The conditions of a statement all
    have to hold, so one that limits it is enough."""
    if not isinstance(provider, str) or provider.rsplit("oidc-provider/", 1)[-1] != GITHUB_ISSUER:
        return frozenset()
    conditions = statement.get("Condition")
    for operator, claims in conditions.items() if isinstance(conditions, dict) else ():
        if operator.lower() not in _LIMITS or not isinstance(claims, dict):
            continue
        for key, values in claims.items():
            claim = {f"{GITHUB_ISSUER}:sub": r"repo:([^/:*?$]+/[^/:*?$]+):.*",
                     f"{GITHUB_ISSUER}:repository": r"([^/:*?$]+/[^/:*?$]+)"}.get(key.lower())  # fmt: skip
            named = [re.fullmatch(claim, str(v), re.S) for v in _as_list(values)] if claim else []
            if named and all(named):
                return frozenset(m.group(1).lower() for m in named if m)
    return frozenset()


def _role_trust(
    role: Resource,
    by_arn: dict[str, Resource],
    assumers: dict[str, list[Resource]],
    repositories: Mapping[str, Resource] = MappingProxyType({}),
) -> tuple[set[str], str] | str:
    """The principals a role's trust policy lets assume it, as entity ids with the evidence, or why it cannot be said.
    `repositories` is the GitHub repositories on the grid whose alerts were read, by lower-case full name."""
    doc = _trust_document(role.configuration or {})
    if doc is None:
        return "trust policy not read"
    holders: set[str] = set()
    named: list[str] = []
    for st in _as_list(doc.get("Statement")):
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue  # a Deny only removes holders; ignoring it can only add some
        if "NotPrincipal" in st:
            return "the trust policy uses NotPrincipal"
        principal = st.get("Principal")
        if not isinstance(principal, dict):
            return "the trust policy allows any principal"
        for kind, values in principal.items():
            for value in _as_list(values):
                if kind == "AWS" and isinstance(value, str) and value in by_arn:
                    holders.add(by_arn[value].entity_id)
                    named.append(by_arn[value].name)
                elif kind == "Service" and value in SERVICE_HOLDERS:
                    users = [a for a in assumers.get(role.entity_id, []) if a.entity_type == SERVICE_HOLDERS[value]]
                    if not users:
                        return f"it trusts {value}, and nothing on the grid assumes it through that service"
                    holders.update(a.entity_id for a in users)
                    named.extend(a.name for a in users)
                elif kind == "Federated" and (repos := trusted_repositories(value, st)):
                    for repo in sorted(repos):
                        if repo not in repositories:
                            return (
                                f"it trusts the GitHub repository {repo}, which is not on the grid with its alerts read"
                            )
                        holders.add(repositories[repo].entity_id)
                        named.append(f"the GitHub repository {repo}")
                else:
                    return f"it trusts {kind} {value}, which is not a principal on the grid"
    return holders, f"trust policy names {', '.join(sorted(set(named))) or 'nobody'}"


#: The analyzer finding type that speaks to who outside the account a policy admits. Unused-access findings do not.
EXTERNAL_ACCESS = "ExternalAccess"


def analyzer_paths(findings: list[dict[str, Any]], concerns: dict[str, list[str]]) -> list[Found]:
    """IAM Access Analyzer's verdict on each resource it has an external-access finding for, one answer per resource.

    `findings` are aws_core's analyzer findings, each with its `entity_id`; `concerns` maps a finding's entity id to the
    resources it concerns. A resolved finding says the access is gone, so it answers nothing. An archived one still
    describes the policy. The answer is as old as the oldest analysis it rests on (`extra["observed_at"]`)."""
    per: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        if f.get("finding_type") == EXTERNAL_ACCESS and f.get("status") in ("ACTIVE", "ARCHIVED"):
            for target in concerns.get(str(f.get("entity_id")), ()):
                per[target].append(f)
    out: list[Found] = []
    for target, mine in sorted(per.items()):
        if any(f.get("is_public") is None for f in mine):
            continue  # the analyzer's verdict was not read: no answer
        public = sorted(str(f.get("finding_id")) for f in mine if f.get("is_public"))
        ids = sorted(str(f.get("finding_id")) for f in mine)
        times = sorted(str(f["analyzed_at"]) for f in mine if f.get("analyzed_at"))
        out.append(Found(
            target, "internet-path", bool(public), "access-analyzer-external-access",
            f"IAM Access Analyzer evaluates the policy as public (findings {', '.join(public)})" if public
            else f"IAM Access Analyzer finds access from outside the account and none of it public (findings {', '.join(ids)})",
            extra={"observed_at": times[0] if len(times) == len(mine) else None,
                   "arn": next((str(f["resource_arn"]) for f in mine if f.get("resource_arn")), None)},
        ))  # fmt: skip
    return out


#: Types whose resource policy aws_core does not collect and IAM Access Analyzer does analyse. For these, an analyzer
#: that covers the resource and reports nothing about it is the inside-out answer.
ANALYZER_COVERS: frozenset[str] = frozenset(AWS + t for t in ("kms_key", "dynamodb_table"))
_ANALYZER_SCOPES = ("ACCOUNT", "ORGANIZATION")


def _home(arn: str | None) -> tuple[str, str] | None:
    """The (region, account) an ARN names, or None when it names neither."""
    parts = str(arn or "").split(":")
    return (parts[3], parts[4]) if len(parts) > 5 and parts[0] == "arn" and parts[3] and parts[4] else None


def analyzer_clear(
    resources: list[Resource],
    analyzers: list[dict[str, Any]],
    ruled: set[str],
    findings: list[dict[str, Any]],
    concerns: dict[str, list[str]],
) -> list[Found]:
    """ "No path" for a resource of a type in `ANALYZER_COVERS` that an external-access analyzer covers and has no
    finding for.

    Absence is an answer only when it can be trusted, so every condition must hold. The analyzer is in the resource's
    account and region, is ACTIVE, and analyses external access for the account or the organization. aws_core read all
    of its active findings (`active_finding_counts_complete`, not `active_findings_truncated`). It has no archive rule
    (`ruled` holds the ARNs of analyzers that do): a rule archives a finding as it is made, and aws_core keeps closed
    findings only for a while, so a rule could hide one. And the resource has no active or archived external-access
    finding, public or not: one that exists is `analyzer_paths`' to answer. The answer is as old as the older of the
    two reads it rests on, the resource's and the analyzer's."""
    usable: dict[tuple[str, str], dict[str, Any]] = {}
    for a in analyzers:
        home = _home(a.get("analyzer_arn"))
        if (
            home is not None
            and a.get("status") == "ACTIVE"
            and a.get("analyzer_type") in _ANALYZER_SCOPES
            and a.get("active_finding_counts_complete") is True
            and a.get("active_findings_truncated") is False
            and a.get("analyzer_arn") not in ruled
            and a.get("observed_at") is not None
        ):
            usable.setdefault(home, a)
    has_finding = {
        target
        for f in findings
        if f.get("finding_type") == EXTERNAL_ACCESS and f.get("status") in ("ACTIVE", "ARCHIVED")
        for target in concerns.get(str(f.get("entity_id")), ())
    }
    flagged_arns = {
        str(f.get("resource_arn"))
        for f in findings
        if f.get("finding_type") == EXTERNAL_ACCESS
        and f.get("status") in ("ACTIVE", "ARCHIVED")
        and f.get("resource_arn")
    }
    out: list[Found] = []
    for r in sorted(resources, key=lambda r: r.entity_id):
        home = _home(r.arn)
        if r.entity_type not in ANALYZER_COVERS or home is None or r.observed_at is None:
            continue
        analyzer = usable.get(home)
        if analyzer is None or r.entity_id in has_finding or r.arn in flagged_arns:
            continue
        out.append(Found(
            r.entity_id, "internet-path", False, "access-analyzer-no-finding",
            f"IAM Access Analyzer {analyzer.get('analyzer_name') or ''} ({analyzer['analyzer_type']}, ACTIVE, no archive "
            "rule, all active findings read) has no external-access finding for this resource",
            extra={"observed_at": min(r.observed_at, analyzer["observed_at"]).isoformat(), "arn": r.arn},
        ))  # fmt: skip
    return out


#: The action-name prefixes that only read, per service whose actions take an IAM role, user, group or policy as their
#: resource.
READ_ONLY_ACTIONS: dict[str, tuple[str, ...]] = {
    "iam": ("get", "list", "generate", "simulate"),
    "sts": ("get", "decode"),
}

#: The IAM and STS actions that change or act through each kind of target, from AWS's Service Authorization Reference
#: (servicereference.us-east-1.amazonaws.com, iam and sts v1.5, read 2026-12-17). An action that only creates the target
#: is not here: it cannot touch one that exists.
ACTS_ON: dict[str, frozenset[str]] = {
    kind: frozenset(names.lower().split())
    for kind, names in {
        "role": """
            iam:AttachRolePolicy iam:DeleteRole iam:DeleteRolePermissionsBoundary iam:DeleteRolePolicy
            iam:DeleteServiceLinkedRole iam:DetachRolePolicy iam:PassRole iam:PutRolePermissionsBoundary
            iam:PutRolePolicy iam:TagRole iam:UntagRole iam:UpdateAssumeRolePolicy iam:UpdateRole
            iam:UpdateRoleDescription sts:AssumeRole sts:AssumeRoleWithSAML sts:AssumeRoleWithWebIdentity
            sts:SetContext sts:SetSourceIdentity sts:TagSession
        """,
        "user": """
            iam:AttachUserPolicy iam:ChangePassword iam:CreateAccessKey iam:CreateLoginProfile
            iam:CreateServiceSpecificCredential iam:DeactivateMFADevice iam:DeleteAccessKey
            iam:DeleteLoginProfile iam:DeleteSSHPublicKey iam:DeleteServiceSpecificCredential
            iam:DeleteSigningCertificate iam:DeleteUser iam:DeleteUserPermissionsBoundary
            iam:DeleteUserPolicy iam:DetachUserPolicy iam:EnableMFADevice iam:PutUserPermissionsBoundary
            iam:PutUserPolicy iam:ResetServiceSpecificCredential iam:ResyncMFADevice iam:TagUser
            iam:UntagUser iam:UpdateAccessKey iam:UpdateLoginProfile iam:UpdateSSHPublicKey
            iam:UpdateServiceSpecificCredential iam:UpdateSigningCertificate iam:UpdateUser
            iam:UploadSSHPublicKey iam:UploadSigningCertificate
        """,
        "group": """
            iam:AddUserToGroup iam:AttachGroupPolicy iam:DeleteGroup iam:DeleteGroupPolicy
            iam:DetachGroupPolicy iam:PutGroupPolicy iam:RemoveUserFromGroup iam:UpdateGroup
        """,
        "policy": """
            iam:CreatePolicyVersion iam:DeletePolicy iam:DeletePolicyVersion iam:SetDefaultPolicyVersion
            iam:TagPolicy iam:UntagPolicy
        """,
    }.items()
}

#: The same reference's other actions that are not read-only. They act on something else, or on the account as a whole
#: (iam:UpdateAccountPasswordPolicy). They are listed so that an action in neither table is known to be new, and is read
#: as acting on every kind.
ACTS_ELSEWHERE = frozenset(
    """
    iam:AcceptDelegationRequest iam:AddClientIDToOpenIDConnectProvider iam:AddRoleToInstanceProfile
    iam:AssociateDelegationRequest iam:AssociateWorkloadIdentityTemplate iam:CreateAccountAlias
    iam:CreateDelegationRequest iam:CreateGroup iam:CreateInstanceProfile iam:CreateOpenIDConnectProvider
    iam:CreatePolicy iam:CreateRole iam:CreateSAMLProvider iam:CreateServiceLinkedRole iam:CreateUser
    iam:CreateVirtualMFADevice iam:CreateWorkloadIdentityProvider iam:CreateWorkloadIdentityProviderOutboundSigner
    iam:CreateWorkloadIdentityTemplate iam:DeleteAccountAlias iam:DeleteAccountPasswordPolicy
    iam:DeleteCloudFrontPublicKey iam:DeleteInstanceProfile iam:DeleteOpenIDConnectProvider iam:DeleteSAMLProvider
    iam:DeleteServerCertificate iam:DeleteVirtualMFADevice iam:DeleteWorkloadIdentityProvider
    iam:DeleteWorkloadIdentityProviderOutboundSigner iam:DeleteWorkloadIdentityProviderResourcePolicy
    iam:DeleteWorkloadIdentityTemplate iam:DeleteWorkloadIdentityTemplateAttestationPolicy
    iam:DisableOrganizationLevelResources iam:DisableOrganizationsRootCredentialsManagement
    iam:DisableOrganizationsRootSessions iam:DisableOutboundWebIdentityFederation
    iam:DisableWorkloadIdentityProviderOutboundSigner iam:DisassociateWorkloadIdentityTemplate
    iam:EnableOrganizationLevelResources iam:EnableOrganizationsRootCredentialsManagement
    iam:EnableOrganizationsRootSessions iam:EnableOutboundWebIdentityFederation
    iam:EnableWorkloadIdentityProviderOutboundSigner iam:PassWorkloadIdentityTemplate iam:PutAccountProperties
    iam:PutWorkloadIdentityProviderResourcePolicy iam:PutWorkloadIdentityTemplateAttestationPolicy
    iam:RejectDelegationRequest iam:RemoveClientIDFromOpenIDConnectProvider iam:RemoveRoleFromInstanceProfile
    iam:SendDelegationToken iam:SetSTSRegionalEndpointStatus iam:SetSecurityTokenServicePreferences
    iam:TagInstanceProfile iam:TagMFADevice iam:TagOpenIDConnectProvider iam:TagSAMLProvider
    iam:TagServerCertificate iam:TagWorkloadIdentityProvider iam:TagWorkloadIdentityTemplate
    iam:UntagInstanceProfile iam:UntagMFADevice iam:UntagOpenIDConnectProvider iam:UntagSAMLProvider
    iam:UntagServerCertificate iam:UntagWorkloadIdentityProvider iam:UntagWorkloadIdentityTemplate
    iam:UpdateAccountEmailAddress iam:UpdateAccountName iam:UpdateAccountPasswordPolicy
    iam:UpdateCloudFrontPublicKey iam:UpdateDelegationRequest iam:UpdateOpenIDConnectProvider
    iam:UpdateOpenIDConnectProviderThumbprint iam:UpdateSAMLProvider iam:UpdateServerCertificate
    iam:UpdateWorkloadIdentityProviderOutboundSigner iam:UploadCloudFrontPublicKey iam:UploadServerCertificate
    sts:AssumeRoot sts:IssueWorkloadIdentityContext sts:SetWebIdentityTokenScope sts:TagGetWebIdentityToken
    """.lower().split()
)

#: Attaching a policy to a principal is acting through the policy. The statement's Resource is the principal, so the
#: policy itself is never what it names.
ATTACHES = frozenset({"iam:attachuserpolicy", "iam:attachrolepolicy", "iam:attachgrouppolicy"})

#: The ARN marker of an AWS-managed policy. It is the same in every account and aws_core collects no document for it.
AWS_MANAGED = ":iam::aws:policy/"


def _wild(pattern: str) -> re.Pattern[str]:
    """An IAM pattern as a regex: `*` is any run, `?` one character, and a policy variable (`${...}`) any run, because
    its value is not known here and matching more can only add holders."""
    pattern = re.sub(r"\$\{[^}]*\}", "*", pattern)
    return re.compile("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern) + r"\Z", re.S)


def _names(action: str, known: frozenset[str]) -> bool:
    """Whether an action pattern names one of the known actions."""
    pattern = _wild(action.lower())
    return any(pattern.match(a) for a in known)


def _acts(action: str, kind: str) -> bool:
    """Whether an action pattern can change a target of this kind or act through it. One that names no action in either
    table, and is not read-only, is read as acting: it may be newer than they are."""
    service, colon, name = action.lower().partition(":")
    if not colon:
        return True
    if _names(action, ACTS_ON[kind]) or (kind == "policy" and _names(action, ATTACHES)):
        return True
    if _names(action, ACTS_ELSEWHERE | frozenset().union(*ACTS_ON.values())):
        return False
    literal = re.split(r"[*?]", name, maxsplit=1)[0]  # what every action the pattern names starts with
    return any(_wild(service).match(svc) and not literal.startswith(reads) for svc, reads in READ_ONLY_ACTIONS.items())


def _reaches(resource: Any, arn: str, *, attaching: bool) -> bool:
    """Whether a statement's resource covers `arn`, or, for an attach action, can be a principal to attach it to."""
    if not isinstance(resource, str) or _wild(resource).match(arn):
        return True
    parts = resource.split(":")
    return attaching and (len(parts) < 3 or bool(_wild(parts[2]).match("iam")))


def identity_grant(doc: dict[str, Any], arn: str) -> str | None:
    """The first statement of an identity policy that lets whoever carries it change `arn` or act through it, or None.

    A statement grants when its Effect is Allow, one of its actions acts on the kind of thing `arn` is (`ACTS_ON`), and
    one of its resources matches. An attach action acts on a policy whichever principal its resource names.
    `NotAction`, `NotResource`, a statement with no action or no resource, and a value that is not a string are all read
    as granting: each is the reading that adds a holder. Conditions are not read, and neither is a Deny, for the same
    reason."""
    kind = arn.split(":", 5)[-1].split("/", 1)[0]
    for i, st in enumerate(_as_list(doc.get("Statement") or [])):
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        acting = [st.get("Action")] if "NotAction" in st else _as_list(st.get("Action"))
        for action in acting:
            if isinstance(action, str) and not _acts(action, kind):
                continue
            attaching = kind == "policy" and isinstance(action, str) and _names(action, ATTACHES)
            if "Resource" in st and "NotResource" not in st:
                if not any(_reaches(r, arn, attaching=attaching) for r in _as_list(st["Resource"])):
                    continue
            said = "everything but its NotAction" if "NotAction" in st else str(action)
            return f"statement {st.get('Sid') or i + 1} allows {said}"
    return None


def _principal_arn(r: Resource) -> str:
    return str(r.configuration.get("Arn") or r.arn or "")


@dataclass
class _Identity:
    """The IAM facts the access rules read, indexed once."""

    by_id: dict[str, Resource]
    #: A user's, role's or group's own identity policy documents, each with the policy's name.
    documents: dict[str, list[tuple[str, dict[str, Any]]]]
    #: Why a user's, role's or group's permissions, or a group's members, were not all read.
    unread: dict[str, str]
    assumers: dict[str, list[Resource]]
    attached: dict[str, list[Resource | None]]
    members: dict[str, list[str]]


def _identity(resources: list[Resource], edges: list[Edge], inline_listed: frozenset[str]) -> _Identity:
    by_id = {r.entity_id: r for r in resources}
    policies = {str(r.fields.get("policy_arn") or r.arn): r for r in resources if r.entity_type == _POLICY}
    assumers: dict[str, list[Resource]] = defaultdict(list)
    attached: dict[str, list[Resource | None]] = defaultdict(list)
    members: dict[str, list[str]] = defaultdict(list)
    inline: dict[str, list[Resource]] = defaultdict(list)
    for e in edges:
        if e.edge_type == "ASSUMES_ROLE__aws_core" and e.source in by_id:
            assumers[e.target].append(by_id[e.source])
        if e.edge_type == "ATTACHES_POLICY__aws_core":
            attached[e.target].append(by_id.get(e.source))
        if e.edge_type == "MEMBER_OF_IAM_GROUP__aws_core":
            members[e.target].append(e.source)
        if e.edge_type == "HOLDS_INLINE_POLICY__aws_core" and e.target in by_id:
            inline[e.source].append(by_id[e.target])
    documents: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    unread: dict[str, str] = {}

    def why(r: Resource, reason: str) -> None:
        unread.setdefault(r.entity_id, reason)

    for r in resources:
        if r.entity_type not in _CARRIERS:
            continue
        docs = documents.setdefault(r.entity_id, [])
        arns = r.fields.get("attached_policy_arns")
        if not isinstance(arns, list):
            why(r, "its attached policies were not read")
        for arn in arns if isinstance(arns, list) else []:
            policy = policies.get(str(arn))
            doc = policy.fields.get("policy_document") if policy else None
            if isinstance(doc, dict):
                docs.append((policy.name if policy else str(arn), doc))
            elif AWS_MANAGED in str(arn):
                why(
                    r,
                    f"it carries the AWS-managed policy {str(arn).rsplit('/', 1)[-1]}, whose document is not collected",
                )
            elif policy is None:
                why(r, f"it carries {arn}, which is not on the grid")
            else:
                why(r, f"the document of its policy {policy.name} was not read")
        if r.entity_id not in inline_listed:
            why(r, "its inline policies were not listed to the end")
        for held in inline.get(r.entity_id, []):
            doc = held.fields.get("policy_document")
            if isinstance(doc, dict):
                docs.append((held.name, doc))
            else:
                why(r, f"the document of its inline policy {held.name} was not read")
        if r.entity_type == _GROUP:
            read = r.configuration.get("_member_read")
            if not isinstance(read, dict) or read.get("status") != "complete":
                why(r, "its members were not all read")
    return _Identity(by_id, documents, unread, assumers, attached, members)


def access_unread(
    resources: list[Resource], edges: list[Edge], inline_listed: frozenset[str] = frozenset()
) -> list[str]:
    """Why no access answer is given: each user, role and group whose permissions, or whose members, were not all read.

    One unread principal withholds every answer, because what it was not read to hold could be any role or policy.
    `inline_listed` is the entity ids of the principals whose inline policies aws_core listed to the end; the grid's
    nodes cannot say that themselves, since a principal with no inline policy and one whose listing failed look alike."""
    identity = _identity(resources, edges, inline_listed)
    return sorted(
        f"{identity.by_id[eid].entity_type.removeprefix(AWS + 'iam_')} {identity.by_id[eid].name}: {reason}"
        for eid, reason in identity.unread.items()
    )


def access_holders(
    resources: list[Resource],
    edges: list[Edge],
    inline_listed: frozenset[str] = frozenset(),
    repositories: Mapping[str, Resource] = MappingProxyType({}),
) -> list[Found]:
    """Access observations, or none while a principal's permissions were not all read (`access_unread`)."""
    if access_unread(resources, edges, inline_listed):
        return []
    return resolved_holders(resources, edges, inline_listed, repositories)


def resolved_holders(
    resources: list[Resource],
    edges: list[Edge],
    inline_listed: frozenset[str] = frozenset(),
    repositories: Mapping[str, Resource] = MappingProxyType({}),
) -> list[Found]:
    """Access observations for IAM roles and customer-managed policies, or none for one that cannot be resolved (above).

    It reads the documents that are there and does not ask whether all were read; `access_holders` asks that first."""
    identity = _identity(resources, edges, inline_listed)
    by_id = identity.by_id
    by_arn = {_principal_arn(r): r for r in resources if r.entity_type in _PRINCIPALS and _principal_arn(r)}
    any_document = any(identity.documents.values())

    #: For each role, user, group and policy: who holds it directly, each with the fact that says so; None when that
    #: cannot be said. `basis` is the same facts as one sentence per target.
    direct: dict[str, dict[str, str] | None] = {}
    basis: dict[str, str] = {}
    for r in resources:
        holders: dict[str, str] = {}
        if r.entity_type == _ROLE:
            trust = _role_trust(r, by_arn, identity.assumers, repositories)
            if isinstance(trust, str):
                direct[r.entity_id] = None
                continue
            holders = dict.fromkeys(trust[0], trust[1])
            said = [trust[1]]
        elif r.entity_type == _POLICY:
            count = r.configuration.get("AttachmentCount")
            carriers = identity.attached.get(r.entity_id, [])
            if not isinstance(count, int) or count != len(carriers):
                direct[r.entity_id] = None  # attachments not all on the grid: no answer
                continue
            if any(c is None or c.entity_type not in _CARRIERS for c in carriers):
                direct[r.entity_id] = None  # attached to something that was not loaded
                continue
            names = ", ".join(sorted(c.name for c in carriers if c is not None))
            said = [f"attached to {names}" if names else "attached to nothing"]
            holders = {c.entity_id: said[0] for c in carriers if c is not None}
        elif r.entity_type == _GROUP:
            said = []
            holders = dict.fromkeys(identity.members.get(r.entity_id, []), f"a member of {r.name}")
        elif r.entity_type == _USER:
            said = []
        else:
            continue
        arn = _principal_arn(r)
        if not arn and any_document:
            direct[r.entity_id] = None  # no ARN to match the identity policies against
            continue
        for carrier, documents in sorted(identity.documents.items()):
            if carrier == r.entity_id:
                continue
            for name, doc in documents:
                grant = identity_grant(doc, arn)
                if grant:
                    fact = f"{by_id[carrier].name}'s policy {name}, {grant}"
                    holders.setdefault(carrier, fact)
                    said.append(fact)
                    break
        direct[r.entity_id] = holders
        basis[r.entity_id] = "; ".join(said)

    def closure(start: str) -> set[str] | None:
        """Everything that holds `start`, directly or through what it holds, or None when a holder on the way is unresolved."""
        out: set[str] = set()
        todo = [start]
        while todo:
            eid = todo.pop()
            if eid not in direct:
                continue  # a service's resource or a repository: it holds, and who can change it is not read
            answer = direct[eid]
            if answer is None:
                return None
            for h in answer.keys() - out:
                out.add(h)
                todo.append(h)
        return out

    found: list[Found] = []
    for r in sorted(resources, key=lambda r: (r.entity_type != _ROLE, r.entity_id)):
        if r.entity_type not in (_ROLE, _POLICY):
            continue
        holders_of = closure(r.entity_id)
        if holders_of is None:
            continue
        # A group acts only through its members, who are in the closure already.
        actors = sorted(
            h for h in holders_of if h != r.entity_id and (h not in by_id or by_id[h].entity_type != _GROUP)
        )
        method = "iam-role-trust" if r.entity_type == _ROLE else "iam-policy-attachments"
        if not actors and r.entity_type == _POLICY:
            found.append(Found(r.entity_id, "access", False, method, basis[r.entity_id]))
        for h in actors:
            found.append(Found(r.entity_id, "access", True, method, basis[r.entity_id], source=h))
    return found
