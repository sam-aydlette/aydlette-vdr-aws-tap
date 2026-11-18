"""The inside-out AWS observer, as rules over aws_core's facts. Pure: resources and edges in, observations out.

Each rule answers one question for one resource type: can a request from the internet reach this resource directly? A
rule that cannot answer emits nothing, so the resource stays unobserved and the gap shows as G7. A guess is never
emitted. Every answer names its rule (`method`) and the facts it read (`evidence`).

Internet paths (kind ``internet-path``):

| Resource | Path when | Rule |
|---|---|---|
| CloudFront distribution | enabled | cloudfront-enabled |
| API Gateway HTTP or WebSocket API | the default execute-api endpoint is not disabled | apigw-execute-api-endpoint |
| API Gateway REST API | the endpoint type is not PRIVATE | apigw-rest-endpoint-type |
| Lambda function URL | it exists (auth type is recorded: IAM auth limits callers, not reach) | lambda-function-url |
| Lambda function | it has a function URL; otherwise it is reached only through what invokes it | lambda-url-or-invoker |
| Cognito user pool | always: its auth endpoints are public by design | cognito-public-endpoints |
| Load balancer | scheme internet-facing | lb-scheme |
| EC2 instance | a public IP and a security group open to 0.0.0.0/0 or ::/0 | ec2-public-ip-open-sg |
| S3 bucket | block public access off, and a bucket policy allowing any principal without a condition | s3-public-policy |
| Any resource with a resource policy | the policy allows any principal without a condition | public-resource-policy |
| API Gateway stage | the answer for the API it deploys (`DEPLOYS_API`) | apigw-stage-of-api |
| A type in NO_PUBLIC_ENDPOINT | no path, unless its resource policy is public | aws-api-only |

Configured flows (kind ``flow``): a CloudFront origin to its S3 bucket or API Gateway API, and an `INVOKES_LAMBDA` edge
(API Gateway or EventBridge to Lambda). These are what make a component public-backed.

What this observer does not see (an outside-in probe, flow telemetry, or Network Access Analyzer findings) is the job
of other observers.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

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
    hydrate = cfg.get("_hydrate") or {}
    if isinstance(hydrate, dict):
        for entry in hydrate.values():
            data = entry.get("data") if isinstance(entry, dict) else None
            if isinstance(data, dict):
                for key in ("Policy", "policy", "ResourcePolicy"):
                    take(data.get(key))
    return docs


def public_statements(cfg: dict[str, Any]) -> list[str]:
    """The Sids (or indexes) of Allow statements that grant any principal with no condition."""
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
        open_rules = [rule for sg in ctx.get("instance_sgs", {}).get(r.entity_id, []) for rule in _open_to_internet(sg)]
        found = bool(f.get("public_ip")) and bool(open_rules)
        return Found(
            r.entity_id,
            "internet-path",
            found,
            "ec2-public-ip-open-sg",
            f"public_ip={f.get('public_ip') or 'none'}; security-group rules open to the internet: {open_rules or 'none'}",
        )
    if t == AWS + "s3_bucket":
        blocked = f.get("public_access_blocked")
        if blocked is True:
            return Found(r.entity_id, "internet-path", False, "s3-public-policy", "block public access is on")
        if blocked is None:
            return None  # the block state was not read: no answer
        return Found(
            r.entity_id,
            "internet-path",
            False,
            "s3-public-policy",
            "block public access is off, but no statement grants any principal without a condition",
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
    if t in NO_PUBLIC_ENDPOINT:
        return Found(
            r.entity_id,
            "internet-path",
            False,
            "aws-api-only",
            "reachable only through the AWS API with IAM credentials; no public resource policy",
        )
    return None


_S3_ORIGIN = re.compile(r"^([a-z0-9.\-]+)\.s3[.\-]")
_APIGW_ORIGIN = re.compile(r"^([a-z0-9]+)\.execute-api\.")


def configured_flows(resources: list[Resource], edges: list[Edge]) -> list[Found]:
    """Flows the configuration sets up: CloudFront origins and INVOKES_LAMBDA."""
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
    return out
