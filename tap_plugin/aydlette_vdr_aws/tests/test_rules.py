"""The tag schema and the inside-out rules, on plain data."""

from __future__ import annotations

import json

import pytest

from tap_plugin.aydlette_vdr_aws import observe, tags
from tap_plugin.aydlette_vdr_aws.observe import AWS, Edge, Resource


def R(t, eid="r1", fields=None, cfg=None, tg=None, arn=None):  # noqa: N802
    return Resource(eid, AWS + t, eid, arn, fields or {}, cfg or {}, tg)


@pytest.mark.spec("req-aydlette-vdr-aws-tags-1")
def test_full_tag_set_parses():
    d = tags.parse({"ExposureIntent": "public-backed", "DataSensitivity": "pii+cui", "MissionCriticality": "high",
                    "AgencyScope": "one", "DataClassifiedBy": "privacy-officer", "Component": "api"})  # fmt: skip
    assert (d.exposure_intent, d.data, d.criticality, d.agency_scope, d.component, d.problems) == (
        "public-backed",
        ["cui", "pii"],
        "high",
        "one",
        "api",
        [],
    )


@pytest.mark.spec("req-aydlette-vdr-aws-tags-2")
def test_internet_reachable_is_read_as_intent_when_exposure_intent_is_absent():
    d = tags.parse({"InternetReachable": "false", "DataSensitivity": "public", "MissionCriticality": "high"})
    assert d.exposure_intent == "internal" and not d.problems
    assert d.criticality == "high" and any("InternetReachable=false" in n for n in d.notes)


@pytest.mark.spec("req-aydlette-vdr-aws-tags-10")
def test_the_older_tags_are_read_without_lowering_anything():
    """MissionCritical=true is critical, =false states no tier (read as critical), and single and multi are one and
    many. MissionCriticality, where present, is the statement."""
    d = tags.parse({"ExposureIntent": "internal", "DataSensitivity": "internal", "MissionCritical": "true",
                    "AgencyScope": "single"})  # fmt: skip
    assert (d.criticality, d.agency_scope, d.problems) == ("critical", "one", [])
    d = tags.parse({"ExposureIntent": "internal", "DataSensitivity": "internal", "MissionCritical": "false",
                    "AgencyScope": "multi"})  # fmt: skip
    assert (d.criticality, d.agency_scope) == (None, "many") and any("read as critical" in n for n in d.notes)
    d = tags.parse({"ExposureIntent": "internal", "DataSensitivity": "internal", "MissionCritical": "true",
                    "MissionCriticality": "low"})  # fmt: skip
    assert d.criticality == "low"


@pytest.mark.parametrize(
    ("entity_type", "intent"),
    [
        ("aws_core__aws_apigateway_http_api", "public-edge"),
        ("aws_core__aws_cloudfront_distribution", "public-edge"),
        ("aws_core__aws_cognito_user_pool", "public-edge"),
        ("aws_core__aws_lambda", "public-backed"),
        ("aws_core__aws_s3_bucket", "public-backed"),
        (None, "public-backed"),
    ],
)
@pytest.mark.spec("req-aydlette-vdr-aws-tags-3")
def test_internet_reachable_true_takes_its_kind_of_public_from_the_type(entity_type, intent):
    d = tags.parse({"InternetReachable": "true", "DataSensitivity": "public"}, entity_type=entity_type)
    assert d.exposure_intent == intent and not d.problems


@pytest.mark.spec("req-aydlette-vdr-aws-tags-4")
def test_exposure_intent_wins_and_a_contradiction_is_reported():
    both = {"InternetReachable": "true", "ExposureIntent": "public-edge", "DataSensitivity": "public"}
    assert tags.parse(both, entity_type="aws_core__aws_lambda").exposure_intent == "public-edge"
    for reachable, intent in (("false", "public-edge"), ("true", "internal")):  # the two pairs that cannot both hold
        clash = tags.parse({**both, "InternetReachable": reachable, "ExposureIntent": intent})
        assert clash.exposure_intent is None and any("disagree" in p for p in clash.problems), (reachable, intent)
    # Not directly reachable, and backing something public: a backed component has no direct path of its own.
    backed = tags.parse({**both, "InternetReachable": "false", "ExposureIntent": "public-backed"})
    assert backed.exposure_intent == "public-backed" and not backed.problems
    agree = tags.parse({**both, "InternetReachable": "false", "ExposureIntent": "internal"})
    assert agree.exposure_intent == "internal" and not agree.problems
    bad = tags.parse({"InternetReachable": "maybe", "DataSensitivity": "public"})
    assert bad.exposure_intent is None and any("not true or false" in p for p in bad.problems)


@pytest.mark.spec("req-aydlette-vdr-aws-tags-5")
def test_bad_values_are_dropped_and_reported():
    d = tags.parse({"ExposureIntent": "public", "DataSensitivity": "public+pii", "AgencyScope": "all",
                    "MissionCriticality": "vital"})  # fmt: skip
    assert d.exposure_intent is None and d.data == [] and d.agency_scope is None and d.criticality is None
    assert len(d.problems) == 4


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-1")
def test_cloudfront_enabled_is_a_path():
    f = observe.internet_path(R("cloudfront_distribution", fields={"enabled": True}), {})
    assert f.path_found and f.method == "cloudfront-enabled"


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-2")
def test_http_api_with_execute_endpoint_disabled_gets_no_answer():
    # A custom domain may serve it, and domain mappings are not read.
    assert observe.internet_path(R("apigateway_http_api", cfg={"DisableExecuteApiEndpoint": True}), {}) is None
    assert observe.internet_path(R("apigateway_http_api", cfg={"DisableExecuteApiEndpoint": False}), {}).path_found


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-3")
def test_lambda_without_url_has_no_path_with_url_has_one():
    assert not observe.internet_path(R("lambda", fields={"function_arn": "a"}), {"function_urls": {}}).path_found
    assert observe.internet_path(
        R("lambda", fields={"function_arn": "a"}), {"function_urls": {"a": "https://x"}}
    ).path_found


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-4")
def test_s3_block_public_access_and_public_policy():
    assert not observe.internet_path(R("s3_bucket", fields={"public_access_blocked": True}), {}).path_found
    pol = {"Statement": [{"Sid": "pub", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}
    f = observe.internet_path(R("s3_bucket", fields={"public_access_blocked": False},
                                cfg={"_hydrate": {"policy": {"data": {"Policy": json.dumps(pol)}}}}), {})  # fmt: skip
    assert f.path_found and f.method == "public-resource-policy"


def _bucket(policy=None, status=None, ignore_acls=True):
    hydrate = {"public_access_block": {"status": "ok", "data": {"PublicAccessBlockConfiguration": {
        "IgnorePublicAcls": ignore_acls}}}}  # fmt: skip
    if policy is not None:
        hydrate["policy"] = policy
    if status is not None:
        hydrate["policy_status"] = {"status": "ok", "data": {"PolicyStatus": {"IsPublic": status}}}
    return R("s3_bucket", fields={"public_access_blocked": False}, cfg={"_hydrate": hydrate})


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-14")
def test_an_s3_bucket_whose_policy_read_failed_or_acls_count_gets_no_answer():
    assert observe.internet_path(_bucket({"status": "denied", "op": "GetBucketPolicy"}), {}) is None
    assert observe.internet_path(_bucket(), {}) is None  # no policy read at all
    assert observe.internet_path(_bucket({"status": "absent"}, ignore_acls=False), {}) is None
    f = observe.internet_path(_bucket({"status": "absent"}), {})
    assert f is not None and not f.path_found


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-14")
def test_aws_evaluating_a_bucket_policy_as_public_is_a_path():
    f = observe.internet_path(_bucket({"status": "denied"}, status=True), {})
    assert f is not None and f.path_found and "IsPublic" in f.evidence


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-5")
def test_conditioned_or_service_principal_policy_is_not_public():
    pol = {"Statement": [{"Effect": "Allow", "Principal": {"Service": "cloudfront.amazonaws.com"}, "Action": "s3:GetObject"},
                         {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Condition": {"x": {}}}]}  # fmt: skip
    assert observe.public_statements({"Policy": json.dumps(pol)}) == []


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-6")
def test_ec2_needs_public_ip_and_open_sg():
    sg = {
        "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    }
    ctx = {"security_groups": {"sg-1": sg}}
    named = {"SecurityGroups": [{"GroupId": "sg-1"}]}
    assert observe.internet_path(R("ec2_instance", fields={"public_ip": "1.2.3.4"}, cfg=named), ctx).path_found
    assert not observe.internet_path(R("ec2_instance", fields={"public_ip": None}, cfg=named), ctx).path_found
    v6 = {**named, "NetworkInterfaces": [{"Ipv6Addresses": [{"Ipv6Address": "2600::1"}]}]}
    assert observe.internet_path(R("ec2_instance", cfg=v6), ctx).path_found  # an IPv6 address is public


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-6")
def test_ec2_with_a_group_not_on_the_grid_gets_no_answer():
    cfg = {"SecurityGroups": [{"GroupId": "sg-1"}, {"GroupId": "sg-gone"}]}
    assert observe.internet_path(R("ec2_instance", fields={"public_ip": "1.2.3.4"}, cfg=cfg),
                                 {"security_groups": {"sg-1": {"IpPermissions": []}}}) is None  # fmt: skip
    assert observe.internet_path(R("ec2_instance", fields={"public_ip": "1.2.3.4"}), {}) is None


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-7")
def test_unknown_type_gets_no_answer():
    assert observe.internet_path(R("glue_job"), {}) is None


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-8")
def test_api_only_types_have_no_path():
    f = observe.internet_path(R("sqs_queue"), {})
    assert not f.path_found and f.method == "aws-api-only"


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-15")
@pytest.mark.parametrize("t", sorted(t.removeprefix(AWS) for t in observe.POLICY_NOT_COLLECTED))
def test_a_type_whose_resource_policy_is_not_collected_gets_no_answer(t):
    assert observe.internet_path(R(t), {}) is None


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-15")
def test_an_sns_topic_policy_among_its_attributes_is_read():
    pol = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sns:Publish"}]}
    f = observe.internet_path(R("sns_topic", cfg={"Attributes": {"Policy": json.dumps(pol)}}), {})
    assert f.path_found and f.method == "public-resource-policy"


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-16")
def test_a_role_any_aws_principal_can_assume_is_a_path():
    anyone = {"AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                                                          "Action": "sts:AssumeRole"}]}}  # fmt: skip
    f = observe.internet_path(R("iam_role", cfg=anyone), {})
    assert f.path_found and f.method == "iam-role-public-trust"
    conditioned = json.loads(json.dumps(anyone))
    conditioned["AssumeRolePolicyDocument"]["Statement"][0]["Condition"] = {"StringEquals": {"sts:ExternalId": "x"}}
    assert not observe.internet_path(R("iam_role", cfg=conditioned), {}).path_found
    assert observe.internet_path(R("iam_role"), {}) is None  # trust policy not read


@pytest.mark.spec("req-aydlette-vdr-aws-flows-1")
def test_cloudfront_origins_and_invokes_lambda_are_flows():
    cf = R("cloudfront_distribution", "cf", fields={"origin_access": {"S3-site": "oac", "apigw": "none"}},
           cfg={"Origins": {"Items": [{"Id": "S3-site", "DomainName": "site.example.s3.us-east-2.amazonaws.com"},
                                      {"Id": "apigw", "DomainName": "abc123.execute-api.us-east-2.amazonaws.com"}]}})  # fmt: skip
    bucket = R("s3_bucket", "b", fields={"name": "site.example"})
    api = R("apigateway_http_api", "api", fields={"api_id": "abc123"})
    flows = observe.configured_flows([cf, bucket, api], [Edge("INVOKES_LAMBDA__aws_core", "api", "fn")])
    assert {(f.source, f.target) for f in flows} == {("cf", "b"), ("cf", "api"), ("api", "fn")}


@pytest.mark.spec("req-aydlette-vdr-aws-flows-7")
def test_a_load_balancers_targets_are_flows_from_it():
    """The steps aws_core draws: an application load balancer through a listener, a rule and a target group, a network
    one from its listener straight to the group, and a classic one straight to its instances."""
    nlb, alb = R("elb", "nlb"), R("alb", "alb", fields={"scheme": "internal"})
    classic, old = R("elb", "classic"), R("alb", "old")
    targets = [R("ec2_instance", "web"), R("lambda", "fn"), R("ec2_instance", "legacy"), R("ec2_instance", "direct")]
    steps = [R("elb_listener", "l1"), R("elb_listener", "l2"), R("elasticloadbalancingv2_listener_rule", "rule"),
             R("target_group", "tg1"), R("target_group", "tg2"), R("target_group", "unused")]  # fmt: skip
    edges = [
        Edge("LISTENS_ON_LOAD_BALANCER__aws_core", "l1", "nlb"),
        Edge("FORWARDS_TO_TARGET_GROUP__aws_core", "l1", "tg1"),
        Edge("ROUTES_TO_TARGET__aws_core", "tg1", "alb"),
        Edge("LISTENS_ON_LOAD_BALANCER__aws_core", "l2", "alb"),
        Edge("EVALUATES_LISTENER_RULE__aws_core", "l2", "rule"),
        Edge("FORWARDS_TO_TARGET_GROUP__aws_core", "rule", "tg2"),
        Edge("ROUTES_TO_TARGET__aws_core", "tg2", "web"),
        Edge("INVOKES_LAMBDA__aws_core", "tg2", "fn"),
        Edge("ROUTES_TO_TARGET__aws_core", "classic", "legacy"),
        Edge("ROUTES_TRAFFIC__aws_core", "old", "direct"),
        Edge("ROUTES_TO_TARGET__aws_core", "unused", "legacy"),  # a target group no load balancer forwards to
    ]
    flows = observe.load_balancer_flows([nlb, alb, classic, old, *targets, *steps], edges)
    # What the internal load balancer serves is a flow from the network one in front of it too: that is the front door.
    assert {(f.source, f.target) for f in flows} == {
        ("nlb", "alb"), ("nlb", "web"), ("nlb", "fn"), ("alb", "web"), ("alb", "fn"),
        ("classic", "legacy"), ("old", "direct"),
    }  # fmt: skip
    assert len(flows) == 7 and all(f.kind == "flow" and f.path_found for f in flows)


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-9")
def test_stage_takes_its_apis_answer():
    api = R("apigateway_http_api", "api", cfg={"DisableExecuteApiEndpoint": False})
    f = observe.internet_path(R("apigateway_stage", "st"), {"stage_api": {"st": api}})
    assert f.path_found and f.target == "st" and f.method == "apigw-stage-of-api"
    assert observe.internet_path(R("apigateway_stage", "st"), {}) is None


@pytest.mark.spec("req-aydlette-vdr-aws-flows-2")
def test_receives_from_parses_components_arns_and_metadata():
    d = tags.parse({"ExposureIntent": "public-backed", "DataSensitivity": "pii",
                    "ReceivesFrom": "site-cdn:public api:pii+cui arn:aws:s3:::logs:metadata",
                    "FlowMetadataReason": "object keys only"})  # fmt: skip
    assert d.receives_from == [tags.Inbound("site-cdn", ("public",)), tags.Inbound("api", ("cui", "pii")),
                               tags.Inbound("arn:aws:s3:::logs", (), True)]  # fmt: skip
    assert d.problems == []


@pytest.mark.spec("req-aydlette-vdr-aws-flows-3")
def test_receives_from_without_carries_or_reason_is_reported():
    d = tags.parse({"ExposureIntent": "internal", "DataSensitivity": "internal",
                    "ReceivesFrom": "arn:aws:lambda:us-east-2:1:function:fn queue:metadata"})  # fmt: skip
    assert d.receives_from[0] == tags.Inbound("arn:aws:lambda:us-east-2:1:function:fn")
    assert len(d.problems) == 2


# ------------------------------------------------------------------------------------------- unauthenticated ingress
JWT_ONLY = {"ANY /api/{proxy+}": "JWT"}
WITH_DEFAULT = {"$default": "NONE", "ANY /api/{proxy+}": "JWT"}


def api_with(routes, eid="api"):
    return R("apigateway_http_api", eid, fields={"route_authorization_types": routes})


def pool(admin_only):
    cfg = {} if admin_only is None else {"AdminCreateUserConfig": {"AllowAdminCreateUserOnly": admin_only}}
    return {"api_pools": {"api": [R("cognito_user_pool", "pool", cfg=cfg)]}}


ADMIN_ONLY = pool(True)


@pytest.mark.spec("req-aydlette-vdr-aws-ingress-1")
def test_an_http_api_is_unauthenticated_when_any_route_is():
    assert observe.unauth_ingress(api_with(WITH_DEFAULT), {}).path_found
    jwt = observe.unauth_ingress(api_with(JWT_ONLY), ADMIN_ONLY)
    assert not jwt.path_found and jwt.kind == "unauth-ingress" and jwt.method == "apigw-route-auth"
    assert observe.unauth_ingress(api_with(None), {}) is None  # not read: no answer
    st = observe.unauth_ingress(R("apigateway_stage", "st"), {"stage_api": {"st": api_with(JWT_ONLY)}, **ADMIN_ONLY})
    assert st.target == "st" and not st.path_found


@pytest.mark.spec("req-aydlette-vdr-aws-ingress-2")
def test_a_function_takes_its_request_invokers_answer():
    fn = R("lambda", "fn", fields={"function_arn": "arn:fn"})
    authed = observe.unauth_ingress(fn, {"invokers": {"fn": [api_with(JWT_ONLY)]}, **ADMIN_ONLY})
    assert not authed.path_found and authed.method == "lambda-ingress-auth"
    assert "resource policy is not read" in authed.evidence
    assert observe.unauth_ingress(fn, {"invokers": {"fn": [api_with(WITH_DEFAULT)]}}).path_found
    assert observe.unauth_ingress(fn, {"function_url_auth": {"arn:fn": "NONE"}}).path_found
    assert not observe.unauth_ingress(fn, {"function_url_auth": {"arn:fn": "AWS_IAM"}}).path_found


@pytest.mark.spec("req-aydlette-vdr-aws-ingress-3")
def test_no_answer_where_the_rule_cannot_see_every_request():
    fn = R("lambda", "fn", fields={"function_arn": "arn:fn"})
    scheduled = {"invokers": {"fn": [R("eventbridge_rule", "rule")]}}
    assert observe.unauth_ingress(fn, scheduled) is None  # only AWS services invoke it
    assert observe.unauth_ingress(fn, {"invokers": {"fn": [R("apigateway_rest_api", "rest")]}}) is None
    assert observe.unauth_ingress(fn, {"invokers": {"fn": [api_with(None)]}}) is None
    assert observe.unauth_ingress(fn, {"function_url_auth": {"arn:fn": None}}) is None
    assert observe.unauth_ingress(fn, {}) is None
    mixed = {"invokers": {"fn": [api_with(JWT_ONLY), R("eventbridge_rule", "rule")]}, **ADMIN_ONLY}
    assert not observe.unauth_ingress(fn, mixed).path_found


@pytest.mark.spec("req-aydlette-vdr-aws-ingress-5")
def test_a_token_route_is_authenticated_only_when_sign_up_is_admin_only():
    backed = observe.unauth_ingress(api_with(JWT_ONLY), ADMIN_ONLY)
    assert not backed.path_found and "admin-only sign-up" in backed.evidence
    open_signup = observe.unauth_ingress(api_with(JWT_ONLY), pool(False))
    assert open_signup.path_found and "lets anyone sign up" in open_signup.evidence
    assert observe.unauth_ingress(api_with(JWT_ONLY), pool(None)) is None  # setting not read: no answer
    assert observe.unauth_ingress(api_with(JWT_ONLY), {}) is None  # the issuer is not a pool on the grid
    assert not observe.unauth_ingress(api_with({"ANY /x": "AWS_IAM"}), {}).path_found  # no token route: no pool needed
    fn = R("lambda", "fn", fields={"function_arn": "arn:fn"})
    assert observe.unauth_ingress(fn, {"invokers": {"fn": [api_with(JWT_ONLY)]}, **pool(False)}).path_found


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-12")
def test_a_console_password_is_an_internet_path():
    on = observe.internet_path(R("iam_user", fields={"login_profile_exists": True}), {})
    assert on.path_found and on.method == "iam-console-password"
    off = observe.internet_path(R("iam_user", fields={"login_profile_exists": False}), {})
    assert not off.path_found and off.method == "aws-api-only"
    assert observe.internet_path(R("iam_user", fields={"login_profile_exists": None}), {}) is None  # not read


def trust(*statements):
    return {"Arn": None, "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": list(statements)}}


def allow(principal):
    return {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}


def role(eid, *statements):
    return R("iam_role", eid, cfg=trust(*statements), arn=f"arn:aws:iam::111122223333:role/{eid}")


def holders(resources, edges):
    out: dict[str, set] = {}
    for f in observe.resolved_holders(resources, edges):
        assert f.kind == "access"
        out.setdefault(f.target, set())
        if f.source:
            out[f.target].add(f.source)
    return out


@pytest.mark.spec("req-aydlette-vdr-aws-access-1")
def test_a_role_is_held_by_the_principals_its_trust_policy_names():
    fn = R("lambda", "fn")
    user = R("iam_user", "dev", arn="arn:aws:iam::111122223333:user/dev")
    by_service = role("exec", allow({"Service": "lambda.amazonaws.com"}))
    by_user = role("admin", allow({"AWS": "arn:aws:iam::111122223333:user/dev"}))
    got = holders([fn, user, by_service, by_user], [Edge("ASSUMES_ROLE__aws_core", "fn", "exec")])
    assert got == {"exec": {"fn"}, "admin": {"dev"}}


@pytest.mark.spec("req-aydlette-vdr-aws-access-2")
def test_a_role_whose_holders_are_not_all_on_the_grid_gets_no_answer():
    resources = [
        role("oidc", allow({"Federated": "token.actions.githubusercontent.com"})),
        role("root", allow({"AWS": "arn:aws:iam::111122223333:root"})),
        role("anyone", allow("*")),
        role("linked", allow({"Service": "guardduty.amazonaws.com"})),
        role("idle", allow({"Service": "lambda.amazonaws.com"})),  # trusts Lambda, and no function on the grid uses it
        role("mixed", allow({"Service": "lambda.amazonaws.com"}), allow({"AWS": "arn:aws:iam::444455556666:role/x"})),
        role("not", {"Effect": "Allow", "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:user/dev"}}),
        R("iam_role", "unread", arn="arn:aws:iam::111122223333:role/unread"),
        R("lambda", "fn"),
    ]
    assert holders(resources, [Edge("ASSUMES_ROLE__aws_core", "fn", "mixed")]) == {}


GITHUB = "token.actions.githubusercontent.com"
PROVIDER = f"arn:aws:iam::111122223333:oidc-provider/{GITHUB}"


def federated(condition, provider=PROVIDER):
    return {**allow({"Federated": provider}), "Action": "sts:AssumeRoleWithWebIdentity", "Condition": condition}


@pytest.mark.spec("req-aydlette-vdr-aws-access-12")
def test_a_trust_statement_names_a_repository_only_when_it_limits_the_provider_to_it():
    def named(condition, provider=PROVIDER):
        return set(observe.trusted_repositories(provider, federated(condition)))

    sub, repository = f"{GITHUB}:sub", f"{GITHUB}:repository"
    assert named({"StringLike": {sub: "repo:Org/App:environment:prod"}}) == {"org/app"}
    assert named({"StringLike": {sub: ["repo:org/app:pull_request", "repo:org/app:ref:refs/heads/*"]}}) == {"org/app"}
    assert named({"StringEquals": {sub: ["repo:org/app:pull_request", "repo:org/lib:pull_request"]}}) == {
        "org/app", "org/lib"}  # fmt: skip
    assert named({"StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com", repository: "org/app"}}) == {"org/app"}
    for condition in (
        None, {}, {"StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com"}},
        {"StringLike": {sub: "repo:org/*:ref:refs/heads/main"}}, {"StringLike": {sub: "repo:org/app*"}},
        {"StringLike": {sub: ["repo:org/app:pull_request", "repo:org/*"]}}, {"StringLike": {sub: []}},
        {"StringNotLike": {sub: "repo:org/app:*"}}, {"StringEqualsIfExists": {sub: "repo:org/app:pull_request"}},
        {"ForAllValues:StringLike": {sub: "repo:org/app:*"}},
        # The workflow's file is in org/app; the repository that calls it is not named.
        {"StringEquals": {f"{GITHUB}:job_workflow_ref": "org/app/.github/workflows/d.yml@refs/heads/main"}},
    ):  # fmt: skip
        assert named(condition) == set(), condition
    assert named({"StringLike": {sub: "repo:org/app:*"}}, "arn:aws:iam::111122223333:oidc-provider/gitlab.com") == set()


@pytest.mark.spec("req-aydlette-vdr-aws-access-12")
def test_a_repository_whose_alerts_were_read_holds_the_role_that_trusts_it_and_what_the_role_holds():
    deploy = role("deploy", federated({"StringLike": {f"{GITHUB}:sub": "repo:Org/App:environment:prod"}}))
    behind = role("behind", allow({"AWS": "arn:aws:iam::111122223333:role/deploy"}))
    resources = [deploy, behind, policy("p", 1)]
    edges = [Edge("ATTACHES_POLICY__aws_core", "deploy", "p")]
    repo = {"org/app": R("github_repository", "repo")}
    found = observe.resolved_holders(resources, edges, repositories=repo)
    got = {(f.target, f.source) for f in found}
    assert got == {("deploy", "repo"), ("behind", "deploy"), ("behind", "repo"), ("p", "deploy"), ("p", "repo")}
    assert {f.evidence for f in found if f.target == "deploy"} == {"trust policy names the GitHub repository org/app"}
    # Off the grid, or on it with its alerts not read (the collector leaves it out): no answer for any of them.
    assert holders(resources, edges) == {}
    assert observe.resolved_holders(resources, edges, repositories={"org/other": repo["org/app"]}) == []


@pytest.mark.spec("req-aydlette-vdr-aws-access-3")
def test_holders_are_closed_over_roles_and_an_unresolved_role_on_the_way_resolves_nothing():
    fn = R("lambda", "fn")
    inner = role("inner", allow({"Service": "lambda.amazonaws.com"}))
    outer = role("outer", allow({"AWS": "arn:aws:iam::111122223333:role/inner"}))
    oidc = role("oidc", allow({"Federated": "token.actions.githubusercontent.com"}))
    behind = role("behind", allow({"AWS": "arn:aws:iam::111122223333:role/oidc"}))
    got = holders([fn, inner, outer, oidc, behind], [Edge("ASSUMES_ROLE__aws_core", "fn", "inner")])
    assert got == {"inner": {"fn"}, "outer": {"inner", "fn"}}


def policy(eid, count):
    return R("iam_policy", eid, cfg={"AttachmentCount": count} if count is not None else {})


@pytest.mark.spec("req-aydlette-vdr-aws-access-4")
def test_a_policy_is_held_by_what_it_is_attached_to_and_by_whoever_holds_that():
    fn = R("lambda", "fn")
    exec_role = role("exec", allow({"Service": "lambda.amazonaws.com"}))
    user = R("iam_user", "dev", arn="arn:aws:iam::111122223333:user/dev")
    oidc = role("oidc", allow({"Federated": "token.actions.githubusercontent.com"}))
    group = R("iam_group", "ops")
    resources = [fn, exec_role, user, oidc, group, policy("p-role", 1), policy("p-user", 1), policy("p-none", 0),
                 policy("p-oidc", 1), policy("p-group", 1), policy("p-short", 2), policy("p-unread", None)]  # fmt: skip
    attachments = (("exec", "p-role"), ("dev", "p-user"), ("oidc", "p-oidc"), ("ops", "p-group"), ("dev", "p-short"))
    edges = [Edge("ASSUMES_ROLE__aws_core", "fn", "exec"), Edge("ATTACHES_POLICY__aws_core", "dev", "p-unread")]
    edges += [Edge("ATTACHES_POLICY__aws_core", a, b) for a, b in attachments]
    got = holders(resources, edges)
    assert {k: v for k, v in got.items() if k.startswith("p-")} == {
        "p-role": {"exec", "fn"},
        "p-user": {"dev"},
        "p-none": set(),  # attached to nothing: one observation with no holder
        "p-group": set(),  # attached to a group nobody is in: the same
    }
    (nobody,) = [f for f in observe.resolved_holders(resources, edges) if f.target == "p-none"]
    assert not nobody.path_found and nobody.source is None and nobody.evidence == "attached to nothing"


ACCT = "arn:aws:iam::111122223333"
ATTACHES, MEMBER, INLINE = "ATTACHES_POLICY__aws_core", "MEMBER_OF_IAM_GROUP__aws_core", "HOLDS_INLINE_POLICY__aws_core"


def grant(action, resource="*", **over):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **over}


def pdoc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def principal(kind, eid, attached=(), cfg=None):
    """A user, role or group whose attached policies were read. A role trusts nobody unless `cfg` says otherwise."""
    cfg = cfg if cfg is not None else (trust() if kind == "role" else {"_member_read": {"status": "complete"}})
    return R(f"iam_{kind}", eid, fields={"attached_policy_arns": list(attached)}, cfg=cfg, arn=f"{ACCT}:{kind}/{eid}")


def managed(eid, count, *statements):
    arn = f"{ACCT}:policy/{eid}"
    return R("iam_policy", eid, fields={"policy_arn": arn, "policy_document": pdoc(*statements)},
             cfg={"AttachmentCount": count}, arn=arn)  # fmt: skip


def inline(eid, *statements):
    return R("iam_inline_policy", eid, fields={"policy_document": pdoc(*statements)})


@pytest.mark.spec("req-aydlette-vdr-aws-access-8")
def test_a_policy_attached_to_a_group_is_held_by_the_groups_members():
    dev, ops, p = principal("user", "dev"), principal("group", "ops"), policy("p-group", 1)
    edges = [Edge(ATTACHES, "ops", "p-group"), Edge(MEMBER, "dev", "ops")]
    assert holders([dev, ops, p], edges) == {"p-group": {"dev"}}  # the group itself is never named as a holder
    assert holders([dev, ops, p], edges[:1]) == {"p-group": set()}


@pytest.mark.spec("req-aydlette-vdr-aws-access-9")
def test_an_identity_policy_grants_when_it_allows_an_action_that_acts_on_the_kind_of_target_it_names():
    target = f"{ACCT}:role/exec"

    def grants(*statements):
        return observe.identity_grant(pdoc(*statements), target)

    acting = ("sts:AssumeRole", "iam:PassRole", "iam:PutRolePolicy", "iam:*", "*", "IAM:Update*", "iam:G*",
              ["s3:GetObject", "iam:AttachRolePolicy"])  # fmt: skip
    reading = ("iam:GetRole", "iam:List*", "iam:Get*", "iam:GenerateCredentialReport", "iam:SimulatePrincipalPolicy",
               "sts:GetCallerIdentity", "sts:DecodeAuthorizationMessage", "s3:*", "logs:PutLogEvents",
               ["iam:ListRoles", "ec2:*"],
               # These change something, and not an existing role: the account, a user, a policy, a role yet to exist.
               "iam:UpdateAccountPasswordPolicy", "iam:CreateServiceLinkedRole", "iam:CreateRole", "iam:CreateAccessKey",
               "iam:RemoveUserFromGroup", "iam:CreatePolicyVersion", "iam:*AccessKey*", "iam:TagOpenIDConnectProvider",
               )  # fmt: skip
    assert all(grants(grant(a)) for a in acting)
    assert not any(grants(grant(a)) for a in reading)
    # The resource has to match: `*` any run, `?` one character, a policy variable anything.
    for resource in (target, f"{ACCT}:role/ex*", "arn:aws:iam::*:role/e?ec", ["arn:aws:s3:::b", target],
                     f"{ACCT}:role/${{aws:username}}"):  # fmt: skip
        assert grants(grant("iam:PassRole", resource)), resource
    for resource in (f"{ACCT}:role/other", f"{ACCT}:role/exec-2", f"{ACCT}:role/exe", "arn:aws:s3:::*"):
        assert not grants(grant("iam:PassRole", resource)), resource
    # Each kind of target has its own actions.
    kinds = {
        "user/dev": "iam:CreateAccessKey",
        "group/ops": "iam:AddUserToGroup",
        "policy/p": "iam:CreatePolicyVersion",
    }
    for name, action in kinds.items():
        for other in kinds:
            assert bool(observe.identity_grant(pdoc(grant(action)), f"{ACCT}:{other}")) == (other == name)
    # Attaching a policy is acting through it, and the resource is the principal it is attached to.
    for resource, held in ((f"{ACCT}:role/any", True), ("*", True), ("arn:aws:s3:::b", False)):
        assert bool(observe.identity_grant(pdoc(grant("iam:AttachRolePolicy", resource)), f"{ACCT}:policy/p")) == held
    # An action the tables do not know is newer than they are, and is read as acting.
    assert grants(grant("iam:ReplaceRoleEntirely")) and grants(grant("sts:BecomeRole"))
    # What is not evaluated is read the way that adds a holder; a Deny never grants.
    assert grants({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})
    assert grants({"Effect": "Allow", "Action": "iam:PassRole", "NotResource": target})
    assert grants({"Effect": "Allow", "Resource": "*"}) and grants({"Effect": "Allow", "Action": "iam:PassRole"})
    assert grants(grant("iam:PassRole", Condition={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}))
    assert not grants({"Effect": "Deny", "Action": "*", "Resource": "*"})
    # The evidence names the statement, by Sid or by position, and the action.
    assert grants(grant("iam:GetRole"), grant("iam:PassRole", Sid="Pass")) == "statement Pass allows iam:PassRole"
    assert observe.identity_grant({"Statement": grant("sts:AssumeRole")}, target) == "statement 1 allows sts:AssumeRole"


@pytest.mark.spec("req-aydlette-vdr-aws-access-10")
def test_whoever_an_identity_policy_lets_act_on_a_target_holds_it_and_holders_are_closed_over_that():
    fn = R("lambda", "fn")
    deployer = principal(
        "role", "deployer", [f"{ACCT}:policy/pass"], cfg=trust(allow({"Service": "lambda.amazonaws.com"}))
    )
    target = principal("role", "target")  # its trust policy names nobody
    reader = principal("role", "reader", [f"{ACCT}:policy/look"], cfg=trust(allow({"AWS": f"{ACCT}:user/dev"})))
    dev, admin, svc = principal("user", "dev"), principal("user", "admin"), principal("user", "svc")
    ops = principal("group", "ops")
    keyed = principal("role", "keyed", cfg=trust(allow({"AWS": f"{ACCT}:user/svc"})))
    resources = [
        fn, deployer, target, reader, dev, admin, svc, ops, keyed,
        managed("pass", 1, grant("iam:PassRole", f"{ACCT}:role/target")),
        managed("look", 1, grant(["iam:Get*", "iam:List*"])),
        inline("ops-edit", grant("iam:CreatePolicyVersion", f"{ACCT}:policy/look")),
        inline("admin-keys", grant("iam:CreateAccessKey", f"{ACCT}:user/svc")),
    ]  # fmt: skip
    edges = [
        Edge("ASSUMES_ROLE__aws_core", "fn", "deployer"), Edge(ATTACHES, "deployer", "pass"),
        Edge(ATTACHES, "reader", "look"), Edge(INLINE, "ops", "ops-edit"), Edge(INLINE, "admin", "admin-keys"),
        Edge(MEMBER, "dev", "ops"),
    ]  # fmt: skip
    assert holders(resources, edges) == {
        "deployer": {"fn"},
        "target": {"deployer", "fn"},  # the deployer may pass the role, and the function holds the deployer
        "reader": {"dev"},  # read-only on everything makes the reader a holder of nothing
        "keyed": {"svc", "admin"},  # admin can make svc's access keys, so it holds what svc holds
        "pass": {"deployer", "fn"},
        "look": {"reader", "dev"},  # attached to the reader; and dev, twice over: its group can rewrite the policy
    }
    by_target = {f.target: f for f in observe.resolved_holders(resources, edges)}
    assert by_target["target"].evidence == (
        "trust policy names nobody; deployer's policy pass, statement 1 allows iam:PassRole"
    )
    assert "ops's policy ops-edit, statement 1 allows iam:CreatePolicyVersion" in by_target["look"].evidence


def read_account():
    """A function's role with one customer-managed policy and one inline policy, a user in a group: all of it read."""
    fn = R("lambda", "fn")
    role_ = principal("role", "exec", [f"{ACCT}:policy/p"], cfg=trust(allow({"Service": "lambda.amazonaws.com"})))
    resources = [fn, role_, principal("user", "dev"), principal("group", "ops"), managed("p", 1, grant("s3:GetObject")),
                 inline("exec-inline", grant("logs:PutLogEvents"))]  # fmt: skip
    edges = [Edge("ASSUMES_ROLE__aws_core", "fn", "exec"), Edge(ATTACHES, "exec", "p"), Edge(INLINE, "exec", "exec-inline"),
             Edge(MEMBER, "dev", "ops")]  # fmt: skip
    return resources, edges, frozenset({"exec", "dev", "ops"})


@pytest.mark.spec("req-aydlette-vdr-aws-access-7")
def test_no_access_answer_is_given_while_a_principals_permissions_were_not_all_read():
    from dataclasses import replace

    resources, edges, listed = read_account()
    assert observe.access_unread(resources, edges, listed) == []
    assert {(f.target, f.source) for f in observe.access_holders(resources, edges, listed)} == {
        ("exec", "fn"), ("p", "exec"), ("p", "fn")}  # fmt: skip

    def change(eid, **over):
        return [replace(r, **over) if r.entity_id == eid else r for r in resources]

    aws_managed = "arn:aws:iam::aws:policy/ReadOnlyAccess"
    cases = {
        "role exec: its attached policies were not read": (change("exec", fields={}), edges, listed),
        "user dev: it carries the AWS-managed policy ReadOnlyAccess, whose document is not collected": (
            change("dev", fields={"attached_policy_arns": [aws_managed]}), edges, listed),
        f"group ops: it carries {ACCT}:policy/gone, which is not on the grid": (
            change("ops", fields={"attached_policy_arns": [f"{ACCT}:policy/gone"]}), edges, listed),
        "role exec: the document of its policy p was not read": (
            change("p", fields={"policy_arn": f"{ACCT}:policy/p", "policy_document": None}), edges, listed),
        "role exec: the document of its inline policy exec-inline was not read": (
            change("exec-inline", fields={"policy_document": None}), edges, listed),
        "user dev: its inline policies were not listed to the end": (resources, edges, listed - {"dev"}),
        "group ops: its members were not all read": (
            change("ops", configuration={"_member_read": {"status": "partial"}}), edges, listed),
    }  # fmt: skip
    for reason, (changed, changed_edges, changed_listed) in cases.items():
        assert observe.access_unread(changed, changed_edges, changed_listed) == [reason]
        assert observe.access_holders(changed, changed_edges, changed_listed) == [], reason
    # An aws_core that collects none of it (before 0.11.1) names every principal.
    bare = [replace(r, fields={}, configuration={}) for r in resources if r.entity_type != AWS + "iam_inline_policy"]
    assert len(observe.access_unread(bare, edges[:2])) == 3 and observe.access_holders(bare, edges[:2]) == []


@pytest.mark.spec("req-aydlette-vdr-aws-tags-11")
def test_a_providers_own_tag_names_and_values_are_read_through_its_schema():
    schema = tags.TagSchema(
        keys={"DataSensitivity": "data-class", "MissionCriticality": "tier", "AgencyScope": "tenancy"},
        values={
            "DataSensitivity": {"Confidential": "pii", "Public": "public"},
            "MissionCriticality": {"Tier 1": "high"},
        },
    )
    mapped, notes = schema.apply({"data-class": " confidential ", "tier": "Tier 1", "tenancy": "many",
                                  "ExposureIntent": "internal", "DataSensitivity": "public", "Owner": "team-a"})  # fmt: skip
    # The provider's key wins over the schema's own name once mapped; a value missing from the map is read as it stands.
    assert mapped == {"ExposureIntent": "internal", "DataSensitivity": "pii", "MissionCriticality": "high",
                      "AgencyScope": "many"}  # fmt: skip
    assert notes == ["DataSensitivity read from tag data-class= confidential  as pii",
                     "MissionCriticality read from tag tier=Tier 1 as high", "AgencyScope read from tag tenancy=many"]  # fmt: skip
    d = tags.parse(mapped)
    assert (d.exposure_intent, d.data, d.criticality, d.agency_scope, d.problems) == ("internal", ["pii"], "high",
                                                                                       "many", [])  # fmt: skip
    # A provider value the map does not name is never matched to a near one: it reaches the parser and is refused (G5).
    mapped, _ = schema.apply({"data-class": "Secret", "ExposureIntent": "internal"})
    assert tags.parse(mapped).data == [] and "DataSensitivity='Secret'" in tags.parse(mapped).problems[0]
    # No schema is the schema itself.
    assert tags.TagSchema().apply({"DataSensitivity": "pii", "Owner": "x"}) == ({"DataSensitivity": "pii"}, [])
    with pytest.raises(ValueError, match="not schema keys: Owner"):
        tags.TagSchema(keys={"Owner": "owner"})
