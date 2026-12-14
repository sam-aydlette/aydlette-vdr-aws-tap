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
    for f in observe.trust_and_attachment_holders(resources, edges):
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
    }
    (nobody,) = [f for f in observe.trust_and_attachment_holders(resources, edges) if f.target == "p-none"]
    assert not nobody.path_found and nobody.source is None
