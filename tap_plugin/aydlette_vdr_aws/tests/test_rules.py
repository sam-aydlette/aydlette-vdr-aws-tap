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
    d = tags.parse({"ExposureIntent": "public-backed", "DataSensitivity": "pii+cui", "MissionCritical": "true",
                    "AgencyScope": "single", "DataClassifiedBy": "privacy-officer", "Component": "api"})  # fmt: skip
    assert (d.exposure_intent, d.data, d.mission_critical, d.agency_scope, d.component, d.problems) == (
        "public-backed",
        ["cui", "pii"],
        True,
        "single",
        "api",
        [],
    )


@pytest.mark.spec("req-aydlette-vdr-aws-tags-2")
def test_internet_reachable_is_read_as_intent_when_exposure_intent_is_absent():
    d = tags.parse({"InternetReachable": "false", "DataSensitivity": "public", "MissionCriticality": "high"})
    assert d.exposure_intent == "internal" and not d.problems
    assert d.mission_critical and any("InternetReachable=false" in n for n in d.notes)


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
    clash = tags.parse({**both, "InternetReachable": "false"})
    assert clash.exposure_intent is None and any("disagree" in p for p in clash.problems)
    bad = tags.parse({"InternetReachable": "maybe", "DataSensitivity": "public"})
    assert bad.exposure_intent is None and any("not true or false" in p for p in bad.problems)


@pytest.mark.spec("req-aydlette-vdr-aws-tags-5")
def test_bad_values_are_dropped_and_reported():
    d = tags.parse({"ExposureIntent": "public", "DataSensitivity": "public+pii", "AgencyScope": "all"})
    assert d.exposure_intent is None and d.data == [] and d.agency_scope is None and len(d.problems) == 3


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-1")
def test_cloudfront_enabled_is_a_path():
    f = observe.internet_path(R("cloudfront_distribution", fields={"enabled": True}), {})
    assert f.path_found and f.method == "cloudfront-enabled"


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-2")
def test_http_api_with_execute_endpoint_disabled_has_no_path():
    assert not observe.internet_path(R("apigateway_http_api", cfg={"DisableExecuteApiEndpoint": True}), {}).path_found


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
    inst = R("ec2_instance", fields={"public_ip": "1.2.3.4"})
    assert observe.internet_path(inst, {"instance_sgs": {"r1": [sg]}}).path_found
    assert not observe.internet_path(
        R("ec2_instance", fields={"public_ip": None}), {"instance_sgs": {"r1": [sg]}}
    ).path_found


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-7")
def test_unknown_type_gets_no_answer():
    assert observe.internet_path(R("glue_job"), {}) is None


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-8")
def test_api_only_types_have_no_path():
    f = observe.internet_path(R("dynamodb_table"), {})
    assert not f.path_found and f.method == "aws-api-only"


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
