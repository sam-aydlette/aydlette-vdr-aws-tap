"""The outside-in observer's targets and verdicts, with a fake prober: no network."""

from __future__ import annotations

import pytest

from datetime import UTC, datetime

from tap_plugin.aydlette_vdr_aws import build, outside_in
from tap_plugin.aydlette_vdr_aws.observe import AWS, Edge, Resource
from tap_plugin.aydlette_vdr_aws.outside_in import Reply, Target


def R(t, eid, arn=None, fields=None, cfg=None):  # noqa: N802
    return Resource(eid, AWS + t, eid, arn or f"arn:aws:x:us-east-2:1:{eid}", fields or {}, cfg or {}, None)


SITE = [
    R("cloudfront_distribution", "cdn", fields={"domain_name": "d1.cloudfront.net"},
      cfg={"Aliases": {"Items": ["example.com", "www.example.com"]}}),
    R("apigateway_http_api", "api", fields={"api_endpoint": "https://abc.execute-api.us-east-2.amazonaws.com"}),
    R("apigateway_stage", "stage"),
    R("cognito_user_pool", "pool", arn="arn:aws:cognito-idp:us-east-2:1:userpool/p", fields={"domain": "login-x"}),
    R("s3_bucket", "bucket", fields={"name": "site-bucket"}),
    R("lambda_function_url", "url", fields={"function_url": "https://xyz.lambda-url.us-east-2.on.aws/", "function_arn": "fn-arn"}),
    R("lambda", "fn", fields={"function_arn": "fn-arn"}),
    R("dynamodb_table", "table"),
]  # fmt: skip
EDGES = [Edge("DEPLOYS_API__aws_core", "stage", "api")]


@pytest.mark.spec("req-aydlette-vdr-aws-outside-in-1")
def test_targets_cover_every_endpoint_by_hostname():
    got = {(t.entity_id, t.host, t.path, t.kind) for t in outside_in.targets(SITE, EDGES)}
    assert got == {
        ("cdn", "d1.cloudfront.net", "/", "https"),
        ("cdn", "example.com", "/", "https"),
        ("cdn", "www.example.com", "/", "https"),
        ("api", "abc.execute-api.us-east-2.amazonaws.com", "/", "execute-api"),
        ("stage", "abc.execute-api.us-east-2.amazonaws.com", "/", "execute-api"),
        ("pool", "login-x.auth.us-east-2.amazoncognito.com", "/login", "https"),
        ("bucket", "s3.amazonaws.com", "/site-bucket/", "s3"),
        ("url", "xyz.lambda-url.us-east-2.on.aws", "/", "https"),
        ("fn", "xyz.lambda-url.us-east-2.on.aws", "/", "https"),
    }


@pytest.mark.spec("req-aydlette-vdr-aws-outside-in-6")
def test_rest_apis_stages_domain_names_and_public_instances_are_targets():
    rest = R(
        "apigateway_rest_api", "rest", arn="arn:aws:apigateway:us-east-2::/restapis/r1", fields={"rest_api_id": "r1"}
    )
    named = R("apigateway_stage", "prod", fields={"stage_name": "prod"})
    default = R("apigateway_stage", "default", cfg={"StageName": "$default"})
    domain = R("apigateway_domain_name", "dn")
    domain = Resource(domain.entity_id, domain.entity_type, "api.example.com", domain.arn, {}, {}, None)
    vm = R("ec2_instance", "vm", fields={"public_ip": "203.0.113.7"})
    private = R("ec2_instance", "private", fields={"public_ip": None})
    edges = [Edge("DEPLOYS_API__aws_core", "prod", "rest"), Edge("DEPLOYS_API__aws_core", "default", "rest")]
    got = {
        (t.entity_id, t.host, t.path, t.kind)
        for t in outside_in.targets([rest, named, default, domain, vm, private], edges)
    }
    host = "r1.execute-api.us-east-2.amazonaws.com"
    assert got == {
        ("rest", host, "/", "execute-api"),
        ("prod", host, "/prod/", "execute-api"),
        ("default", host, "/", "execute-api"),
        ("dn", "api.example.com", "/", "https"),
        ("vm", "203.0.113.7", "/", "ec2"),
    }
    ec2 = Target("vm", "203.0.113.7", kind="ec2")
    assert outside_in.verdict(ec2, Reply(error="refused")) is None  # another port may be the open one
    assert outside_in.verdict(ec2, Reply(status=400)) is True


@pytest.mark.spec("req-aydlette-vdr-aws-outside-in-2")
def test_verdicts():
    https, s3, api = Target("x", "h"), Target("x", "h", kind="s3"), Target("x", "h", kind="execute-api")
    assert outside_in.verdict(https, Reply(status=403)) is True  # any reply is a path
    assert outside_in.verdict(https, Reply(status=200)) is True
    assert outside_in.verdict(s3, Reply(status=403, body=b"<Code>AccessDenied</Code>")) is False
    assert outside_in.verdict(s3, Reply(status=200, body=b"<ListBucketResult>")) is True
    assert outside_in.verdict(api, Reply(status=403, body=b'{"message":"Forbidden"}')) is False
    assert outside_in.verdict(api, Reply(status=403, body=b'{"message":"Missing Authentication Token"}')) is True
    assert outside_in.verdict(https, Reply(error="nxdomain")) is False
    assert outside_in.verdict(https, Reply(error="refused")) is False
    for err in ("timeout", "unreachable", "tls", "other"):
        assert outside_in.verdict(https, Reply(error=err)) is None  # a failed probe never says "no path"


def fake(replies):
    return lambda t: replies.get(t.host, Reply(status=200))


@pytest.mark.spec("req-aydlette-vdr-aws-outside-in-3")
def test_any_hostname_answering_is_a_path_and_failures_stay_unanswered():
    replies = {
        "d1.cloudfront.net": Reply(error="timeout"),
        "s3.amazonaws.com": Reply(status=301, headers=(("x-amz-bucket-region", "us-east-2"),)),
        "s3.us-east-2.amazonaws.com": Reply(status=403, body=b"AccessDenied"),
        "login-x.auth.us-east-2.amazoncognito.com": Reply(error="timeout"),
    }
    found, unanswered = outside_in.observe_all(SITE, EDGES, prober=fake(replies))
    by = {f.target: f for f in found}
    assert by["cdn"].path_found and "https://example.com/ -> HTTP 200" in by["cdn"].evidence
    assert by["bucket"].path_found is False
    assert by["stage"].path_found and by["api"].path_found
    assert [u.split(":")[0] for u in unanswered] == ["pool"]


@pytest.mark.spec("req-aydlette-vdr-aws-outside-in-7")
def test_a_resource_with_no_public_name_or_address_has_nothing_to_probe_and_that_is_no_path():
    read = datetime(2026, 11, 17, 6, tzinfo=UTC)
    quiet = Resource("quiet", AWS + "lambda", "quiet", "arn:aws:lambda:us-east-2:1:function:quiet", {}, {}, None, read)
    private = R("ec2_instance", "private", fields={"public_ip": None})
    v6 = R("ec2_instance", "v6", cfg={"NetworkInterfaces": [{"Ipv6Addresses": [{"Ipv6Address": "2001:db8::1"}]}]})
    rds = R("rds_instance", "db")  # a type whose endpoints the probe does not know: no answer, never "no path"
    found, unanswered = outside_in.observe_all([*SITE, quiet, private, v6, rds], EDGES, prober=fake({}))
    by = {f.target: f for f in found}
    for eid in ("table", "quiet", "private"):  # API-only type, no function URL, no public address
        assert by[eid].path_found is False and by[eid].method == outside_in.NOTHING_TO_PROBE
        assert by[eid].evidence.startswith("no public name or address")
    assert "v6" not in by and "db" not in by and not unanswered
    assert by["fn"].path_found and by["fn"].method == "outside-in-probe"  # a function with a URL is probed
    # It rests on aws_core's read, so it is as old as that read; a probe is dated by the run.
    run = datetime(2026, 11, 18, tzinfo=UTC)
    nodes = {n["node"]["observation_key"].split("|")[0]: n["node"]
             for n in build.build_outside_in([*SITE, quiet], found, run, allowlisted=False)["batches"][0]["nodes"]}  # fmt: skip
    assert nodes[quiet.arn]["observed_at"] == read.isoformat()
    assert nodes[SITE[0].arn]["observed_at"] == run.isoformat()


@pytest.mark.spec("req-aydlette-vdr-aws-outside-in-4")
def test_outside_in_batch_is_keyed_apart_from_inside_out_and_records_allowlisting():
    found, _ = outside_in.observe_all(SITE, EDGES, prober=fake({}))
    doc = build.build_outside_in(SITE, found, datetime(2026, 11, 18, tzinfo=UTC), allowlisted=False)
    nodes = doc["batches"][0]["nodes"]
    assert all(n["node"]["observer"] == "outside-in" and n["node"]["allowlisted"] is False for n in nodes)
    assert all(n["node"]["observation_key"].endswith("|internet-path|outside-in") for n in nodes)
    assert len(doc["batches"][0]["edges"]) == len(nodes)


@pytest.mark.spec("req-aydlette-vdr-aws-outside-in-4")
def test_allowlisted_comes_from_the_environment(monkeypatch):
    monkeypatch.delenv(outside_in.ALLOWLISTED_ENV, raising=False)
    assert outside_in.allowlisted() is False
    monkeypatch.setenv(outside_in.ALLOWLISTED_ENV, "true")
    assert outside_in.allowlisted() is True


@pytest.mark.spec("req-aydlette-vdr-aws-outside-in-5")
def test_an_s3_redirect_is_followed_once_and_never_read_as_a_path():
    s3 = Target("x", "h", kind="s3")
    assert outside_in.verdict(s3, Reply(status=301)) is None
    bucket = [R("s3_bucket", "bucket", fields={"name": "b"})]
    found, unanswered = outside_in.observe_all(bucket, [], prober=fake({"s3.amazonaws.com": Reply(status=301)}))
    assert found == [] and len(unanswered) == 1  # no region header: no answer, so G7, never "path"
    found, _ = outside_in.observe_all(bucket, [], prober=fake({
        "s3.amazonaws.com": Reply(status=301, headers=(("x-amz-bucket-region", "us-east-2"),)),
        "s3.us-east-2.amazonaws.com": Reply(status=403, body=b"<Code>AccessDenied</Code>")}))  # fmt: skip
    assert found[0].path_found is False and "s3.us-east-2.amazonaws.com/b/ -> HTTP 403" in found[0].evidence
