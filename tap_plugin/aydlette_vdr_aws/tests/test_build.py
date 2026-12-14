"""The GRIFT batch the collector submits, built from plain resources."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tap_plugin.aydlette_vdr_aws import build
from tap_plugin.aydlette_vdr_aws.observe import AWS, Edge, Resource

NOW = datetime(2026, 11, 18, 12, tzinfo=UTC)
TAGS = {"ExposureIntent": "internal", "DataSensitivity": "internal"}


def R(t, eid, arn=None, tg=None, fields=None, cfg=None):  # noqa: N802
    return Resource(eid, AWS + t, eid, arn or f"arn:{eid}", fields or {}, cfg or {}, tg)


def nodes_of(doc, etype):
    return [n for n in doc["batches"][0]["nodes"] if n["entity"]["entity_type"] == etype]


def edges_of(doc, etype):
    return [e["edge"] for e in doc["batches"][0]["edges"] if e["edge"]["edge_type"] == etype]


def site():
    cdn = R("cloudfront_distribution", "cdn", tg={**TAGS, "ExposureIntent": "public-edge", "DataSensitivity": "public",
                                                  "Component": "site-cdn"}, fields={"enabled": True},
            cfg={"Origins": {"Items": [{"Id": "s3", "DomainName": "site.s3.us-east-2.amazonaws.com"}]}})  # fmt: skip
    bucket = R("s3_bucket", "bucket", tg={**TAGS, "ExposureIntent": "public-backed", "DataSensitivity": "public",
                                          "ReceivesFrom": "site-cdn:public"},
               fields={"name": "site", "public_access_blocked": True})  # fmt: skip
    untagged = R("sqs_queue", "table")  # an API-only type whose policy is read
    return [cdn, bucket, untagged]


@pytest.mark.spec("req-aydlette-vdr-aws-tags-6")
def test_only_tagged_resources_are_declared():
    doc, counts = build.build_document(site(), [], NOW)
    keys = sorted(n["node"]["declaration_key"] for n in nodes_of(doc, build.DECLARATION))
    assert keys == ["arn:bucket", "site-cdn"] and counts["declarations"] == 2


@pytest.mark.spec("req-aydlette-vdr-aws-tags-7")
def test_resources_sharing_a_component_get_one_declaration():
    a = R("lambda", "a", tg={**TAGS, "Component": "api"})
    b = R("apigateway_http_api", "b", tg={**TAGS, "Component": "api"})
    doc, _ = build.build_document([a, b], [], NOW)
    (decl,) = nodes_of(doc, build.DECLARATION)
    assert decl["node"]["declaration_key"] == "api"
    assert sorted(e["to_entity_id"] for e in edges_of(doc, "DECLARES_COMPONENT__aydlette_vdr")) == ["a", "b"]


@pytest.mark.spec("req-aydlette-vdr-aws-tags-8")
def test_a_component_whose_resources_disagree_declares_nothing_and_says_why():
    a = R("lambda", "a", tg={**TAGS, "Component": "api"})
    b = R("lambda", "b", tg={**TAGS, "Component": "api", "ExposureIntent": "public-backed"})
    (decl,) = nodes_of(build.build_document([a, b], [], NOW)[0], build.DECLARATION)
    assert decl["node"]["exposure_intent"] is None and decl["node"]["data"] == []
    assert "disagree on exposure_intent" in decl["node"]["note"]


@pytest.mark.spec("req-aydlette-vdr-aws-flows-4")
def test_receives_from_becomes_a_declared_flow_between_the_two_resources():
    doc, counts = build.build_document(site(), [], NOW)
    (flow,) = nodes_of(doc, build.FLOW)
    assert flow["node"]["carries"] == ["public"] and flow["node"]["metadata_reason"] is None
    assert [e["to_entity_id"] for e in edges_of(doc, "FLOW_SOURCE__aydlette_vdr")] == ["cdn"]
    assert [e["to_entity_id"] for e in edges_of(doc, "FLOW_TARGET__aydlette_vdr")] == ["bucket"]
    assert counts["declared_flows"] == 1


@pytest.mark.spec("req-aydlette-vdr-aws-flows-5")
def test_an_unknown_sender_is_counted_not_invented():
    bucket = R(
        "s3_bucket", "bucket", tg={**TAGS, "ReceivesFrom": "nobody:public"}, fields={"public_access_blocked": True}
    )
    doc, counts = build.build_document([bucket], [], NOW)
    assert nodes_of(doc, build.FLOW) == [] and counts["flows_unresolved_sender"] == 1


@pytest.mark.spec("req-aydlette-vdr-aws-batch-1")
def test_observations_cover_paths_and_configured_flows():
    doc, counts = build.build_document(site(), [], NOW)
    obs = {n["node"]["observation_key"]: n["node"] for n in nodes_of(doc, build.OBSERVATION)}
    assert obs["arn:cdn|internet-path"]["path_found"] is True
    assert obs["arn:bucket|internet-path"]["path_found"] is False
    assert obs["arn:table|internet-path"]["method"] == "aws-api-only"
    assert obs["arn:cdn>arn:bucket|flow"]["kind"] == "flow"
    assert all(o["observed_at"] == NOW.isoformat() and o["observer"] == "inside-out" for o in obs.values())
    assert counts["flows"] == 1


@pytest.mark.spec("req-aydlette-vdr-aws-batch-2")
def test_identities_are_stable_across_runs():
    """A rerun must update the same nodes, not add new ones."""

    def keys(doc):
        return sorted(str(sorted(n["node"].items())) for n in doc["batches"][0]["nodes"]
                      if n["entity"]["entity_type"] != build.OBSERVATION)  # fmt: skip

    first, _ = build.build_document(site(), [], NOW)
    second, _ = build.build_document(site(), [], datetime(2026, 11, 19, tzinfo=UTC))
    assert keys(first) == keys(second)
    obs_keys = [sorted(n["node"]["observation_key"] for n in nodes_of(d, build.OBSERVATION)) for d in (first, second)]
    assert obs_keys[0] == obs_keys[1]


@pytest.mark.spec("req-aydlette-vdr-aws-batch-3")
def test_every_edge_starts_at_a_node_in_the_batch():
    doc, _ = build.build_document(site(), [Edge("INVOKES_LAMBDA__aws_core", "bucket", "table")], NOW)
    batch = doc["batches"][0]
    present = {(n["entity"]["entity_type"], str(sorted({k: n["node"][k] for k in e["edge"]["from_key"]["key"]}.items())))
               for n in batch["nodes"] for e in batch["edges"]
               if n["entity"]["entity_type"] == e["edge"]["from_key"]["entity_type"]
               and all(k in n["node"] for k in e["edge"]["from_key"]["key"])}  # fmt: skip
    for e in batch["edges"]:
        fk = e["edge"]["from_key"]
        assert (fk["entity_type"], str(sorted(fk["key"].items()))) in present


@pytest.mark.spec("req-aydlette-vdr-aws-ingress-4")
def test_unauth_ingress_observations_are_built_for_the_api_and_the_function_it_invokes():
    api = Resource("api", AWS + "apigateway_http_api", "api", "arn:api",
                   {"route_authorization_types": {"ANY /api/{proxy+}": "JWT"}}, {}, None)  # fmt: skip
    fn = Resource("fn", AWS + "lambda", "fn", "arn:fn", {"function_arn": "arn:fn"}, {}, None)
    users = Resource("pool", AWS + "cognito_user_pool", "users", "arn:pool", {},
                     {"AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True}}, None)  # fmt: skip
    edges = [
        Edge("INVOKES_LAMBDA__aws_core", "api", "fn"),
        Edge("AUTHENTICATES_VIA_USER_POOL__aws_core", "api", "pool"),
    ]
    doc, counts = build.build_document([api, fn, users], edges, NOW)
    obs = [n["node"] for n in doc["batches"][0]["nodes"] if n["node"].get("kind") == "unauth-ingress"]
    assert {o["observation_key"] for o in obs} == {"arn:api|unauth-ingress", "arn:fn|unauth-ingress"}
    assert not any(o["path_found"] for o in obs) and counts["authenticated_ingress"] == 2


@pytest.mark.spec("req-aydlette-vdr-aws-access-5")
def test_access_observations_are_keyed_by_target_and_holder(monkeypatch):
    monkeypatch.setattr(build.observe, "IDENTITY_POLICIES_COLLECTED", True)  # as once aws_core collects them
    fn = R("lambda", "fn")
    exec_role = R("iam_role", "exec", cfg={"AssumeRolePolicyDocument": {"Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}})  # fmt: skip
    unused = R("iam_policy", "unused", cfg={"AttachmentCount": 0})
    edges = [Edge("ASSUMES_ROLE__aws_core", "fn", "exec")]
    doc, counts = build.build_document([fn, exec_role, unused], edges, NOW)
    obs = {
        n["node"]["observation_key"]: n["node"]
        for n in nodes_of(doc, build.OBSERVATION)
        if n["node"]["kind"] == "access"
    }
    assert set(obs) == {"arn:exec|access|arn:fn", "arn:unused|access|"}
    assert obs["arn:exec|access|arn:fn"]["path_found"] and not obs["arn:unused|access|"]["path_found"]
    senders = edges_of(doc, "OBSERVES_SENDER__aydlette_vdr")
    assert [e["to_entity_id"] for e in senders] == ["fn"]
    assert (counts["access_holders"], counts["access_no_holder"]) == (1, 1)
    again, _ = build.build_document([fn, exec_role, unused], edges, datetime(2026, 11, 19, tzinfo=UTC))
    assert {
        n["node"]["observation_key"] for n in nodes_of(again, build.OBSERVATION) if n["node"]["kind"] == "access"
    } == set(obs)


@pytest.mark.spec("req-aydlette-vdr-aws-batch-4")
def test_an_observation_is_dated_by_when_aws_core_read_its_resources():
    from dataclasses import replace
    from datetime import timedelta

    swept = NOW - timedelta(hours=42)  # the r70 case: aws_core last swept 42 h before the adapter ran
    resources = [replace(r, observed_at=swept - timedelta(hours=1) if r.entity_id == "cdn" else swept) for r in site()]
    doc, _ = build.build_document(resources, [], NOW)
    stamps = {n["node"]["observation_key"]: n["node"]["observed_at"] for n in nodes_of(doc, build.OBSERVATION)}
    assert stamps and NOW.isoformat() not in stamps.values()
    flows = [k for k in stamps if ">" in k]
    for key, when in stamps.items():
        assert when in {swept.isoformat(), (swept - timedelta(hours=1)).isoformat()}, key
    assert all(stamps[k] == (swept - timedelta(hours=1)).isoformat() for k in flows)  # oldest of sender and receiver


@pytest.mark.spec("req-aydlette-vdr-aws-access-7")
def test_access_answers_are_withheld_while_identity_policies_are_not_collected():
    exec_role = R("iam_role", "exec", cfg={"AssumeRolePolicyDocument": {"Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}})  # fmt: skip
    policy = R("iam_policy", "unused", cfg={"AttachmentCount": 0})
    doc, counts = build.build_document([exec_role, policy], [], NOW)
    assert not [n for n in nodes_of(doc, build.OBSERVATION) if n["node"]["kind"] == "access"]
    assert counts["access_withheld"] == 2 and not counts.get("access_holders")


@pytest.mark.spec("req-aydlette-vdr-aws-access-7")
def test_an_access_answer_not_given_again_is_deleted():
    role = R("iam_role", "exec", cfg={"AssumeRolePolicyDocument": {"Statement": []}})
    earlier = {"exec-role|access|": "0190a0a0-0000-7000-8000-000000000001"}
    doc, counts = build.build_document([role], [], NOW, earlier_access=earlier)
    (gone,) = doc["batches"][0]["deletes"]["nodes"]
    assert gone["entity_id"] == "0190a0a0-0000-7000-8000-000000000001" and gone["entity_type"] == build.OBSERVATION
    assert counts["access_retired"] == 1
    _, counts = build.build_document([role], [], NOW)
    assert counts["access_retired"] == 0
