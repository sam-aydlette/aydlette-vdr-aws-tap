"""The GRIFT batch the collector submits, built from plain resources."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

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


@pytest.mark.spec("req-aydlette-vdr-aws-flows-7")
@pytest.mark.spec("req-aydlette-vdr-aws-batch-4")
def test_a_load_balancer_flow_is_as_old_as_the_oldest_step_of_its_freshest_route():
    def at(t, eid, hours):
        return Resource(eid, AWS + t, eid, f"arn:{eid}", {}, {}, None, NOW - timedelta(hours=hours))

    resources = [at("alb", "alb", 1), at("target_group", "tg", 3), at("target_group", "gone", 90),
                 at("ec2_instance", "web", 2)]  # fmt: skip
    edges = [Edge("FORWARDS_TO_TARGET_GROUP__aws_core", "alb", g) for g in ("tg", "gone")]
    edges += [Edge("ROUTES_TO_TARGET__aws_core", g, "web") for g in ("tg", "gone")]
    for order in (edges, edges[::-1]):
        doc, counts = build.build_document(resources, order, NOW)
        (flow,) = [n["node"] for n in nodes_of(doc, build.OBSERVATION) if n["node"]["kind"] == "flow"]
        assert flow["observation_key"] == "arn:alb>arn:web|flow" and counts["flows"] == 1
        assert flow["observed_at"] == (NOW - timedelta(hours=3)).isoformat()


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
def test_access_observations_are_keyed_by_target_and_holder():
    fn = R("lambda", "fn")
    exec_role = R("iam_role", "exec", fields={"attached_policy_arns": []}, cfg={"AssumeRolePolicyDocument": {"Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}})  # fmt: skip
    unused = R("iam_policy", "unused", cfg={"AttachmentCount": 0})
    edges = [Edge("ASSUMES_ROLE__aws_core", "fn", "exec")]
    listed = frozenset({"exec"})  # the role's permissions were all read: nothing attached, its inline policies listed
    doc, counts = build.build_document([fn, exec_role, unused], edges, NOW, inline_listed=listed)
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
    assert not counts.get("access_withheld") and counts["access_unread"] == []
    again, _ = build.build_document(
        [fn, exec_role, unused], edges, datetime(2026, 11, 19, tzinfo=UTC), inline_listed=listed
    )
    assert {
        n["node"]["observation_key"] for n in nodes_of(again, build.OBSERVATION) if n["node"]["kind"] == "access"
    } == set(obs)


@pytest.mark.spec("req-aydlette-vdr-aws-access-13")
def test_every_access_observation_on_a_target_is_as_old_as_its_oldest_holder():
    from dataclasses import replace
    from datetime import timedelta

    claim = {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:org/app:*"}}
    deploy = R("iam_role", "deploy", fields={"attached_policy_arns": []}, cfg={"AssumeRolePolicyDocument": {"Statement": [
        {"Effect": "Allow", "Principal": {"Federated": "token.actions.githubusercontent.com"}, "Condition": claim,
         "Action": "sts:AssumeRoleWithWebIdentity"}]}})  # fmt: skip
    held = R("iam_policy", "held", cfg={"AttachmentCount": 1})
    old = NOW - timedelta(hours=20)
    repo = replace(R("github_repository", "repo"), observed_at=old)  # GitHub was read long before AWS
    doc, counts = build.build_document(
        [replace(r, observed_at=NOW) for r in (deploy, held)], [Edge("ATTACHES_POLICY__aws_core", "deploy", "held")],
        NOW, inline_listed=frozenset({"deploy"}), repositories={"org/app": repo},
    )  # fmt: skip
    dated = [n["node"]["observed_at"] for n in nodes_of(doc, build.OBSERVATION) if n["node"]["kind"] == "access"]
    # The role's own observation on the policy too: left newer, it would outlive the repository's and read as complete.
    assert dated == [old.isoformat()] * 3 and counts["access_holders"] == 3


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
def test_the_run_says_how_many_access_answers_are_withheld_and_why():
    exec_role = R("iam_role", "exec", cfg={"AssumeRolePolicyDocument": {"Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}})  # fmt: skip
    policy = R("iam_policy", "unused", cfg={"AttachmentCount": 0})
    doc, counts = build.build_document([exec_role, policy], [], NOW)  # as an aws_core before 0.11.1 leaves it
    assert not [n for n in nodes_of(doc, build.OBSERVATION) if n["node"]["kind"] == "access"]
    assert counts["access_withheld"] == 2 and not counts.get("access_holders")
    assert counts["access_unread"] == ["role exec: its attached policies were not read"]
    assert doc["batches"][0]["batch_node"]["description_json"]["data"]["access_unread"] == counts["access_unread"]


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


@pytest.mark.spec("req-aydlette-vdr-aws-tags-9")
def test_a_removed_tag_takes_its_declaration_flow_and_membership_with_it():
    cdn, bucket, untagged = site()
    first, _ = build.build_document([cdn, bucket, untagged], [], NOW)
    assert "deletes" not in first["batches"][0]
    (flow,) = nodes_of(first, build.FLOW)
    earlier = {
        "earlier_declarations": {"site-cdn": "d-cdn", "arn:bucket": "d-bucket", "gone-component": "d-gone"},
        "earlier_flows": {flow["node"]["flow_key"]: "f-1", "arn:old>arn:bucket": "f-old"},
        "earlier_members": {
            ("site-cdn", "cdn"): "m-cdn",
            ("site-cdn", "old-cdn"): "m-old",
            ("gone-component", "x"): "m-x",
        },
    }
    # Nothing changed but one component that no resource declares any more, one stale flow, one stale member.
    doc, counts = build.build_document([cdn, bucket, untagged], [], NOW, **earlier)
    deletes = doc["batches"][0]["deletes"]
    assert [(n["entity_id"], n["entity_type"]) for n in deletes["nodes"]] == [
        ("d-gone", build.DECLARATION),
        ("f-old", build.FLOW),
    ]
    # A member of a declaration that is itself deleted goes with it; only the live declaration's lost member is named.
    assert [e["entity_id"] for e in deletes["edges"]] == ["m-old"]
    assert (counts["declarations_retired"], counts["flows_retired"], counts["members_retired"]) == (1, 1, 1)
    # The bucket's tags are removed: its declaration and the flow its ReceivesFrom declared are deleted.
    bare = build.observe.Resource(bucket.entity_id, bucket.entity_type, bucket.name, bucket.arn, bucket.fields,
                                  bucket.configuration, None)  # fmt: skip
    doc, counts = build.build_document([cdn, bare, untagged], [], NOW, **earlier)
    gone = {n["entity_id"] for n in doc["batches"][0]["deletes"]["nodes"]}
    assert {"d-bucket", "f-1"} <= gone and not nodes_of(doc, build.FLOW)
    assert not [d for d in nodes_of(doc, build.DECLARATION) if d["node"]["declaration_key"] == "arn:bucket"]


def analyzer_row(key="a1", **over):
    return {"entity_id": key, "finding_id": f"uuid-{key}", "finding_type": "ExternalAccess", "status": "ACTIVE",
            "is_public": False, "resource_arn": "arn:role", "analyzed_at": "2026-11-18T06:00:00+00:00", **over}  # fmt: skip


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-10")
def test_access_analyzer_answers_only_for_a_resource_it_has_an_external_access_finding_for():
    from tap_plugin.aydlette_vdr_aws import observe

    rows = [
        analyzer_row(), analyzer_row("a2", analyzed_at="2026-11-17T06:00:00+00:00"),  # two on the role, neither public
        analyzer_row("b1", is_public=True), analyzer_row("b2", status="ARCHIVED"),  # the bucket: one public
        analyzer_row("c1", status="RESOLVED", is_public=True),  # the access is gone: no answer
        analyzer_row("d1", finding_type="UnusedIAMRole"),  # says nothing about who is admitted
        analyzer_row("e1", is_public=None),  # the verdict was not read
    ]  # fmt: skip
    concerns = {"a1": ["role"], "a2": ["role"], "b1": ["bucket"], "b2": ["bucket"], "c1": ["queue"], "d1": ["other"],
                "e1": ["topic"]}  # fmt: skip
    found = {f.target: f for f in observe.analyzer_paths(rows, concerns)}
    assert sorted(found) == ["bucket", "role"]
    assert found["role"].path_found is False and found["bucket"].path_found is True
    assert found["role"].method == "access-analyzer-external-access" and "uuid-a1, uuid-a2" in found["role"].evidence
    assert "uuid-b1" in found["bucket"].evidence and "uuid-b2" not in found["bucket"].evidence
    assert found["role"].extra["observed_at"] == "2026-11-17T06:00:00+00:00"  # the oldest analysis it rests on


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-10")
def test_an_access_analyzer_answer_stands_beside_the_rules_own_under_its_own_key_and_time():
    from tap_plugin.aydlette_vdr_aws import observe

    role = R("iam_role", "role", arn="arn:role", tg=TAGS, cfg={"AssumeRolePolicyDocument": {"Statement": []}})
    answers = observe.analyzer_paths([analyzer_row(is_public=True)], {"a1": ["role"]})
    doc, counts = build.build_document([role], [], NOW, analyzer=answers)
    obs = {n["node"]["observation_key"]: n["node"] for n in nodes_of(doc, build.OBSERVATION)}
    assert obs["arn:role|internet-path"]["path_found"] is False  # the rule reads no public trust statement
    second = obs["arn:role|internet-path|access-analyzer"]
    assert second["path_found"] is True and second["observer"] == "inside-out"
    assert second["observed_at"] == "2026-11-18T06:00:00+00:00"  # when AWS analysed it, not when the adapter ran
    targets = [e["to_entity_id"] for e in edges_of(doc, "OBSERVES_COMPONENT__aydlette_vdr")]
    assert targets.count("role") == 2 and counts["analyzer_paths"] == 1
    # With no finding the analyzer says nothing, and the rules' answer is the only one.
    doc, counts = build.build_document([role], [], NOW, analyzer=observe.analyzer_paths([], {}))
    assert [n["node"]["observation_key"] for n in nodes_of(doc, build.OBSERVATION)] == ["arn:role|internet-path"]


def analyzer(**over):
    return {"analyzer_arn": "arn:aws:access-analyzer:us-east-1:111122223333:analyzer/a", "analyzer_name": "a",
            "analyzer_type": "ACCOUNT", "status": "ACTIVE", "active_finding_counts_complete": True,
            "active_findings_truncated": False, "observed_at": NOW - timedelta(hours=3), **over}  # fmt: skip


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-17")
def test_an_analyzer_with_no_finding_is_no_path_only_when_its_silence_can_be_trusted():
    from dataclasses import replace

    from tap_plugin.aydlette_vdr_aws import observe

    key_arn = "arn:aws:kms:us-east-1:111122223333:key/k"
    key = replace(R("kms_key", "key", arn=key_arn), observed_at=NOW - timedelta(hours=1))
    table = replace(R("dynamodb_table", "table", arn="arn:aws:dynamodb:us-east-1:111122223333:table/t"),
                    observed_at=NOW - timedelta(hours=5))  # fmt: skip
    queue = replace(R("sqs_queue", "queue", arn="arn:aws:sqs:us-east-1:111122223333:q"), observed_at=NOW)
    found = {f.target: f for f in observe.analyzer_clear([key, table, queue], [analyzer()], set(), [], {})}
    assert sorted(found) == ["key", "table"]  # a type the rules already answer is left to them
    assert not found["key"].path_found and found["key"].method == "access-analyzer-no-finding"
    # As old as the older read: the analyzer's for the key, the table's own for the table.
    assert found["key"].extra["observed_at"] == (NOW - timedelta(hours=3)).isoformat()
    assert found["table"].extra["observed_at"] == (NOW - timedelta(hours=5)).isoformat()

    def clear(analyzers, ruled=(), findings=(), concerns=None, resource=key):
        return observe.analyzer_clear([resource], list(analyzers), set(ruled), list(findings), concerns or {})

    # Each of these makes the silence mean nothing, and the key stays unobserved (G7).
    assert clear([]) == []  # no analyzer
    assert clear([analyzer(status="CREATING")]) == []
    assert clear([analyzer(analyzer_type="ACCOUNT_UNUSED_ACCESS")]) == []  # analyses unused access, not external
    assert clear([analyzer(active_finding_counts_complete=None)]) == []  # the findings were not all read
    assert clear([analyzer(active_findings_truncated=True)]) == []
    assert clear([analyzer(observed_at=None)]) == []
    assert clear([analyzer(analyzer_arn="arn:aws:access-analyzer:eu-west-1:111122223333:analyzer/a")]) == []  # region
    assert clear([analyzer(analyzer_arn="arn:aws:access-analyzer:us-east-1:999999999999:analyzer/a")]) == []  # account
    assert clear([analyzer()], ruled=[analyzer()["analyzer_arn"]]) == []  # an archive rule could hide a finding
    assert clear([analyzer()], resource=replace(key, observed_at=None)) == []
    # A finding that exists is analyzer_paths' to answer, whatever it says: silence is not claimed beside it.
    for row in (analyzer_row(is_public=None), analyzer_row(status="ARCHIVED"), analyzer_row(is_public=True)):
        assert clear([analyzer()], findings=[row], concerns={"a1": ["key"]}) == []
    assert clear([analyzer()], findings=[analyzer_row(resource_arn=key_arn)]) == []  # matched by ARN with no edge
    assert len(clear([analyzer()], findings=[analyzer_row(status="RESOLVED")], concerns={"a1": ["key"]})) == 1

    doc, counts = build.build_document([key], [], NOW, analyzer=clear([analyzer()]))
    (obs,) = nodes_of(doc, build.OBSERVATION)
    assert obs["node"]["observation_key"] == f"{key_arn}|internet-path|access-analyzer"
    assert obs["node"]["path_found"] is False and counts["analyzer_clear"] == 1
