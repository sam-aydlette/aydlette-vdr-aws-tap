"""Security Hub control findings as the method's findings: the pure rules, then one run on a grid."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tap_plugin.aydlette_vdr_aws import findings as fx

NOW = datetime(2026, 11, 23, 12, tzinfo=UTC)


def sh(key="f1", **over: Any) -> dict[str, Any]:
    return {
        "entity_id": key, "finding_id": f"arn:finding/{key}", "product_name": "Security Hub",
        "title": "S3 buckets should block public access", "description": "The bucket does not.",
        "severity_label": "MEDIUM", "workflow_status": "NEW", "record_state": "ACTIVE", "compliance_status": "FAILED",
        "security_control_id": "S3.8", "first_observed_at": "2026-11-01T00:00:00.000Z", **over,
    }  # fmt: skip


def built(rows, concerns=None):
    doc, counts = fx.build_findings(rows, concerns or {})
    batch = doc["batches"][0]
    return batch["nodes"], batch["edges"], counts


def of(nodes, etype):
    return [n["node"] for n in nodes if n["entity"]["entity_type"] == etype]


@pytest.mark.spec("req-aydlette-vdr-aws-findings-4")
def test_a_failed_active_control_is_open_and_anything_else_is_resolved():
    rows = [sh("failed"), sh("passed", compliance_status="PASSED", workflow_status="RESOLVED"),
            sh("archived", record_state="ARCHIVED"), sh("fixed", workflow_status="RESOLVED"),
            sh("suppressed", workflow_status="SUPPRESSED")]  # fmt: skip
    nodes, _, counts = built(rows)
    status = {f["source_key"]: f["status"] for f in of(nodes, fx.FINDING)}
    assert status == {"arn:finding/failed": "open", "arn:finding/passed": "resolved",
                      "arn:finding/archived": "resolved", "arn:finding/fixed": "resolved",
                      "arn:finding/suppressed": "open"}  # fmt: skip
    assert counts["open"] == 2 and counts["resolved"] == 3 and counts["suppressed_kept_open"] == 1


@pytest.mark.spec("req-aydlette-vdr-aws-findings-4")
def test_findings_forwarded_from_other_products_are_skipped():
    nodes, edges, counts = built([sh(product_name="Inspector"), sh("no-id", finding_id="")])
    assert nodes == [] and edges == [] and counts["skipped_other_product"] == 2


@pytest.mark.spec("req-aydlette-vdr-aws-findings-5")
def test_a_finding_keeps_its_resources_control_severity_and_detection_time():
    nodes, edges, counts = built([sh(), sh("f2")], {"f1": ["bucket", "bucket"], "f2": []})
    first = of(nodes, fx.FINDING)[0]
    assert first["source"] == "aydlette_vdr_aws" and first["first_detected_at"] == "2026-11-01T00:00:00.000Z"
    assert [v["vuln_id"] for v in of(nodes, fx.VULNERABILITY)] == ["aws-securityhub:S3.8"]  # one record per control
    assert {f["scanner_severity"] for f in of(nodes, fx.FACTS)} == {"medium"}
    carries = [e["edge"] for e in edges if e["edge"]["edge_type"] == fx.CARRIES]
    assert [(e["from_entity_id"], e["to_key"]["key"]["source_key"]) for e in carries] == [("bucket", "arn:finding/f1")]
    assert sum(e["edge"]["edge_type"] == fx.CONCERNS for e in edges) == 2
    assert sum(e["edge"]["edge_type"] == fx.DESCRIBES for e in edges) == 2
    assert counts["open_without_resource"] == 1 and counts["checks"] == 1


@pytest.mark.spec("req-aydlette-vdr-aws-findings-5")
def test_a_finding_with_no_control_or_severity_gets_no_record_or_facts():
    nodes, edges, _ = built([sh(security_control_id=None, severity_label=None, first_observed_at=None)])
    assert [n["entity"]["entity_type"] for n in nodes] == [fx.FINDING] and edges == []
    assert "first_detected_at" not in nodes[0]["node"]


def gd(key="g1", **over: Any) -> dict[str, Any]:
    return {
        "entity_id": key, "finding_arn": f"arn:guardduty/{key}", "finding_type": "Backdoor:Lambda/C&CActivity.B",
        "title": "A function is talking to a command and control server.", "description": "It is.",
        "severity_label": "HIGH", "first_seen": "2026-11-20T00:00:00.000Z", "archived": False, **over,
    }  # fmt: skip


def aa(key="a1", **over: Any) -> dict[str, Any]:
    return {
        "entity_id": key, "finding_id": f"uuid-{key}", "finding_type": "ExternalAccess", "status": "ACTIVE",
        "is_public": False, "resource_arn": "arn:aws:iam::111122223333:role/ci", "resource_type": "AWS::IAM::Role",
        "created_at": "2026-11-19T00:00:00Z", **over,
    }  # fmt: skip


def marks(nodes):
    return {f["facts_key"] for f in of(nodes, fx.FACTS) if f.get("exploitation_observed")}


@pytest.mark.spec("req-aydlette-vdr-aws-findings-12")
def test_a_guardduty_finding_is_an_open_finding_keyed_by_its_type_and_archiving_does_not_close_it():
    doc, counts = fx.build_findings(
        [], {"g1": ["fn"]}, guardduty=[gd(), gd("g2", archived=True, finding_type="Policy:IAMUser/RootCredentialUsage")]
    )
    nodes, edges = doc["batches"][0]["nodes"], doc["batches"][0]["edges"]
    found = {f["source_key"]: f for f in of(nodes, fx.FINDING)}
    assert {k: f["status"] for k, f in found.items()} == {"arn:guardduty/g1": "open", "arn:guardduty/g2": "open"}
    assert found["arn:guardduty/g1"]["first_detected_at"] == "2026-11-20T00:00:00.000Z"
    assert sorted(v["vuln_id"] for v in of(nodes, fx.VULNERABILITY)) == [
        "aws-guardduty:Backdoor:Lambda/C&CActivity.B", "aws-guardduty:Policy:IAMUser/RootCredentialUsage"]  # fmt: skip
    assert {f["scanner_severity"] for f in of(nodes, fx.FACTS) if f.get("scanner_severity")} == {"high"}
    carries = [e["edge"] for e in edges if e["edge"]["edge_type"] == fx.CARRIES]
    assert [(e["from_entity_id"], e["to_key"]["key"]["source_key"]) for e in carries] == [("fn", "arn:guardduty/g1")]
    assert counts["guardduty_open"] == 2 and counts["archived_kept_open"] == 1 and counts["open_without_resource"] == 1


@pytest.mark.spec("req-aydlette-vdr-aws-findings-13")
def test_an_access_analyzer_finding_is_open_until_resolved_and_has_no_severity():
    rows = [aa(), aa("a2", status="ARCHIVED", is_public=True), aa("a3", status="RESOLVED")]
    doc, counts = fx.build_findings([], {"a1": ["role"]}, analyzer=rows)
    nodes, edges = doc["batches"][0]["nodes"], doc["batches"][0]["edges"]
    status = {f["source_key"]: f["status"] for f in of(nodes, fx.FINDING)}
    assert status == {"aws-access-analyzer:uuid-a1": "open", "aws-access-analyzer:uuid-a2": "open",
                      "aws-access-analyzer:uuid-a3": "resolved"}  # fmt: skip
    assert [v["vuln_id"] for v in of(nodes, fx.VULNERABILITY)] == ["aws-access-analyzer:ExternalAccess"]
    assert of(nodes, fx.FACTS) == []  # the analyzer states no severity, and the adapter invents none
    assert of(nodes, fx.FINDING)[0]["first_detected_at"] == "2026-11-19T00:00:00Z"
    assert [e["edge"]["from_entity_id"] for e in edges if e["edge"]["edge_type"] == fx.CARRIES] == ["role"]
    assert counts["analyzer_open"] == 2 and counts["resolved"] == 1 and counts["archived_kept_open"] == 1


@pytest.mark.spec("req-aydlette-vdr-aws-findings-13")
def test_the_three_sources_share_one_stream_and_each_finding_is_written_once():
    doc, counts = fx.build_findings(
        [sh(), sh("fwd", product_name="GuardDuty")], {"f1": ["bucket"]}, guardduty=[gd()], analyzer=[aa()]
    )
    keys = [f["source_key"] for f in of(doc["batches"][0]["nodes"], fx.FINDING)]
    assert sorted(keys) == ["arn:finding/f1", "arn:guardduty/g1", "aws-access-analyzer:uuid-a1"]
    assert counts["open"] == 3 and counts["skipped_other_product"] == 1  # the forwarded copy is not a second finding
    assert (counts["securityhub_open"], counts["guardduty_open"], counts["analyzer_open"]) == (1, 1, 1)


@pytest.mark.spec("req-aydlette-vdr-aws-findings-3")
def test_a_guardduty_threat_marks_every_finding_of_its_component_exploited():
    # The threat is on the function. Its role shares the component; the bucket does not.
    concerns = {"g1": ["fn"], "f1": ["role"], "f2": ["bucket"], "a1": ["fn"]}
    doc, counts = fx.build_findings(
        [sh(), sh("f2")], concerns, guardduty=[gd()], analyzer=[aa()],
        siblings={"fn": ["fn", "role"], "role": ["fn", "role"]}, carried={"role": ["inspector-1"], "bucket": ["inspector-2"]},
    )  # fmt: skip
    nodes, edges = doc["batches"][0]["nodes"], doc["batches"][0]["edges"]
    assert marks(nodes) == {"exploitation|arn:finding/f1", "exploitation|arn:guardduty/g1",
                            "exploitation|aws-access-analyzer:uuid-a1", "exploitation|inspector-1"}  # fmt: skip
    # A finding another source wrote is reached by its entity id, this adapter's own by their keys.
    described = {
        e["edge"]["from_key"]["key"]["facts_key"]: e["edge"] for e in edges if e["edge"]["edge_type"] == fx.DESCRIBES
    }
    assert described["exploitation|inspector-1"]["to_entity_id"] == "inspector-1"
    assert described["exploitation|arn:finding/f1"]["to_key"]["key"]["source_key"] == "arn:finding/f1"
    assert "Backdoor:Lambda/C&CActivity.B" in next(
        n["entity"]["name"] for n in nodes if n["node"].get("facts_key") == "exploitation|inspector-1")  # fmt: skip
    assert counts["threatened_resources"] == 2 and counts["exploitation_marks"] == 4


@pytest.mark.spec("req-aydlette-vdr-aws-findings-3")
def test_a_policy_type_guardduty_finding_and_one_with_no_resource_mark_nothing():
    policy = gd(finding_type="Policy:IAMUser/RootCredentialUsage")
    doc, counts = fx.build_findings([sh()], {"g1": ["bucket"], "f1": ["bucket"]}, guardduty=[policy, gd("g2")])
    assert marks(doc["batches"][0]["nodes"]) == set()
    assert counts["threatened_resources"] == 0 and counts["exploitation_marks"] == 0


@pytest.mark.spec("req-aydlette-vdr-aws-findings-3")
def test_an_archived_threat_still_marks_and_a_mark_not_written_again_is_deleted():
    concerns = {"g1": ["bucket"], "f1": ["bucket"]}
    earlier = {"exploitation|arn:finding/f1": "E1", "exploitation|arn:finding/gone": "E2"}
    doc, counts = fx.build_findings([sh()], concerns, guardduty=[gd(archived=True)], earlier_marks=earlier)
    assert "exploitation|arn:finding/f1" in marks(doc["batches"][0]["nodes"])  # archiving is no named decision
    assert [d["entity_id"] for d in doc["batches"][0]["deletes"]["nodes"]] == ["E2"] and counts["marks_retired"] == 1
    # The threat is gone from GuardDuty: every earlier mark goes, and nothing is marked.
    doc, counts = fx.build_findings([sh()], concerns, earlier_marks=earlier)
    assert marks(doc["batches"][0]["nodes"]) == set()
    assert [d["entity_id"] for d in doc["batches"][0]["deletes"]["nodes"]] == ["E1", "E2"]


@pytest.mark.spec("req-aydlette-vdr-aws-findings-6")
@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_security_hub_finding_on_a_grid_is_rated_by_the_method():
    from django.apps import apps
    from tap_plugins.seeding import seed_plugin

    from tap_plugin.aydlette_vdr.searches.pain import evaluate_rows

    from tap_grid.grift import grift_import
    from tap_grid.grift.upgrade import build_header
    from tap_grid.models import Entity
    from tap_grid.services import create_edge, create_node

    from tap_plugin.aydlette_vdr_aws.collectors.aws_findings.collector import load_findings

    # The rules' timeframe rows and the starter profile, seeded the way TAP's boot seeds them.
    for slug in ("fedramp_20x_vdr", "aydlette_vdr"):
        for outcome in seed_plugin(apps.get_app_config(slug), actor=None, exclude=("run_configuration",)):
            assert outcome.read_error is None and outcome.result.success, (slug, outcome)

    def node(etype: str, payload: dict[str, Any]) -> Entity:
        made = create_node(etype, payload)
        assert made.success, (etype, made.errors)
        return Entity.objects.get(pk=made.entity_id)

    bucket = node("aws_core__aws_s3_bucket", {"name": "fixture-logs", "bucket_arn": "arn:aws:s3:::fixture-logs"})
    stray = node("aws_core__aws_s3_bucket", {"name": "fixture-stray", "bucket_arn": "arn:aws:s3:::fixture-stray"})
    decl = node("aydlette_vdr__declaration", {
        "source": "fixture", "declaration_key": "logs", "exposure_intent": "internal", "data": ["internal"],
        "agency_scope": "one", "exposure_rationale": "Fixture: a log bucket."})  # fmt: skip
    create_edge(decl, bucket, "DECLARES_COMPONENT__aydlette_vdr", {})
    seen = node("aydlette_vdr__observation", {
        "source": "fixture", "observation_key": "logs|inside-out", "observer": "inside-out", "kind": "internet-path",
        "path_found": False, "observed_at": (NOW - timedelta(hours=1)).isoformat(), "method": "fixture",
        "evidence": "fixture: no path"})  # fmt: skip
    create_edge(seen, bucket, "OBSERVES_COMPONENT__aydlette_vdr", {})
    for key, target, status in (("declared", bucket, "FAILED"), ("undeclared", stray, "FAILED"),
                                ("passing", bucket, "PASSED")):  # fmt: skip
        row = sh(key)
        f = node("aws_core__aws_securityhub_finding", {
            "name": key, "product_arn": "arn:aws:securityhub:us-east-1::product/aws/securityhub",
            **{k: v for k, v in row.items() if k != "entity_id"}, "compliance_status": status})  # fmt: skip
        create_edge(f, target, "CONCERNS_RESOURCE__aws_core", {})

    doc, counts = fx.build_findings(*load_findings())
    doc["metadata"] = build_header(doc)  # as the collector does before it submits
    result = grift_import(doc)
    assert result.success, result.errors
    assert counts["open"] == 2 and counts["resolved"] == 1 and counts["open_without_resource"] == 0

    # IRV, LEV and PAIN need no FedRAMP class; the clock does, and it is not what this test is about.
    evaluated, _ = evaluate_rows({"profile_id": "aydlette-starter", "now": NOW.isoformat()}, deadlines=False)
    rows = {r["source_key"]: r for r in evaluated}
    assert set(rows) == {"arn:finding/declared", "arn:finding/undeclared"}  # the passing control is not open
    declared, undeclared = rows["arn:finding/declared"], rows["arn:finding/undeclared"]
    assert declared["resolved"] and declared["vuln_id"] == "aws-securityhub:S3.8"
    assert not declared["irv"] and declared["irv_basis"] == "declared internal"
    assert declared["lev"]  # a control has no prediction score: the fail-safe
    assert "severity fallback (medium)" in json.dumps(declared)
    assert not undeclared["resolved"] and undeclared["irv"]  # no declaration: the worst case
    assert undeclared["pain"] >= declared["pain"]


@pytest.mark.spec("req-aydlette-vdr-aws-findings-1")
@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_an_inspector_finding_projected_by_aws_core_is_rated_by_the_method():
    """aws_core projects Inspector findings into compliance_core itself. This runs its projection on one stored row and
    checks the method reads the result: no adapter step sits between them."""
    from django.apps import apps
    from tap_plugin.aws_core.collectors.boto3_collector import compliance
    from tap_plugin.aws_core.collectors.boto3_collector.batch import address_batch, assemble_batch
    from tap_plugin.aydlette_vdr.searches.pain import evaluate_rows
    from tap_plugins.seeding import seed_plugin

    from tap_grid.grift import grift_import
    from tap_grid.grift.upgrade import build_header
    from tap_grid.models import Entity
    from tap_grid.services import create_edge, create_node

    for slug in ("fedramp_20x_vdr", "aydlette_vdr"):
        for outcome in seed_plugin(apps.get_app_config(slug), actor=None, exclude=("run_configuration",)):
            assert outcome.read_error is None and outcome.result.success, (slug, outcome)

    def node(etype: str, payload: dict[str, Any]) -> Entity:
        made = create_node(etype, payload)
        assert made.success, (etype, made.errors)
        return Entity.objects.get(pk=made.entity_id)

    account = "111122223333"  # AWS's documentation account id
    fn_arn = f"arn:aws:lambda:us-east-2:{account}:function:fixture-fn"
    fn = node("aws_core__aws_lambda", {"name": "fixture-fn", "function_arn": fn_arn})
    decl = node("aydlette_vdr__declaration", {
        "source": "fixture", "declaration_key": "fn", "exposure_intent": "internal", "data": ["pii"],
        "agency_scope": "many", "exposure_rationale": "Fixture: a worker function."})  # fmt: skip
    create_edge(decl, fn, "DECLARES_COMPONENT__aydlette_vdr", {})
    seen = node("aydlette_vdr__observation", {
        "source": "fixture", "observation_key": "fn|inside-out", "observer": "inside-out", "kind": "internet-path",
        "path_found": False, "observed_at": (NOW - timedelta(hours=1)).isoformat(), "method": "fixture",
        "evidence": "fixture: no path"})  # fmt: skip
    create_edge(seen, fn, "OBSERVES_COMPONENT__aydlette_vdr", {})

    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    stored = {
        "finding_arn": f"arn:aws:inspector2:us-east-2:{account}:finding/{1:032x}", "status": "ACTIVE",
        "severity": "HIGH", "title": "CVE-2026-0001 - openssl", "description": "A flaw in openssl.",
        "first_observed_at": "2026-11-01T00:00:00Z", "vulnerability_id": "CVE-2026-0001",
        "related_vulnerabilities": [], "fix_available": "YES", "package_identities": None,
        "cvss": [{"baseScore": 7.5, "scoringVector": vector, "version": "3.1", "source": "NVD"}],
        "vulnerable_packages": [{"name": "openssl", "version": "3.0.2", "fixedInVersion": "3.0.8"}],
        "resource_type": "AWS_LAMBDA_FUNCTION", "resource_id": fn_arn,
    }  # fmt: skip
    projection = compliance.project([stored], [])
    assert projection.projected == 1 and projection.skipped == 0
    addressed = address_batch(projection.nodes, projection.edges)
    doc = assemble_batch(source="fixture.inspector_compliance", manifest_version="0", account_id=account, regions=[],
                         node_envelopes=addressed.nodes, edge_envelopes=addressed.edges)  # fmt: skip
    doc["metadata"] = build_header(doc)  # as the collector does before it submits
    result = grift_import(doc)
    assert result.success, result.errors

    evaluated, _ = evaluate_rows({"profile_id": "aydlette-starter", "now": NOW.isoformat()}, deadlines=False)
    (row,) = evaluated
    assert row["finding_source"] == "aws_inspector" and row["vuln_id"] == "CVE-2026-0001"
    assert row["resolved"] and row["component_id"] == str(fn.pk)  # carried by the function it concerns
    assert row["environmental"]["base_vector"] == vector  # the projection's CVSS is what the method reads
    assert not row["irv"] and row["irv_basis"] == "declared internal"
    assert row["environmental"]["modified"] == {"MAV": "A"}  # the backed perimeter, applied to Inspector's vector


@pytest.mark.spec("req-aydlette-vdr-aws-findings-3")
@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_guardduty_threat_on_a_grid_makes_the_components_findings_lev_until_it_is_gone():
    """A control finding on an internal bucket whose check record is decided and satisfied is NLEV. A GuardDuty threat
    on the bucket makes it LEV by observed exploitation, through the collector's own loaders. With the threat gone, the
    next run deletes the mark and the finding is NLEV again."""
    from django.apps import apps
    from tap_plugin.aydlette_vdr.searches.pain import evaluate_rows
    from tap_plugins.seeding import seed_plugin

    from tap_grid.grift import grift_import
    from tap_grid.grift.upgrade import build_header
    from tap_grid.models import Entity
    from tap_grid.services import create_edge, create_node, delete_node

    from tap_plugin.aydlette_vdr_aws.collectors.aws_findings.collector import load_findings, load_other_sources

    for slug in ("fedramp_20x_vdr", "aydlette_vdr"):
        for outcome in seed_plugin(apps.get_app_config(slug), actor=None, exclude=("run_configuration",)):
            assert outcome.read_error is None and outcome.result.success, (slug, outcome)

    def node(etype: str, payload: dict[str, Any]) -> Entity:
        made = create_node(etype, payload)
        assert made.success, (etype, made.errors)
        return Entity.objects.get(pk=made.entity_id)

    bucket = node("aws_core__aws_s3_bucket", {"name": "fixture-logs", "bucket_arn": "arn:aws:s3:::fixture-logs"})
    decl = node("aydlette_vdr__declaration", {
        "source": "fixture", "declaration_key": "logs", "exposure_intent": "internal", "data": ["internal"],
        "agency_scope": "one", "exposure_rationale": "Fixture: a log bucket."})  # fmt: skip
    create_edge(decl, bucket, "DECLARES_COMPONENT__aydlette_vdr", {})
    seen = node("aydlette_vdr__observation", {
        "source": "fixture", "observation_key": "logs|inside-out", "observer": "inside-out", "kind": "internet-path",
        "path_found": False, "observed_at": (NOW - timedelta(hours=1)).isoformat(), "method": "fixture",
        "evidence": "fixture: no path"})  # fmt: skip
    create_edge(seen, bucket, "OBSERVES_COMPONENT__aydlette_vdr", {})
    flows = node("aydlette_vdr__observation", {
        "source": "fixture", "observation_key": "logs|flow", "observer": "inside-out", "kind": "flow",
        "path_found": False, "observed_at": (NOW - timedelta(hours=1)).isoformat(), "method": "fixture",
        "evidence": "fixture: the observer looked and nothing sends to it"})  # fmt: skip
    create_edge(flows, bucket, "OBSERVES_COMPONENT__aydlette_vdr", {})
    # Decided: the control needs a network sender, and nothing sends to this internal bucket.
    node("aydlette_vdr__check_record", {
        "check_id": "aws-securityhub:S3.8", "precondition": "network", "rationale": "Fixture.",
        "decided_by": "Fixture Owner", "decided_on": "2026-11-01", "review_by": "2027-11-01"})  # fmt: skip
    control = node("aws_core__aws_securityhub_finding", {
        "name": "control", "product_arn": "arn:aws:securityhub:us-east-1::product/aws/securityhub",
        **{k: v for k, v in sh("control").items() if k != "entity_id"}})  # fmt: skip
    create_edge(control, bucket, "CONCERNS_RESOURCE__aws_core", {})

    def run() -> tuple[dict[str, Any], dict[str, int]]:
        rows, concerns = load_findings()
        more, others = load_other_sources()
        doc, counts = fx.build_findings(rows, {**concerns, **more}, **others)
        doc["metadata"] = build_header(doc)
        result = grift_import(doc)
        assert result.success, result.errors
        evaluated, _ = evaluate_rows({"profile_id": "aydlette-starter", "now": NOW.isoformat()}, deadlines=False)
        return {r["source_key"]: r for r in evaluated}, counts

    rows, counts = run()
    assert not rows["arn:finding/control"]["lev"] and counts["exploitation_marks"] == 0

    threat = node("aws_core__aws_guardduty_finding", {
        "name": "threat", **{k: v for k, v in gd("threat").items() if k != "entity_id"}})  # fmt: skip
    create_edge(threat, bucket, "CONCERNS_RESOURCE__aws_core", {})
    rows, counts = run()
    assert rows["arn:finding/control"]["lev"] and rows["arn:finding/control"]["lev_basis"] == "exploitation observed"
    assert rows["arn:guardduty/threat"]["lev"] and counts["exploitation_marks"] == 2

    assert delete_node(str(threat.pk)).success
    rows, counts = run()
    assert not rows["arn:finding/control"]["lev"] and counts["marks_retired"] == 2
