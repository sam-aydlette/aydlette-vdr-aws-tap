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


@pytest.mark.spec("req-aydlette-vdr-aws-findings-6")
@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_security_hub_finding_on_a_grid_is_rated_by_the_method():
    from django.apps import apps
    from tap_plugins.seeding import seed_plugin

    from tap_plugin.aydlette_vdr.searches.pain import evaluate_rows

    from tap_grid.grift import grift_import
    from tap_grid.models import Entity
    from tap_grid.services import create_edge, create_node

    from tap_plugin.aydlette_vdr_aws.collectors.aws_findings.collector import load_findings

    # The rules' timeframe rows and the starter profile, seeded the way TAP's boot seeds them.
    for slug in ("fedramp_20x_vdr", "aydlette_vdr"):
        for outcome in seed_plugin(apps.get_app_config(slug), actor=None):
            assert outcome.read_error is None and outcome.result.success, (slug, outcome)

    def node(etype: str, payload: dict[str, Any]) -> Entity:
        made = create_node(etype, payload)
        assert made.success, (etype, made.errors)
        return Entity.objects.get(pk=made.entity_id)

    bucket = node("aws_core__aws_s3_bucket", {"name": "fixture-logs", "bucket_arn": "arn:aws:s3:::fixture-logs"})
    stray = node("aws_core__aws_s3_bucket", {"name": "fixture-stray", "bucket_arn": "arn:aws:s3:::fixture-stray"})
    decl = node("aydlette_vdr__declaration", {
        "source": "fixture", "declaration_key": "logs", "exposure_intent": "internal", "data": ["internal"],
        "agency_scope": "single", "exposure_rationale": "Fixture: a log bucket."})  # fmt: skip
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
    result = grift_import(doc)
    assert result.success, result.errors
    assert counts["open"] == 2 and counts["resolved"] == 1 and counts["open_without_resource"] == 0

    # IRV, LEV and PAIN need no FedRAMP class; the clock does, and it is not what this test is about.
    evaluated, _ = evaluate_rows({"now": NOW.isoformat()}, deadlines=False)
    rows = {r["source_key"]: r for r in evaluated}
    assert set(rows) == {"arn:finding/declared", "arn:finding/undeclared"}  # the passing control is not open
    declared, undeclared = rows["arn:finding/declared"], rows["arn:finding/undeclared"]
    assert declared["resolved"] and declared["vuln_id"] == "aws-securityhub:S3.8"
    assert not declared["irv"] and declared["irv_basis"] == "declared internal"
    assert declared["lev"]  # a control has no prediction score: the fail-safe
    assert "severity fallback (medium)" in json.dumps(declared)
    assert not undeclared["resolved"] and undeclared["irv"]  # no declaration: the worst case
    assert undeclared["pain"] >= declared["pain"]
