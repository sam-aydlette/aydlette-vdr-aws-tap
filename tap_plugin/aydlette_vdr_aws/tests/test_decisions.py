"""A decision register as the method's dispositions: the pure rules, then one run on a grid."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tap_plugin.aydlette_vdr_aws import decisions as dx

NOW = datetime(2026, 12, 15, 12, tzinfo=UTC)
GD = "arn:guardduty/g1"
AA = "aws-access-analyzer:uuid-1"
# One provider's settings: a register that names Security Hub controls bare, Access Analyzer findings and GuardDuty
# finding types as slugs under vuln_ids, and the reason as "justification". None of it is in the reader's code.
MATCH = [
    {"field": "applies_to.check_ids", "finding": "vuln_id", "equals": "aws-securityhub:{value}"},
    {"field": "applies_to.vuln_ids", "pattern": r"access-analyzer-(?P<id>.+)", "finding": "source_key",
     "equals": "aws-access-analyzer:{id}"},
    {"field": "applies_to.vuln_ids", "pattern": r"guardduty-(?P<type>.+)-(?P<date>\d{4}-\d{2}-\d{2})",
     "finding": "vuln_id", "equals": "aws-guardduty:{type}", "normalize": True, "not_after": "date"},
]  # fmt: skip
SITE: dict[str, Any] = {"match": MATCH, "field_names": {"reason": "justification"}}
RULES = dx.rules(MATCH)


def dec(
    rid="DEC-001", disposition="risk-accepted", status="in-force", checks=(), vulns=(), **over: Any
) -> dict[str, Any]:
    return {
        "id": rid, "title": "A decision", "disposition": disposition, "status": status, "justification": "Because.",
        "decided_by": "Owner", "decided_on": "2026-11-23", "review_by": "2027-11-23",
        "applies_to": {"check_ids": list(checks), "vuln_ids": list(vulns), "resources": []}, **over,
    }  # fmt: skip


def finding(key="arn:finding/f1", vid="aws-securityhub:Account.2", first="2026-11-21T00:00:00Z") -> dict[str, Any]:
    return {"source_key": key, "vuln_ids": [vid], "first_detected_at": first}


def built(records, findings, **kw):
    doc, counts = dx.build_dispositions({"decisions": records}, findings, **{**SITE, **kw})
    batch = doc["batches"][0]
    nodes = {n["node"]["disposition_key"]: n["node"] for n in batch["nodes"]}
    links = sorted((e["edge"]["from_key"]["key"]["disposition_key"], e["edge"]["to_key"]["key"]["source_key"])
                   for e in batch["edges"])  # fmt: skip
    return nodes, links, counts, batch.get("deletes")


@pytest.mark.spec("req-aydlette-vdr-aws-decisions-1")
def test_an_in_force_decision_becomes_a_disposition_with_its_decider_and_dates():
    nodes, links, counts, _ = built(
        [dec(checks=["Account.2"]), dec("DEC-002", "accepted", vulns=["access-analyzer-uuid-1"]),
         dec("DEC-003", "false-positive", checks=["S3.17"])],
        [finding(), finding(AA, "aws-access-analyzer:ExternalAccess"), finding("arn:finding/f2", "aws-securityhub:S3.17")],
        origin="https://example.test/decisions.json",
    )  # fmt: skip
    assert {k: n["kind"] for k, n in nodes.items()} == {
        "DEC-001": "risk_accepted", "DEC-002": "risk_accepted", "DEC-003": "false_positive"}  # fmt: skip
    one = nodes["DEC-001"]
    assert (one["decided_by"], one["decided_on"], one["review_by"]) == ("Owner", "2026-11-23", "2027-11-23")
    assert one["reason"].startswith("A decision Because.") and "example.test" in one["reason"]
    assert links == [("DEC-001", "arn:finding/f1"), ("DEC-002", AA), ("DEC-003", "arn:finding/f2")]
    assert counts["written"] == 3 and counts["findings_covered"] == 3


@pytest.mark.spec("req-aydlette-vdr-aws-decisions-2")
def test_a_decision_covers_a_finding_by_control_finding_id_or_type_and_date():
    sh, aa = finding(), finding(AA, "aws-access-analyzer:ExternalAccess")
    gd = finding(GD, "aws-guardduty:Policy:IAMUser/RootCredentialUsage", "2026-11-23T14:59:35.000Z")
    assert dx.covers(dx.records({"decisions": [dec(checks=["Account.2"])]})[0], sh, RULES) and not dx.covers(
        dx.records({"decisions": [dec(checks=["Account.20"])]})[0], sh, RULES
    )
    assert not dx.covers(
        dx.records({"decisions": [dec(checks=["Account.2"])]})[0], aa, RULES
    )  # a control id says nothing about another service's finding
    assert dx.covers(
        dx.records({"decisions": [dec(vulns=["access-analyzer-uuid-1"])]})[0], aa, RULES
    ) and not dx.covers(dec(vulns=["access-analyzer-uuid-2"]), aa)
    name = "guardduty-Policy-IAMUser-RootCredentialUsage-"
    assert dx.covers(dx.records({"decisions": [dec(vulns=[name + "2026-11-23"])]})[0], gd, RULES) and dx.covers(
        dx.records({"decisions": [dec(vulns=[name + "2026-12-10"])]})[0], gd, RULES
    )
    assert not dx.covers(
        dx.records({"decisions": [dec(vulns=[name + "2026-11-22"])]})[0], gd, RULES
    )  # decided before the finding was first seen
    assert not dx.covers(
        dx.records({"decisions": [dec(vulns=["guardduty-Recon-EC2-Portscan-2026-12-10"])]})[0], gd, RULES
    )


@pytest.mark.spec("req-aydlette-vdr-aws-decisions-3")
def test_closed_remediated_and_uncovering_decisions_are_not_written_and_nothing_is_filled_in():
    nodes, links, counts, _ = built(
        [dec(checks=["Account.2"], status="closed"), dec("DEC-002", "remediated", checks=["Account.2"]),
         dec("DEC-003", checks=["CKV_AWS_145"]), dec("DEC-004", checks=["Account.2"], decided_by=None, review_by=None)],
        [finding()],
    )  # fmt: skip
    assert list(nodes) == ["DEC-004"] and links == [("DEC-004", "arn:finding/f1")]
    assert nodes["DEC-004"]["decided_by"] is None and nodes["DEC-004"]["review_by"] is None  # the method refuses it
    assert (counts["in_force"], counts["skipped_kind"], counts["covers_nothing"]) == (3, 1, 1)


@pytest.mark.spec("req-aydlette-vdr-aws-decisions-4")
def test_a_withdrawn_decision_and_a_narrowed_link_are_deleted():
    earlier = {"DEC-001": "D1", "DEC-009": "D9"}
    earlier_links = {("DEC-001", "arn:finding/f1"): "L1", ("DEC-001", "arn:finding/old"): "L2", ("DEC-009", "x"): "L3"}
    _, links, counts, deletes = built(
        [dec(checks=["Account.2"])], [finding()], earlier=earlier, earlier_links=earlier_links
    )
    assert links == [("DEC-001", "arn:finding/f1")]
    assert [d["entity_id"] for d in deletes["nodes"]] == ["D9"]  # its links go with it
    assert [d["entity_id"] for d in deletes["edges"]] == ["L2"]
    assert (counts["retired"], counts["links_retired"]) == (1, 1)


@pytest.mark.spec("req-aydlette-vdr-aws-decisions-5")
@pytest.mark.parametrize(
    "register",
    [[], {"decisions": {}}, {"decisions": [{"title": "no id"}]}, {"decisions": [dec(), dec()]},
     {"decisions": [dec(decided_on="yesterday")]}, {"decisions": [{**dec(), "applies_to": {"check_ids": [7]}}]}],
)  # fmt: skip
def test_a_register_that_cannot_be_read_is_refused(register):
    with pytest.raises(dx.RegisterError):
        dx.build_dispositions(register, [finding()], **SITE)


@pytest.mark.spec("req-aydlette-vdr-aws-decisions-7")
def test_with_no_settings_a_register_in_the_readers_own_terms_is_read_as_written():
    register = {"decisions": [
        {"id": "D1", "disposition": "accepted", "status": "in-force", "reason": "Why.", "decided_by": "Owner",
         "decided_on": "2026-12-01", "review_by": "2027-12-01", "applies_to": {"check_ids": ["scanner:X.1"]}},
        {"id": "D2", "disposition": "false-positive", "status": "in-force", "reason": "Wrong.",
         "applies_to": {"findings": "arn:finding/f2"}},  # one value, not a list
    ]}  # fmt: skip
    findings = [finding(vid="scanner:X.1"), finding("arn:finding/f2", "scanner:Y.2")]
    doc, counts = dx.build_dispositions(register, findings)
    nodes = {n["node"]["disposition_key"]: n["node"] for n in doc["batches"][0]["nodes"]}
    assert {k: (n["kind"], n["reason"]) for k, n in nodes.items()} == {
        "D1": ("risk_accepted", "Why."), "D2": ("false_positive", "Wrong.")}  # fmt: skip
    assert counts["findings_covered"] == 2


@pytest.mark.spec("req-aydlette-vdr-aws-decisions-7")
def test_another_providers_words_for_kind_status_and_fields_are_settings():
    register = {"decisions": [
        {"ref": "R-9", "outcome": "tolerate", "state": "approved", "why": "Needed to run.", "approver": "Owner",
         "decided_on": "2026-12-01", "review_by": "2027-12-01", "scope": {"rules": ["X.1"]}},
        {"ref": "R-10", "outcome": "tolerate", "state": "draft", "scope": {"rules": ["X.1"]}},
        {"ref": "R-11", "outcome": "transfer", "state": "approved", "scope": {"rules": ["X.1"]}},
    ]}  # fmt: skip
    settings: dict[str, Any] = {
        "field_names": {"id": "ref", "disposition": "outcome", "status": "state", "reason": "why", "decided_by": "approver"},
        "kinds": {"tolerate": "operational_requirement"}, "in_force": ["approved"],
        "match": [{"field": "scope.rules", "finding": "vuln_id", "equals": "scanner:{value}"}],
    }  # fmt: skip
    doc, counts = dx.build_dispositions(register, [finding(vid="scanner:X.1")], **settings)
    (node,) = doc["batches"][0]["nodes"]
    assert (node["node"]["disposition_key"], node["node"]["kind"], node["node"]["decided_by"], node["node"]["reason"]) == (
        "R-9", "operational_requirement", "Owner", "Needed to run.")  # fmt: skip
    assert (counts["in_force"], counts["skipped_kind"]) == (2, 1)  # the draft is not in force; "transfer" has no kind


@pytest.mark.spec("req-aydlette-vdr-aws-decisions-7")
@pytest.mark.parametrize(
    "settings",
    [{"match": [{"field": "applies_to.check_ids", "finding": "name"}]},  # not an attribute the reader compares
     {"match": [{"finding": "vuln_id"}]},
     {"match": [{"field": "x", "finding": "vuln_id", "pattern": "("}]},
     {"match": [{"field": "x", "finding": "vuln_id", "equals": "{id}"}]},  # a group the pattern does not capture
     {"match": [{"field": "x", "finding": "vuln_id", "not_after": "date"}]},
     {"kinds": {"accepted": "forgiven"}}],
)  # fmt: skip
def test_settings_that_cannot_work_are_refused(settings):
    with pytest.raises(dx.RegisterError):
        dx.build_dispositions({"decisions": []}, [finding()], **settings)


@pytest.mark.spec("req-aydlette-vdr-aws-decisions-5")
def test_the_register_is_fetched_over_https_only():
    from tap_plugin.aydlette_vdr_aws.collectors.site_decisions.collector import fetch_register

    for url in ("http://example.test/decisions.json", "file:///etc/passwd"):
        with pytest.raises(dx.RegisterError):
            fetch_register(url)


@pytest.mark.spec("req-aydlette-vdr-aws-decisions-6")
@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_decision_on_a_grid_accepts_the_finding_until_the_register_drops_it():
    """An open control finding is rated with no disposition. The register's decision puts one in force on it, through
    the collector's own loader. With the decision gone from the register, the next run deletes it."""
    from django.apps import apps
    from tap_plugin.aydlette_vdr.searches.pain import evaluate_rows
    from tap_plugins.seeding import seed_plugin

    from tap_grid.grift import grift_import
    from tap_grid.grift.upgrade import build_header
    from tap_grid.models import Entity
    from tap_grid.services import create_edge, create_node

    from tap_plugin.aydlette_vdr_aws import findings as fx
    from tap_plugin.aydlette_vdr_aws.collectors.aws_findings.collector import load_findings
    from tap_plugin.aydlette_vdr_aws.collectors.site_decisions.collector import load_grid

    for slug in ("fedramp_20x_vdr", "aydlette_vdr"):
        for outcome in seed_plugin(apps.get_app_config(slug), actor=None, exclude=("run_configuration",)):
            assert outcome.read_error is None and outcome.result.success, (slug, outcome)

    def node(etype: str, payload: dict[str, Any]) -> Entity:
        made = create_node(etype, payload)
        assert made.success, (etype, made.errors)
        return Entity.objects.get(pk=made.entity_id)

    bucket = node("aws_core__aws_s3_bucket", {"name": "fixture-logs", "bucket_arn": "arn:aws:s3:::fixture-logs"})
    control = node("aws_core__aws_securityhub_finding", {
        "name": "control", "product_arn": "arn:aws:securityhub:us-east-1::product/aws/securityhub",
        "finding_id": "arn:finding/control", "product_name": "Security Hub", "title": "S3.8", "description": "",
        "severity_label": "MEDIUM", "workflow_status": "NEW", "record_state": "ACTIVE", "compliance_status": "FAILED",
        "security_control_id": "S3.8", "first_observed_at": (NOW - timedelta(days=3)).isoformat()})  # fmt: skip
    create_edge(control, bucket, "CONCERNS_RESOURCE__aws_core", {})
    doc, _ = fx.build_findings(*load_findings())
    doc["metadata"] = build_header(doc)
    assert grift_import(doc).success

    def run(register: dict[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
        doc, counts = dx.build_dispositions(register, **load_grid(), **SITE)
        if doc["batches"][0]["nodes"] or doc["batches"][0].get("deletes"):
            doc["metadata"] = build_header(doc)
            result = grift_import(doc)
            assert result.success, result.errors
        evaluated, _ = evaluate_rows({"profile_id": "aydlette-starter", "now": NOW.isoformat()}, deadlines=False)
        (row,) = evaluated
        return row, counts

    row, _ = run({"decisions": []})
    assert [d for d in row["dispositions"] if d["in_force"]] == []
    row, counts = run({"decisions": [dec("DEC-100", checks=["S3.8"])]})
    assert [(d["kind"], d["in_force"]) for d in row["dispositions"]] == [("risk_accepted", True)] and counts[
        "written"
    ] == 1
    row, counts = run(
        {"decisions": [dec("DEC-100", "false-positive", checks=["S3.8"])]}
    )  # relabelled: one record, new kind
    assert [(d["kind"], d["in_force"]) for d in row["dispositions"]] == [("false_positive", True)]
    row, counts = run({"decisions": []})
    assert row["dispositions"] == [] and counts["retired"] == 1
