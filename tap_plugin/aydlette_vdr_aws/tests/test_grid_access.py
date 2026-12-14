"""Access and console observations, and the seeded check-record proposals, through the method on a grid.

A small account: a function whose execution role holds a customer-managed policy, and a console user. Each resource is
tagged internal. The aws_core nodes are created by hand (on a live grid aws_core's collector writes them); the observer,
the seeded proposals and the method are the shipped code. The configuration findings are created directly as
compliance findings, as the Security Hub converter would write them.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

NOW = datetime(2026, 11, 18, 12, tzinfo=UTC)
SOURCE = "access-fixture"
ACCOUNT = "111122223333"  # AWS's documentation account id
INTERNAL = {"ExposureIntent": "internal", "DataSensitivity": "internal", "AgencyScope": "single"}
FN_ARN = f"arn:aws:lambda:us-east-2:{ACCOUNT}:function:fixture-fn"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/fixture-exec"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/fixture-decrypt-all"
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/fixture-operator"


class Account:
    def __init__(self) -> None:
        from django.apps import apps
        from tap_plugins.seeding import seed_plugin

        for slug in ("fedramp_20x_vdr", "aydlette_vdr"):
            for outcome in seed_plugin(apps.get_app_config(slug), actor=None, exclude=("run_configuration",)):
                assert outcome.read_error is None and outcome.result.success, (slug, outcome)
        (outcome,) = seed_plugin(apps.get_app_config("aydlette_vdr_aws"), actor=None, bundle_name="check_records")
        assert outcome.read_error is None and outcome.result.success, outcome
        self.ids: dict[str, str] = {}
        self.vulns: dict[str, str] = {}
        self.ids["fn"] = self.node("aws_core__aws_lambda", {
            "name": "fixture-fn", "function_arn": FN_ARN, "tags": dict(INTERNAL), "configuration": {}})  # fmt: skip
        self.ids["role"] = self.node("aws_core__aws_iam_role", {
            "name": "fixture-exec", "role_arn": ROLE_ARN, "tags": dict(INTERNAL), "configuration": {
                "Arn": ROLE_ARN, "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                     "Action": "sts:AssumeRole"}]}}})  # fmt: skip
        self.ids["policy"] = self.node("aws_core__aws_iam_policy", {
            "name": "fixture-decrypt-all", "policy_arn": POLICY_ARN, "tags": dict(INTERNAL),
            "configuration": {"Arn": POLICY_ARN, "AttachmentCount": 1}})  # fmt: skip
        self.ids["user"] = self.node("aws_core__aws_iam_user", {
            "name": "fixture-operator", "user_arn": USER_ARN, "login_profile_exists": True, "tags": dict(INTERNAL),
            "configuration": {"Arn": USER_ARN}})  # fmt: skip
        self.edge(self.ids["fn"], self.ids["role"], "ASSUMES_ROLE__aws_core")
        self.edge(self.ids["role"], self.ids["policy"], "ATTACHES_POLICY__aws_core")

    def node(self, etype: str, payload: dict[str, Any]) -> str:
        from tap_grid.services import create_node

        made = create_node(etype, payload)
        assert made.success, (etype, made.errors)
        return str(made.entity_id)

    def edge(self, a: str, b: str, etype: str) -> None:
        from tap_grid.models import Entity
        from tap_grid.services import create_edge

        create_edge(Entity.objects.get(pk=a), Entity.objects.get(pk=b), etype, {})

    def observe(self) -> dict[str, Any]:
        from tap_grid.grift import grift_import
        from tap_grid.grift.upgrade import build_header

        from ..build import build_document
        from ..collectors.aws_observer.collector import load_earlier_access, load_resources

        from tap_grid.models import Entity

        # aws_core read these resources at the fixture's clock, not at the wall-clock time the nodes were written.
        Entity.objects.filter(entity_type__startswith="aws_core__").update(last_observed_at=NOW - timedelta(hours=1))
        resources, edges = load_resources()
        doc, counts = build_document(resources, edges, NOW - timedelta(hours=1), earlier_access=load_earlier_access())
        doc["metadata"] = build_header(doc)
        result = grift_import(doc)
        assert result.success, result.errors
        return counts

    def finding(self, on: str, control: str) -> None:
        check = f"aws-securityhub:{control}"
        fid = self.node("compliance_core__compliance_finding", {
            "source": SOURCE, "source_key": f"{on}|{check}", "name": f"{control} on {on}", "status": "open",
            "first_detected_at": (NOW - timedelta(days=1)).isoformat()})  # fmt: skip
        self.edge(self.ids[on], fid, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        if check not in self.vulns:
            self.vulns[check] = self.node("compliance_core__compliance_vulnerability", {"vuln_id": check})
        self.edge(fid, self.vulns[check], "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        self.ids[f"{on}|{control}"] = fid

    def decide(self, control: str) -> None:
        """Fill in a proposal's decision, as a provider would."""
        from tap_grid.services import find_by_natural_key, patch_node

        rid = find_by_natural_key("aydlette_vdr__check_record", {"check_id": f"aws-securityhub:{control}"})
        assert rid is not None
        done = patch_node(rid, {"decided_by": "system owner", "decided_on": (NOW - timedelta(days=1)).date().isoformat(),
                                "review_by": (NOW + timedelta(days=180)).date().isoformat()})  # fmt: skip
        assert done.success, done.errors

    def rows(self) -> dict[str, dict[str, Any]]:
        from tap_plugin.aydlette_vdr.searches.pain import aydlette_pain

        out = aydlette_pain(
            None, {"fedramp_class": "c", "profile_id": "aydlette-starter", "now": NOW.isoformat()}, db_alias="default"
        )  # type: ignore[arg-type]
        by_id = {v: k for k, v in self.ids.items()}
        return {by_id[r["finding_id"]]: r for r in out["rows"] if r["finding_id"] in by_id}


@pytest.fixture
def acct() -> Account:
    return Account()


@pytest.mark.spec("req-aydlette-vdr-aws-findings-11")
def test_a_seeded_proposal_is_published_and_not_in_force(acct: Account):
    from tap_plugin.aydlette_vdr.models import CheckRecord

    seeded = CheckRecord.objects.filter(check_id__startswith="aws-securityhub:")
    assert seeded.count() == 14 and not seeded.exclude(decided_by=None).exists()
    assert {r.precondition for r in seeded} <= {"network", "credential", "account"}
    assert all(r.rationale and r.rationale.startswith("PROPOSAL, NOT IN FORCE") for r in seeded)
    acct.observe()
    acct.finding("policy", "KMS.1")
    row = acct.rows()["policy|KMS.1"]
    assert row["lev"] and row["lev_basis"] == "no check record in force (fail-safe)"
    assert row["check"]["record"]["precondition"] == "credential" and not row["check"]["record"]["in_force"]


@pytest.mark.spec("req-aydlette-vdr-aws-access-7")
def test_without_identity_policies_a_decided_credential_record_stays_lev(acct: Account):
    counts = acct.observe()
    assert not counts.get("access_holders") and counts["access_withheld"] >= 2
    acct.decide("KMS.1")
    acct.finding("policy", "KMS.1")
    row = acct.rows()["policy|KMS.1"]
    assert row["lev"], row["lev_basis"]  # the holders are unresolved: the fail-safe (REQ-LEV-11)


@pytest.mark.spec("req-aydlette-vdr-aws-access-7")
def test_access_answers_an_earlier_run_gave_are_deleted_once_withheld(acct: Account, monkeypatch):
    from tap_plugin.aydlette_vdr.models import Observation
    from tap_plugin.aydlette_vdr_aws import observe

    def live_access() -> int:
        from tap_grid.gryphon import read_scope

        rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, Observation, db_alias="default")
        return rel.filter(source="aydlette_vdr_aws", kind="access").count()

    monkeypatch.setattr(
        observe, "IDENTITY_POLICIES_COLLECTED", True
    )  # an earlier run, before the answers were withheld
    acct.observe()
    assert live_access() > 0
    monkeypatch.setattr(observe, "IDENTITY_POLICIES_COLLECTED", False)
    counts = acct.observe()
    assert live_access() == 0 and counts["access_retired"] > 0
    acct.decide("KMS.1")
    acct.finding("policy", "KMS.1")
    row = acct.rows()["policy|KMS.1"]
    assert row["lev"], row["lev_basis"]  # no old answer clears it


@pytest.mark.spec("req-aydlette-vdr-aws-access-6")
def test_a_decided_record_is_checked_against_the_holders_the_observer_found(acct: Account, monkeypatch):
    from tap_plugin.aydlette_vdr_aws import observe

    monkeypatch.setattr(observe, "IDENTITY_POLICIES_COLLECTED", True)  # as once aws_core collects them
    counts = acct.observe()
    assert counts["access_holders"] == 3  # the role is held by the function; the policy by the role and the function
    acct.decide("KMS.1")
    acct.finding("policy", "KMS.1")
    row = acct.rows()["policy|KMS.1"]
    assert not row["lev"], row["lev_basis"]
    assert sorted(row["check"]["checked"]) == sorted([acct.ids["fn"], acct.ids["role"]])
    # A setting on the function with no record in force is LEV, and the function holds the policy.
    acct.finding("fn", "Lambda.7")
    row = acct.rows()["policy|KMS.1"]
    assert row["lev"] and row["check"]["met_by"] == {"component": acct.ids["fn"], "finding": acct.ids["fn|Lambda.7"]}


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-13")
def test_a_console_user_tagged_internal_is_undeclared_exposure(acct: Account):
    acct.observe()
    acct.finding("user", "IAM.19")
    row = acct.rows()["user|IAM.19"]
    assert row["gates"]["G4"] and row["lev"]
