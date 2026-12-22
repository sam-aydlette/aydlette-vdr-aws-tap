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
            "name": "fixture-exec", "role_arn": ROLE_ARN, "tags": dict(INTERNAL),
            "attached_policy_arns": [POLICY_ARN], "configuration": {
                "Arn": ROLE_ARN, "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                     "Action": "sts:AssumeRole"}]}}})  # fmt: skip
        self.ids["policy"] = self.node("aws_core__aws_iam_policy", {
            "name": "fixture-decrypt-all", "policy_arn": POLICY_ARN, "tags": dict(INTERNAL),
            "policy_document": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"}]},
            "configuration": {"Arn": POLICY_ARN, "AttachmentCount": 1}})  # fmt: skip
        self.ids["user"] = self.node("aws_core__aws_iam_user", {
            "name": "fixture-operator", "user_arn": USER_ARN, "login_profile_exists": True, "tags": dict(INTERNAL),
            "attached_policy_arns": [],
            "configuration": {"Arn": USER_ARN}})  # fmt: skip
        self.edge(self.ids["fn"], self.ids["role"], "ASSUMES_ROLE__aws_core")
        self.edge(self.ids["role"], self.ids["policy"], "ATTACHES_POLICY__aws_core")

    def node(self, etype: str, payload: dict[str, Any]) -> str:
        from tap_grid.services import create_node

        made = create_node(etype, payload)
        assert made.success, (etype, made.errors)
        return str(made.entity_id)

    def edge(self, a: str, b: str, etype: str, properties: dict[str, Any] | None = None) -> None:
        from tap_grid.models import Entity
        from tap_grid.services import create_edge

        create_edge(Entity.objects.get(pk=a), Entity.objects.get(pk=b), etype, properties or {})

    def aws_core_run(self, listed: dict[str, bool] | None, config: str = "config-a") -> None:
        """One aws_core run's lifecycle batch. `listed` is each principal whose inline policies it listed and whether
        the listing reached the end, recorded through TAP's own recorder; None records no statement at all."""
        from tap_cares.services import LIFECYCLE_BATCH_SOURCE
        from tap_grid.batch import close_batch, create_batch
        from tap_grid.completeness import record_completeness

        written = close_batch(create_batch(source=SOURCE, name="fixture collection"))
        run = create_batch(
            source=LIFECYCLE_BATCH_SOURCE,
            name="fixture run",
            metadata={"collector": {"registry_key": "aws_core:boto3"}, "run_configuration": {"entity_id": config}},
        )
        at = NOW.isoformat()
        if listed is not None:
            record_completeness(run, [
                {"relation": "iam.inline_policies", "filter": None, "edge_type": "HOLDS_INLINE_POLICY__aws_core",
                 "subject": self.ids[who], "interval": {"first": at, "last": at}, "scope_authorized": True,
                 "enumeration_complete": whole, "source_consistent": "unknown", "source_promise": None,
                 "filter_control": None, "count_observed": None, "count_reported": None, "admitted": whole,
                 "applied_batches": [str(written.entity_id)],
                 "reasons": {"source_consistent": "no promise"} | ({} if whole else {
                     "enumeration_complete": "AccessDenied", "admitted": "AccessDenied"})}
                for who, whole in listed.items()
            ])  # fmt: skip
        close_batch(run)

    def observe(self) -> dict[str, Any]:
        from tap_grid.grift import grift_import
        from tap_grid.grift.upgrade import build_header

        from ..build import build_document
        from ..collectors.aws_observer.collector import (
            load_earlier_access,
            load_inline_listed,
            load_repositories,
            load_resources,
        )

        from tap_grid.models import Entity

        # aws_core read these resources at the fixture's clock, not at the wall-clock time the nodes were written.
        Entity.objects.filter(entity_type__startswith="aws_core__").update(last_observed_at=NOW - timedelta(hours=1))
        resources, edges = load_resources()
        doc, counts = build_document(
            resources, edges, NOW - timedelta(hours=1), earlier_access=load_earlier_access(),
            inline_listed=load_inline_listed(), repositories=load_repositories(),
        )  # fmt: skip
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
    counts = acct.observe()  # no aws_core run listed anyone's inline policies
    assert not counts.get("access_holders") and counts["access_withheld"] >= 2
    acct.decide("KMS.1")
    acct.finding("policy", "KMS.1")
    row = acct.rows()["policy|KMS.1"]
    assert row["lev"], row["lev_basis"]  # the holders are unresolved: the fail-safe (REQ-LEV-11)


@pytest.mark.spec("req-aydlette-vdr-aws-access-7")
def test_access_answers_an_earlier_run_gave_are_deleted_once_withheld(acct: Account):
    from tap_plugin.aydlette_vdr.models import Observation

    def live_access() -> int:
        from tap_grid.gryphon import read_scope

        rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, Observation, db_alias="default")
        return rel.filter(source="aydlette_vdr_aws", kind="access").count()

    acct.aws_core_run({"role": True, "user": True})
    acct.observe()
    assert live_access() > 0
    acct.aws_core_run({"role": True, "user": False})  # the next run could not list the user's inline policies
    counts = acct.observe()
    assert live_access() == 0 and counts["access_retired"] > 0
    acct.decide("KMS.1")
    acct.finding("policy", "KMS.1")
    row = acct.rows()["policy|KMS.1"]
    assert row["lev"], row["lev_basis"]  # no old answer clears it


@pytest.mark.spec("req-aydlette-vdr-aws-access-6")
def test_a_decided_record_is_checked_against_the_holders_the_observer_found(acct: Account):
    acct.aws_core_run({"role": True, "user": True})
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


@pytest.mark.spec("req-aydlette-vdr-aws-access-11")
def test_the_inline_listings_that_reached_the_end_are_read_from_each_configurations_last_run(acct: Account):
    from ..collectors.aws_observer.collector import load_inline_listed

    role, user = acct.ids["role"], acct.ids["user"]
    assert load_inline_listed() == frozenset()
    acct.aws_core_run({"role": True, "user": False})
    assert load_inline_listed() == {role}  # the user's listing was denied
    acct.aws_core_run({"user": True}, config="config-b")
    assert load_inline_listed() == {role, user}  # one account per configuration: both last runs count
    acct.aws_core_run({"user": True})
    assert load_inline_listed() == {user}  # config-a's last run says nothing of the role; its older answer is dropped
    acct.aws_core_run(None)
    acct.aws_core_run(None, config="config-b")
    assert load_inline_listed() == frozenset()  # a last run with no statement


@pytest.mark.spec("req-aydlette-vdr-aws-access-14")
def test_a_github_repository_is_a_holder_only_once_both_its_alert_sources_were_read(acct: Account):
    pytest.importorskip(
        "tap_plugin.github_core", reason="github_core is optional: no repository is a holder without it"
    )
    from tap_grid.services import patch_node

    from ..collectors.aws_observer.collector import load_repositories

    arn = f"arn:aws:iam::{ACCOUNT}:role/fixture-deploy"
    acct.ids["deploy"] = acct.node("aws_core__aws_iam_role", {
        "name": "fixture-deploy", "role_arn": arn, "tags": dict(INTERNAL), "attached_policy_arns": [],
        "configuration": {"Arn": arn, "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
             "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"},
             "Condition": {"StringLike": {
                 "token.actions.githubusercontent.com:sub": "repo:Example/App:environment:prod"}}}]}}})  # fmt: skip
    acct.ids["repo"] = acct.node("github_core__github_repository", {
        "full_name": "example/App", "code_scanning_observability": "observed"})  # fmt: skip
    acct.aws_core_run({"role": True, "user": True, "deploy": True})
    acct.decide("KMS.1")
    acct.finding("deploy", "KMS.1")
    for state in ("", "unobservable", "not_enabled"):  # nobody looked at its dependencies: its silence says nothing
        assert patch_node(acct.ids["repo"], {"dependabot_observability": state}).success
        assert load_repositories() == {}, state
    acct.observe()
    assert acct.rows()["deploy|KMS.1"]["lev"]
    assert patch_node(acct.ids["repo"], {"dependabot_observability": "observed"}).success
    assert {name: r.entity_id for name, r in load_repositories().items()} == {"example/app": acct.ids["repo"]}
    acct.observe()
    row = acct.rows()["deploy|KMS.1"]
    assert not row["lev"], row["lev_basis"]  # its one holder has no open finding
    acct.finding("repo", "CodeScanning.1")  # no check record decides it, so it is LEV
    assert acct.rows()["deploy|KMS.1"]["lev"]


@pytest.mark.spec("req-aydlette-vdr-aws-inside-out-13")
def test_a_console_user_tagged_internal_is_undeclared_exposure(acct: Account):
    acct.observe()
    acct.finding("user", "IAM.19")
    row = acct.rows()["user|IAM.19"]
    assert row["gates"]["G4"] and row["lev"]


@pytest.mark.spec("req-aydlette-vdr-aws-flows-7")
def test_an_instance_behind_an_internet_facing_load_balancer_is_public_backed(acct: Account):
    """No instance has a public address, so both observers say it has no direct path. The load balancer, which nothing
    declares, is what makes the ones behind it reachable, including the one tagged internal."""
    from tap_grid.grift import grift_import
    from tap_grid.grift.upgrade import build_header

    from .. import outside_in
    from ..build import build_outside_in
    from ..collectors.aws_observer.collector import load_resources

    elb = f"arn:aws:elasticloadbalancing:us-east-2:{ACCOUNT}"
    lb, listener = f"{elb}:loadbalancer/app/front/1", f"{elb}:listener/app/front/1/2"
    rule, group = f"{elb}:listener-rule/app/front/1/2/3", f"{elb}:targetgroup/web/4"
    acct.ids["sg"] = acct.node("aws_core__aws_security_group", {
        "name": "web", "group_id": "sg-0fixture", "configuration": {"GroupId": "sg-0fixture", "IpPermissions": []}})  # fmt: skip
    for name, tags in (("web", None), ("batch", None), ("tagged", dict(INTERNAL))):
        acct.ids[name] = acct.node("aws_core__aws_ec2_instance", {
            "name": name, "instance_id": f"i-0{name}", "private_ip": "10.0.0.5", "tags": tags,
            "configuration": {"SecurityGroups": [{"GroupId": "sg-0fixture"}], "NetworkInterfaces": []}})  # fmt: skip
    acct.ids["lb"] = acct.node("aws_core__aws_alb", {
        "name": "front", "lb_arn": lb, "dns_name": "front.example.com", "scheme": "internet-facing",
        "configuration": {"LoadBalancerArn": lb, "Scheme": "internet-facing"}})  # fmt: skip
    acct.ids["listener"] = acct.node("aws_core__aws_elb_listener", {
        "name": "https", "listener_arn": listener, "configuration": {"ListenerArn": listener}})  # fmt: skip
    acct.ids["rule"] = acct.node("aws_core__aws_elasticloadbalancingv2_listener_rule", {
        "name": "default", "elasticloadbalancingv2_listener_rule_arn": rule, "configuration": {"RuleArn": rule}})  # fmt: skip
    acct.ids["group"] = acct.node("aws_core__aws_target_group", {
        "name": "web", "target_group_arn": group, "configuration": {"TargetGroupArn": group}})  # fmt: skip
    acct.edge(acct.ids["listener"], acct.ids["lb"], "LISTENS_ON_LOAD_BALANCER__aws_core")
    acct.edge(acct.ids["listener"], acct.ids["rule"], "EVALUATES_LISTENER_RULE__aws_core")
    acct.edge(acct.ids["rule"], acct.ids["group"], "FORWARDS_TO_TARGET_GROUP__aws_core", {"route_id": rule})
    for name in ("web", "tagged"):
        acct.edge(acct.ids["group"], acct.ids[name], "ROUTES_TO_TARGET__aws_core", {"port": 443})
    acct.observe()
    resources, edges = load_resources()
    found, unanswered = outside_in.observe_all(resources, edges, prober=lambda target: outside_in.Reply(status=200))
    assert not unanswered, unanswered
    doc = build_outside_in(resources, found, NOW - timedelta(hours=1), allowlisted=False)
    doc["metadata"] = build_header(doc)
    result = grift_import(doc)
    assert result.success, result.errors

    acct.finding("web", "EC2.8")
    acct.finding("batch", "EC2.8")
    acct.finding("tagged", "EC2.8")
    rows = acct.rows()
    web, batch = rows["web|EC2.8"], rows["batch|EC2.8"]
    assert (web["irv"], web["irv_basis"]) == (True, "nothing declared: observed public-backed")
    assert (batch["irv"], batch["irv_basis"]) == (False, "nothing declared: no path observed")
    tagged = rows["tagged|EC2.8"]
    assert tagged["gates"]["G4"] and (tagged["irv"], tagged["irv_basis"]) == (True, "undeclared exposure (G4)")
