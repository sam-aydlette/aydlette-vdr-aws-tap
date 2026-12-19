"""The AWS scanner grid fixture: simulated Amazon Inspector and Security Hub output, through the code that ships.

The scenario is a small serverless system in one account:

| Resource | Tags | What the observers will find |
|---|---|---|
| HTTP API `fixture-orders` | reachable, PII | a path; its one route takes a JWT from an admin-only user pool |
| Lambda `fixture-orders-api` | reachable, PII, receives PII from the API | no direct path; every ingress authenticated |
| Lambda `fixture-nightly-report` | not reachable, internal data, single agency | no path |
| S3 bucket `fixture-orders-archive` | not reachable, PII, single agency | no path (block public access on) |
| Lambda `fixture-untagged-fn` | none | no path, and no declaration |
| Cognito user pool `fixture-orders-users` | none | (read only for its sign-up setting) |

What is simulated and what is real:

* **Simulated:** the two API responses in `fixtures/scanners/` (Inspector `ListFindings`, Security Hub `GetFindings`),
  written from the documented shapes and not recorded from an account; and the step that stores them, which on a live
  grid is aws_core's collector. `store_inspector` and `store_securityhub` write the same aws_core nodes with the fields
  aws_core's reader fills, and are a test harness.
* **Real:** everything after the nodes exist. The observer's tag parsing and rules (`build_document`), the outside-in
  verdicts (with the network call replaced by canned replies), aws_core's own projection of Inspector findings into
  `compliance_core`, this adapter's Security Hub converter, vuln_mosaic's enrichment, and the method.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tap_plugin.aydlette_vdr.tests import cve_grid as g

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "scanners"
NOW = g.NOW
ACCOUNT = "111122223333"  # AWS's documentation account id
REGION = "us-east-2"
API_ARN = f"arn:aws:apigateway:{REGION}::/apis/a1b2c3d4e5"
API_HOST = f"a1b2c3d4e5.execute-api.{REGION}.amazonaws.com"
POOL_ARN = f"arn:aws:cognito-idp:{REGION}:{ACCOUNT}:userpool/{REGION}_Fixture01"
BUCKET_ARN = "arn:aws:s3:::fixture-orders-archive"


def fn_arn(name: str) -> str:
    return f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{name}"


ORDERS, NIGHTLY, UNTAGGED = "fixture-orders-api", "fixture-nightly-report", "fixture-untagged-fn"
PUBLIC = {"InternetReachable": "true", "DataSensitivity": "pii", "AgencyScope": "multi"}


def _node(etype: str, payload: dict[str, Any]) -> Any:
    from tap_grid.models import Entity
    from tap_grid.services import create_node

    made = create_node(etype, payload)
    assert made.success, (etype, made.errors)
    return Entity.objects.get(pk=made.entity_id)


def build_resources() -> dict[str, Any]:
    """Seed the rules and the starter profile and create the scenario's aws_core nodes and edges. Returns entities by
    ARN."""
    from django.apps import apps
    from tap_plugins.seeding import seed_plugin

    from tap_grid.services import create_edge

    for slug in ("fedramp_20x_vdr", "aydlette_vdr"):
        # Run configurations are seeded by boot once the collectors are on the grid, not by a test fixture.
        for outcome in seed_plugin(apps.get_app_config(slug), actor=None, exclude=("run_configuration",)):
            assert outcome.read_error is None and outcome.result.success, (slug, outcome)

    by_arn: dict[str, Any] = {}
    by_arn[API_ARN] = _node("aws_core__aws_apigateway_http_api", {
        "name": "fixture-orders", "api_id": "a1b2c3d4e5", "api_arn": API_ARN, "api_endpoint": f"https://{API_HOST}",
        "protocol_type": "HTTP", "route_authorization_types": {"ANY /orders/{proxy+}": "JWT"}, "tags": dict(PUBLIC),
        "configuration": {"ProtocolType": "HTTP", "DisableExecuteApiEndpoint": False}})  # fmt: skip
    by_arn[POOL_ARN] = _node("aws_core__aws_cognito_user_pool", {
        "name": "fixture-orders-users", "pool_id": f"{REGION}_Fixture01", "pool_arn": POOL_ARN,
        "configuration": {"AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True}}})  # fmt: skip
    for name, tags in (
        (ORDERS, {**PUBLIC, "ReceivesFrom": f"{API_ARN}:pii"}),
        (NIGHTLY, {"InternetReachable": "false", "DataSensitivity": "internal", "AgencyScope": "single"}),
        (UNTAGGED, None),
    ):
        by_arn[fn_arn(name)] = _node("aws_core__aws_lambda", {
            "name": name, "function_arn": fn_arn(name), "tags": tags, "configuration": {"FunctionName": name}})  # fmt: skip
    by_arn[BUCKET_ARN] = _node("aws_core__aws_s3_bucket", {
        "name": "fixture-orders-archive", "bucket_arn": BUCKET_ARN, "public_access_blocked": True,
        "tags": {"InternetReachable": "false", "DataSensitivity": "pii", "AgencyScope": "single"},
        "configuration": {}})  # fmt: skip
    create_edge(by_arn[API_ARN], by_arn[fn_arn(ORDERS)], "INVOKES_LAMBDA__aws_core", {})
    create_edge(by_arn[API_ARN], by_arn[POOL_ARN], "AUTHENTICATES_VIA_USER_POOL__aws_core", {})
    return by_arn


#: A second account, AWS's other documentation account id, for the test of several accounts on one grid.
ACCOUNT_B = "444455556666"


def fn_arn_b(name: str) -> str:
    return f"arn:aws:lambda:{REGION}:{ACCOUNT_B}:function:{name}"


def add_second_account() -> Any:
    """A function in a second account with the same name as the public-backed one, declared internal, and a Security Hub
    finding on it: account A's Lambda.2 finding with the account changed, as aws_core would store it from a second
    run configuration. Call before `store_securityhub`, whose converter then reads both accounts' findings."""
    from tap_grid.services import create_edge

    fn = _node("aws_core__aws_lambda", {
        "name": ORDERS, "function_arn": fn_arn_b(ORDERS), "configuration": {"FunctionName": ORDERS},
        "tags": {"InternetReachable": "false", "DataSensitivity": "internal", "AgencyScope": "single"}})  # fmt: skip
    text = (FIXTURES / "securityhub_get_findings.json").read_text(encoding="utf-8").replace(ACCOUNT, ACCOUNT_B)
    (f,) = [
        f for f in json.loads(text)["Findings"] if (f.get("Compliance") or {}).get("SecurityControlId") == "Lambda.2"
    ]
    compliance = f["Compliance"]
    node = _node("aws_core__aws_securityhub_finding", {
        "name": f["Title"][:255], "finding_id": f["Id"], "product_arn": f["ProductArn"],
        "product_name": f["ProductName"], "generator_id": f["GeneratorId"], "aws_account_id": f["AwsAccountId"],
        "region": f["Region"], "title": f["Title"], "severity_label": f["Severity"]["Label"],
        "severity_normalized": f["Severity"]["Normalized"], "workflow_status": f["Workflow"]["Status"],
        "record_state": f["RecordState"], "compliance_status": compliance.get("Status") or "",
        "security_control_id": compliance.get("SecurityControlId") or "",
        "resource_types": [r["Type"] for r in f["Resources"]], "resource_ids": [r["Id"] for r in f["Resources"]],
        "first_observed_at": f["FirstObservedAt"], "description": f["Description"], "types": f["Types"],
        "vulnerabilities": f.get("Vulnerabilities")})  # fmt: skip
    create_edge(node, fn, "CONCERNS_RESOURCE__aws_core", {})
    return fn


def observe() -> dict[str, Any]:
    """Run the inside-out observer and the outside-in verdicts over the grid's aws_core nodes, as the two collectors
    do. The probe's network call is replaced: the API answers 401 (it wants a token) and S3 answers AccessDenied."""
    from tap_grid.grift import grift_import
    from tap_grid.grift.upgrade import build_header

    from .. import outside_in
    from ..build import build_document, build_outside_in
    from ..collectors.aws_observer.collector import load_resources

    from tap_grid.models import Entity

    # aws_core read these resources at the fixture's clock, not at the wall-clock time the nodes were written.
    Entity.objects.filter(entity_type__startswith="aws_core__").update(last_observed_at=NOW)
    resources, edges = load_resources()
    doc, counts = build_document(resources, edges, NOW)
    doc["metadata"] = build_header(doc)  # as the collector does before it submits
    result = grift_import(doc)
    assert result.success, result.errors

    def reply(target: outside_in.Target) -> outside_in.Reply:
        if target.kind == "s3":
            return outside_in.Reply(status=403, body=b"<Error><Code>AccessDenied</Code></Error>")
        return outside_in.Reply(status=401, body=b'{"message":"Unauthorized"}')

    found, unanswered = outside_in.observe_all(resources, edges, prober=reply)
    assert not unanswered, unanswered
    doc = build_outside_in(resources, found, NOW, allowlisted=False)
    doc["metadata"] = build_header(doc)
    result = grift_import(doc)
    assert result.success, result.errors
    return counts


def store_inspector(by_arn: dict[str, Any]) -> int:
    """Store the simulated `ListFindings` response as aws_core's `aws_inspector2_finding` nodes (the harness step), then
    run aws_core's own projection over the stored rows and import its batch. Returns how many it projected."""
    from tap_plugin.aws_core.collectors.boto3_collector import compliance
    from tap_plugin.aws_core.collectors.boto3_collector.batch import address_batch, assemble_batch

    from tap_grid.grift import grift_import

    doc = json.loads((FIXTURES / "inspector_list_findings.json").read_text(encoding="utf-8"))
    for f in doc["findings"]:
        details, resource = f["packageVulnerabilityDetails"], f["resources"][0]
        _node("aws_core__aws_inspector2_finding", {
            "name": f["title"][:255], "finding_arn": f["findingArn"], "account_id": f["awsAccountId"],
            "region": resource["region"], "finding_type": f["type"], "status": f["status"], "severity": f["severity"],
            "inspector_score": f["inspectorScore"], "title": f["title"], "description": f["description"],
            "first_observed_at": f["firstObservedAt"], "last_observed_at": f["lastObservedAt"],
            "updated_at": f["updatedAt"], "vulnerability_id": details["vulnerabilityId"],
            "related_vulnerabilities": details["relatedVulnerabilities"], "vulnerability_source": details["source"],
            "cvss": details["cvss"], "fix_available": f["fixAvailable"], "exploit_available": f["exploitAvailable"],
            "vulnerable_packages": details["vulnerablePackages"], "resource_type": resource["type"],
            "resource_id": resource["id"]})  # fmt: skip
    rows = compliance.stored_rows(ACCOUNT)
    projection = compliance.project(rows, compliance.held_vulnerabilities(compliance.names_of(rows)))
    assert projection.skipped == 0, projection.notices
    addressed = address_batch(projection.nodes, projection.edges)
    result = grift_import(assemble_batch(
        source="fixture.inspector_compliance", manifest_version="0", account_id=ACCOUNT, regions=[REGION],
        node_envelopes=addressed.nodes, edge_envelopes=addressed.edges))  # fmt: skip
    assert result.success, result.errors
    return int(projection.projected)


def store_securityhub(by_arn: dict[str, Any]) -> dict[str, int]:
    """Store the simulated `GetFindings` response as aws_core's `aws_securityhub_finding` nodes, each linked to the
    resources it names that are on the grid (the harness step), then run this adapter's converter as its collector does
    and import its batch. Returns the converter's counts."""
    from tap_grid.grift import grift_import
    from tap_grid.grift.upgrade import build_header
    from tap_grid.services import create_edge

    from ..collectors.aws_findings.collector import load_findings
    from ..findings import build_findings

    doc = json.loads((FIXTURES / "securityhub_get_findings.json").read_text(encoding="utf-8"))
    for f in doc["Findings"]:
        compliance = f.get("Compliance") or {}
        node = _node("aws_core__aws_securityhub_finding", {
            "name": f["Title"][:255], "finding_id": f["Id"], "product_arn": f["ProductArn"],
            "product_name": f["ProductName"], "generator_id": f["GeneratorId"], "aws_account_id": f["AwsAccountId"],
            "region": f["Region"], "title": f["Title"], "severity_label": f["Severity"]["Label"],
            "severity_normalized": f["Severity"]["Normalized"], "workflow_status": f["Workflow"]["Status"],
            "record_state": f["RecordState"], "compliance_status": compliance.get("Status") or "",
            "security_control_id": compliance.get("SecurityControlId") or "",
            "resource_types": [r["Type"] for r in f["Resources"]], "resource_ids": [r["Id"] for r in f["Resources"]],
            "first_observed_at": f["FirstObservedAt"], "description": f["Description"], "types": f["Types"],
            "vulnerabilities": f.get("Vulnerabilities")})  # fmt: skip
        for r in f["Resources"]:
            target = by_arn.get(r["Id"].removesuffix(":$LATEST"))
            if target is not None:
                create_edge(node, target, "CONCERNS_RESOURCE__aws_core", {})
    rows, concerns = load_findings()
    batch, counts = build_findings(rows, concerns)
    batch["metadata"] = build_header(batch)
    result = grift_import(batch)
    assert result.success, result.errors
    return counts
