"""AWS coverage: tags by resource type, AWS sources, and the shipped Search node."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from tap_plugin.aydlette_vdr_aws import coverage
from tap_plugin.aydlette_vdr_aws.observe import AWS, Resource

PKG = Path(__file__).resolve().parents[1]


def R(t, eid, tg=None):  # noqa: N802
    return Resource(eid, AWS + t, eid, f"arn:{eid}", {}, {}, tg)


@pytest.mark.spec("req-aydlette-vdr-aws-coverage-1")
def test_tag_rows_count_observed_declaring_and_each_tag():
    rs = [
        R("lambda", "fn", {"InternetReachable": "false", "DataSensitivity": "internal"}),
        R("lambda", "fn2", {"ExposureIntent": "internal", "DataSensitivity": "secret", "DataClassifiedBy": "isso"}),
        R("lambda", "fn3"),
        R("iam_role", "role"),
        R("cloudformation_stack", "stack"),  # no rule observes it and it declares nothing: left out
    ]
    rows = {r["entity_type"]: r for r in coverage.tag_rows(rs, observed={"fn", "fn2", "fn3", "role"})}
    assert set(rows) == {"lambda", "iam_role"}
    fn = rows["lambda"]
    assert (fn["resources"], fn["observed"], fn["declaring"], fn["undeclared"]) == (3, 3, 2, ["fn3"])
    assert fn["tags"]["ExposureIntent|InternetReachable"] == 2 and fn["tags"]["DataClassifiedBy"] == 1
    assert fn["tags"]["AgencyScope"] == 0
    assert any("fn2" in p for p in fn["problems"])  # "secret" is not a data flag
    assert rows["iam_role"]["undeclared"] == ["role"]


@pytest.mark.spec("req-aydlette-vdr-aws-coverage-2")
def test_a_declared_resource_no_observer_covers_is_listed():
    rows = coverage.tag_rows([R("cloudformation_stack", "s", {"ExposureIntent": "internal"})], observed=set())
    assert rows[0]["unobserved_but_declared"] == ["s"]


@pytest.mark.spec("req-aydlette-vdr-aws-coverage-3")
def test_sources_are_on_when_aws_core_holds_a_node():
    rows = {s["source"]: s for s in coverage.source_rows({"access_analyzer": 1, "securityhub_hub_v2": 2})}
    assert rows["access_analyzer"]["on"] is True and rows["security_hub"]["nodes"] == 2
    assert rows["config_recorder"]["on"] is False
    assert rows["inspector"]["on"] is None and rows["inspector"]["regions"] == {}  # no region was asked
    # Security Hub's control findings, Access Analyzer's verdicts and findings, GuardDuty's threats and findings.
    assert [k for k, s in rows.items() if s["read_by_adapter"]] == ["access_analyzer", "security_hub", "guardduty"]


@pytest.mark.spec("req-aydlette-vdr-aws-coverage-4")
def test_the_shipped_search_node_matches_the_runner():
    from tap_plugin.aydlette_vdr_aws.searches import aws_coverage

    (node,) = json.loads((PKG / "grift" / "searches.grift.json").read_text())["batches"][0]["nodes"]
    n = node["node"]
    assert n["input_schema"] == aws_coverage.INPUT_SCHEMA and n["name"] == aws_coverage.NAME
    assert n["description"] == aws_coverage.DESCRIPTION
    module, _, key = n["definition"]["runner_key"].partition(":")
    manifest = tomllib.loads((PKG / "tap-plugin.toml").read_text())
    assert manifest["searches"][key] == f"{module}.aydlette_aws_coverage"


def region(code, status):
    fields = {"region_code": code, "inspector2_status": status}
    return Resource(code, AWS + "account_region", code, None, fields, {}, None)


@pytest.mark.spec("req-aydlette-vdr-aws-coverage-3")
def test_inspector_is_on_when_a_region_reports_it_enabled():
    mixed = coverage.inspector_regions([region("us-east-1", "DISABLED"), region("us-east-2", "ENABLED"),
                                        region("eu-west-1", None)])  # fmt: skip
    assert mixed == {"us-east-1": "DISABLED", "us-east-2": "ENABLED"}
    row = {s["source"]: s for s in coverage.source_rows({"inspector2_finding": 3}, mixed)}["inspector"]
    assert row["on"] is True and row["nodes"] == 3 and row["regions"] == mixed and not row["read_by_adapter"]
    off = {s["source"]: s for s in coverage.source_rows({}, {"us-east-1": "DISABLED"})}["inspector"]
    assert off["on"] is False


@pytest.mark.spec("req-aydlette-vdr-aws-coverage-3")
@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_service_node_without_configuration_still_shows_its_source_as_on():
    from tap_grid.services import create_node

    from tap_plugin.aydlette_vdr_aws.searches.aws_coverage import aydlette_aws_coverage

    made = create_node("aws_core__aws_securityhub_hub", {"name": "default"})
    assert made.success, made.errors
    out = aydlette_aws_coverage(None, {}, db_alias="default")  # type: ignore[arg-type]
    sources = {s["source"]: s for s in out["info"]["aws_sources"]}
    assert sources["security_hub"]["on"] is True and sources["security_hub"]["nodes"] == 1
    assert sources["guardduty"]["on"] is False
