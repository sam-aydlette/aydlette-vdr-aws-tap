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


@pytest.mark.spec("req-aydlette-vdr-aws-coverage-5")
def test_tag_proposals_fill_only_what_the_observations_show_and_never_decide():
    from tap_plugin.aydlette_vdr_aws import tags

    rs = [
        R("lambda", "seen-public"),
        R("s3_bucket", "seen-nothing"),
        R("lambda", "declared", {"ExposureIntent": "internal", "DataSensitivity": "internal"}),
        R("iam_role", "unobserved"),
    ]
    out = coverage.tag_proposals(
        rs, {"seen-public": "public-edge"}, observed={"seen-public", "seen-nothing", "declared"}
    )
    # Only observed resources with no declaring tag get a proposal.
    assert [p["name"] for p in out] == ["seen-public", "seen-nothing"]
    public, unknown = out
    assert public["tags"]["ExposureIntent"] == "public-edge" and public["observed_intent"] == "public-edge"
    assert unknown["tags"]["ExposureIntent"].startswith("TODO") and unknown["observed_intent"] is None
    assert public["terraform"].startswith('tags = {\n  ExposureIntent = "public-edge"\n')
    # Applied unedited, every placeholder is refused by the parser: no data class (G5), and the tier and scope read as
    # the worst case.
    for p in out:
        d = tags.parse(p["tags"], "", AWS + p["entity_type"])
        assert d.data == [] and d.criticality is None and d.agency_scope is None and len(d.problems) >= 3
        # The free-text tags are named, not filled: a placeholder would read as an answer.
        assert (d.exposure_rationale, d.classified_by, d.criticality_judged_by) == (None, None, None)
        assert set(p["also_set"]) == {"ExposureRationale", "DataClassifiedBy", "CriticalityJudgedBy"}
    assert tags.parse(unknown["tags"], "", AWS + "s3_bucket").exposure_intent is None


@pytest.mark.spec("req-aydlette-vdr-aws-coverage-5")
@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_the_search_proposes_tags_from_the_observations_on_the_grid():
    from datetime import UTC, datetime, timedelta

    from tap_grid.models import Entity
    from tap_grid.services import create_edge, create_node

    from tap_plugin.aydlette_vdr_aws.searches.aws_coverage import aydlette_aws_coverage

    def node(etype: str, payload: dict) -> str:
        made = create_node(etype, payload)
        assert made.success, made.errors
        return str(made.entity_id)

    seen = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    fns = {}
    for name, found in (("quiet-fn", False), ("open-fn", True)):
        arn = f"arn:aws:lambda:us-east-2:111122223333:function:{name}"
        fns[name] = node("aws_core__aws_lambda", {"name": name, "function_arn": arn, "configuration": {}})
        for observer in ("inside-out", "outside-in"):
            o = node("aydlette_vdr__observation", {
                "source": "fixture", "observation_key": f"{name}|{observer}", "observer": observer,
                "kind": "internet-path", "path_found": found, "observed_at": seen, "method": "fixture",
                "evidence": "fixture", "allowlisted": False if observer == "outside-in" else None})  # fmt: skip
            create_edge(
                Entity.objects.get(pk=o), Entity.objects.get(pk=fns[name]), "OBSERVES_COMPONENT__aydlette_vdr", {}
            )
    out = aydlette_aws_coverage(None, {}, db_alias="default")  # type: ignore[arg-type]
    proposed = {p["name"]: p for p in out["info"]["tag_proposals"]}
    assert set(proposed) == {"quiet-fn", "open-fn"}
    # Both observers found no path: internal, the reading the method already gives it. A path: public-edge.
    assert proposed["quiet-fn"]["tags"]["ExposureIntent"] == "internal"
    assert proposed["open-fn"]["tags"]["ExposureIntent"] == "public-edge"
    assert proposed["quiet-fn"]["arn"].endswith(":function:quiet-fn")


@pytest.mark.spec("req-aydlette-vdr-aws-tags-11")
@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_coverage_reads_tags_and_proposes_them_under_the_observers_tag_schema():
    from tap_auth.actors import BOOTLOADER, acting_as, get_builtin_actor
    from tap_cares.registry import reconcile_collector_nodes
    from tap_cares.services.run_configuration import create_run_configuration
    from tap_grid.services import create_node

    from tap_plugin.aydlette_vdr_aws.collectors.aws_observer.collector import REGISTRY_KEY
    from tap_plugin.aydlette_vdr_aws.searches.aws_coverage import aydlette_aws_coverage

    for name, tagset in (("mapped-fn", {"data class": "Confidential"}), ("bare-fn", None)):
        made = create_node("aws_core__aws_lambda", {"name": name, "configuration": {}, "tags": tagset,
                                                    "function_arn": f"arn:aws:lambda:us-east-2:111122223333:function:{name}"})  # fmt: skip
        assert made.success, made.errors
    # No configuration of the observer yet: the schema's own names, and the Search says why.
    out = aydlette_aws_coverage(None, {}, db_alias="default")  # type: ignore[arg-type]
    assert out["warnings"]["tag_schema"] == [
        "the AWS observer has 0 configurations, not one: tags are read under the schema's own names"
    ]
    reconcile_collector_nodes()
    schema = {"keys": {"DataSensitivity": "data class"}, "values": {"DataSensitivity": {"confidential": "pii"}}}
    with acting_as(get_builtin_actor(BOOTLOADER)):
        create_run_configuration(component=REGISTRY_KEY, name="observer", settings={"tag_schema": schema})
    out = aydlette_aws_coverage(None, {}, db_alias="default")  # type: ignore[arg-type]
    assert out["warnings"] == {} and out["info"]["tag_schema"] == schema
    (row,) = out["rows"]
    # The provider's tag counts as the schema's DataSensitivity, and declares its resource, as the observer reads it.
    assert (row["declaring"], row["tags"]["DataSensitivity"]) == (1, 1)
    assert "mapped-fn: no ExposureIntent or InternetReachable tag" in row["problems"]
    # A proposal names each tag as the provider does; Terraform quotes a key HCL cannot take bare.
    fns = [R("lambda", "bare-fn")]
    from tap_plugin.aydlette_vdr_aws import tags

    (p,) = coverage.tag_proposals(fns, {}, {"bare-fn"}, tags.TagSchema(**schema))
    assert "data class" in p["tags"] and "DataSensitivity" not in p["tags"]
    assert '\n  "data class" = "TODO: public internal pii cui pii+cui"\n' in p["terraform"]
