"""The adapter and the method end to end on simulated Amazon Inspector and Security Hub output. The scenario, and what
in it is simulated, are in `aws_scanner_grid.py`."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

# vuln_mosaic fills KEV and the prediction scores, so these tests skip where it is not installed (this plugin's own CI
# record) and run in a session that composes it. A skip does not satisfy the definition of done (CONTRIBUTING.md).
pytest.importorskip(
    "tap_plugin.vuln_mosaic.collectors.refresh.gridwrite", reason="needs vuln_mosaic installed beside aydlette_vdr_aws"
)

from tap_plugin.aydlette_vdr.tests import cve_grid as g  # noqa: E402

from . import aws_scanner_grid as a  # noqa: E402

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

INSPECTOR, HUB = "aws_inspector", "aydlette_vdr_aws"


def inspector(n: int) -> tuple[str, str]:
    return INSPECTOR, f"arn:aws:inspector2:{a.REGION}:{a.ACCOUNT}:finding/{n:032x}"


def control(n: int, control_id: str) -> tuple[str, str]:
    arn = f"arn:aws:securityhub:{a.REGION}:{a.ACCOUNT}:security-control/{control_id}"
    return HUB, f"{arn}/finding/{n:08d}-0000-4000-8000-000000000000"


I_RESET_FLOOD_ORDERS = inspector(1)  # CVE-2019-9514 in the public-backed function
I_LOG4SHELL_NIGHTLY = inspector(2)  # CVE-2021-44228 in the internal function
I_FRAMEWORK_UNTAGGED = inspector(3)  # CVE-2022-0179 in a function nobody tagged
I_CLOSED = inspector(4)  # CLOSED in Inspector
C_RUNTIME_ORDERS = control(1, "Lambda.2")
C_KMS_ARCHIVE = control(2, "S3.17")  # suppressed in Security Hub
C_ROOT_MFA = control(4, "IAM.6")  # on the account, which is not a resource on the grid
OPEN = {I_RESET_FLOOD_ORDERS, I_LOG4SHELL_NIGHTLY, I_FRAMEWORK_UNTAGGED, C_RUNTIME_ORDERS, C_KMS_ARCHIVE, C_ROOT_MFA}


@pytest.fixture
def grid(tmp_path: Path) -> dict[str, Any]:
    by_arn = a.build_resources()
    out: dict[str, Any] = {"by_arn": by_arn, "observed": a.observe()}
    out["projected"] = a.store_inspector(by_arn)
    out["converted"] = a.store_securityhub(by_arn)
    out["enrichment"] = g.enrich(tmp_path / "vuln-mosaic-home")
    return out


def rows() -> dict[tuple[str, str], dict[str, Any]]:
    from tap_plugin.aydlette_vdr.searches.pain import aydlette_pain

    out = aydlette_pain(
        None, {"fedramp_class": "c", "profile_id": "aydlette-starter", "now": a.NOW.isoformat()}, db_alias="default"
    )  # type: ignore[arg-type]
    return {(r["finding_source"], r["source_key"]): r for r in out["rows"]}


def hours(row: dict[str, Any]) -> float:
    return (datetime.fromisoformat(row["due_at"]) - datetime.fromisoformat(row["clock_start"])).total_seconds() / 3600


@pytest.mark.spec("req-aydlette-vdr-aws-findings-7")
def test_both_aws_sources_reach_the_method_and_a_forwarded_finding_is_counted_once(grid):
    assert grid["projected"] == 4  # aws_core projects closed findings too, as resolved
    assert grid["converted"] == {"open": 3, "resolved": 1, "open_without_resource": 1, "suppressed_kept_open": 1,
                                 "skipped_other_product": 1, "checks": 4,
                                 # Only Security Hub is simulated here: no GuardDuty or Access Analyzer finding.
                                 "securityhub_open": 3, "guardduty_open": 0, "analyzer_open": 0,
                                 "archived_kept_open": 0, "exploitation_marks": 0, "threatened_resources": 0,
                                 "marks_retired": 0}  # fmt: skip
    assert (grid["enrichment"].patched, grid["enrichment"].failed) == (3, 0), grid["enrichment"].problems
    r = rows()
    assert set(r) == OPEN
    # Inspector's reset-flood finding is also in the Security Hub response, forwarded by Inspector. The converter
    # leaves it to Inspector's own path, so the flaw is one row, not two.
    flood = [k for k, v in r.items() if v["vuln_id"] == g.RESET_FLOOD]
    assert flood == [I_RESET_FLOOD_ORDERS]
    from tap_plugin.compliance_core.models.compliance_finding import ComplianceFinding

    stored = {(f.source, f.source_key): f.status for f in ComplianceFinding.objects.all()}
    assert stored[I_CLOSED] == "resolved" and stored[control(3, "S3.8")] == "resolved" and len(stored) == 8
    assert r[C_KMS_ARCHIVE]["resolved"]  # suppressed in Security Hub, still open and rated here


@pytest.mark.spec("req-aydlette-vdr-aws-findings-8")
def test_tags_and_settings_alone_lower_an_inspector_finding_behind_an_authenticated_api(grid):
    from tap_plugin.aydlette_vdr.searches.pain import aydlette_reconcile

    # Nothing was declared or observed by hand: the function's tags, the API's JWT route and the user pool's admin-only
    # sign-up went through the observer, and reconciliation backed authenticated ingress from them.
    assert grid["observed"]["authenticated_ingress"] == 2 and grid["observed"]["declared_flows"] == 1
    rec = {
        x["component"]: x
        for x in aydlette_reconcile(
            None, {"profile_id": "aydlette-starter", "now": a.NOW.isoformat()}, db_alias="default"
        )["rows"]
    }  # type: ignore[arg-type]
    orders = rec[str(grid["by_arn"][a.fn_arn(a.ORDERS)].pk)]
    assert (orders["intent"], orders["cell"], orders["ingress_authenticated"]) == ("public-backed", "consistent", True)
    assert not (orders["g4"] or orders["g5"] or orders["g7"] or orders["queue"])

    flood = rows()[I_RESET_FLOOD_ORDERS]
    env = flood["environmental"]
    assert env["base_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"  # Inspector's own vector
    assert env["modified"] == {"MPR": "L"} and env["vector"] == env["base_vector"] + "/MPR:L"
    assert (flood["irv"], flood["irv_basis"]) == (True, "declared public-backed")
    assert (flood["lev"], flood["lev_basis"]) == (False, "prediction 0.02 < theta 0.1")
    # Not likely exploitable: the long timeframe, not the 96 hours its rating would take in the urgent column.
    assert flood["column"] == "nlev" and hours(flood) > 1000 and flood["state"] == "on time"


@pytest.mark.spec("req-aydlette-vdr-aws-findings-9")
def test_a_known_exploited_flaw_stays_urgent_on_an_internal_function(grid):
    r = rows()[I_LOG4SHELL_NIGHTLY]
    # The perimeter is backed and the vector says so, but KEV decides exploitability first and its due date rules.
    assert (r["irv"], r["irv_basis"]) == (False, "declared internal")
    assert r["environmental"]["modified"] == {"MAV": "A"}
    assert (r["lev"], r["lev_basis"], r["column"]) == (True, "known exploited (KEV)", "lev_nirv")
    assert r["due_at"].startswith("2021-12-24") and r["state"] == "overdue" and r["gates"]["G1"]


@pytest.mark.spec("req-aydlette-vdr-aws-findings-10")
def test_findings_with_no_declared_resource_take_the_worst_case_from_either_source(grid):
    r = rows()
    untagged, root = r[I_FRAMEWORK_UNTAGGED], r[C_ROOT_MFA]
    for row in (untagged, root):
        assert not row["resolved"] and "unresolved" in {q["kind"] for q in row["queue"]}
        assert row["criticality"] == "critical" and row["agency_scope"] == "many"
    # The account has no observation: reachable, the worst case. The observer looked at the untagged function and
    # found no path, so that much is read from it, and the basis says nothing is declared.
    assert (root["irv_basis"], root["column"]) == ("unresolved (fail-safe)", "lev_irv")
    assert (untagged["irv"], untagged["irv_basis"]) == (False, "nothing declared: no path observed")
    assert untagged["column"] == "lev_nirv"
    assert untagged["lev_basis"] == "prediction 0.21 >= theta 0.1"  # a CVE: the feed still decides exploitability
    assert root["lev_basis"] == "no check record in force (fail-safe)"  # a control: nothing to read, and no record
    assert (root["pain"], hours(root), root["gates"]["G2"]) == ("N5", 48, True)
    # A control finding on a declared, public-backed function is resolved, and still worst case on exploitability.
    runtime = r[C_RUNTIME_ORDERS]
    assert runtime["resolved"] and runtime["lev"] and runtime["lev_basis"] == "no check record in force (fail-safe)"
    assert runtime["band_basis"] == "severity fallback (medium)"


@pytest.mark.spec("req-aydlette-vdr-aws-batch-5")
def test_two_accounts_on_one_grid_keep_their_own_declarations_observations_and_ratings(tmp_path: Path):
    from tap_plugin.aydlette_vdr.searches.pain import aydlette_pain

    # Account B has a function with the same name as account A's public-backed one, declared internal, and the same
    # Security Hub check failing on it. Nothing may cross between them: not the declaration, not A's declared flow from
    # its API, not an observation, not a finding.
    by_arn = a.build_resources()
    b = a.add_second_account()
    a.observe()
    a.store_securityhub(by_arn)
    out = aydlette_pain(
        None, {"fedramp_class": "c", "profile_id": "aydlette-starter", "now": a.NOW.isoformat()}, db_alias="default"
    )  # type: ignore[arg-type]
    fn_a = str(by_arn[a.fn_arn(a.ORDERS)].pk)
    lambda2 = {r["component_id"]: r for r in out["rows"] if r["vuln_id"] == "aws-securityhub:Lambda.2"}
    assert set(lambda2) == {fn_a, str(b.pk)}
    ra, rb = lambda2[fn_a], lambda2[str(b.pk)]
    assert (ra["irv_basis"], ra["criticality"], ra["agency_scope"]) == ("declared public-backed", "critical", "many")
    assert (rb["irv"], rb["irv_basis"], rb["agency_scope"]) == (False, "declared internal", "one")
    comps = out["info"]["components"]
    # A's declared flow from its API reaches A's function only; B's observations are about B's function only.
    assert [f["sender"] for f in comps[fn_a]["declared_flows_in"]] == [str(by_arn[a.API_ARN].pk)]
    assert comps[str(b.pk)]["declared_flows_in"] == []
    assert comps[str(b.pk)]["declared"]["exposure_intent"] == "internal"
    obs_a, obs_b = comps[fn_a]["observations"], comps[str(b.pk)]["observations"]
    assert obs_a and obs_b
    assert all(a.ACCOUNT_B in o["id"] for o in obs_b) and not any(a.ACCOUNT_B in o["id"] for o in obs_a), obs_b
    # Each is named by its own ARN.
    assert out["info"]["names"][str(b.pk)]["natural_key"] == a.fn_arn_b(a.ORDERS)
