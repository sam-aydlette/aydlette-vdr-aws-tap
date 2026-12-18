"""The three collectors run through core's run path (`run_collection`) and close complete.

The other tests call the builders the collectors call. These run the collectors themselves, so a change to the
collector contract (TAP 0.6.4 moved reporting onto the run context, `run(self, ctx)`) fails here and not first in a
live run. The outside-in collector runs only on an empty grid: on a grid with endpoints it makes real network calls.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from tap.pytest_harness import isolated_registry
from tap_cares.collectors import CollectorBase
from tap_cares.models import Collector
from tap_cares.registry import collector_registry, reconcile_collector_nodes, register_collector
from tap_cares.services import run_collection
from tap_cares.tests.fakes import seed_test_configurations
from tap_plugin.aydlette_vdr_aws.collectors.aws_findings.collector import AwsFindingsCollector
from tap_plugin.aydlette_vdr_aws.collectors.aws_observer.collector import AwsObserverCollector
from tap_plugin.aydlette_vdr_aws.collectors.outside_in.collector import AwsOutsideInCollector

from . import aws_scanner_grid as a

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

SCOPE = "tap_plugin.aydlette_vdr_aws.tests"


@pytest.fixture(autouse=True)
def isolate_collector_registry() -> Iterator[None]:
    with isolated_registry(collector_registry):
        yield


def run(cls: type[CollectorBase]) -> Any:
    key = f"{cls.__name__.lower()}-run"
    register_collector(key=key, cls=cls, scope=SCOPE, name=f"{cls.__name__} run fixture", description="fixture")
    reconcile_collector_nodes()
    seed_test_configurations()  # its one not-configurable run configuration, as the plugin seed ships it
    job = run_collection(Collector.objects.get(collector_registry=f"{SCOPE}:{key}"))
    job.refresh_from_db()
    assert (job.status, job.conclusion) == ("complete", "complete"), job.report
    return job


@pytest.mark.parametrize(
    ("cls", "summary"),
    [
        (AwsObserverCollector, "nothing to observe."),
        (AwsOutsideInCollector, "nothing to probe."),
        (AwsFindingsCollector, "nothing to convert."),
    ],
)
def test_on_an_empty_grid_each_run_closes_complete_with_nothing_to_do(cls: type[CollectorBase], summary: str):
    # The tail only: the report's seal masks loaded secret values, and in a session whose aws_core envelope is loaded
    # that masks the partition "aws" inside "aws_core" too.
    assert run(cls).report["summary"].endswith(summary)


def test_on_the_scanner_grid_the_observer_and_findings_runs_submit_their_batches():
    by_arn = a.build_resources()
    a.store_securityhub(by_arn)
    observed = run(AwsObserverCollector).report["summary"]
    assert "declarations over" in observed and not observed.startswith("0 declarations"), observed
    converted = run(AwsFindingsCollector).report["summary"]
    assert "open and" in converted and not converted.startswith("0 open and 0 resolved"), converted


@pytest.mark.spec("req-aydlette-vdr-aws-tags-9")
def test_a_resource_that_is_gone_takes_its_declaration_off_the_grid():
    from tap_grid.gryphon import read_scope
    from tap_grid.services import delete_node
    from tap_plugin.aydlette_vdr.models import ComponentDeclaration

    def declared() -> set[str]:
        rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, ComponentDeclaration, db_alias="default")
        return set(rel.filter(source="aydlette_vdr_aws").values_list("declaration_key", flat=True))

    def again() -> Any:  # the collector is registered once, by the first run
        job = run_collection(Collector.objects.get(collector_registry=f"{SCOPE}:awsobservercollector-run"))
        job.refresh_from_db()
        assert (job.status, job.conclusion) == ("complete", "complete"), job.report
        return job

    by_arn = a.build_resources()
    run(AwsObserverCollector)
    nightly = a.fn_arn(a.NIGHTLY)
    assert nightly in declared()
    assert delete_node(by_arn[nightly].pk, reason="operator").success
    summary = again().report["summary"]
    assert nightly not in declared(), summary
    assert "1 declarations, 0 declared flows and 0 memberships no tag gives any more deleted" in summary, summary
