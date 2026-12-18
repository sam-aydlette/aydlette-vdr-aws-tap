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


def run(cls: type[CollectorBase], settings: dict[str, Any] | None = None) -> Any:
    from tap_auth.actors import BOOTLOADER, acting_as, get_builtin_actor
    from tap_cares.run_configuration import check_declaration
    from tap_cares.services.run_configuration import create_run_configuration

    key = f"{cls.__name__.lower()}-run"
    register_collector(key=key, cls=cls, scope=SCOPE, name=f"{cls.__name__} run fixture", description="fixture")
    reconcile_collector_nodes()
    if check_declaration(cls).configurable:
        # The operator's configuration, as a boot record's `configurations` entry writes it: never seeded.
        with acting_as(get_builtin_actor(BOOTLOADER)):
            create_run_configuration(component=f"{SCOPE}:{key}", name=key, settings=settings or {})
    else:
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


@pytest.mark.spec("req-aydlette-vdr-aws-tags-11")
def test_the_providers_own_tags_declare_its_components_through_the_observers_configuration():
    from tap_grid.gryphon import read_scope
    from tap_grid.services import create_node
    from tap_plugin.aydlette_vdr.models import ComponentDeclaration
    from tap_plugin.aydlette_vdr_aws.tags import TagSchema

    from ..collectors.aws_observer.collector import AwsObserverCollector as Observer

    a.build_resources()
    # A resource tagged only in the provider's own words: no key of the method's schema on it.
    arn = a.fn_arn("fixture-provider-tagged")
    made = create_node("aws_core__aws_lambda", {
        "name": "fixture-provider-tagged", "function_arn": arn, "configuration": {"FunctionName": "x"},
        "tags": {"data-class": "Confidential", "tier": "Tier 1", "exposure": "private"}})  # fmt: skip
    assert made.success, made.errors
    schema = {"keys": {"DataSensitivity": "data-class", "MissionCriticality": "tier", "ExposureIntent": "exposure"},
              "values": {"DataSensitivity": {"confidential": "pii"}, "MissionCriticality": {"tier 1": "high"},
                         "ExposureIntent": {"private": "internal"}}}  # fmt: skip
    run(Observer, {"tag_schema": schema})
    rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, ComponentDeclaration, db_alias="default")
    decl = rel.get(source="aydlette_vdr_aws", declaration_key=arn)
    assert (decl.exposure_intent, decl.data, decl.criticality) == ("internal", ["pii"], "high")
    assert "DataSensitivity read from tag data-class=Confidential as pii" in decl.note, decl.note
    # The method's own names are still read where the provider's schema does not rename a key.
    nightly = rel.get(source="aydlette_vdr_aws", declaration_key=a.fn_arn(a.NIGHTLY))
    assert (nightly.exposure_intent, nightly.agency_scope) == ("internal", "one")
    # Under the provider's schema, the schema's own name for a renamed key is not read: the public functions' tags say
    # InternetReachable, which the provider did not rename, so they still declare; DataSensitivity they no longer give.
    orders = rel.get(source="aydlette_vdr_aws", declaration_key=a.fn_arn(a.ORDERS))
    assert orders.data == [] and "no DataSensitivity tag" in orders.note
    assert TagSchema.from_settings({}) == TagSchema()


@pytest.mark.spec("req-aydlette-vdr-aws-tags-11")
def test_with_two_configurations_the_observer_refuses_to_run_and_deletes_nothing():
    from tap_auth.actors import BOOTLOADER, acting_as, get_builtin_actor
    from tap_cares.services.run_configuration import create_run_configuration

    from tap_grid.gryphon import read_scope
    from tap_plugin.aydlette_vdr.models import ComponentDeclaration

    def declared() -> set[str]:
        rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, ComponentDeclaration, db_alias="default")
        return set(rel.filter(source="aydlette_vdr_aws").values_list("declaration_key", flat=True))

    a.build_resources()
    first = run(AwsObserverCollector)
    before = declared()
    assert before
    key = f"{SCOPE}:{AwsObserverCollector.__name__.lower()}-run"
    with acting_as(get_builtin_actor(BOOTLOADER)):
        second = create_run_configuration(component=key, name="second", settings={})
    job = run_collection(Collector.objects.get(collector_registry=key), run_configuration=second)
    job.refresh_from_db()
    assert job.conclusion != "complete", job.report
    assert "has 2 configurations and runs with exactly one" in str(job.report), job.report
    assert job.pk != first.pk and declared() == before
