"""The outside-in collector: probe every internet endpoint aws_core knows, from where this collector runs (REQ-IRV-3).

Unlike the inside-out observer it touches the network: one TLS connection and one GET per hostname, no credentials, at
most 512 bytes read (outside_in.py). It calls no AWS API. Run it at least daily, from an address that is not on the
system's allowlists; set AYDLETTE_VDR_PROBE_ALLOWLISTED=true where it is, so the results say so (REQ-IRV-11).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from tap_cares import NOT_CONFIGURABLE
from tap_cares.collectors import CollectorBase

from tap_grid.grift.upgrade import build_header

from ... import outside_in
from ...build import build_outside_in
from ..aws_observer.collector import load_resources

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

_SITE_STARTED = "a1f3"
_SITE_DONE = "a1f4"
_SITE_NOTHING = "a1f5"
_SITE_UNANSWERED = "a1f6"


class AwsOutsideInCollector(CollectorBase):
    """Probes aws_core's internet endpoints from outside and records what answered."""

    # No settings and no secret: the plugin seeds this collector's one run configuration
    # (grift/run-configuration.grift.json).
    RUN_CONFIGURATION = NOT_CONFIGURABLE
    # One run at a time: overlapping runs would race the same grid writes.
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    def run(self, ctx: CollectionContext) -> None:
        report = ctx.report
        # A derived run: it reads the grid, not an account, surface or stream of a source system, so it declares no
        # scopes (req-tap-cares-run-conclusion-2).
        report.declare_no_scopes()
        report.info(_SITE_STARTED, "RUN_STARTED", "Reading aws_core endpoints.")
        ctx.declare_no_surfaces()
        resources, edges = load_resources()
        found, unanswered = outside_in.observe_all(resources, edges)
        if not found and not unanswered:
            summary = "No internet endpoints in aws_core's nodes: nothing to probe."
            report.set_summary(summary)
            report.info(_SITE_NOTHING, "NOTHING_TO_DO", summary)
            return
        allow = outside_in.allowlisted()
        if found:
            doc = build_outside_in(resources, found, datetime.now(UTC), allowlisted=allow)
            doc["metadata"] = build_header(doc)  # the versions this grid is at; the builder is pure and states none
            ctx.submit_grift(doc)
        for item in unanswered:
            report.warn(_SITE_UNANSWERED, "PROBE_UNANSWERED", f"No answer, left unobserved: {item}")
        nothing = sum(f.method == outside_in.NOTHING_TO_PROBE for f in found)
        paths = sum(f.path_found for f in found)
        summary = (
            f"{len(found) - nothing} endpoints answered ({paths} reachable, {len(found) - nothing - paths} not); "
            f"{nothing} resources have no public name or address to probe; "
            f"{len(unanswered)} unanswered (unobserved, G7); probe allowlisted: {allow}."
        )
        report.set_summary(summary)
        report.info(_SITE_DONE, "BATCH_SUBMITTED", summary)
