"""The outside-in collector: probe every internet endpoint aws_core knows, from where this collector runs (REQ-IRV-3).

Unlike the inside-out observer it touches the network: one TLS connection and one GET per hostname, no credentials, at
most 512 bytes read (outside_in.py). It calls no AWS API. Run it at least daily, from an address that is not on the
system's allowlists; set AYDLETTE_VDR_PROBE_ALLOWLISTED=true where it is, so the results say so (REQ-IRV-11).
"""

from __future__ import annotations

from datetime import UTC, datetime

from tap_cares.collectors import CollectorBase

from ... import outside_in
from ...build import build_outside_in
from ..aws_observer.collector import load_resources

_SITE_STARTED = "a1f3"
_SITE_DONE = "a1f4"
_SITE_NOTHING = "a1f5"
_SITE_UNANSWERED = "a1f6"


class AwsOutsideInCollector(CollectorBase):
    """Probes aws_core's internet endpoints from outside and records what answered."""

    def run(self) -> None:
        self.record_info(_SITE_STARTED, "RUN_STARTED", "Reading aws_core endpoints.")
        self.declare_no_surfaces()
        resources, edges = load_resources()
        found, unanswered = outside_in.observe_all(resources, edges)
        if not found and not unanswered:
            self.summary = "No internet endpoints in aws_core's nodes: nothing to probe."
            self.record_info(_SITE_NOTHING, "NOTHING_TO_DO", self.summary)
            return
        allow = outside_in.allowlisted()
        if found:
            self.submit_grift(build_outside_in(resources, found, datetime.now(UTC), allowlisted=allow))
        for item in unanswered:
            self.record_warn(_SITE_UNANSWERED, "PROBE_UNANSWERED", f"No answer, left unobserved: {item}")
        paths = sum(f.path_found for f in found)
        self.summary = (
            f"{len(found)} endpoints answered ({paths} reachable, {len(found) - paths} not); "
            f"{len(unanswered)} unanswered (unobserved, G7); probe allowlisted: {allow}."
        )
        self.record_info(_SITE_DONE, "BATCH_SUBMITTED", self.summary)
