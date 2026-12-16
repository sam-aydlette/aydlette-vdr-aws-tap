"""TAP Aydlette VDR AWS adapter AppConfig."""

from tap_plugins.base import TapPluginConfig


class AydletteVdrAwsConfig(TapPluginConfig):
    """No models of its own: collectors that write aydlette_vdr's declarations and observations, and compliance_core
    findings, from aws_core."""

    def ready(self) -> None:
        super().ready()
        from tap_cares.registry import register_collector

        from tap_plugin.aydlette_vdr_aws.collectors.aws_findings.collector import AwsFindingsCollector
        from tap_plugin.aydlette_vdr_aws.collectors.aws_observer.collector import AwsObserverCollector
        from tap_plugin.aydlette_vdr_aws.collectors.outside_in.collector import AwsOutsideInCollector
        from tap_plugin.aydlette_vdr_aws.collectors.site_decisions.collector import SiteDecisionsCollector

        register_collector(
            key="aws_observer",
            scope="aydlette_vdr_aws",
            cls=AwsObserverCollector,
            name="Aydlette VDR AWS Observer",
            description=(
                "Turns aws_core's nodes into the vulnerability-evidence method's inputs: component declarations from "
                "resource tags, inside-out internet-path observations and configured flows. Reads the grid, calls no AWS "
                "API and needs no credential; run it after each aws_core sweep."
            ),
        )
        register_collector(
            key="outside_in",
            scope="aydlette_vdr_aws",
            cls=AwsOutsideInCollector,
            name="Aydlette VDR AWS Outside-In Probe",
            description=(
                "Probes every internet endpoint aws_core knows (CloudFront, API Gateway, Lambda URLs, Cognito domains, "
                "load balancers, S3) with one TLS connection and one GET, and records whether a path from the internet "
                "exists, attributed by hostname. No credentials, no AWS API. Run it at least daily (REQ-IRV-3)."
            ),
        )
        register_collector(
            key="aws_findings",
            scope="aydlette_vdr_aws",
            cls=AwsFindingsCollector,
            name="Aydlette VDR AWS Findings",
            description=(
                "Turns the Security Hub control findings aws_core holds into compliance_core findings, each carried by "
                "the resources it concerns, so the vulnerability-evidence method evaluates them. Reads the grid, calls "
                "no AWS API and needs no credential; run it after each aws_core sweep."
            ),
        )
        register_collector(
            key="site_decisions",
            scope="aydlette_vdr_aws",
            cls=SiteDecisionsCollector,
            name="Aydlette VDR Decision Register",
            description=(
                "Reads a provider's decision register (one JSON document over HTTPS) and writes each in-force decision "
                "as a disposition on the open findings it covers, deleting those the register no longer holds. No "
                "credentials, no AWS API. Run it after aws_findings."
            ),
        )
