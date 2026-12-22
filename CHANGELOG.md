# Changelog

## 0.7.1

Runs on aydlette_vdr 0.7.1. Ratings can get stricter on a grid with load balancers, and flows no declaration names are
queued for each of their targets.

- A load balancer's targets are flows from it (REQ-IRV-8; flows-7). The observer follows each Application, Network,
  Gateway and Classic Load Balancer through its listeners, rules and target groups, and through a load balancer behind
  it, to the instances, functions and load balancers it routes to. An instance with no public address behind an
  internet-facing load balancer now reads public-backed. Before, both observers said it had no path and it was rated
  not reachable.
- With aydlette_vdr 0.7.1, an instance tagged internal behind such a load balancer fails G4, even when nothing declares
  the load balancer.
- Proven on a test grid. The real account the release ran against has no load balancer: its 36 open findings rate the
  same under the 0.7.0 and 0.7.1 core.
- Known limit: a target registered by IP address gets no flow, because aws_core draws no edge to it. An instance
  registered that way can still read as having no path.
- CI and the quickstart (`examples/aws-provider.boot.json`) pin aydlette_vdr 0.7.1.

## 0.7.0

Runs on aydlette_vdr 0.7.0 and fedramp_20x_vdr 0.6.0, so the floor is now TAP 0.8.0. No change to what this adapter collects
or writes.

- Tested on the 0.7.0 stack: CI pins aydlette_vdr 0.7.0, fedramp_20x_vdr 0.6.0, compliance_core 0.9.9 and
  computing_core 0.16.3.
- Quickstart (`examples/aws-provider.boot.json`) installs aydlette_vdr 0.7.0 and fedramp_20x_vdr 0.6.0, so a provider
  gets the core's analysis records: reachability handed over only where the observers back it, and every exposure
  without such a record listed with the reason.
- The quickstart pins this adapter by its tag (`v0.7.0`) and every other plugin by commit: a release cannot name
  its own commit.

## 0.6.0

- Access holders read aws_core's identity policy data (aws_core 0.11.1, unified-systems-com/aws-core-tap#358). A
  role, user, group or customer-managed policy is held by whoever an identity policy lets act on it: an attached
  customer-managed policy or an inline policy that allows an action that changes it or acts through it, by AWS's own
  list of which IAM and STS actions act on what. Whoever may attach policies holds every policy. A policy
  attached to a group is held by the group's members. Holders are closed over all of these.
- No access answer is given while any user's, role's or group's permissions were not all read, and the run names each
  one with its reason. This replaces the fixed switch that withheld every answer.
- The collector reads which principals' inline policies were listed to the end from the completeness statement of
  aws_core's last run.
- The CI record moves to aws_core 0.11.1 and the releases that run beside it.
- A removed tag, or a resource that is gone, takes its declaration, its declared flows and its component memberships
  off the grid on the next run, and the run counts them (tags-9). Before, they stayed on the grid.
- `aydlette-aws-coverage` proposes tags (`info.tag_proposals`) for each observed resource that carries no declaring
  tags: the exposure the observations alone show, and a placeholder naming the values for each tag a person must
  decide. The tag parser refuses every placeholder, so one applied unedited is reported, never read as an answer
  (aws-coverage-5).
- The spec maps the FedRAMP rules the adapter serves to its criteria.
- `examples/aws-provider.boot.json` and a README quickstart for a provider on AWS.
- A provider's own tags declare its components (tags-11). The AWS observer is now configurable: its `tag_schema`
  setting names the provider's tag key for any schema key and maps its values onto the schema's. **Breaking:** TAP
  lets no plugin seed a configurable collector's configuration, so a boot record that fires the observer must give it
  one under `configurations` (settings `{}` keeps the schema's own names), and a grid holds exactly one: with more
  than one, the observer refuses to run.
- Several AWS accounts share one grid: a test puts two accounts with the same function name and the same failing
  check side by side, and each keeps its own declarations, flows, observations and ratings (batch-5).
- Known limits. AWS-managed policy documents are not collected (unified-systems-com/aws-core-tap#364), so a principal
  that carries one is unread. Every service-linked role carries one, so a live run still withholds every access answer
  and every credential precondition stays LEV.
- A role GitHub Actions can assume is held by the repository its trust policy names, when github_core has put that
  repository on the grid with its code scanning and Dependabot alerts read. github_core is optional.
- Every access observation on a target carries the oldest read among its holders, so they go stale together.
- `requires_tap` is now 0.7.1, the floor of aws_core 0.11.1.

## 0.5.0

Follows aydlette_vdr 0.5.0 as it tracks the paper's 2026-12-16 revision. Requires TAP 0.7.0 or later, aydlette_vdr
0.5.0, aws_core 0.10.4, compliance_core 0.9.2 and computing_core 0.13.0. No migration.

- The outside-in observer answers "no path" for a resource with no public name or address to connect to (method
  `outside-in-nothing-to-probe`). It answers only where aws_core's facts show there is none: a type reached only
  through the AWS API, a Lambda function with no function URL, and an EC2 instance with no public IPv4 or IPv6
  address. The answer is dated by when aws_core read the resource, so it goes stale with the sweep. Any other resource
  without an endpoint still gets no answer.
- With that answer, a resource nothing declares can be cleared by both observers, which the method now requires before
  it rates such a resource not reachable (REQ-IRV-1; T91).
- The probe's run summary counts these answers apart from the endpoints it probed.
- The CI record installs aydlette_vdr from its `v0.5.0` tag.

## 0.4.0

Adds two finding sources, a second inside-out observer and a reader for a provider's decision register. Requires TAP
0.7.0 or later, aydlette_vdr 0.4.0, aws_core 0.10.4, compliance_core 0.9.2 and computing_core 0.13.0. No migration.

- GuardDuty and IAM Access Analyzer findings become the method's findings, beside Security Hub's. Each is read from its
  own node, so none is written twice. Archiving one in AWS does not close it.
- A GuardDuty finding that is a detected threat marks every finding on the same resource or declared component as
  exploited, which the method rates likely exploitable. A `Policy:` type is a finding and no signal. The mark is
  deleted on the first run after GuardDuty stops reporting the threat.
- Access Analyzer is a second inside-out observer. A resource with an external-access finding gets a path when any
  finding is public and no path when none is.
- A KMS key or DynamoDB table with no finding gets "no path" (method `access-analyzer-no-finding`), but only when an
  active account or organization analyzer in the same account and region was read in full, has no archive rule, and
  both it and the resource have a read time. Otherwise the resource stays unobserved (G7).
- A new collector, `site_decisions`, reads a provider's decision register over HTTPS and writes each in-force decision
  as a disposition on the open findings it covers. A decision the register drops is deleted. Field names, disposition
  words, in-force status values and the matching rules are run-configuration settings, so no register's conventions
  are in the code.
- The CI record installs aydlette_vdr from its `v0.4.0` tag.

Known limits, none of them new:

- Access answers are still withheld until aws_core collects identity policies (aws-core-tap#358). A configuration
  finding whose check record names a credential or account precondition therefore stays likely exploitable, even with
  the record decided.
- The "no finding" rule needs an analyzer in the resource's own region. A resource in a region with no analyzer stays
  unobserved.

## 0.3.0

Moves the adapter to TAP 0.7 and closes the adapter's gaps from the 2026-12-12 review. Requires TAP 0.7.0 or later,
aydlette_vdr 0.3.0, aws_core 0.10.4, compliance_core 0.9.2 and computing_core 0.13.0. Access answers are withheld until
aws_core collects identity policies (aws-core-tap#358).

- Access answers are withheld: aws_core does not collect identity-policy documents, inline policies or group
  membership (aws-core-tap#358), so holders read from trust policies alone can be too few. Credential preconditions
  stay unresolved, which the method reads as LEV. The run counts the roles and policies withheld, and deletes the
  access answers earlier runs gave, so none is left for a decided credential record to read.
- An inside-out observation is dated by the oldest time aws_core last read the resources it rests on (the grid's
  `last_observed_at`), not by the observer's run, so facts from a stale sweep fail G7 instead of reading as fresh.
- The observer no longer answers "no path" where it did not read what could open one. No answer (G7) for a bucket
  whose policy read failed or whose ACLs are not ignored, an HTTP API whose default endpoint is off (a custom domain
  may serve it), an instance whose security groups are not on the grid, and the types whose resource policy aws_core
  does not collect (KMS, DynamoDB, Secrets Manager, Kinesis, ECR). It now reads an SNS topic's policy from its
  attributes, AWS's own bucket-policy evaluation, an instance's groups from its configuration (the edge it read was
  never emitted) and IPv6 addresses, and treats a role any AWS principal can assume as a path.
- The outside-in probe also targets REST APIs, each API stage at its own path, custom domain names and EC2 instances
  with a public IP. An instance refusing port 443 gets no answer, not "no path".
- Tags declare the method's new impact inputs. `MissionCriticality` (critical, high, moderate, low) is the criticality
  tier; the older `MissionCritical=true` reads as critical and `false` as no tier, which the method reads as critical.
  `AgencyScope` is none, one or many, and single and multi are read as one and many. Resources sharing a `Component`
  take the highest tier and the widest scope. Needs aydlette_vdr with migration `0003_criticality`.

Configuration findings get LEV or NLEV from check records and the holders on the grid, as aydlette_vdr's "When the flaw
is a setting" requires.

- Access observations: who holds an IAM role (its trust policy, and the resources aws_core shows assuming it) or a
  customer-managed policy (what it is attached to, and whoever holds that). Only complete answers are emitted. A role
  trusted by an identity provider, an account, a wildcard or only an AWS service gets none, so its findings stay LEV.
- An IAM user with a console password has an internet path. A console user tagged internal now fails G4.
- `grift/check-records.grift.json` seeds one check record per Security Hub control failing on samaydlette.com's account,
  each a proposal with a precondition and its rationale. None is in force until a provider decides it.
- Docs name `aydlette_vdr__check_record`, which replaces `aydlette_vdr__check_vector`.
- Requires TAP 0.7.0: the run configurations' CARES dimension key is `tap.cares`, and the three collectors take the
  run context (`run(self, ctx)`) and declare no scopes.

## 0.2.0

Moves the adapter to TAP 0.6. Requires TAP 0.6.1 or later, aws_core 0.10.2, aydlette_vdr 0.2.0, compliance_core 0.9.0
and computing_core 0.13.0. A grid built on an earlier TAP cannot be upgraded in place.

- Each of the three collectors runs through a run configuration the plugin seeds.
- The seed bundle is GRIFT format 1, and collectors stamp each batch with the grid's own header.

## 0.1.0

The first release: the AWS adapter for
[aydlette-vdr-tap](https://github.com/sam-aydlette/aydlette-vdr-tap).

- Declarations from resource tags.
- Inside-out observations of internet paths, configured flows and unauthenticated ingress, from aws_core's nodes.
- An outside-in probe of each internet endpoint.
- Security Hub control findings converted into the findings the method reads.
- The `aydlette-aws-coverage` Search: tags by resource type, and which AWS sources are on.

The README's rule tables say which resource types are covered. Requires TAP 0.4.3 or later and aws_core 0.8.4 or
later.
