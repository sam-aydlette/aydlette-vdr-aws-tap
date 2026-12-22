# aydlette-vdr-aws-tap

The AWS adapter for [aydlette-vdr-tap](https://github.com/sam-aydlette/aydlette-vdr-tap), which implements the method in
[Vulnerability Evidence as a Product](https://samaydlette.com/research/vulnerability-evidence.html). The core holds the
method and is vendor-neutral. This plugin is the prescriptive part for AWS: it says which tags to set, and turns
aws_core's facts into the core's declarations and observations.

Three collectors. Run them after each aws_core sweep. An observation older than the profile's freshness window (at most a
day) fails G7.

* `aydlette_vdr_aws:aws_observer`, inside-out. It reads aws_core's nodes on the grid and calls no AWS API, so it needs
  no credential.
* `aydlette_vdr_aws:outside_in`, outside-in (REQ-IRV-3). It sends one unauthenticated HTTPS `GET` to each endpoint
  aws_core knows of, from wherever TAP runs. See [Outside-in](#3-observe-outside-in).

* `aydlette_vdr_aws:aws_findings` turns the Security Hub control findings, GuardDuty findings and IAM Access Analyzer
  findings aws_core holds into the findings the method reads, and marks observed exploitation from GuardDuty's detected
  threats. It also reads only the grid. See [Findings](#4-findings).

* `aydlette_vdr_aws:site_decisions` reads a provider's decision register (one JSON document at an HTTPS URL) and writes
  each in-force decision as a disposition on the open findings it covers. A decision the register drops is deleted on
  the next run. Run it after `aws_findings`. Its run configuration fits it to the provider's register, so no provider's
  conventions are in code: `field_names` (the register's own field names), `kinds` (its words for a disposition),
  `in_force` (the status values that apply) and `match` (which finding a value in a record names). `decisions.py`
  documents the format and each setting. For example, a register that lists bare Security Hub control ids under
  `applies_to.check_ids` needs one rule:
  `{"field": "applies_to.check_ids", "finding": "vuln_id", "equals": "aws-securityhub:{value}"}`.

A collector added by an upgrade appears in a running session only after `manage.py reconcile_collectors`.

The method evaluates `compliance_core` findings. Without a source of those it returns no rows: on AWS that is this
collector for Security Hub controls, GuardDuty and Access Analyzer, and aws_core's own Inspector projection for CVEs.

## Who owns what

This adapter turns what TAP's AWS collector (aws_core) put on the grid into the core's declarations, observations and
findings. It reads no AWS account and holds no credential of its own; only two collectors make requests: the outside-in
probe, to the provider's own public endpoints, and `site_decisions`, to the provider's decision register. The rest
belongs to others:

| Owner | Owns |
|---|---|
| The provider | Its tags (or the mapping from its own tag names), its decision register, the AWS scanners it turns on and pays for |
| TAP and aws_core | Reading the AWS accounts, the credential, the grid, schedules and run records, signing the outputs |
| aydlette-vdr-tap | Rating the findings and writing the outputs |
| A trust center | Publishing the signed outputs. It never reads this plugin |

## Quickstart

[`examples/aws-provider.boot.json`](examples/aws-provider.boot.json) is a TAP boot record for a provider on AWS: the
two plugins with exactly the plugins they read, pinned, one run configuration for aws_core's sweep and one naming the
governed profile, and the collectors in the order they must run. TAP's `manage.py boot --profile <name> --check`
resolves it. It pins the v0.7.1 releases of both plugins and fedramp_20x_vdr 0.6.0. Every plugin is pinned by
commit except this adapter, which is pinned by its tag: a release cannot name its own commit. To adopt it:

1. Copy it into your TAP installation's `boot/`, set the regions, and give aws_core a read-only credential. If your
   resources already carry your own classification tags, map them in the observer's configuration ("Your own tags").
2. Copy the `aydlette-starter` profile under your own `profile_id`, govern it, and name it in the evaluations
   configuration.
3. Boot. The first run rates every finding. What is missing is rated as the worst case and listed by the coverage
   Searches: `aydlette-aws-coverage` proposes tags for each resource an observer saw (section 5), and `aydlette-coverage`
   gives a check register to fill in.
4. Tag the resources in your IaC, publish the decided check register, and point `aydlette_vdr:check_records` at it.
   Each rerun decides more findings on evidence.

Add a scanner plugin for CVE findings beyond Amazon Inspector: the method rates every open finding in
`compliance_core`. grype's are tested with it (aydlette-vdr-tap's `test_grid_grype.py`); grype writes no detection time
or severity, so those findings' clocks start at first evaluation and their impact is the worst case until vuln_mosaic
fills the advisory's vector.

## 1. Declare: the tag schema

Set these in the same Terraform or CloudFormation that creates the resource (`tags.py`).

| Tag | Values | Becomes |
|---|---|---|
| `ExposureIntent` | `public-edge`, `public-backed`, `internal` | exposure intent. This or `InternetReachable` is required; with neither, G5 fails |
| `InternetReachable` | `true`, `false` | exposure intent when `ExposureIntent` is absent (below) |
| `ExposureRationale` | one sentence | its rationale (REQ-IRV-1) |
| `DataSensitivity` | `public`, `internal`, `pii`, `cui`, `pii+cui` | data class. Required: missing fails G5 |
| `MissionCriticality` | `critical`, `high`, `moderate`, `low` | criticality tier; missing is read as critical |
| `MissionCritical` | `true`, `false` | older flag, read only without `MissionCriticality` (below) |
| `AgencyScope` | `none`, `one`, `many` (`single`, `multi` read as `one`, `many`) | agency scope; missing is read as many |
| `DataClassifiedBy` | a role | who classified the data; missing is published as not recorded |
| `CriticalityJudgedBy` | a role | who judged criticality; until it is recorded, a tier raised by what the resource can act on is queued |
| `Component` | an inventory or template id | one declaration shared by every resource with the same value (REQ-IRV-7) |
| `ReceivesFrom` | space-separated `sender:flags` | the declared flows into this component and what each carries (REQ-IRV-8, REQ-PAI-5) |
| `FlowMetadataReason` | one sentence | why this component's `metadata` flows carry no data flags |

`ReceivesFrom` names each sender by its `Component` value, or by its ARN, followed by the data flags the flow carries
(joined with `+`) or by `metadata`. For example, `ReceivesFrom = "site-cdn:public api-gw:pii+cui nightly-rule:metadata"`.
Entries are separated by spaces because AWS tag values allow no commas or semicolons. A sender with no flags, or a
`metadata` flow without `FlowMetadataReason`, fails G5, because every declared flow must state what it carries. A
declared public flow is what makes a public-backed component consistent when no observer finds a direct path to it.

`InternetReachable` says whether the internet is meant to reach the resource. The observers check it like any
declaration. When `ExposureIntent` is absent, `false` reads as `internal`. `true` does not say which public intent is
meant, so the type decides. A front door (CloudFront, an API Gateway API, stage or custom domain, a load balancer, a
Cognito user pool, a Lambda function URL) is `public-edge`. Anything else is `public-backed`, reached through a front
door. The declaration's note records that. Set `ExposureIntent` to override the type's answer.

When both are set, `ExposureIntent` is the statement and `InternetReachable` is checked against it. Two pairs
contradict, and the declaration then has no intent and fails G5: `false` with `public-edge`, and `true` with `internal`.
`false` with `public-backed` is consistent: a backed component is reached through a front door and has no direct path,
which is how an inventory that tags direct reachability describes a bucket only its CDN reads.

`MissionCritical` is read only when `MissionCriticality` is absent: `true` is `critical`, and `false` states no tier,
which the method reads as critical. The declaration's note says so. A value outside the vocabulary is dropped and reported, never coerced.

Resources sharing a `Component` that disagree on intent or data class get no intent or data (G5) and a note naming the
disagreement.

### Your own tags

A provider that already tags its resources need not retag them. The observer's configuration names your tag key for
any schema key, and maps your values onto the schema's:

```json
{"tag_schema": {
  "keys":   {"DataSensitivity": "data-classification", "MissionCriticality": "tier"},
  "values": {"DataSensitivity": {"Confidential": "pii", "Public": "public"},
             "MissionCriticality": {"Tier 1": "critical", "Tier 2": "high"}}
}}
```

A renamed key is read only under your name. Values match without regard to case. A value you don't map is read as it
stands: the schema's own values always work, and anything else is refused and reported (G5), never matched to the
nearest one. Each declaration's note names every key and value read through the mapping. `aydlette-aws-coverage` reads
tags under the same mapping, and its proposals name your keys.

The observer is configurable, so TAP lets no plugin seed its configuration: a boot record gives it one under
`configurations`, with settings `{}` for the schema's own names (see `examples/aws-provider.boot.json`). The observer
reads every account on the grid in one run, so give it exactly one configuration. With more than one it refuses to
run, since each run would delete the declarations the other wrote.

## 2. Observe: inside-out rules

Each rule answers whether a request from the internet can reach a resource directly (`observe.py`). A type no rule
covers gets no answer, so it shows as G7 rather than as a guess.

| Resource | Path when | Rule |
|---|---|---|
| any resource | its resource policy allows any principal without a condition | public-resource-policy |
| CloudFront distribution | enabled | cloudfront-enabled |
| API Gateway HTTP API | the default execute-api endpoint is not disabled | apigw-execute-api-endpoint |
| API Gateway REST API | the endpoint type is not PRIVATE | apigw-rest-endpoint-type |
| API Gateway stage | its API's answer | apigw-stage-of-api |
| Lambda function URL | it exists | lambda-function-url |
| Lambda function | it has a function URL | lambda-url-or-invoker |
| Cognito user pool | always (its auth endpoints are public) | cognito-public-endpoints |
| ALB / ELB | scheme internet-facing | lb-scheme |
| EC2 instance | public IP and a security group open to 0.0.0.0/0 or ::/0 | ec2-public-ip-open-sg |
| S3 bucket | block public access off and a public policy | s3-public-policy |
| IAM user | it has a console password (the sign-in page is on the internet); no answer when the login profile was not read | iam-console-password |
| DynamoDB, KMS, Secrets Manager, SQS, SNS, IAM, EventBridge, and other API-only types | never, unless the resource policy is public | aws-api-only |

KMS keys and DynamoDB tables carry a resource policy aws_core does not collect, so the rules give them no answer.
IAM Access Analyzer does analyse those policies. Where an external-access analyzer in the resource's account and region
is active, has no archive rule, had all its active findings read and reports nothing for the resource, the observer
writes "no path" (method `access-analyzer-no-finding`). If any of that does not hold, the resource stays unobserved.

Configured flows: each CloudFront origin to its S3 bucket or API Gateway API, each `INVOKES_LAMBDA` edge, and each load
balancer to the instances, functions and load balancers it routes to, through its listeners, rules and target groups. A
target registered by IP address gets no flow, because aws_core draws no edge to it.

Unauthenticated ingress (`unauth-ingress`): whether a request can reach a resource without authenticating. It backs the
method's Modified Privileges Required.

| Resource | Unauthenticated when | Rule |
|---|---|---|
| API Gateway HTTP API, or a stage of one | any route's authorization type is NONE, or a JWT route's user pool lets anyone sign up | apigw-route-auth |
| Lambda function | its function URL's auth type is not AWS_IAM, or an HTTP API that invokes it has a NONE route | lambda-ingress-auth |

A JWT route counts as authenticated only when its issuer is a Cognito user pool on the grid with admin-only sign-up
(`AllowAdminCreateUserOnly`). No answer where a request may go unseen: route authorization types not read, a JWT issuer
that is not such a pool or whose sign-up setting was not read, a REST API invoker, or a function that
only AWS services invoke (its input is what it fetches). aws_core does not collect a function's resource policy, and the
evidence says so.

Access (`access`): who holds access to an IAM role or a customer-managed policy. It backs a check record whose
precondition is a credential: the finding is LEV if any holder has an open LEV finding.

| Resource | Holders | Rule |
|---|---|---|
| IAM role | every principal its trust policy names: a user or role by ARN, or the resources aws_core shows assuming it through a trusted service | iam-role-trust |
| Customer-managed policy | the users, roles and groups it is attached to, a group standing for its members; one observation with no holder when nobody holds it | iam-policy-attachments |

Both are also held by every user, role or group whose own identity policies, attached or inline, allow an action that
changes the role or policy or acts through it (`iam:PassRole`, `iam:CreatePolicyVersion`), and by whoever holds a holder.
Conditions and Deny statements are not read, which can only add holders.

Only a complete answer is emitted, and this needs aws_core 0.11.1 or later. While any user's, role's or group's
permissions were not all read, no role or policy gets an answer, and the run names each one and the reason. An
AWS-managed policy is such a reason: aws_core does not collect its document, and every service-linked role carries one.
A role GitHub Actions can assume is held by the repository its trust policy names, when github_core (optional) has put
that repository on the grid with its code scanning and Dependabot alerts read. Who can change the repository is not read.
A role that trusts any other identity provider, or a repository that is not there, an account, a wildcard, or a service with no
assuming resource on the grid gets no observation, and neither does anything it holds, or a policy whose attachments on
the grid do not match its AttachmentCount. A finding on such a role or policy stays LEV. Holders from S3, KMS and
DynamoDB resource policies are not read.

## 3. Observe: outside-in

`outside_in.py` sends one TLS `GET` to each hostname, with SNI set so a result behind a shared edge is attributed to its
hostname (REQ-IRV-11). It does not verify certificates, reads at most 512 bytes and sends no credentials.

| Resource | Hostnames probed |
|---|---|
| CloudFront distribution | its domain name and every alias |
| API Gateway API, and each stage | the execute-api endpoint |
| Lambda function URL, and its function | the URL's host |
| Cognito user pool with a domain | `<domain>.auth.<region>.amazoncognito.com/login` |
| ALB / ELB | its DNS name |
| S3 bucket | `s3.amazonaws.com/<bucket>/`, then the region S3 names in its redirect |

Any HTTP answer is a path. Three answers are no path: S3's `AccessDenied`, execute-api's 403 `Forbidden` (a disabled
default endpoint), and a name that does not resolve or a refused connection. Anything else (a timeout, an unreachable
network, an unfollowed redirect) is no answer. The component stays unobserved and G7 shows it. A broken network never
lowers a rating. Set `AYDLETTE_VDR_PROBE_ALLOWLISTED=true` when the probe's address is allowlisted by the system it
probes, so its "path" results are flagged (REQ-IRV-11).

A resource with no public name or address has nothing to probe, and that is its outside-in answer: no path (method
`outside-in-nothing-to-probe`). It is given only where aws_core's facts show there is none: a type reached only through
the AWS API, a Lambda function with no function URL, and an EC2 instance with no public IPv4 or IPv6 address. It is
dated by when aws_core read the resource, so it goes stale with the sweep. The method needs it to rate a resource
nothing declares: such a resource is not reachable only when both observers cleared it (REQ-IRV-1).

Not covered here: flow telemetry such as VPC Flow Logs, and Network Access Analyzer findings, which aws_core stores only as raw JSON today.

When a tag or resource is removed, the next observer run deletes the declaration and declared flows it gave, and a
resource that leaves a `Component` stops being declared by it. Inside-out and outside-in observations of a removed
resource are not deleted; they go stale and fail G7.

## 4. Findings

`findings.py` converts each Security Hub control finding into a `compliance_core` finding.

| Security Hub | Becomes |
|---|---|
| compliance FAILED, record ACTIVE, workflow not RESOLVED | an open finding; anything else is resolved |
| each resource the finding concerns (`CONCERNS_RESOURCE`) | the finding's carrier, which is how the method finds its declaration |
| the control id, for example `S3.8` | a vulnerability record `aws-securityhub:S3.8` with no vector |
| the severity label | finding facts, read by the profile's severity fallback |
| first observed | the detection time the clock starts from |

A control is a check, so it has no prediction score. The method reads it as likely exploitable unless a governed check
record (`aydlette_vdr__check_record`) keyed to the control is in force and nothing upstream meets its precondition. Its
impact comes from the severity label unless that record carries a vector. The adapter seeds one record per Security Hub
control seen on samaydlette.com's account as a proposal (`grift/check-records.grift.json`): each names a precondition and
why, and none is in force until someone fills in `decided_by`, `decided_on` and `review_by`. A finding
suppressed in Security Hub stays open: the method closes a finding only through its own dispositions, which name who
decided and when it is reviewed. Findings that other products forward into Security Hub are skipped.

GuardDuty and IAM Access Analyzer findings are read from their own nodes, so each is written once.

| Source | Check id | Open | Severity | Detected |
|---|---|---|---|---|
| GuardDuty finding | `aws-guardduty:<finding type>` | always: GuardDuty has no resolved state | its label | first seen |
| Access Analyzer finding | `aws-access-analyzer:<finding type>` | until its status is RESOLVED | none, so the worst case | created |

Archiving either one in AWS does not close it, for the same reason as a suppressed control. Neither has a seeded check
record, so both are likely exploitable until someone decides one.

GuardDuty is also the exploitation signal. A finding whose type does not start with `Policy:` is a detected threat. Every
finding carried by the resource it concerns, or by another resource of the same declared component, gets finding facts
saying exploitation was observed, and the method rates it likely exploitable. That includes Inspector's findings. A
`Policy:` type reports a setting or a use of credentials, so it is a finding and no signal. The mark is deleted on the
first run after GuardDuty stops reporting the threat. Archiving does not remove it.

Access Analyzer is also a second inside-out observer (see [Observe](#2-observe-inside-out-rules)): a resource with an
external-access finding gets a second observation, a path when any finding is public and no path when none is. A
resource with no finding gets one only where the analyzer is shown to cover it, which today is a KMS key or a DynamoDB
table under the conditions in that section. Elsewhere the absence of a finding does not show the analyzer covers the
resource, so it gets none.

## 5. Coverage

The Search `aydlette-aws-coverage` adds what only the AWS side knows to aydlette_vdr's `aydlette-coverage`:

* **Tags by resource type.** For each aws_core type: resources, how many an observer rule covers, how many carry
  declaring tags, and how many carry each tag in the schema. A tag the adapter defaults shows here, though not in the
  core Search. A missing `AgencyScope`, for example, is read as many agencies.
* **Tag proposals.** For each resource an observer looked at that carries no declaring tag: the tags to add, as a map
  and a Terraform `tags` block. `ExposureIntent` is what the fresh observations alone show, the reading the method
  already gives an undeclared resource; with no such reading it is a placeholder. `DataSensitivity`,
  `MissionCriticality` and `AgencyScope` are placeholders naming their values, which the parser refuses if applied
  unedited. The free-text tags (`ExposureRationale`, `DataClassifiedBy`, `CriticalityJudgedBy`) are named under
  `also_set` and left out, because any text would read as an answer. A person completes and applies them.
* **AWS sources.** For IAM Access Analyzer, Config (recorder and conformance packs), Security Hub, GuardDuty, Inspector,
  VPC Flow Logs, Network Access Analyzer and Organizations tag policies: whether each is on in the account (aws_core holds
  a node for it), and whether this adapter reads it yet.

## Layout

* `tags.py`, `observe.py`: pure, no Django; `tests/test_rules.py` runs them with
  `uv run --no-project --python 3.14 --with pytest python -m pytest tap_plugin/aydlette_vdr_aws/tests/`.
* `build.py`: the GRIFT documents, pure.
* `outside_in.py`: targets, the probe and its verdicts, pure (the probe is injectable for tests).
* `coverage.py`: tags by resource type and the AWS sources, pure; `searches/aws_coverage.py` runs it on the grid.
* `findings.py`: Security Hub, GuardDuty and Access Analyzer findings as the method's findings, and GuardDuty's threats
  as observed exploitation, pure.
* `collectors/aws_observer/`, `collectors/outside_in/`, `collectors/aws_findings/`: read aws_core nodes, write one GRIFT
  batch each through `submit_grift`.

## Specification and contributing

[`specs/spec-aydlette-vdr-aws-v0.md`](specs/spec-aydlette-vdr-aws-v0.md) maps every requirement to the code and the test that proves it. [`CONTRIBUTING.md`](CONTRIBUTING.md) defines when a change, a release and the method are done.

## Known validator failures

`validate_plugin --repo --strict` fails two checks on this repository.

"Repository carries release-please config + manifest (optional)": this repository has no release-please configuration.
TAP calls the check optional, and `--strict` fails it all the same.

"Third-party dependencies are pinned to exact versions": TAP exempts a dependency on another plugin from the exact-pin rule only when the CI record installs it from
the `unified-systems-com` organization, and this plugin depends on
[aydlette-vdr-tap](https://github.com/sam-aydlette/aydlette-vdr-tap), which is published elsewhere. The CI record pins
that dependency by commit, so nothing floats. The check will pass once TAP accepts
plugin dependencies from other owners.

## How this was made

Code and tests written with Claude Code (Claude Opus 5.5); method, design decisions and review by Sam Aydlette.

## License

Code: [Apache-2.0](LICENSE). Documentation, including the method's tables restated here:
[CC BY 4.0](LICENSES/CC-BY-4.0.txt). Use it freely, with attribution to Sam Aydlette,
[Vulnerability Evidence as a Product](https://samaydlette.com/research/vulnerability-evidence.html). See [NOTICE](NOTICE).
