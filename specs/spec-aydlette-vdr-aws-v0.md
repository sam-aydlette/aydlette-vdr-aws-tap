# Aydlette VDR AWS Plugin Specification

**`aydlette_vdr_aws` is the AWS adapter for `aydlette_vdr`. It turns aws_core's facts into the method's inputs: declarations from resource tags, inside-out observations from rules over configuration, outside-in observations from a probe, and declared and observed flows. The method itself, and the paper requirements this adapter serves, are specified in aydlette-vdr-tap's `specs/spec-aydlette-vdr-v0.md`.**

## Plugin Identity

| Row | Value |
| --- | --- |
| Slug | `aydlette_vdr_aws` |
| Display name | `Aydlette VDR AWS` |
| Kind | Adapter. It reads `aws_core` nodes and edges and writes `aydlette_vdr` declarations, observations and flows. |
| Repository | `aydlette-vdr-aws-tap` (Apache-2.0 code, CC BY 4.0 docs) |

## Philosophy

The method is vendor-neutral; an adapter is where a platform's facts become its inputs. Declarations live where AWS teams already manage resources, as tags in infrastructure code. Observations come from aws_core's sweep, never from the adapter calling AWS. Every rule names what it read, and a rule that cannot answer says nothing: the gap shows as G7 rather than as a guess.

**Provenance markers.**
- *Documented:* the paper's Appendix A, as quoted in the core spec.
- *Observed:* samaydlette.com's AWS account through aws_core 0.8.2, in the r20x TAP session (2026-11-18 and 2026-11-19); and through aws_core 0.10.4 in the r70 TAP session (2026-12-10): the IAM trust policies and attachments the access rules read, and the failing Security Hub controls the check-record proposals cover.
- *Designed:* the tag schema, the rules and the probe.

## Goals

| # | Name | Description |
| --- | --- | --- |
| 1 | Declarations Where Teams Work | A resource declares its exposure and classification as tags in the code that creates it. |
| 2 | No Guesses | A rule that cannot answer emits nothing; a failed probe is never read as no path. |
| 3 | Read, Do Not Call | The adapter reads aws_core's grid; the only network call it makes is the outside-in probe. |
| 4 | Show The Gaps | Coverage shows which resources lack tags and which AWS sources are off or unread. |

## Reading This Spec

Statuses follow the core spec: an acceptance criterion is `Implemented` only when a test cites it with `@pytest.mark.spec`, `In Development` is built but untested, `Backlog` is not built.

## Requirements

| RID | Name | Status | Notes |
| --- | --- | :---: | --- |
| req-aydlette-vdr-aws-tags | [Declarations From Tags](#declarations-from-tags) | Implemented | ExposureIntent (or InternetReachable), DataSensitivity, MissionCriticality (or MissionCritical), AgencyScope and the deciders, as tags; bad values dropped and reported. |
| req-aydlette-vdr-aws-inside-out | [Inside-Out Rules](#inside-out-rules) | In Development | One rule per resource type over aws_core's facts; a rule that cannot answer emits nothing, never a guess. |
| req-aydlette-vdr-aws-flows | [Flows](#flows) | In Development | Configured flows (CloudFront origins, INVOKES_LAMBDA, load balancer targets) are observed; ReceivesFrom tags declare flows and what they carry. |
| req-aydlette-vdr-aws-access | [Access](#access) | Implemented | Who holds an IAM role or customer-managed policy, from trust policies, attachments, group membership and identity policy documents; no answer while any principal's permissions were not all read. |
| req-aydlette-vdr-aws-ingress | [Unauthenticated Ingress](#unauthenticated-ingress) | Implemented | Whether a request can reach a component without authenticating, from API Gateway route authorization, the token issuer's sign-up setting and function URL auth; answered only where every request is visible. |
| req-aydlette-vdr-aws-outside-in | [Outside-In Probe](#outside-in-probe) | Implemented | One TLS connection and one GET per internet endpoint, attributed by hostname; a failed probe is never read as no path; a resource with no public name or address has nothing to probe. |
| req-aydlette-vdr-aws-batch | [GRIFT Batches](#grift-batches) | Implemented | Stable identities across runs, every edge anchored in its batch, observations stamped with time and observer. |
| req-aydlette-vdr-aws-coverage | [AWS Coverage](#aws-coverage) | Implemented | `aydlette-aws-coverage`: tags by resource type, and which AWS sources are on and read. |
| req-aydlette-vdr-aws-findings | [AWS Finding Sources](#aws-finding-sources) | In Development | Security Hub, GuardDuty and Access Analyzer findings converted into the findings the method reads, Inspector findings through aws_core's projection, and GuardDuty's detected threats as observed exploitation; resource criticality still to come. |
| req-aydlette-vdr-aws-decisions | [Decision Register](#decision-register) | Implemented | A provider's decision register read over HTTPS and written as dispositions on the findings each decision covers; withdrawn decisions are deleted. |

### Declarations From Tags
----
RID: `req-aydlette-vdr-aws-tags`

Status: `Implemented`

A resource declares itself with tags set in the same Terraform or CloudFormation that creates it. `ExposureIntent` names the intent; when it is absent, `InternetReachable` (the tag samaydlette.com already uses) is read instead: `false` is internal, and `true` is public-edge for a type that is itself an internet front door and public-backed otherwise. When both are set, `ExposureIntent` is the statement and `InternetReachable` is checked against it: `false` with `public-edge` and `true` with `internal` contradict, and the declaration then has no intent and fails G5; `false` with `public-backed` is consistent, because a backed component has no direct path of its own. A value outside the vocabulary is dropped and reported, never coerced. Resources sharing a `Component` tag share one declaration (the template identifier of REQ-IRV-7); if they disagree, the declaration declares nothing and says why.

A provider's own tags declare its components without retagging: the observer's configuration names the provider's tag key for any schema key and maps its values onto the schema's (`tag_schema`). A key it renames is read only under the provider's name. A value it does not map is read as it stands, so the schema's own vocabulary always works and anything else is refused (G5), never matched to a near value. Every key and value read through the mapping is named in the declaration's note. The coverage Search reads tags and proposes them under the same mapping.

#### From the paper

- **REQ-IRV-1**: Every inventory component MUST declare exposure_intent as public-edge, public-backed or internal, with a one-sentence rationale, on the component, on its template, or through a published default for its type. A component with no declaration MUST be evaluated by observed reachability, MUST be IRV when no observer covers it, and MUST be queued.
- **REQ-IRV-7**: A resource created from a template MUST carry the template’s identifier and MUST inherit its exposure intent, classification and flows. A resource with neither a template identifier nor an exact match MUST be unresolved.
- **REQ-PAI-3**: Every component MUST declare its data classification (public, internal, or one or both of PII and CUI), and SHOULD declare its criticality (critical, high, moderate or low) and its agency scope (none, one or many). A missing data classification MUST fail G5. A missing criticality MUST be treated as critical, and a missing scope as many agencies. A component that holds PII or CUI MUST be rated critical. Each declaration MUST name who classified its data and who judged its criticality. A missing name MUST be published as not recorded.

#### Implementation

`tags.py` (pure); `build.py` (`build_document`, the declarations).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-aydlette-vdr-aws-tags-1 | The full tag set parses | Implemented | REQ-IRV-1:  | `test_full_tag_set_parses` |
| req-aydlette-vdr-aws-tags-2 | InternetReachable is intent when ExposureIntent is absent | Implemented | REQ-IRV-1:  | `test_internet_reachable_is_read_as_intent_when_exposure_intent_is_absent` |
| req-aydlette-vdr-aws-tags-3 | InternetReachable=true takes its kind from the type | Implemented | REQ-IRV-1:  | `test_internet_reachable_true_takes_its_kind_of_public_from_the_type` |
| req-aydlette-vdr-aws-tags-4 | ExposureIntent wins; a contradiction is reported | Implemented | REQ-IRV-1: `false` with `public-edge` and `true` with `internal` leave no intent and a reported problem; `false` with `public-backed` declares public-backed. | `test_exposure_intent_wins_and_a_contradiction_is_reported` |
| req-aydlette-vdr-aws-tags-5 | Bad values are dropped and reported | Implemented | REQ-PAI-3:  | `test_bad_values_are_dropped_and_reported` |
| req-aydlette-vdr-aws-tags-6 | Only tagged resources are declared | Implemented | REQ-IRV-1:  | `test_only_tagged_resources_are_declared` |
| req-aydlette-vdr-aws-tags-7 | A Component tag shares one declaration | Implemented | REQ-IRV-7:  | `test_resources_sharing_a_component_get_one_declaration` |
| req-aydlette-vdr-aws-tags-8 | A disagreeing Component declares nothing | Implemented | REQ-IRV-7:  | `test_a_component_whose_resources_disagree_declares_nothing_and_says_why` |
| req-aydlette-vdr-aws-tags-10 | The older tags never lower a rating | Implemented | REQ-PAI-3: `MissionCritical=true` is critical and `false` states no tier, read as critical; `AgencyScope` single and multi are one and many; `MissionCriticality`, where set, is the statement. | `test_the_older_tags_are_read_without_lowering_anything` |
| req-aydlette-vdr-aws-tags-11 | A provider's own tags declare its components | Implemented | REQ-IRV-1 asks for a declaration "on the component, on its template, or through a published default", not for a tag name. Through the observer's `tag_schema` setting, the provider's own keys and values become declarations, with each mapping named in the note; an unmapped value is refused, never guessed. Coverage counts and proposes tags under the same names. A grid holds one configuration: with more, the observer refuses to run rather than let two runs delete each other's declarations. | `test_a_providers_own_tag_names_and_values_are_read_through_its_schema`, `test_the_providers_own_tags_declare_its_components_through_the_observers_configuration`, `test_with_two_configurations_the_observer_refuses_to_run_and_deletes_nothing`, `test_coverage_reads_tags_and_proposes_them_under_the_observers_tag_schema` |
| req-aydlette-vdr-aws-tags-9 | Removed tags retire their declarations | Implemented | When a tag or resource is removed, its declaration and flows leave the grid on the next run, and a resource that leaves a component stops being declared by it. | `test_a_removed_tag_takes_its_declaration_flow_and_membership_with_it`, `test_a_resource_that_is_gone_takes_its_declaration_off_the_grid` (grid) |

### Inside-Out Rules
----
RID: `req-aydlette-vdr-aws-inside-out`

Status: `In Development`

Each rule answers one question for one type: can a request from the internet reach this resource directly? It reads aws_core's fields and configuration and names its rule and the facts it read. A type no rule covers gets no answer, so the component stays unobserved and G7 shows it.

#### From the paper

- **REQ-IRV-3** (beyond CR26): Inside-out collection MUST run against live state with read-only credentials on every deploy, before publication, and on a governed schedule between deploys of at least once a day. Outside-in probing MUST run at least once a day and never less often than the rules require machine-based verification. Neither MAY weaken a resource.

#### Implementation

`observe.py` (`internet_path`, pure); `collectors/aws_observer/`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-aydlette-vdr-aws-inside-out-1 | CloudFront enabled is a path | Implemented |  | `test_cloudfront_enabled_is_a_path` |
| req-aydlette-vdr-aws-inside-out-2 | A disabled execute-api endpoint gets no answer | Implemented | REQ-IRV-3: a custom domain usually serves an API whose default endpoint is off, and domain mappings are not read, so the observer cannot say "no path". | `test_http_api_with_execute_endpoint_disabled_gets_no_answer` |
| req-aydlette-vdr-aws-inside-out-3 | Lambda: a function URL is a path | Implemented |  | `test_lambda_without_url_has_no_path_with_url_has_one` |
| req-aydlette-vdr-aws-inside-out-4 | S3: block public access and a public policy | Implemented |  | `test_s3_block_public_access_and_public_policy` |
| req-aydlette-vdr-aws-inside-out-5 | A conditioned or service-principal policy is not public | Implemented |  | `test_conditioned_or_service_principal_policy_is_not_public` |
| req-aydlette-vdr-aws-inside-out-6 | EC2 needs a public address and an open security group | Implemented | The groups are the ones the instance's configuration names (aws_core emits no instance-to-group edge); a public IPv4 or IPv6 address counts; a group not on the grid gives no answer. | `test_ec2_needs_public_ip_and_open_sg`, `test_ec2_with_a_group_not_on_the_grid_gets_no_answer` |
| req-aydlette-vdr-aws-inside-out-7 | An unknown type gets no answer | Implemented | REQ-IRV-3:  | `test_unknown_type_gets_no_answer` |
| req-aydlette-vdr-aws-inside-out-8 | API-only types have no path | Implemented |  | `test_api_only_types_have_no_path` |
| req-aydlette-vdr-aws-inside-out-9 | A stage takes its API's answer | Implemented |  | `test_stage_takes_its_apis_answer` |
| req-aydlette-vdr-aws-inside-out-10 | IAM Access Analyzer as a second observer | Implemented | REQ-IRV-3: A resource with an active or archived external-access finding gets a second inside-out observation, keyed apart from the rules' own and dated by the analysis: a path when any finding is public (`is_public`), no path when none is. A resolved finding, a finding of another type, an unread verdict and a resource with no finding give no answer. | `test_access_analyzer_answers_only_for_a_resource_it_has_an_external_access_finding_for`, `test_an_access_analyzer_answer_stands_beside_the_rules_own_under_its_own_key_and_time`. The account must enable the analyzer. |
| req-aydlette-vdr-aws-inside-out-11 | Re-evaluate on change events | Backlog | REQ-IRV-12:  | The collector runs on a schedule. |
| req-aydlette-vdr-aws-inside-out-12 | A console password is an internet path | Implemented | An IAM user with a console password (login profile) has an internet path: the AWS sign-in page is on the internet. Without one it is API-only; a login profile not read gives no answer. | `test_a_console_password_is_an_internet_path` |
| req-aydlette-vdr-aws-inside-out-13 | A console user tagged internal is undeclared exposure | Implemented | REQ-IRV-1: On a grid, a console user declared internal fails G4 until its declaration says it is reachable. | `test_a_console_user_tagged_internal_is_undeclared_exposure` (grid) |
| req-aydlette-vdr-aws-inside-out-14 | An S3 answer rests on reads that answered | Implemented | REQ-IRV-3: a bucket whose policy read failed, or whose ACLs are not ignored (ACLs are not collected), gets no answer; AWS's own evaluation (`GetBucketPolicyStatus` IsPublic) is a path. | `test_an_s3_bucket_whose_policy_read_failed_or_acls_count_gets_no_answer`, `test_aws_evaluating_a_bucket_policy_as_public_is_a_path` |
| req-aydlette-vdr-aws-inside-out-15 | A resource policy that is not collected gives no answer | Implemented | KMS keys, DynamoDB tables, Secrets Manager secrets, Kinesis streams and ECR repositories can carry a resource policy aws_core does not collect, so the rules give them no answer (G7); for KMS keys and DynamoDB tables IAM Access Analyzer can (req-aydlette-vdr-aws-inside-out-17). An SNS topic's policy is read from its attributes. | `test_a_type_whose_resource_policy_is_not_collected_gets_no_answer`, `test_an_sns_topic_policy_among_its_attributes_is_read` |
| req-aydlette-vdr-aws-inside-out-16 | A role any AWS principal can assume is a path | Implemented | A trust policy that allows any AWS principal without a condition lets anyone with an AWS account assume the role from the internet. | `test_a_role_any_aws_principal_can_assume_is_a_path` |
| req-aydlette-vdr-aws-inside-out-17 | An analyzer's silence, where it can be trusted | Implemented | REQ-IRV-3: A KMS key or DynamoDB table, whose resource policy aws_core does not collect, gets "no path" from IAM Access Analyzer when an external-access analyzer in its account and region is ACTIVE, has no archive rule, had all its active findings read, and has no active or archived external-access finding for it. Any condition unmet gives no answer and the resource stays unobserved (G7). The observation is as old as the older of the two reads. | `test_an_analyzer_with_no_finding_is_no_path_only_when_its_silence_can_be_trusted`. Access Analyzer reports access from outside the account, which is wider than the internet, so its silence cannot understate a path. |

### Flows
----
RID: `req-aydlette-vdr-aws-flows`

Status: `In Development`

A CloudFront origin pointing at an S3 bucket or API Gateway API, an `INVOKES_LAMBDA` edge, and a load balancer's route to a target are observed flows. `ReceivesFrom` declares the flows into a component, each with the data flags it carries or `metadata` and a `FlowMetadataReason`. A sender the tag names but the grid does not have is counted, never invented.

#### From the paper

- **REQ-IRV-8**: Observed flows MUST be compared with declared flows. An undeclared flow from a public component into an internal component MUST be treated as undeclared exposure. Any other undeclared flow MUST be queued.
- **REQ-PAI-5**: Every declared flow MUST state what it carries. A flow declared to carry a flag into a component without it MUST fail G5. A metadata-only flow MUST publish its reason. A flow from a sensitive component with undeclared contents, or seen only in telemetry, MUST be queued, and the receiving component MUST be classified as if it carried the source’s data flags until decided.

#### Implementation

`observe.py` (`configured_flows`); `tags.py` (`parse_receives_from`); `build.py`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-aydlette-vdr-aws-flows-1 | Origins and invocations are flows | Implemented | REQ-IRV-8:  | `test_cloudfront_origins_and_invokes_lambda_are_flows` |
| req-aydlette-vdr-aws-flows-2 | ReceivesFrom parses components, ARNs and metadata | Implemented | REQ-PAI-5:  | `test_receives_from_parses_components_arns_and_metadata` |
| req-aydlette-vdr-aws-flows-3 | A flow without carries or reason is reported | Implemented | REQ-PAI-5:  | `test_receives_from_without_carries_or_reason_is_reported` |
| req-aydlette-vdr-aws-flows-4 | ReceivesFrom becomes a declared flow | Implemented | REQ-PAI-5:  | `test_receives_from_becomes_a_declared_flow_between_the_two_resources` |
| req-aydlette-vdr-aws-flows-5 | An unknown sender is counted, not invented | Implemented |  | `test_an_unknown_sender_is_counted_not_invented` |
| req-aydlette-vdr-aws-flows-6 | VPC Flow Logs as a telemetry observer | Backlog | REQ-IRV-8:  | No flow logs in the account today. |
| req-aydlette-vdr-aws-flows-7 | A load balancer's targets are flows from it | Implemented | REQ-IRV-8: Each instance, function or load balancer a load balancer routes to, through its listeners, rules and target groups and any load balancer behind it, gets a flow from that load balancer, dated by the oldest step of its freshest route. On a grid, an instance with no public address behind an internet-facing load balancer is public-backed, never internal. Conditions, weights and health are not read, which can only add flows. | `test_a_load_balancers_targets_are_flows_from_it`, `test_an_instance_behind_an_internet_facing_load_balancer_is_public_backed` (grid). A target registered by IP address gets no flow: aws_core draws no edge to it. |

### Access
----
RID: `req-aydlette-vdr-aws-access`

Status: `Implemented`

An inside-out `access` observation names one holder of access to an IAM role or a customer-managed policy, the holder as its source. The paper's holder is an identity or service that can change the component or act through it; reading it is not enough. It is what the method checks a `credential` precondition against (aydlette_vdr, `req-aydlette-vdr-lev`), and what a component's criticality follows (aydlette_vdr, REQ-PAI-8).

Who holds what, read from aws_core's nodes and edges:

- **A role** is held by every principal its trust policy names: a user or role on the grid by ARN, or, for a service in the table `SERVICE_HOLDERS` (Lambda, EventBridge, CodePipeline, CodeBuild), the resources aws_core shows assuming the role (`ASSUMES_ROLE`).
- **A customer-managed policy** is held by the users, roles and groups it is attached to (`ATTACHES_POLICY`).
- **A group** is held by its members (`MEMBER_OF_IAM_GROUP`). A group is never named as a holder itself: it acts only through its members.
- **A role GitHub Actions can assume** is held by the GitHub repository its trust policy names, when that repository is on the grid with its code scanning and Dependabot alerts both read (`load_repositories`, from github_core's nodes). github_core is optional: without it no repository is a holder. A statement names a repository only when a condition limits the token's `sub` or `repository` claim to repositories written in full (`trusted_repositories`). `job_workflow_ref` does not count: it names where the workflow file lives, and another repository can call that file. A repository off the grid, or one whose alerts were not read, leaves the role with no answer. Who can change the repository is not read.
- **A role, user, group or policy** is also held by every user, role or group one of whose identity policies allows an IAM or STS action that changes it or acts through it (`identity_grant`). The identity policies are the customer-managed policies attached to it and its inline policies (`HOLDS_INLINE_POLICY`). Which actions act on which kind of target comes from AWS's Service Authorization Reference (`ACTS_ON`): `iam:PassRole` and `sts:AssumeRole` act on a role, `iam:CreateAccessKey` on a user, `iam:CreatePolicyVersion` on a policy. An action that acts on something else or on the whole account (`iam:UpdateAccountPasswordPolicy`), or that only creates a new target, does not grant (`ACTS_ELSEWHERE`). Attaching a policy to a principal acts through the policy, so whoever may attach policies holds every customer-managed policy. An action in neither table that is not read-only is newer than the tables and is read as acting. Actions of other services never take a role or policy as their resource and are not read.
- **Holders are closed over:** whoever holds a holder holds what it holds. A user who can create another user's access keys holds what that user holds.

What is not evaluated is read the way that adds a holder: a `NotAction`, a `NotResource`, a policy variable in a resource and a statement with no action or no resource all grant. Conditions, Deny statements, permissions boundaries and service control policies are not read; each can only remove holders. Holders from S3, KMS and DynamoDB resource policies are not read. A grant is read as it stands today: what a holder could attach or rewrite later is followed only as far as the closure above goes.

Only a complete answer is emitted, so the method reads anything else as unresolved and LEV.

- **No access answer at all** is given while any user's, role's or group's permissions were not all read (`access_unread`), because what an unread principal holds could be any role or policy. A principal is unread when its attached policies were not read, when it carries an AWS-managed policy (aws_core collects no AWS-managed document) or a policy with no document, when its inline policies were not listed to the end or one has no document, or, for a group, when its members were not all read. The run names each such principal and the reason. On an aws_core before 0.11.1, which collects none of these, every principal is unread.
- **One target gets no answer** when its trust policy names an identity provider, an account, a wildcard or a `NotPrincipal`, a service with no assuming resource on the grid (every service-linked role), a trust policy not read, a holder on the way that is such a role, or attachments that do not match the policy's AttachmentCount.

A policy nobody holds gets one observation with no holder.

Whether a principal's inline policies were listed to the end is not on its node: a principal with none and one whose listing failed look alike. aws_core records it in the completeness statement of its run, one surface per principal, and the collector reads it there (`load_inline_listed`, req-aydlette-vdr-aws-access-11): only the last run of each run configuration, and only a surface TAP derived as reconcilable. A principal that statement does not cover stays unread.

#### From the paper

- **REQ-LEV-11** (beyond CR26): A precondition MUST be checked against the grid. A finding whose precondition is met by an open LEV finding, or whose holders, senders or identities cannot be resolved, MUST be LEV. Findings that meet each other’s precondition only in a cycle, with no finding behind the cycle that is LEV for a reason of its own, MUST be NLEV.

#### Implementation

`observe.py` (`access_holders`, `access_unread`, `resolved_holders`, `identity_grant`); `build.py`; `collectors/aws_observer/` (reads `ASSUMES_ROLE`, `ATTACHES_POLICY`, `MEMBER_OF_IAM_GROUP` and `HOLDS_INLINE_POLICY`; `load_inline_listed` reads the completeness statement).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-aydlette-vdr-aws-access-1 | A role is held by the principals its trust policy names | Implemented | A role trusted by Lambda is held by the function that assumes it; a role trusting a user by ARN is held by that user. | `test_a_role_is_held_by_the_principals_its_trust_policy_names` |
| req-aydlette-vdr-aws-access-2 | A role whose holders are not all on the grid gets no answer | Implemented | REQ-LEV-11: An identity provider, the account root, a wildcard, a service-linked role, a trusted service nothing on the grid uses, another account's principal, a `NotPrincipal`, or an unread trust policy: no observation. | `test_a_role_whose_holders_are_not_all_on_the_grid_gets_no_answer` |
| req-aydlette-vdr-aws-access-3 | Holders are closed over roles | Implemented | REQ-LEV-11: A role trusting a role is held by that role and its holders; a role behind an unresolved role gets no answer. | `test_holders_are_closed_over_roles_and_an_unresolved_role_on_the_way_resolves_nothing` |
| req-aydlette-vdr-aws-access-4 | A policy is held by what it is attached to | Implemented | REQ-LEV-11: Attached to a role, held by the role and its holders; to a user, by the user; to nothing, or to a group nobody is in, one observation with no holder; to an unresolved role, or with attachments that do not match its count, no answer. | `test_a_policy_is_held_by_what_it_is_attached_to_and_by_whoever_holds_that` |
| req-aydlette-vdr-aws-access-5 | Access observations are keyed by target and holder | Implemented | One observation per (target, holder), the holder as `OBSERVES_SENDER`, stable across runs, counted in the run. | `test_access_observations_are_keyed_by_target_and_holder` |
| req-aydlette-vdr-aws-access-6 | A decided record is checked against the observed holders | Implemented | REQ-LEV-11: On a grid, with a `credential` record decided, a policy finding is NLEV while neither holder has an open LEV finding, and LEV, naming it, once its function has one. | `test_a_decided_record_is_checked_against_the_holders_the_observer_found` (grid) |
| req-aydlette-vdr-aws-access-7 | No access answer while a principal's permissions were not all read | Implemented | REQ-LEV-11: While any user's, role's or group's permissions were not all read, no access answer is emitted, an access answer an earlier run gave is deleted, the run counts the roles and policies withheld and names each unread principal with its reason, and a decided credential record stays LEV. Unread is: attached policies not read; an AWS-managed policy, a policy not on the grid or a policy with no document; inline policies not listed to the end or one with no document; a group whose members were not all read. An aws_core before 0.11.1 leaves every principal unread. | `test_no_access_answer_is_given_while_a_principals_permissions_were_not_all_read`, `test_the_run_says_how_many_access_answers_are_withheld_and_why`, `test_an_access_answer_not_given_again_is_deleted`, `test_without_identity_policies_a_decided_credential_record_stays_lev` (grid), `test_access_answers_an_earlier_run_gave_are_deleted_once_withheld` (grid) |
| req-aydlette-vdr-aws-access-8 | A policy attached to a group is held by the group's members | Implemented | REQ-LEV-11: Each member is a holder; the group is never named as one; a group nobody is in leaves the policy with no holder. | `test_a_policy_attached_to_a_group_is_held_by_the_groups_members` |
| req-aydlette-vdr-aws-access-9 | An identity policy grants when it allows an action that acts on the target | Implemented | REQ-LEV-11: An Allow statement grants on a target when one of its actions acts on that kind of target and one of its resources matches the target's ARN (`*`, `?`, a policy variable as any run). An attach action grants on a policy whichever principal its resource names. Read-only actions, actions that act on another kind of target or on the account, actions that only create, and actions of other services do not grant. An IAM or STS action the tables do not know grants. `NotAction`, `NotResource`, a missing action or resource and a Condition are read as granting; a Deny never grants. The evidence names the statement and the action. | `test_an_identity_policy_grants_when_it_allows_an_action_that_acts_on_the_kind_of_target_it_names` |
| req-aydlette-vdr-aws-access-10 | Whoever an identity policy lets act on a target holds it | Implemented | REQ-LEV-11: The carrier of a granting policy, attached or inline, holds the role, user, group or policy it grants on, and so does whoever holds the carrier: the resources that assume a role, a group's members, and a user who can act on another user. A read-only grant makes nobody a holder. The evidence names the carrier, the policy and the statement. | `test_whoever_an_identity_policy_lets_act_on_a_target_holds_it_and_holders_are_closed_over_that` |
| req-aydlette-vdr-aws-access-11 | The collector reads which inline listings reached the end | Implemented | REQ-LEV-11: The collector reads, from the completeness statement on the lifecycle batch of aws_core's last run of each run configuration, the principals whose `HOLDS_INLINE_POLICY` surface is reconcilable, and gives them to the builder. A last run with no statement, or no such surface for a principal, leaves it unread; an older run's answer is not carried over. | `test_the_inline_listings_that_reached_the_end_are_read_from_each_configurations_last_run` (grid) |
| req-aydlette-vdr-aws-access-12 | A role is held by the GitHub repository its trust policy limits it to | Implemented | REQ-LEV-11: Named by the `sub` or `repository` claim, in full, under an operator that fails when the claim is absent, the repository holds the role and what the role holds. A wildcard in the name, a negated, IfExists or ForAllValues operator, `job_workflow_ref` alone, another provider, or a repository not supplied as read: no observation. | `test_a_trust_statement_names_a_repository_only_when_it_limits_the_provider_to_it`, `test_a_repository_whose_alerts_were_read_holds_the_role_that_trusts_it_and_what_the_role_holds` |
| req-aydlette-vdr-aws-access-13 | A target's access observations go stale together | Implemented | REQ-IRV-3: Every access observation on a target is dated by the oldest read among the target and all its holders, so one holder's observation cannot expire and leave the rest reading as the complete list. | `test_every_access_observation_on_a_target_is_as_old_as_its_oldest_holder` |
| req-aydlette-vdr-aws-access-14 | A repository counts only once its alerts were read | Implemented | REQ-LEV-11: On a grid with github_core, a repository whose code scanning and Dependabot alerts are both `observed` holds the role that trusts it; a decided credential finding on that role is NLEV while the repository has no open LEV finding and LEV once it has one. With either source not asked, refused or off, the role gets no answer. Skips where github_core is not installed, the CI record included. | `test_a_github_repository_is_a_holder_only_once_both_its_alert_sources_were_read` |

### Unauthenticated Ingress
----
RID: `req-aydlette-vdr-aws-ingress`

Status: `Implemented`

An inside-out `unauth-ingress` observation says whether a request can reach a component without authenticating. It backs the method's Modified Privileges Required (aydlette_vdr, `req-aydlette-vdr-env`). An HTTP API (and each stage of one) is unauthenticated when any route's authorization type is NONE. A JWT route counts as authenticated only when the API's issuer is a Cognito user pool on the grid (`AUTHENTICATES_VIA_USER_POOL`) whose sign-up is admin-only (`AllowAdminCreateUserOnly`); a pool anyone can sign up to is unauthenticated, because anyone can get a token. A Lambda function is unauthenticated when its function URL's auth type is not AWS_IAM, or when an HTTP API that invokes it has a NONE route. No answer is emitted where the rule cannot see every request: route authorization types not read, a JWT issuer that is not a user pool on the grid or whose sign-up setting was not read, a REST API invoker (method authorization is not read), or a function only AWS services invoke, whose input is what it fetches. aws_core does not collect a function's resource policy, and each answer's evidence says so.

#### Implementation

`observe.py` (`unauth_ingress`); `build.py`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-aydlette-vdr-aws-ingress-1 | An HTTP API is unauthenticated when any route is | Implemented | A NONE route is an unauthenticated ingress; all routes authorized is none; unread route types give no answer; a stage takes its API's answer. | `test_an_http_api_is_unauthenticated_when_any_route_is` |
| req-aydlette-vdr-aws-ingress-2 | A function takes its request invokers' answer | Implemented | An invoking HTTP API's routes and the function URL's auth type decide; AWS_IAM counts as authenticated. | `test_a_function_takes_its_request_invokers_answer` |
| req-aydlette-vdr-aws-ingress-3 | No answer where a request may be unseen | Implemented | A function only AWS services invoke, a REST API invoker, unread route or URL auth types, or no invoker at all: no observation. | `test_no_answer_where_the_rule_cannot_see_every_request` |
| req-aydlette-vdr-aws-ingress-4 | The batch carries the observations | Implemented | The API and the function it invokes each get one `unauth-ingress` observation, counted in the run. | `test_unauth_ingress_observations_are_built_for_the_api_and_the_function_it_invokes` |
| req-aydlette-vdr-aws-ingress-5 | A token route needs admin-only sign-up | Implemented | A JWT route is authenticated only when its user pool's sign-up is admin-only; open sign-up is unauthenticated; an issuer or setting not on the grid gives no answer. | `test_a_token_route_is_authenticated_only_when_sign_up_is_admin_only` |

### Outside-In Probe
----
RID: `req-aydlette-vdr-aws-outside-in`

Status: `Implemented`

For every resource with an internet endpoint the probe opens a TLS connection to its hostname (SNI set, so a result behind a shared edge is attributed to its hostname) and sends one `GET /`. Any HTTP response is a path; S3's `AccessDenied`, a disabled execute-api endpoint's 403, an unresolvable name or a refused connection is no path; anything else is no answer, and the component stays unobserved. An S3 redirect is followed once to the bucket's region. It tests reachability, not trust, and never sends credentials.

A resource with no public name or address has nothing to connect to, and that is its outside-in answer: no path. The method needs it, because a component nothing declares is not reachable only when both observers cover it and find no path (REQ-IRV-1, T91), and a resource with no endpoint could otherwise never be covered from outside. The answer is given only where aws_core's facts show there is none: a type reached only through the AWS API (`NO_PUBLIC_ENDPOINT`), a Lambda function with no function URL, and an EC2 instance with no public IPv4 or IPv6 address. It rests on aws_core's read and on no probe, so it is dated by that read. A resource of any other type without a target gets no answer.

#### From the paper

- **REQ-IRV-3** (beyond CR26): Inside-out collection MUST run against live state with read-only credentials on every deploy, before publication, and on a governed schedule between deploys of at least once a day. Outside-in probing MUST run at least once a day and never less often than the rules require machine-based verification. Neither MAY weaken a resource.
- **REQ-IRV-11**: Each outside-in result MUST record whether its probe was allowlisted. Results behind a shared edge MUST be attributed by hostname or server name.
- **REQ-IRV-1**: Every inventory component MUST declare exposure_intent as public-edge, public-backed or internal, with a one-sentence rationale, on the component, on its template, or through a published default for its type. A component with no declaration MUST be evaluated by observed reachability, MUST be IRV when no observer covers it, and MUST be queued.

#### Implementation

`outside_in.py` (pure; the probe is injectable; `nothing_to_probe`); `collectors/outside_in/`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-aydlette-vdr-aws-outside-in-1 | Every endpoint is a target, by hostname | Implemented | REQ-IRV-11:  | `test_targets_cover_every_endpoint_by_hostname` |
| req-aydlette-vdr-aws-outside-in-2 | Verdicts | Implemented |  | `test_verdicts` |
| req-aydlette-vdr-aws-outside-in-3 | Failures stay unanswered | Implemented | Any hostname answering is a path; a failed probe leaves the component unanswered, never no path. | `test_any_hostname_answering_is_a_path_and_failures_stay_unanswered` |
| req-aydlette-vdr-aws-outside-in-4 | Allowlisting is recorded | Implemented | T42: An outside-in probe runs from an allowlisted address. Then: The result is marked allowlisted. | `test_outside_in_batch_is_keyed_apart_from_inside_out_and_records_allowlisting`, `test_allowlisted_comes_from_the_environment` |
| req-aydlette-vdr-aws-outside-in-5 | An S3 redirect is followed once, never a path | Implemented |  | `test_an_s3_redirect_is_followed_once_and_never_read_as_a_path` |
| req-aydlette-vdr-aws-outside-in-6 | REST APIs, stages, domain names and public instances are targets | Implemented | REQ-IRV-3: a REST API is probed at `<id>.execute-api.<region>.amazonaws.com`, a stage at its own path, a custom domain name at its name, and an EC2 instance at its public IP. An instance refusing 443 gets no answer, since its open ports may be others. | `test_rest_apis_stages_domain_names_and_public_instances_are_targets` |
| req-aydlette-vdr-aws-outside-in-7 | Nothing to probe is no path | Implemented | REQ-IRV-1, T91: a resource of an API-only type, a Lambda function with no function URL and an EC2 instance with no public address each get an outside-in "no path" whose evidence says there is no public name or address, dated by aws_core's read. An instance with only an IPv6 address, and a type whose endpoints the probe does not know, get no answer. | `test_a_resource_with_no_public_name_or_address_has_nothing_to_probe_and_that_is_no_path` |

### GRIFT Batches
----
RID: `req-aydlette-vdr-aws-batch`

Status: `Implemented`

Each collector submits one GRIFT batch. Declarations, flows and observations have natural keys built from ARNs and `Component` values, so a rerun updates the same nodes. Every observation carries its observer, method, time and evidence. An inside-out observation's time is the oldest time aws_core last read the resources it rests on, not the adapter's run, so a stale sweep stays stale.

#### Implementation

`build.py` (`build_document`, `build_outside_in`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-aydlette-vdr-aws-batch-1 | Observations cover paths and configured flows | Implemented |  | `test_observations_cover_paths_and_configured_flows` |
| req-aydlette-vdr-aws-batch-2 | Identities are stable across runs | Implemented |  | `test_identities_are_stable_across_runs` |
| req-aydlette-vdr-aws-batch-3 | Every edge starts at a node in the batch | Implemented |  | `test_every_edge_starts_at_a_node_in_the_batch` |
| req-aydlette-vdr-aws-batch-4 | An observation is as old as the facts it rests on | Implemented | REQ-IRV-3: inside-out collection runs "against live state … at least once a day". An inside-out observation is dated by the oldest `last_observed_at` of the resources it reads (target, and sender or holder), so facts from a sweep older than the freshness window fail G7 instead of reading as fresh. | `test_an_observation_is_dated_by_when_aws_core_read_its_resources` |
| req-aydlette-vdr-aws-batch-5 | Several accounts share one grid | Implemented | Resources in different accounts keep their own declarations, flows, observations and findings, even with the same name and the same failing check: every key is an ARN, which names the account. aws_core reads one account per run configuration, so a grid holds as many accounts as it has configurations. | `test_two_accounts_on_one_grid_keep_their_own_declarations_observations_and_ratings` |

### AWS Coverage
----
RID: `req-aydlette-vdr-aws-coverage`

Status: `Implemented`

Per aws_core resource type: resources, how many an observer covers, how many carry declaring tags and each tag. Per AWS source that can feed the method (Config, Access Analyzer, Security Hub, GuardDuty, Inspector, Flow Logs, Network Access Analyzer, tag policies): whether it is on (aws_core holds a node for it) and whether this adapter reads it.

#### Implementation

`coverage.py` (pure); `searches/aws_coverage.py`; `grift/searches.grift.json`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-aydlette-vdr-aws-coverage-1 | Tag rows count observed, declaring and each tag | Implemented |  | `test_tag_rows_count_observed_declaring_and_each_tag` |
| req-aydlette-vdr-aws-coverage-2 | A declared resource no observer covers is listed | Implemented |  | `test_a_declared_resource_no_observer_covers_is_listed` |
| req-aydlette-vdr-aws-coverage-3 | Sources are on when aws_core holds a node | Implemented |  | `test_sources_are_on_when_aws_core_holds_a_node`, `test_inspector_is_on_when_a_region_reports_it_enabled`, `test_a_service_node_without_configuration_still_shows_its_source_as_on` |
| req-aydlette-vdr-aws-coverage-4 | The shipped Search node matches the runner | Implemented |  | `test_the_shipped_search_node_matches_the_runner` |
| req-aydlette-vdr-aws-coverage-5 | Tag proposals fill only what was observed | Implemented | REQ-IRV-1: `aydlette-aws-coverage` proposes tags, as a map and a Terraform block, for each observed resource that declares nothing: the intent the fresh observations alone show (the one the method already reads for it), and for every tag a person decides a placeholder the parser refuses, or, for free text, a name and no value. | `test_tag_proposals_fill_only_what_the_observations_show_and_never_decide`, `test_the_search_proposes_tags_from_the_observations_on_the_grid` (grid) |

### AWS Finding Sources
----
RID: `req-aydlette-vdr-aws-findings`

Status: `In Development`

AWS-native findings reach the method through `compliance_core`. The collector `aydlette_vdr_aws:aws_findings` converts the Security Hub control findings, GuardDuty findings and IAM Access Analyzer findings aws_core holds. For a control finding: it becomes a compliance finding carried by the resources it concerns (`CONCERNS_RESOURCE`), with a vulnerability record keyed by its control id (`aws-securityhub:<control>`, the key a governed check record uses) and finding facts holding its severity label. A finding is open when its control failed, its record is active and its workflow is not resolved; a finding suppressed in Security Hub stays open, because the method closes a finding only through its own dispositions. Findings other products forward into Security Hub are skipped, so nothing is counted twice. A GuardDuty finding becomes a finding keyed by its type (`aws-guardduty:<type>`) with its severity label and first-seen time, and is always open, because GuardDuty has no resolved state. An Access Analyzer finding becomes one keyed by its type (`aws-access-analyzer:<type>`) with its creation time and no severity, open until its status is RESOLVED. Archiving either in AWS does not close it, for the same reason a suppressed control stays open. Inspector v2 is the CVE source for Lambda, ECR and EC2. aws_core projects its findings into `compliance_core` itself (its `inspector_compliance_findings` credential option), each carried by the resource it concerns, so they reach the method with no adapter step. Security Hub resource criticality is a review signal for `MissionCriticality`, never a declaration: an inferred Very High or High with no `MissionCriticality` tag is queued, and nothing inferred lowers a rating. GuardDuty is also the exploitation signal: a finding whose type is not a `Policy:` type is a detected threat, and every finding carried by the resource it concerns, or by another resource of the same declared component, gets finding facts saying exploitation was observed. That covers findings other sources wrote, such as Inspector's. A `Policy:` type reports a setting or a use of credentials and marks nothing. A mark the collector wrote earlier and does not write again is deleted. The adapter seeds one check record per Security Hub control failing on samaydlette.com's account (`grift/check-records.grift.json`), each a proposal with a precondition and its rationale and no decision, so none is in force until a provider decides it (REQ-LEV-10).

#### From the paper

- **REQ-SRC-1**: Findings from every detection source, including scanners, penetration tests, disclosure reports, assessor findings, control and indicator status, and non-machine reviews, MUST enter one finding stream with the same fields. Each finding MUST keep its source’s detection time.
- **REQ-LEV-1** (beyond CR26): LEV MUST be computed as in Figure 7, or as the SSVC overlay changes it, each check independent, first match deciding.
- **REQ-LEV-10** (beyond CR26): A configuration check MAY be read as having a precondition only through a published check record that carries the precondition (network, credential or account), its justification, decided_by, decided_on and review_by. The record MUST lapse at review_by. A finding whose check has no record in force MUST be LEV.

#### Implementation

`findings.py` (`build_findings`); `collectors/aws_findings/`. The end-to-end scenario on simulated Inspector and Security Hub responses is `tests/aws_scanner_grid.py` and `tests/test_grid_scanners.py`, with data in `tests/fixtures/scanners/`: the responses and the step that stores them as aws_core nodes are simulated, and the observer, aws_core's projection, the converter, vuln_mosaic's enrichment and the method are the shipped code. vuln_mosaic is not a dependency, so those tests skip in this plugin's own CI record and run in a session that composes it.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-aydlette-vdr-aws-findings-1 | Inspector findings reach the method | Implemented | REQ-SRC-1: An active Inspector finding, projected by aws_core, appears as a compliance finding with a CVE-keyed vulnerability record and its CVSS vector, carried by its resource, and the method rates it. | `test_an_inspector_finding_projected_by_aws_core_is_rated_by_the_method` |
| req-aydlette-vdr-aws-findings-2 | Criticality is a review signal | Backlog | An inferred Very High or High criticality on a resource without MissionCriticality opens a queue item; it never sets or lowers a declaration. | Needs Security Hub GetResourcesV2 in aws_core. |
| req-aydlette-vdr-aws-findings-3 | GuardDuty is observed exploitation | Implemented | REQ-LEV-1: A GuardDuty finding on a component's resource whose type is not a `Policy:` type marks exploitation as observed on every finding the component's resources carry, from this adapter or another source, and the method rates them LEV. A `Policy:` type and a finding with no resource on the grid mark nothing; archiving does not silence it; a mark not written again is deleted, and the finding is no longer LEV by it. | `test_a_guardduty_threat_marks_every_finding_of_its_component_exploited`, `test_a_policy_type_guardduty_finding_and_one_with_no_resource_mark_nothing`, `test_an_archived_threat_still_marks_and_a_mark_not_written_again_is_deleted`, `test_a_guardduty_threat_on_a_grid_makes_the_components_findings_lev_until_it_is_gone` (grid) |
| req-aydlette-vdr-aws-findings-4 | A failed, active control is an open finding | Implemented | REQ-SRC-1: FAILED, ACTIVE and not RESOLVED is open; anything else is resolved; SUPPRESSED stays open; other products' findings are skipped. | `test_a_failed_active_control_is_open_and_anything_else_is_resolved`, `test_findings_forwarded_from_other_products_are_skipped` |
| req-aydlette-vdr-aws-findings-5 | A finding keeps its resources, control, severity and detection time | Implemented | REQ-SRC-1: one carrier edge per concerned resource, one vulnerability record per control, the severity label as finding facts, and Security Hub's first-observed time. | `test_a_finding_keeps_its_resources_control_severity_and_detection_time`, `test_a_finding_with_no_control_or_severity_gets_no_record_or_facts` |
| req-aydlette-vdr-aws-findings-6 | The method rates a converted finding on a grid | Implemented | Read from aws_core's nodes and imported, an open finding on a declared resource is resolved and rated; one on an undeclared resource is the worst case; a passing control is no row. | `test_a_security_hub_finding_on_a_grid_is_rated_by_the_method` |
| req-aydlette-vdr-aws-findings-7 | Both AWS sources reach the method, each finding once | Implemented | REQ-SRC-1: From simulated Inspector and Security Hub responses, every active Inspector finding and every failed control is one rated row; closed and passing ones are resolved; a control suppressed in Security Hub stays open; an Inspector finding forwarded into Security Hub is not counted a second time. | `test_both_aws_sources_reach_the_method_and_a_forwarded_finding_is_counted_once` (grid) |
| req-aydlette-vdr-aws-findings-8 | Tags and settings lower an Inspector finding | Implemented | REQ-LEV-1: A network CVE in a function tagged reachable, behind an HTTP API whose only route takes a JWT from an admin-only user pool, with the flow declared by `ReceivesFrom`: the observer and reconciliation back authenticated ingress with no hand-written declaration or observation, the vector takes Modified Privileges Required Low, and a low prediction makes the finding NLEV with the longer deadline. | `test_tags_and_settings_alone_lower_an_inspector_finding_behind_an_authenticated_api` (grid) |
| req-aydlette-vdr-aws-findings-9 | A known-exploited flaw stays urgent | Implemented | REQ-LEV-1: A known-exploited CVE in a function declared internal with its perimeter backed is not reachable and takes Modified Attack Vector Adjacent, and is still LEV with KEV's due date and a failing G1. | `test_a_known_exploited_flaw_stays_urgent_on_an_internal_function` (grid) |
| req-aydlette-vdr-aws-findings-10 | No declared resource is the worst case from either source, except what the observers saw | Implemented | REQ-SRC-1: An Inspector finding on an untagged function and a control finding on the account are unresolved, queued and rated at the fail-safe classification. The account has no observation and is reachable. The observer found no path to the function, so it is not reachable and its basis says nothing is declared (the core's req-aydlette-vdr-irv-9). The CVE's prediction still decides its exploitability, and the control has nothing to read. | `test_findings_with_no_declared_resource_take_the_worst_case_from_either_source` (grid) |
| req-aydlette-vdr-aws-findings-11 | Check records ship as proposals | Implemented | REQ-LEV-10: The seeded records, one per Security Hub control seen, each carry a precondition and a rationale and no decision; on a grid a finding on such a control stays LEV with the fail-safe basis, and its row shows the proposal as not in force. | `test_a_seeded_proposal_is_published_and_not_in_force` (grid) |
| req-aydlette-vdr-aws-findings-12 | A GuardDuty finding is a finding | Implemented | REQ-SRC-1: Each GuardDuty finding is one open finding keyed by its type, carried by the resource aws_core links it to, with its severity label and first-seen time; an archived one stays open; one with no resource on the grid has no carrier. | `test_a_guardduty_finding_is_an_open_finding_keyed_by_its_type_and_archiving_does_not_close_it` |
| req-aydlette-vdr-aws-findings-13 | An Access Analyzer finding is a finding | Implemented | REQ-SRC-1: Each Access Analyzer finding is one finding keyed by its type, carried by its resource, with its creation time and no severity; ACTIVE and ARCHIVED are open and RESOLVED is resolved. The three sources share one stream, and a finding forwarded into Security Hub is not written a second time. | `test_an_access_analyzer_finding_is_open_until_resolved_and_has_no_severity`, `test_the_three_sources_share_one_stream_and_each_finding_is_written_once` |

### Decision Register
----
RID: `req-aydlette-vdr-aws-decisions`

Status: `Implemented`

A provider records its decisions about findings somewhere of its own. The collector `aydlette_vdr_aws:site_decisions` reads such a register, one JSON document at an HTTPS URL, and writes each in-force decision as an `aydlette_vdr__disposition` keyed by the decision's id, pointing at every open finding of this adapter it covers. How a register maps to the method is the run configuration's settings and none of it is code: the register's field names, its words for a disposition (by default `accepted` and `risk-accepted` are `risk_accepted`, FedRAMP's accepted vulnerability, and `false-positive` is `false_positive`), the status values that mean in force, and the rules that say which finding a value in a record names. The decider, the dates and the reason are copied as recorded and nothing is filled in, so the method's own rule (REQ-DSP-1) decides whether a disposition is in force. The reader lives in this adapter because it writes dispositions on this adapter's findings; it moves if another cloud needs it.

#### From the paper

- **REQ-DSP-1**: Every disposition MUST record its reason, decided_by, decided_on and review_by.
- **REQ-DSP-2**: A disposition past review_by MUST be treated as absent.

#### Implementation

`decisions.py` (`build_dispositions`, `covers`, `records`, `rules`); `collectors/site_decisions/` (`load_grid`); the fetch is the core's (`aydlette_vdr.registers.fetch_register`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-aydlette-vdr-aws-decisions-1 | An in-force decision becomes a disposition | Implemented | REQ-DSP-1: one disposition per decision, keyed by its id, with its kind, reason, decider, decision date and review date, linked to each finding it covers. | `test_an_in_force_decision_becomes_a_disposition_with_its_decider_and_dates` |
| req-aydlette-vdr-aws-decisions-2 | What a decision covers | Implemented | A `match` rule reads one field of the record and says which finding each value names: by the finding's `vuln_id` or `source_key`, through a pattern whose groups fill the expected value, optionally compared as slugs and bounded by a date the finding must not be later than. Shown with one provider's three rules: a control id, a finding id, and a finding type with a date. | `test_a_decision_covers_a_finding_by_control_finding_id_or_type_and_date` |
| req-aydlette-vdr-aws-decisions-3 | Nothing is written that was not decided | Implemented | A closed decision, one of a kind the method has no disposition for, and one that covers no open finding are counted and not written; a missing decider or review date stays missing. | `test_closed_remediated_and_uncovering_decisions_are_not_written_and_nothing_is_filled_in` |
| req-aydlette-vdr-aws-decisions-4 | A withdrawn decision stops applying | Implemented | A disposition the register no longer holds in force, and a link to a finding a decision no longer covers, are deleted on the next run. | `test_a_withdrawn_decision_and_a_narrowed_link_are_deleted` |
| req-aydlette-vdr-aws-decisions-5 | An unreadable register changes nothing | Implemented | A register that is not the expected shape, has a duplicate id or a bad date, or is not served over HTTPS is refused and the run fails. | `test_a_register_that_cannot_be_read_is_refused`, `test_the_register_is_fetched_over_https_only` |
| req-aydlette-vdr-aws-decisions-6 | The method reads the disposition on a grid | Implemented | On a grid, a decision puts a disposition in force on an open control finding; relabelling it changes the kind of the same record; dropping it from the register deletes it. | `test_a_decision_on_a_grid_accepts_the_finding_until_the_register_drops_it` (grid) |
| req-aydlette-vdr-aws-decisions-7 | A provider's register is fitted by settings | Implemented | With no settings a register in the reader's own terms is read as written (`applies_to.check_ids` is the finding's `vuln_id`, `applies_to.findings` its `source_key`). `field_names`, `kinds`, `in_force` and `match` fit another provider's register. Settings that cannot work (an unknown finding attribute, a pattern that does not compile, a group the pattern does not capture, a kind the method does not have) are refused. | `test_with_no_settings_a_register_in_the_readers_own_terms_is_read_as_written`, `test_another_providers_words_for_kind_status_and_fields_are_settings`, `test_settings_that_cannot_work_are_refused` |

## FedRAMP Crosswalk

The FedRAMP VDR and VER rules this adapter feeds (FedRAMP Consolidated Rules for 2026, version 33). Every rule, with where
it is met, is in aydlette-vdr-tap's crosswalk; this lists only what the AWS side adds. `tests/test_spec.py` checks that
every criterion named here exists and is `Implemented`.

| FedRAMP rule | What this adapter adds | Criteria |
| --- | --- | --- |
| VDR-CSO-DET Vulnerability Detection | Security Hub controls, GuardDuty and IAM Access Analyzer findings as the method's findings; Inspector's reach it through aws_core. | req-aydlette-vdr-aws-findings-4, req-aydlette-vdr-aws-findings-12, req-aydlette-vdr-aws-findings-13, req-aydlette-vdr-aws-findings-1 |
| VDR-CSO-ADT Automate Detection | Every observer and converter runs as a collector after each aws_core sweep. | req-aydlette-vdr-aws-findings-7, req-aydlette-vdr-aws-tags-9 |
| VDR-CSO-MSP Maintain Security | The outside-in probe sends one unauthenticated request and records when it is allowlisted. | req-aydlette-vdr-aws-outside-in-4 |
| VER-EVA-EIR Evaluate Internet-Reachability | Inside-out rules, IAM Access Analyzer as a second observer, and the outside-in probe. | req-aydlette-vdr-aws-inside-out-1, req-aydlette-vdr-aws-inside-out-10, req-aydlette-vdr-aws-outside-in-2, req-aydlette-vdr-aws-outside-in-3 |
| VER-EVA-ELX Evaluate Exploitability | Authenticated ingress and access holders, read from AWS settings and IAM policy data. | req-aydlette-vdr-aws-ingress-1, req-aydlette-vdr-aws-access-6 |
| VER-EVA-EFA Evaluation Factors | Known threats: GuardDuty's detected threats as observed exploitation. Privilege: who holds a role or policy. | req-aydlette-vdr-aws-findings-3, req-aydlette-vdr-aws-access-10 |
| VER-EVA-EPA Estimate Potential Agency Impact | Data class, criticality and agency scope from resource tags. | req-aydlette-vdr-aws-tags-1, req-aydlette-vdr-aws-tags-10 |

## Future

- Retire declarations, flows and observations whose tags or resources are gone.
