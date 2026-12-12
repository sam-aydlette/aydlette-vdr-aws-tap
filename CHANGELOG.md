# Changelog

## Unreleased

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
