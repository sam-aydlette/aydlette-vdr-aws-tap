# Changelog

## Unreleased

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
