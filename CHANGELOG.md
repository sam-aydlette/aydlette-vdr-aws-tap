# Changelog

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
