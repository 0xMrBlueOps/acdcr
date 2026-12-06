# Implementation Governance (`GOVERNANCE.md`)

**Project:** ACDCR Rust Reference Stack (`acdcr`)

1. **Subordination to `acdcr-spec`:** Code may lag the specification, but code **MUST NEVER** lead or silently redefine it. Any behavioral change affecting wire schemas, Restricted-JCS parsing, hash chaining, domain-separated Ed25519 signatures, exit codes, or state invariants requires an accepted upstream change and conformance vector in [`../acdcr-spec`](../acdcr-spec) first.
2. **Phase 1 Boundary Gate:** Until an independent clean-room verifier in a second programming language passes 100% of `acdcr-spec/conformance/v0.1/` in agreement with `acdcr-verify`, this workspace is restricted to `acdcr-jcs`, `acdcr-evidence`, and `acdcr-verify`.
3. **Complete Single-Node Commitment:** Single-node ACDCR runs under `Apache-2.0` on a single host with zero license keys, subscriptions, or external cloud dependencies.
