# Implementation Governance (`GOVERNANCE.md`)

**Project:** ACDCR Rust Reference Stack (`acdcr`)

1. **Subordination to `acdcr-spec`:** Code may lag the specification, but code **MUST NEVER** lead or silently redefine it. Any behavioral change affecting wire schemas, Restricted-JCS parsing, hash chaining, domain-separated Ed25519 signatures, exit codes, containment transitions, custody tiers, recovery authorization, or reconciliation semantics requires an accepted upstream specification/RFC amendment and conformance traceability update in [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) first.
2. **Phase 1 & Adversarial Validation Non-Regression Gates:** The Phase 1 Independent Verifier Gate (`72/72` differential parity between Rust `acdcr-verify` and the independent clean-room Python verifier) and all **Stages 1–8 Adversarial Validation & Security Hardening Gates** are `PASSED` and frozen as permanent non-regression invariants for `v0.1-draft`.
3. **Complete Single-Node Commitment:** Single-node ACDCR runs under `Apache-2.0` on a single host with zero license keys, subscriptions, or external cloud dependencies.
