# `acdcr` — ACDCR Rust Reference Implementation & `acdcr-verify`

**Target Specification:** `acdcr-spec` `v0.1-draft`  
**License:** `Apache-2.0` (`LICENSE`)

This repository contains the Rust implementation of **ACDCR — Agent Compromise Detection, Containment & Recovery**, strictly governed by [`../acdcr-spec`](../acdcr-spec).

> **Governing Principle:** *Code may lag the specification, but code must never lead or silently redefine it.*

---

## Phase 1 Scope Enforcement

Per the Phase 1 Governance Gate (`GOVERNANCE.md`), this workspace is strictly restricted to the cryptographic evidence and offline verification foundation until the **Independent Verifier Exit Criterion** passes:

- `crates/acdcr-jcs` — Restricted RFC 8785 JCS parser, validator (safe integer range, NFC strings, duplicate-key rejection, strict typing), and canonicalizer.
- `crates/acdcr-evidence` — Monotonic SHA-256 hash-chain records, external signed chain-head anchor validation, and domain-separated Ed25519 signing/verification primitives.
- `crates/acdcr-verify` — Standalone zero-network offline evidence-verification CLI (`acdcr-verify`).

No broker, OS supervisor, detection engine, containment state machine, or recovery crate may introduce or alter evidence-schema semantics prior to passing the Phase 1 gate.
