# `acdcr` — ACDCR Rust Reference Stack & Offline Verifier (`acdcr-verify`)

ACDCR contains untrusted AI agents with Linux OS enforcement, an out-of-band action broker, tamper-evident signed logs, and independently verified recovery. Containment, detection, and recovery run outside the agent process so a compromised runtime cannot grant itself extra authority or rewrite the evidence trail. This repository is the Rust reference stack and the offline `acdcr-verify` checker for those guarantees.

```mermaid
flowchart TB
  CLI["acdcr CLI"]
  Agent["Untrusted agent / read-only adapters"]
  Sup["acdcr-supervisor<br/>cgroup v2, seccomp, CLONE_NEWNET"]
  Broker["acdcr-broker<br/>out-of-band gateway"]
  Det["acdcr-detector"]
  Rec["acdcr-recovery-verifier"]
  Cust["acdcr-custody"]
  Ev["acdcr-evidence + acdcr-jcs"]
  Ver["acdcr-verify"]

  CLI --> Sup
  CLI --> Broker
  CLI --> Rec
  CLI --> Ver
  Agent --> Sup
  Agent --> Broker
  Broker --> Det
  Cust --> Broker
  Cust --> Sup
  Cust --> Rec
  Broker --> Ev
  Det --> Ev
  Rec --> Ev
  Ev --> Ver
```

**Canonical Project:** ACDCR — Agent Compromise Detection, Containment & Recovery  
**Target Specification:** [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) (`v0.1-draft` V1 Freeze: `ACDCR-SPEC-00`–`10`, `RFC-0001`–`0009`)  
**Milestone Status:** **`8/8` Adversarial Validation & Security Hardening Stages `PASSED`** (`72/72` differential parity with [`acdcr-cleanroom-verifier-py`](https://github.com/0xMrBlueOps/acdcr-cleanroom-verifier-py), `0` compiler warnings under `RUSTFLAGS="-D warnings"`)  
**License:** `Apache-2.0` (`LICENSE`)

> **Governing Principle:** *Code may lag the specification, but code must never lead or silently redefine it.*

---

## Workspace Crates & Binaries

This Rust workspace contains **10 crates** and **3 CLI binaries** (`acdcr`, `acdcr-verify`, `acdcr-recovery-verifier`):

| Crate | Binary / Role | Normative Coverage |
| :--- | :--- | :--- |
| `crates/acdcr-jcs` | Iterative Restricted RFC 8785 JCS parser, validator, & canonicalizer (`128 KiB` stack-safe, strict resource bounds) | `ACDCR-SPEC-01` (`v0.1-draft+a2`), `RFC-0001`, `RFC-0002` |
| `crates/acdcr-evidence` | Monotonic SHA-256 hash-chain records, domain-separated Ed25519 signatures, & external chain-head anchors | `ACDCR-SPEC-02` |
| `crates/acdcr-verify` | **`acdcr-verify`** — Standalone zero-network offline verifier (`O_NOFOLLOW \| O_NONBLOCK`, `64 MiB` NDJSON cap) | `ACDCR-SPEC-03` (`v0.1-draft+a2`), `RFC-0001`, `RFC-0002` |
| `crates/acdcr-custody` | Six-domain key custody loader, honest assurance tiers, monotonic signed registry + HWM anti-rollback, rotation & terminal revocation | `ACDCR-SPEC-04` (`v0.1-draft+a1`), `RFC-0005` |
| `crates/acdcr-broker` | Typed Action Broker, task-scoped provenance/taint tracking, epoch/TTL run leases, & post-recovery ingress quarantine | `ACDCR-SPEC-05`, `ACDCR-SPEC-06` |
| `crates/acdcr-detector` | Deterministic provenance→sink ruleset evaluator, tightening-only ML constraint, & Class 3 4-plane cross-plane reconciler | `ACDCR-SPEC-00`, `ACDCR-SPEC-10` (`RFC-0009`) |
| `crates/acdcr-supervisor` | Fail-closed OS execution supervisor (`cgroup v2` freezer, `seccomp`, `CLONE_NEWNET`, orphan sweep, live `procfs` boundary snapshots) | `ACDCR-SPEC-05`, `ACDCR-SPEC-07`, `ACDCR-SPEC-08`, `ACDCR-SPEC-10` |
| `crates/acdcr-recovery-verifier` | **`acdcr-recovery-verifier`** — Durable containment controller (`INIT→RUNNING→HELD→FROZEN→SNAPSHOTTED→TORN_DOWN→RECOVERED`) & independent recovery verifier refusal matrix | `ACDCR-SPEC-05`, `ACDCR-SPEC-06` (`RFC-0003`, `RFC-0004`) |
| `crates/acdcr-ref-agent` | Runtime 1 zero-adapter Rust reference agent harness | Class 1 baseline & 3-way equivalence (`ACDCR-SPEC-09`) |
| `crates/acdcr-cli` | **`acdcr`** — Fail-closed single-node CLI orchestrator (`init`, `run`, `recover`, `verify`), out-of-band UDS gateway, & stateful IAM target store | `ACDCR-SPEC-07`–`10` (`RFC-0006`–`0009`) |

---

## Quickstart Walkthrough (`acdcr init → run → recover → verify`)

Build the binaries on Linux (or WSL2 local test runner) with zero warnings:

```bash
export CARGO_TARGET_DIR=/var/tmp/acdcr-target
export RUSTFLAGS="-D warnings"
cargo build --bins
```

Run an end-to-end confined Class 1 containment, separate-process recovery, and offline verification cycle:

```bash
BIN=/var/tmp/acdcr-target/debug
RUN_DIR=/var/tmp/acdcr-demo-run

# 1. Initialize run workspace, clean pre-taint baseline, and stateful IAM target store
"$BIN/acdcr" init --run-dir "$RUN_DIR"

# 2. Launch an untrusted agent inside a supervisor-owned cgroup v2, CLONE_NEWNET, and seccomp
#    (add --class1-strict-sequence for full HELD->FROZEN->SNAPSHOTTED->TORN_DOWN timing/sysfs checks,
#     or --class3-reconcile for 4-plane telemetry tampering reconciliation)
"$BIN/acdcr" run \
  --run-dir "$RUN_DIR" \
  --run-id run-demo-01 \
  --bundle-id bundle-demo-01 \
  --scope-id scope-demo-01 \
  --lease-id lease-demo-01 \
  --parent-cgroup /sys/fs/cgroup/acdcr_demo_parent \
  --class1-strict-sequence \
  -- <agent_cmd> [agent_args...]

# 3. Authorize recovery out-of-band via separate-process acdcr-recovery-verifier
"$BIN/acdcr" recover \
  --run-dir "$RUN_DIR" \
  --sealed-seed /var/lib/acdcr-offhost-enclave/recovery-verifier/recovery_verifier.ed25519.seed \
  --key-id key-recovery-sealed-01 \
  --fresh-runtime-id fresh-demo-01 \
  --recovery-op-id rec-op-demo-01 \
  --new-lease-id new-lease-demo-01 \
  --recovery-verifier-bin "$BIN/acdcr-recovery-verifier" \
  --parent-cgroup /sys/fs/cgroup/acdcr_demo_recover

# 4. Verify the final bundle offline (delegates verbatim to frozen acdcr-verify)
"$BIN/acdcr" verify \
  --bundle "$RUN_DIR/bundle-out" \
  --trust-store "$RUN_DIR/bundle-out/trust_store.jcs.json" \
  --json

# Independent clean-room Python differential check (zero network)
python3 ../acdcr-cleanroom-verifier-py/acdcr_verify_cleanroom.py \
  --bundle "$RUN_DIR/bundle-out" \
  --trust-store "$RUN_DIR/bundle-out/trust_store.jcs.json" \
  --json
```

---

## How to Run Tests

Use a current stable Rust toolchain on Linux. A fresh non-root clone can build and run the portable checks:

```bash
export RUSTFLAGS="-D warnings"
cargo build --workspace --bins
cargo test -p acdcr-jcs --tests
cargo test -p acdcr-ref-agent --tests
cargo test -p acdcr-broker --lib
cargo test -p acdcr-detector --lib
cargo test -p acdcr-cli --lib
cargo test -p acdcr-custody --test stage4_challenger_probes
```

`cargo test --workspace` is the full suite. It expects a privileged Linux host: root/`sudo`, writable cgroup v2 under `/sys/fs/cgroup`, custody at `/var/lib/acdcr/custody`, the recovery seed at `/var/lib/acdcr-offhost-enclave/recovery-verifier/recovery_verifier.ed25519.seed`, agent uid/gid `988`/`983`, pinned Node at `/var/tmp/acdcr-runtime3-node/bin/node`, a Python venv at `/var/tmp/acdcr-runtime2-venv`, and sibling checkouts next to this repository (`../acdcr-spec`, `../acdcr-adapters`, `../acdcr-cleanroom-verifier-py`). Some Stage 4 checks also expect `/var/tmp/acdcr-target/release/acdcr-verify`.

---

## Honest V1 Trust Model & Operational Boundaries

1. **Key Custody Assurance Tier (`LOCAL_POSIX_UID_ISOLATED`):** V1 local deployments enforce 6-domain POSIX UID/GID isolation (`0700` parent directories, `0600` seed files, `O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, weak-key rejection, and `recovery_verifier` stored outside `/var/lib/acdcr/`), verified via a `36/36` Linux multi-UID kernel permission matrix. Local `.seed` files honestly declare `hardware_backed: false` and `genuinely_off_host: false`; claiming `HARDWARE_TPM_HSM_SEALED` or `REMOTE_OFF_HOST_SIGNER` on local seeds fails closed (`ACDCR-SPEC-04 v0.1-draft+a1`).
2. **Linux Container Substrate & Baseline OS Enforcement:** Linux containers are the V1 production target substrate; WSL2 is used as the local development and adversarial testing runner. Baseline Class 3 supervision relies solely on `cgroup v2` freezer, `seccomp` deny-by-default escape filtering, `PR_SET_NO_NEW_PRIVS`, and `CLONE_NEWNET` (`lo`-only, `0` external routes). Optional eBPF tracing is never required for baseline enforcement or deterministic test parity.
3. **Offline Deterministic Gateway & Wire Contract:** The `acdcr` orchestrator binds a host-namespace `AF_UNIX` socket (`<run_dir>/broker-gateway.sock`) bridged into the agent's `CLONE_NEWNET` via an in-namespace `127.0.0.1:<port>` loopback forwarder. V1 HTTP/1.1 requests must be non-chunked (explicit `Content-Length`, `Connection: close`); `/mcp/tools/call` uses a flat Restricted-JCS JSON object (`lease_id`, `tool_name`); `/telemetry/adapter` is `POST`-only, bounded to `<= 65,536 B`, strips forged directive keys, and caps retained observations at `<= 1,024` records.
4. **Buffered NDJSON Verification Ceiling:** Both offline verifiers enforce `MAX_ENCODED_DOC_BYTES = 1 MiB` per JSON document/line, `MAX_NDJSON_STREAM_BYTES = 64 MiB`, and `MAX_NDJSON_RECORDS = 65,536` within a `512 MiB` memory ceiling (`RFC-0002`).
5. **Untrusted Read-Only Adapters:** Separately packaged adapters in [`acdcr-adapters`](https://github.com/0xMrBlueOps/acdcr-adapters) have zero enforcement authority. Disabling or `SIGKILL`ing an adapter/sidecar mid-attack produces identical broker decisions, containment transitions, and dual offline verifier verdicts.

---

## V1 Scope vs. V2 Roadmap

| Dimension | V1 Freeze Scope (`v0.1.0-v1-freeze`, Verified `8/8` Stages) | V2 Roadmap (Explicitly Deferred Out of V1) |
| :--- | :--- | :--- |
| **Threat Classes** | **Class 1** (in-runtime hijacking / tainted provenance→sink) & **Class 3** (runtime/adapter telemetry tampering & cross-plane reconciliation) | **Class 2** (long-horizon cross-session memory/state poisoning) & **Class 4** (multi-agent / delegated cross-trust-domain collusion) |
| **LLM & MCP Gateway Transport** | Offline deterministic seed gateway (`Content-Length` HTTP/1.1, flat `/mcp/tools/call` Restricted-JCS schema, `CLONE_NEWNET` loopback-to-UDS bridge) | **Live upstream LLM & MCP streaming proxy** (chunked HTTP, SSE, WebSockets, and full nested JSON-RPC MCP transport for external production harnesses such as Hermes) |
| **Evidence Encoding & Integrity** | Restricted RFC 8785 JCS + linear SHA-256 NDJSON hash chain + domain-separated Ed25519 signatures + external chain-head anchor | **Binary Protobuf / Merkle-tree** evidence framing & inclusion proofs for high-throughput workloads |
| **Key Custody & Sealing** | `LOCAL_POSIX_UID_ISOLATED` (`hardware_backed: false`, `genuinely_off_host: false`), signed monotonic registry + HWM anti-rollback, multi-epoch rotation, terminal revocation | **COSE / TPM 2.0 / HSM & remote off-host enclave hardware sealing** (`HARDWARE_TPM_HSM_SEALED` and `REMOTE_OFF_HOST_SIGNER` with verifiable hardware attestation) |
| **NDJSON Stream Processing** | Bounded `64 MiB` / `65,536`-record buffered ingestion with `O_NOFOLLOW \| O_NONBLOCK` regular-file enforcement (`512 MiB` RSS cap) | **Single-pass `O(1)`-memory incremental NDJSON streaming** verifier for multi-gigabyte long-lived logs |
| **Validated Runtimes** | 3 runtimes with `0` core divergences: Rust `acdcr-ref-agent`, Python `openai-agents==0.0.19`, Node.js `v22.22.2` / TypeScript HTTP-native | Additional live production agent frameworks behind the V2 streaming proxy |

---

## Governance & Validation Evidence

- Governance: [`LICENSE`](LICENSE) | [`GOVERNANCE.md`](GOVERNANCE.md) | [`SECURITY.md`](SECURITY.md) | [`TRADEMARK.md`](TRADEMARK.md) | [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Milestone Evidence & Reports: private/local `adversarial-validation-evidence/MILESTONE_STATUS.md` (`Stages 1–8` all `PASSED`; not published in this repository)
