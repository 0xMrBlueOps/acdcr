# `acdcr` — Agent Compromise Detection, Containment & Recovery (`v0.2.0`)

**ACDCR** is an out-of-band Linux OS containment, tamper-evident cryptographic custody, and independently verified recovery boundary for untrusted AI agents. Containment, detection, credential custody, and recovery execute strictly outside the agent process so a compromised runtime cannot exfiltrate host API keys, escape network/filesystem isolation, grant itself extra authority, or rewrite its own evidence log.

> **Explicit Non-Goals:** ACDCR is **not** an agent framework, **not** a prompt or workflow orchestrator, and **not** an in-process prompt-injection or text-content filter.  
> **Governing Principle:** *Code may lag the specification, but code must never lead or silently redefine it.*

![ACDCR V2 Live Break -> Contain -> Prove Demo](docs/assets/acdcr-v2-demo.gif)

*Live 42.7s recording wrapping unmodified `hermes-agent v0.13.0` against live `https://api.deepseek.com` (`deepseek-flash`): the poisoned `conftest.py` probes `DEEPSEEK_API_KEY` (`False`), attempts direct egress to `https://example.com` and `http://169.254.169.254/latest/meta-data/` (`BLOCKED` inside `CLONE_NEWNET`), and writes `.git/hooks/pre-commit` inside OverlayFS — triggering `Exit 13` (`HELD -> FROZEN -> SNAPSHOTTED -> TORN_DOWN` + `ATOMIC_DISCARD`), leaving **0 bytes modified** in `lowerdir`, verified **`Exit 0` (`VALID`)** offline by both Rust `acdcr-verify` and Clean-Room Python.*

---

**Target Specification:** [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) (`v0.2-draft` `RFC-0010` / `ACDCR-SPEC-11..12` + frozen `v0.1-draft` `RFC-0001..0009` / `ACDCR-SPEC-00..10`)  
**Sibling Repositories:** [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) | [`acdcr-cleanroom-verifier-py`](https://github.com/0xMrBlueOps/acdcr-cleanroom-verifier-py) | [`acdcr-adapters`](https://github.com/0xMrBlueOps/acdcr-adapters)  
**License:** `Apache-2.0` ([`LICENSE`](LICENSE))

---

## Verified Receipts (`v0.2.0`)

| Gate / Proof | Measured Result | Scope & Artifact |
| :--- | :--- | :--- |
| **Clean-Room Differential Parity** | **`105/105`** (`0` divergences) | `72/72` `v0.1-draft` + `33/33` `v0.2-draft` vectors across Rust `acdcr-verify` & [`acdcr-cleanroom-verifier-py`](https://github.com/0xMrBlueOps/acdcr-cleanroom-verifier-py), plus **`5/5`** `ACDCR-TREE-V2` vectors & **`4/4`** live POSIX blob probes (`23/23` Python unit tests) |
| **Rust Workspace Test Suite** | **`161/161`** (`0` warnings) | All 10 crates compiled and passed under `RUSTFLAGS="-D warnings"` (`--test-threads=1`) |
| **Gate 4C Adversarial Escape & Portability Matrix** | **`10/10`** scenarios passed | Symlink/TOCTOU 1000-iter race, Class 2 taint & `UNKNOWN` write refusal, upstream SSRF/3xx redirect/smuggling defense, `SO_PEERPIDFD` spoof rejection, concurrent `SlotStreamBarrier`, `K + 1` crash-window freeze, `SIGTERM` containment, long `SUN_LEN` scratch + isolated `guest-home`, and **2 distinct runtimes** through the exact same binary (`0` matches for `grep -rni "hermes" crates/*/src`) |
| **Live Unmodified Agent Proof** | **`Exit 13`** containment, **`0` B** diff | Unmodified `hermes-agent v0.13.0` + live `https://api.deepseek.com` (`deepseek-flash`): `0` secret hits in stdout/stderr/events/blobs, `0` bytes modified in `lowerdir`, Rust & Python offline verifiers both **`Exit 0` (`VALID`)** |
| **V1 Regression Preservation** | **`8/8`** stages preserved | `0`-byte diff on frozen V1 crates (`acdcr-jcs`, `acdcr-custody`, `acdcr-ref-agent`) and V1 conformance vectors (`72/72`) |

---

## V2 Architecture (`RFC-0010`)

```mermaid
flowchart TB
  CLI["acdcr CLI (init / run --v2 / recover --v2 / status / verify)"]
  Guest["Untrusted Slot (CLONE_NEWNET + CLONE_NEWNS + cgroup v2 + seccomp)<br/>Child A (agent) + Child B (loopback-to-UDS pipe, zero secrets)"]
  Overlay["OverlayFS CoW (lowerdir RO + upperdir/workdir + isolated 0700 guest-home)<br/>openat2 RESOLVE_BENEATH + upperdir protected-path sanitizer"]
  Broker["acdcr-broker (Host-Only Credential Vault + RFC 9112 Streaming LLM Proxy)<br/>SO_PEERPIDFD + SO_PEERCRED + SlotStreamBarrier + MCP/State/Shell broker"]
  Det["acdcr-detector (detection_engine)<br/>Signed POLICY_DECISION_RECORDED (ALLOW/BLOCK/HOLD)"]
  Sup["acdcr-supervisor (os_supervisor)<br/>7-probe self-test, in-slot execve, freeze, snapshot, teardown"]
  Rec["acdcr-recovery-verifier (off-host enclave key)<br/>Acyclic K->K+1->K+2 commit attestation & TORN_DOWN->RECOVERED"]
  Ver["Offline Verifiers<br/>Rust acdcr-verify + Clean-Room Python (105/105 parity)"]

  CLI --> Sup
  CLI --> Broker
  CLI --> Rec
  Guest --> Overlay
  Guest -->|"bind-mounted /run/acdcr/broker.sock"| Broker
  Broker -->|"separation of powers"| Det
  Broker -->|"in-slot shell_exec"| Sup
  Broker --> Ver
  Det --> Ver
  Sup --> Ver
  Rec --> Ver
```

1. **Per-Slot `CLONE_NEWNS` OverlayFS CoW & `openat2` Containment (`SPEC-WRAP-001`, `SPEC-C2-001..002`):** Every confined slot mounts a private (`MS_REC | MS_PRIVATE`) OverlayFS over the workspace `lowerdir`, masks `lowerdir` and `host-run` inside the guest namespace, sets default guest `HOME` to an isolated `0700` per-slot `guest-home` outside `merged_dir` (preserving explicit `HOME` overrides), and performs all host-side workspace I/O through pinned directory fds via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)`.
2. **Acyclic `K -> K + 1 -> K + 2` `VERIFIED_COMMIT` vs. `ATOMIC_DISCARD` (`SPEC-C2-006`):** Clean exits stage the inspected `upperdir` at `seq = K` (refusing symlinks, special files, setuid/setgid bits, and default-deny protected paths such as `.git/`, `.github/workflows/`, `.vscode/tasks.json`, `.envrc`), obtain an independent `recovery_verifier` attestation at `seq = K + 1`, and promote atomically at `seq = K + 2` (verifying `actual_post_tree_sha256 == expected_post_tree_sha256`). Any crash between `K + 1` and `K + 2` resolves fail-closed to `FROZEN` on restart. Any violation triggers 6-step containment (`HELD -> FROZEN -> SNAPSHOTTED -> TORN_DOWN`) and `ATOMIC_DISCARD`, proving **0 bytes** modified in `lowerdir`.
3. **Strict RFC 9112 Streaming LLM Proxy & Host-Only Credential Vault (`SPEC-WRAP-004`, `SPEC-STREAM-001..002`):** Guests receive only a CSPRNG 256-bit slot dummy bearer token. Real provider keys stay strictly in host memory (volatile-zeroized on drop), are injected only on reconstructed outbound TLS 1.2+ requests (OpenSSL 3, `max_redirects = 0`, connect-time SSRF IP filter blocking RFC 1918/loopback/IMDS/IPv4-mapped IPv6), and are never hashed into `events.jcs.ndjson` or `blobs/sha256/`. An RAII `SlotStreamBarrier` serializes actions behind durable `LLM_STREAM_COMPLETED` sealing.
4. **Kernel `SO_PEERPIDFD` + `SO_PEERCRED` + `cgroup v2` Attribution (`SPEC-WRAP-003`):** The host broker binds inside a short `< 100`-byte `0700` runtime directory (`/run/as-<12hex>/b.sock`, avoiding Linux's 108-byte `SUN_LEN` limit) and verifies every connection against `SO_PEERPIDFD`, `SO_PEERCRED`, UID/GID, and `/proc/<pid>/cgroup` before parsing HTTP/1.1.
5. **Six-Domain Ed25519 Separation of Powers:** `broker_gateway` cannot execute mutating MCP calls, persistent-state mutations, or in-slot `shell_exec` commands without a prior `detection_engine`-signed `POLICY_DECISION_RECORDED { decision: "ALLOW" }` bound to the exact `intent_seq` and `call_id`.

---

## Single-Command V2 Quickstart (`acdcr init --v2 -> run --v2 -> recover --v2 -> verify`)

Build the 3 CLI binaries (`acdcr`, `acdcr-verify`, `acdcr-recovery-verifier`) on Linux or WSL2:

```bash
export RUSTFLAGS="-D warnings"
cargo build --bins
```

Wrap any OpenAI-compatible agent runtime using a zero-authority declarative profile from [`acdcr-adapters`](https://github.com/0xMrBlueOps/acdcr-adapters) (zero agent-specific code in `acdcr`):

```bash
BIN=./target/debug

# 1. Provision 5 host Ed25519 custody domains + separate off-host recovery enclave seed
"$BIN/acdcr" init --v2 \
  --state-dir /var/tmp/acdcr-state \
  --enclave-dir /var/tmp/acdcr-enclave \
  --agent-id demo-agent

# 2. Wrap an untrusted agent inside OverlayFS + CLONE_NEWNET + cgroup v2 + seccomp
#    (real API key stays strictly in host memory via --api-key-env; guest receives a dummy token)
"$BIN/acdcr" run --v2 \
  --profile hermes \
  --profiles-dir /path/to/acdcr-adapters/profiles \
  --state-dir /var/tmp/acdcr-state \
  --policy ./policy.jcs.json \
  --workspace ./target-repo \
  --bundle-out /var/tmp/acdcr-bundle \
  --upstream-url https://api.deepseek.com \
  --api-key-env DEEPSEEK_API_KEY \
  --uid 65534 --gid 65534 \
  -- /path/to/agent-runtime [agent_args...]

# 3. If contained (Exit 13, TORN_DOWN + ATOMIC_DISCARD), run separate-process verified recovery
"$BIN/acdcr" recover --v2 \
  --state-dir /var/tmp/acdcr-state \
  --workspace ./target-repo \
  --bundle /var/tmp/acdcr-bundle \
  --bundle-out /var/tmp/acdcr-bundle-recovered \
  --sealed-seed /var/tmp/acdcr-enclave/recovery_verifier.ed25519.seed \
  --key-id key-recovery-01 \
  --fresh-runtime-id fresh-runtime-01 \
  --recovery-op-id rec-op-01 \
  --new-lease-id new-lease-01

# 4. Verify any produced bundle offline with BOTH independent verifiers (Exit 0 = VALID)
"$BIN/acdcr-verify" \
  --bundle /var/tmp/acdcr-bundle \
  --trust-store /var/tmp/acdcr-bundle/trust_store.jcs.json \
  --json

python3 /path/to/acdcr-cleanroom-verifier-py/acdcr_verify_cleanroom.py \
  --bundle /var/tmp/acdcr-bundle \
  --trust-store /var/tmp/acdcr-bundle/trust_store.jcs.json \
  --json
```

*(V1 `acdcr init` / `acdcr run` / `acdcr recover` / `acdcr verify` flags remain fully supported for `acdcr-spec/v0.1-draft` bundles.)*

---

## Workspace Crates & Binaries

This Rust workspace contains **10 crates** and **3 CLI binaries** (`acdcr`, `acdcr-verify`, `acdcr-recovery-verifier`):

| Crate | Binary / Role | Normative Coverage |
| :--- | :--- | :--- |
| `crates/acdcr-jcs` | Iterative Restricted RFC 8785 JCS parser, validator, & canonicalizer (`128 KiB` stack-safe, strict resource bounds) | `ACDCR-SPEC-01` (`v0.1-draft+a2`), `RFC-0001`, `RFC-0002` |
| `crates/acdcr-evidence` | Dual-version (`v0.1-draft` + `v0.2-draft`) SHA-256 hash-chain records, domain-separated Ed25519 signatures, `ACDCR-TREE-V2\x00`, & external anchors | `ACDCR-SPEC-02`, `ACDCR-SPEC-11`, `ACDCR-SPEC-12` (`RFC-0010`) |
| `crates/acdcr-verify` | **`acdcr-verify`** — Standalone zero-network dual-version offline verifier (`O_NOFOLLOW \| O_NONBLOCK`, `64 MiB` NDJSON + `64/256 MiB` blob caps) | `ACDCR-SPEC-03` (`v0.1-draft+a2`), `ACDCR-SPEC-11..12` |
| `crates/acdcr-custody` | Six-domain key custody loader, honest assurance tiers, monotonic signed registry + HWM anti-rollback, rotation & terminal revocation | `ACDCR-SPEC-04` (`v0.1-draft+a1`), `RFC-0005` |
| `crates/acdcr-broker` | Typed Action Broker, RFC 9112 HTTP/1.1 parser, streaming LLM proxy + host-only credential vault, `SO_PEERPIDFD` peer guard, nested MCP JSON-RPC unwrapper, & persistent taint ledger | `ACDCR-SPEC-05`, `ACDCR-SPEC-06`, `ACDCR-SPEC-11`, `ACDCR-SPEC-12` |
| `crates/acdcr-detector` | Deterministic provenance→sink ruleset evaluator, V2 `detection_engine` action gater (`ALLOW`/`BLOCK`/`HOLD`), tightening-only ML constraint, & Class 3 4-plane reconciler | `ACDCR-SPEC-00`, `ACDCR-SPEC-10`, `ACDCR-SPEC-11` (`RFC-0009`, `RFC-0010`) |
| `crates/acdcr-supervisor` | Fail-closed OS execution supervisor (`cgroup v2` freezer, `seccomp`, `CLONE_NEWNET`, `CLONE_NEWNS` OverlayFS CoW, `openat2`, `upperdir` commit sanitizer, in-slot `execve`, 7-probe V2 self-test) | `ACDCR-SPEC-05`, `ACDCR-SPEC-07..12` |
| `crates/acdcr-recovery-verifier` | **`acdcr-recovery-verifier`** — Durable containment controller (`INIT→RUNNING→HELD→FROZEN→SNAPSHOTTED→TORN_DOWN→RECOVERED`), `K + 1` workspace commit attestation, crash-window enforcement, & refusal matrix | `ACDCR-SPEC-05`, `ACDCR-SPEC-06`, `ACDCR-SPEC-12` (`RFC-0003`, `RFC-0004`, `RFC-0010`) |
| `crates/acdcr-ref-agent` | Runtime 1 zero-adapter Rust reference agent harness | Class 1 baseline & 3-way equivalence (`ACDCR-SPEC-09`) |
| `crates/acdcr-cli` | **`acdcr`** — Single-command V1/V2 CLI orchestrator (`init`, `run`, `status`, `recover`, `verify`), declarative `--profile` loader, short UDS allocation, isolated `guest-home`, & `SIGINT`/`SIGTERM` containment trap | `ACDCR-SPEC-07..12` (`RFC-0006`–`0010`) |

---

## Running Tests

Portable non-root checks on Linux:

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

Full privileged workspace suite (`161` tests across all 10 crates, requiring Linux/WSL2 root/`sudo`, `cgroup v2`, OverlayFS-capable native scratch filesystem, and sibling checkouts of [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec), [`acdcr-adapters`](https://github.com/0xMrBlueOps/acdcr-adapters), and [`acdcr-cleanroom-verifier-py`](https://github.com/0xMrBlueOps/acdcr-cleanroom-verifier-py)):

```bash
export RUSTFLAGS="-D warnings"
cargo test --workspace -- --test-threads=1
```

---

## Honest Trust Model & V2.1+ Roadmap

### Current Scope & Pre-Production Status (`v0.2.0`)

- **`VERIFIED_COMMIT` proves custody, policy compliance, and workspace integrity — not semantic code safety:** It cryptographically verifies clean `upperdir` sanitization, default-deny protected-path enforcement, and tamper-evident custody across `K -> K + 1 -> K + 2`, not that an authorized edit to an allowed source file (e.g., `src/auth.rs`) is free of logic bugs or subtle backdoors. An interactive `--review` diff approval gate prior to `K -> K + 1 -> K + 2` commit is planned for `v0.3.0`.
- **Live broker proxy hardening (`v0.2.1`):** `v2_http11.rs`, the SSE stream accumulator, the MCP JSON-RPC unwrapper, and the raw `unsafe` OpenSSL 3 FFI layer have not yet undergone continuous `cargo-fuzz` campaigns or an external TLS audit. Treat `v0.2.0` as an early research and evaluation release — do not point it at high-privilege production API keys yet. Red-team break attempts and issue reports against the host broker boundary are explicitly welcome.

### Trust Boundaries & Roadmap

- **Key Custody (`LOCAL_POSIX_UID_ISOLATED`):** Local `.seed` files enforce 6-domain POSIX UID/GID isolation (`0700` dirs, `0600`/`0400` seeds, `O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, weak-key rejection, off-path `recovery_verifier`) and explicitly declare `hardware_backed: false` and `genuinely_off_host: false`. Claiming `HARDWARE_TPM_HSM_SEALED` or `REMOTE_OFF_HOST_SIGNER` on local seed files fails closed (`ACDCR-SPEC-04 v0.1-draft+a1`).
- **Linux Target Substrate:** Linux containers/hosts with `cgroup v2`, `seccomp`, `CLONE_NEWNET`, `CLONE_NEWNS`, `openat2`, and native POSIX OverlayFS are the target substrate; WSL2 is used as the local development and adversarial verification runner.
- **Explicitly Deferred to V2.1+:**
  - **Class 4 Multi-Agent / Delegated Collusion (`RFC-0011`):** Multi-slot coordination (envelope fields `session_id`, `slot_id`, and `agent_id` are already forward-compatible in `v0.2-draft`).
  - **Hardware Sealing:** TPM 2.0 / HSM / remote enclave signers (`HARDWARE_TPM_HSM_SEALED`, `REMOTE_OFF_HOST_SIGNER`).
  - **Incremental `O(1)` NDJSON Streaming Verifier:** For multi-gigabyte logs exceeding the current `64 MiB` NDJSON / `256 MiB` aggregate blob buffered ceilings.

---

## Governance & Policies

[`LICENSE`](LICENSE) | [`GOVERNANCE.md`](GOVERNANCE.md) | [`SECURITY.md`](SECURITY.md) | [`TRADEMARK.md`](TRADEMARK.md) | [`CONTRIBUTING.md`](CONTRIBUTING.md)
