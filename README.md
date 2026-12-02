# eazyshell

`eazyshell` is a zero-trust, Linux kernel-sandboxed, forensically auditable restricted shell written in Rust for blue-team bastion hosts, hardened automation runners, and containment workflows.

Every command passes through a fail-closed dual-stage policy engine (pre-expansion AST gate + post-expansion canonical gate), TOCTOU-safe binary validation (`openat2` + `execveat`), kernel confinement (`Landlock` + `seccomp-bpf` + capability drop + `no_new_privs` + `close_range`), and a tamper-evident OCSF Process Activity (`class_uid: 1007`) audit log signed with BLAKE3 and Ed25519.

## Security Capabilities

- **Dual-Stage Policy Engine (`src/policy.rs`):**
  - **Pre-expansion AST gate (`Policy::check_ast`):** Blocks command substitutions `$(...)`, backticks, parameter expansion modifiers (`${PATH:0:1}`), subshells, loops, redirections, and oversized depth/node/argv/word budgets in `strict` mode.
  - **Post-expansion canonical gate (`Policy::authorize_os_argv`):** Inspects expanded `Vec<OsString>`, blocks glob/variable-split obfuscation (`/usr/bin/p?ng`, `cat$u /etc$u/passwd$u`), prevents `exec -a` / `env` spoofing, strips `LD_*`/`GCONV_*` and audit/policy env vars, pins `PATH`, and verifies canonical executable path, SHA-256 digest, and `(inode, device)`.
- **TOCTOU-Safe Kernel Sandbox (`src/sandbox.rs`):**
  - Validates executables with `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT)` and executes the verified descriptor via `execveat(..., AT_EMPTY_PATH)` with `argv[0]` pinned to the canonical path.
  - Applies `setpgid`, clamped `rlimit` bounds, `PR_SET_NO_NEW_PRIVS`, capability clearing, `close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)`, Landlock filesystem/network/scope rules (`ABI::V1`–`ABI::V7` with `log_new_exec`), and allowlist-only `seccomp-bpf` (`KillProcess` -> `SIGSYS` exit `159`).
- **Tamper-Evident OCSF Telemetry (`src/telemetry.rs`, `src/attest.rs`):**
  - Emits JSONL OCSF v1.3.0 Process Activity (`class_uid: 1007`, `category_uid: 1`) events for `session_start`, `raw_input`, `parsed_ast`, `expanded_command`, `process_spawn`, `spawn_failure`, `process_exit`, `policy_denial` (`severity_id: 4`), `checkpoint`, and `session_close`.
  - Chains every event with `BLAKE3(prev_hash || canonical_payload_json)` and signs with Ed25519 (`ed25519-dalek 3.0.0`), verifiable offline via `eazyshell verify-log`.
- **Optional Zero-Trust SSH Bastion (`src/ssh.rs`, `--features ssh`):**
  - Built on `russh >=0.65.0` (pinned above CVE-2026-116794) with public-key-only auth, disabled forwarding/SFTP/env injection, per-channel policy + kernel sandboxing, and signed OCSF logging.
- **No-Panic & Supply-Chain Discipline:**
  - Crate-level `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]`, locked `Cargo.lock` builds, `cargo-fuzz` targets (`lexer`, `parser`, `ast`, `tokens`), `cargo audit`, `osv-scanner`, SHA-256 `SHA256SUMS`, and SLSA GitHub build provenance.

## Repository Layout

```text
eazyshell/
├── src/
│   ├── lib.rs
│   ├── main.rs
│   ├── shell.rs
│   ├── lexer.rs
│   ├── token.rs
│   ├── parser.rs
│   ├── ast.rs
│   ├── expansion.rs
│   ├── builtins.rs
│   ├── executor.rs
│   ├── policy.rs
│   ├── policy/
│   │   ├── strict.toml
│   │   └── permissive.toml
│   ├── sandbox.rs
│   ├── telemetry.rs
│   ├── attest.rs
│   ├── ssh.rs
│   └── error.rs
├── docs/
│   ├── architecture.md
│   ├── kernel-compatibility-matrix.md
│   ├── policy-and-profiles.md
│   ├── telemetry-and-attestation.md
│   ├── security-model.md
│   ├── release-and-provenance.md
│   └── ssh-bastion.md
├── fuzz/
│   ├── Cargo.toml
│   ├── fuzz_targets/
│   └── corpus/
├── tests/
│   ├── policy.rs
│   ├── shell_integration.rs
│   ├── telemetry.rs
│   └── fuzz_regressions.rs
├── .github/workflows/
│   ├── ci.yml
│   └── release.yml
├── Makefile
├── Cargo.toml
├── Cargo.lock
└── README.md
```

## Quick Start for Blue Teams & DevSecOps

### Build

Requirements: Linux (`x86_64` or `aarch64`, kernel `>= 5.6` for `openat2`, `>= 6.12` recommended for full `strict` profile Landlock v4+v6; see [Kernel Compatibility Matrix](docs/kernel-compatibility-matrix.md)), Rust, Cargo.

```bash
cargo build --locked --release
cargo build --locked --release --features ssh
```

### Run with Strict or Custom Policy + Signed Audit Log

```bash
eazyshell dump-profile strict > /etc/eazyshell/policy.toml
eazyshell check-policy /etc/eazyshell/policy.toml

EAZYSHELL_AUDIT_LOG=/var/log/eazyshell/session.jsonl \
  ./target/release/eazyshell --policy /etc/eazyshell/policy.toml
```

### Verify Audit Logs Offline

```bash
./target/release/eazyshell verify-log \
  --pubkey /var/log/eazyshell/session.jsonl.pub \
  /var/log/eazyshell/session.jsonl
```

### Run Zero-Trust SSH Bastion (`--features ssh`)

```bash
./target/release/eazyshell ssh-serve \
  --listen 127.0.0.1:2222 \
  --authorized-keys /etc/eazyshell/authorized_keys \
  --profile strict \
  --audit-log /var/log/eazyshell/bastion.jsonl
```

### Generate Release Checksums

```bash
make dist
make verify-checksums
```

## Testing & Verification

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
```

## Documentation

- [Architecture](docs/architecture.md)
- [Kernel Compatibility Matrix](docs/kernel-compatibility-matrix.md)
- [Policy Engine & Profiles](docs/policy-and-profiles.md)
- [OCSF Telemetry & Attestation](docs/telemetry-and-attestation.md)
- [Security Model & Threat Mitigations](docs/security-model.md)
- [Release Checksums & Build Provenance](docs/release-and-provenance.md)
- [Zero-Trust SSH Bastion](docs/ssh-bastion.md)

## License

MIT OR Apache-2.0
