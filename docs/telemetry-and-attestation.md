# OCSF Telemetry & Signed Audit Chain

`eazyshell` implements tamper-evident OCSF Process Activity telemetry (`src/telemetry.rs`, `src/attest.rs`) with an offline verifier (`eazyshell verify-log`).

## Enabling Telemetry

Set the audit log path (and optionally an Ed25519 private signing key seed) via environment variables or SSH server flags:

- `VAULTSH_AUDIT_LOG` or `EAZYSHELL_AUDIT_LOG`: output JSONL file path (opened `O_APPEND` with mode `0600`).
- `VAULTSH_SIGNING_KEY` or `EAZYSHELL_SIGNING_KEY`: optional path to a 32-byte raw or 64-character hex Ed25519 signing seed. If omitted, an ephemeral key is generated via `getrandom` in parent process memory.
- Public verification key: written automatically to `<log_path>.pub` (`0644`, 64-char hex). If `<log_path>.pub` already exists and does not match the active signing key, session initialization fails closed.

Both `VAULTSH_*` and `EAZYSHELL_*` audit/signing environment variables are stripped from child processes and blocked from mutation or wrapper spoofing.

## OCSF v1.3.0 Event Schema

Every log line is a JSON envelope wrapping an OCSF Process Activity payload (`class_uid: 1007`, `category_uid: 1`):

```json
{
  "payload": { ... },
  "prev_hash": "<64-hex BLAKE3 of previous entry or 32 zero bytes>",
  "entry_hash": "<64-hex BLAKE3(prev_hash || canonical_payload_json)>",
  "signature": "<128-hex Ed25519 signature over entry_hash>",
  "key_id": "<16-hex BLAKE3 prefix of Ed25519 public key>"
}
```

### Emitted Event Kinds (`payload.unmapped.event_kind`)

| Event Kind | `activity_id` (`type_uid`) | `severity_id` | `status_id` | Trigger |
|---|---|---|---|---|
| `session_start` | `6` (`100706`) | `1` (Informational) | `1` (Success) | Telemetry initialization (records policy name, session UUID, `key_id`) |
| `raw_input` | `6` (`100706`) | `1` (Informational) | `1` (Success) | Each input line read by the shell or SSH session |
| `parsed_ast` | `6` (`100706`) | `1` (Informational) | `1` (Success) | Successful parse (node count, AST depth, node kinds, command summaries) |
| `expanded_command` | `6` (`100706`) | `1` (Informational) | `1` (Success) | Post-expansion command validated via `openat2` (canonical path, argv, FD SHA-256) |
| `process_spawn` | `1` (`100701`) | `1` (Informational) | `1` (Success) | Child PID spawned (`process` + `parent_process` metadata and SHA-256) |
| `spawn_failure` | `6` (`100706`) | `4` (High) | `2` (Failure) | Process spawn or `pre_exec` sandbox failure |
| `process_exit` | `2` (`100702`) | `1` (Informational) | `1` or `2` | Foreground wait, pipeline wait, background `reap_jobs()`, or `fg` |
| `policy_denial` | `6` (`100706`) | `4` (High) | `2` (Failure) | AST gate, post-expansion gate, binary validation, or `export`/`unset` policy block |
| `checkpoint` | `6` (`100706`) | `1` (Informational) | `1` (Success) | Rolling checkpoint signed every 16 events |
| `session_close` | `6` (`100706`) | `1` (Informational) | `1` (Success) | Session termination (`sync_data()` flushed to disk) |

### MITRE ATT&CK & Heuristics

- `unmapped.mitre_attack`: always includes `T1059.004` (Unix Shell); appends `T1027` and `T1140` when encoding/obfuscation patterns (`base64`, `\x`, `$'`, `eval `, `exec `, `xxd`, `fromhex`, `atob`, or 32+ char base64-like tokens) appear in `raw_data`.
- `unmapped.heuristics`: records `pipeline` (`|`), `redirection` (`<`/`>`), `encoded`, and `expansion` (`$(`, `${`, `` ` ``).

## Offline Verification

Verify log integrity and authenticity with:

```bash
eazyshell verify-log --pubkey /var/log/eazyshell/session.jsonl.pub /var/log/eazyshell/session.jsonl
```

`attest::verify_log` checks:

1. `key_id` matches the supplied `--pubkey` on every entry.
2. `prev_hash` begins at 32 zero bytes (`GENESIS_HASH`) and links strictly to the preceding entry's `entry_hash`.
3. Recomputed `BLAKE3(prev_hash || canonical_payload_json)` matches `entry_hash`.
4. Ed25519 `verify_strict` succeeds over `entry_hash`.
5. The log is non-empty and ends with a `session_close` event (detecting tail truncation).
