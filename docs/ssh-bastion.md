# Zero-Trust SSH Bastion Front End (`--features ssh`)

`eazyshell` includes an optional SSH jump-shell server in `src/ssh.rs` gated behind the `ssh` Cargo feature (`russh >=0.65.0`, `tokio`).

## Dependency Security Pin

- `Cargo.toml` requires `russh = ">=0.65.0"` (locked at `0.65.4` in `Cargo.lock`), excluding `russh` `0.50.0-beta.12` through `0.64.x` (affected by CVE-2026-116794).

## Building & Running

```bash
cargo build --locked --release --features ssh
./target/release/eazyshell ssh-serve \
  --listen 127.0.0.1:2222 \
  --authorized-keys /etc/eazyshell/authorized_keys \
  --profile strict \
  --audit-log /var/log/eazyshell/bastion.jsonl
```

### CLI Options for `ssh-serve`

- `--authorized-keys <file>` (required): OpenSSH public keys file (`#` comments and blank lines allowed; fails closed if empty or malformed).
- `--listen <addr>`: TCP bind address (default `127.0.0.1:2222`).
- `--host-key <key>`: OpenSSH private host key path (if omitted, generates an ephemeral Ed25519 key in memory via `getrandom`).
- `--profile <strict|permissive>` or `--policy <file.toml>`: policy enforced on every SSH exec/shell command (falls back to `Policy::from_environment()`, defaulting to `strict`).
- `--audit-log <log.jsonl>` and `--signing-key <key>`: overrides `VAULTSH_AUDIT_LOG`/`VAULTSH_SIGNING_KEY` for OCSF audit logging.
- `--banner <id>`: custom SSH server banner string.

## Bastion Security Controls

- **Public-key authentication only:** `auth_none` and `auth_password` unconditionally return `Auth::reject()`. Keys are matched strictly by `PublicKey::key_data()`.
- **Attack surface disabled:** `env_request`, `x11_request`, `subsystem_request` (e.g., SFTP), `agent_request`, and `tcpip_forward` all fail closed.
- **Per-channel policy & sandbox isolation:** Both `exec_request` and interactive `shell_request` route commands through `eval_line_with_heredocs` -> `Policy::check_ast` -> `Policy::authorize_os_argv` -> `open_validated_binary` -> `PreparedSandbox::apply_pre_exec`, capturing stdout/stderr safely back to the SSH channel without sharing host environment state.
- **Audit logging:** Every SSH command, policy denial, spawn, exit, and close event is written to the signed BLAKE3 + Ed25519 OCSF log and can be verified offline with `eazyshell verify-log`.
