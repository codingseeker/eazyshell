# Policy Engine & Profiles

`eazyshell` enforces declarative TOML security policies across two independent gates (`src/policy.rs`) plus kernel sandbox parameters (`src/sandbox.rs`).

## Selecting and Validating Policies

Policy resolution order (`Policy::from_environment()`):

1. Explicit CLI flag (`--policy <file.toml>` or `--profile <strict|permissive>`)
2. `VAULTSH_POLICY` or `EAZYSHELL_POLICY` environment variable (TOML file path; fails closed if invalid or unreadable)
3. `VAULTSH_PROFILE` or `EAZYSHELL_PROFILE` environment variable (`strict` or `permissive`; unknown values fail closed at startup)
4. Default fallback: **`strict`**

Operational CLI helpers:

```bash
eazyshell dump-profile strict > custom-policy.toml
eazyshell check-policy custom-policy.toml
eazyshell --policy custom-policy.toml
```

## Embedded Profiles

| Setting | `strict` ([src/policy/strict.toml](../src/policy/strict.toml)) | `permissive` ([src/policy/permissive.toml](../src/policy/permissive.toml)) |
|---|---|---|
| `[ast]` command sub / backticks / param modifiers | Forbidden (`true`) | Allowed (`false`) |
| `[ast]` subshells / loops / input & output redirection | Forbidden (`true`) | Allowed (`false`) |
| `[ast]` budgets (`depth`/`nodes`/`argv`/`word_len`) | `32` / `2048` / `128` / `4096` | `64` / `100000` / `8192` / `65536` |
| `[exec]` allowlist | Deny-by-default (`echo`, `cat`, `true`, `false` only) | `allow_all = true` |
| `[env]` allowlist | Minimal (`HOME`, `USER`, `LOGNAME`, `TERM`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`, profile/policy) | `allow_all = true` minus denied vars/prefixes |
| `[env]` `PATH` | Pinned `/usr/local/bin:/usr/bin:/bin`, mutation forbidden | Pinned `/usr/local/bin:/usr/bin:/bin`, mutation forbidden |
| `[paths]` reads / writes | Disabled (`allow_all_* = false`, empty prefixes) | Allowed (`allow_all_* = true`) |
| `[sandbox]` Landlock & seccomp | `enabled = true`, `strict_landlock = true`, `require_landlock_net = true`, `require_landlock_scope = true` | `enabled = true`, `strict_landlock = false` (best-effort) |
| `[sandbox]` child exec & shebangs | `allow_exec_child = false`, `allow_shebang = false` | `allow_exec_child = true`, `allow_shebang = true` |
| `[sandbox]` network & raw sockets | `allow_network = false`, `allow_raw_sockets = false` | `allow_network = false`, `allow_raw_sockets = false` |

## TOML Schema Reference

All sections use `#[serde(deny_unknown_fields)]`: unknown keys in any policy file fail closed at load time.

### `[ast]`

- `forbid_command_substitution` (`bool`): rejects `$(...)` outside `$((...))`.
- `forbid_parameter_modifiers` (`bool`): rejects non-simple `${...}` expressions (e.g., `${PATH:0:1}`, `${HOME:-/tmp}`).
- `forbid_backticks` (`bool`): rejects `` ` `` anywhere in AST words/redirections.
- `forbid_subshells` (`bool`): rejects `( ... )` `AstNode::Group`.
- `forbid_output_redirection` (`bool`): rejects `>` and `>>` (including short commands such as `>file`).
- `forbid_input_redirection` (`bool`): rejects `<` and `<<`.
- `forbid_loops` (`bool`): rejects `while` and `for`.
- `forbid_background` (`bool`): rejects `&`.
- `max_depth`, `max_nodes`, `max_argv`, `max_word_len` (`usize`): parser/AST resource limits.

### `[exec]` and `[[exec.allow]]`

- `allow_all` (`bool`): when `false` (default), `authorize_os_argv` resolves the command against `env.path` (or explicit `/` path), canonicalizes via `std::fs::canonicalize`, and requires a match in `[[exec.allow]]`.
- `deny_args`, `deny_arg_prefixes`: global exact and prefix argument rejections.
- `[[exec.allow]]` fields:
  - `path` (`String`, required): executable path (canonicalized on load if present).
  - `sha256` (`Option<String>`): 64-character hex SHA-256 verified both pre-open and on the `openat2` FD.
  - `inode` (`Option<u64>`) and `device` (`Option<u64>`): must be paired; verified via `metadata` and `fstat(&fd)`.
  - `check_paths` (`bool`): inspects path-like arguments (and `--flag=path`) via `authorize_read_target`.
  - `deny_args` (`Vec<String>`): per-executable denied argument values.

### `[env]`

- `path`: pinned colon-separated absolute `PATH` directories.
- `allow`, `deny`, `strip_prefixes`: variable sanitization rules. `deny` and `strip_prefixes` (`LD_`, `GCONV_`) always override `allow` and `allow_all`.
- Spoofing protection (`Policy::check_spoofing`): rejects `exec`, `env`, `builtin`, and `command` invocations carrying `-a`, `-u`, `--unset`, `LD_*`, `GCONV_*`, `PATH=`, `BASH_ENV=`, `ENV=`, `SHELLOPTS=`, `BASHOPTS=`, `IFS=`, `CDPATH=`, or `EAZYSHELL_*=` / `VAULTSH_*=` arguments.

### `[paths]`

- `allow_all_reads`, `allow_all_writes` (`bool`).
- `read_prefixes`, `write_prefixes` (`Vec<String>`): must be absolute paths. Write authorization uses `std::fs::symlink_metadata` before canonicalization to block dangling symlink escapes, and `executor.rs` opens constrained output targets with `O_NOFOLLOW`.

### `[sandbox]`

- Controls `enabled`, `enable_landlock`, `enable_seccomp`, `strict_landlock`, `require_landlock_net`, `require_landlock_scope`, `allow_network`, `allow_raw_sockets`, `allow_shebang`, `allow_exec_child`, `drop_caps`, and rlimits (`rlimit_nofile`, `rlimit_nproc`, `rlimit_as_mb`, `rlimit_fsize_mb`, `rlimit_core`).
