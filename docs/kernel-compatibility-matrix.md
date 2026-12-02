# Linux Kernel Compatibility Matrix

`eazyshell` applies kernel confinement in `src/sandbox.rs` using `openat2`, `prctl(PR_SET_NO_NEW_PRIVS)`, capability clearing, `close_range`, Landlock, and `seccomp-bpf`. Supported architectures for the seccomp filter are `x86_64` and `aarch64`.

## Kernel Mechanism Requirements

| Mechanism | Minimum Kernel | Implementation | `strict` Profile Behavior | `permissive` Profile Behavior |
|---|---|---|---|---|
| `PR_SET_NO_NEW_PRIVS` | Linux 3.5 | `rustix::thread::set_no_new_privs(true)` | Required (fail-closed) | Required (fail-closed) |
| `execveat(..., AT_EMPTY_PATH)` | Linux 3.19 | `nix::unistd::execveat` | Required; `#!` scripts rejected | Required; `#!` clears `FD_CLOEXEC` |
| `seccomp-bpf` (`SECCOMP_SET_MODE_FILTER`) | Linux 4.14 (`KillProcess`) | `seccompiler 0.5.0` | Required (`enable_seccomp = true`) | Required (`enable_seccomp = true`) |
| `openat2` (`RESOLVE_*`) | Linux 5.6 | `rustix::fs::openat2` | Required (fail-closed) | Required (fail-closed) |
| `close_range(..., CLOSE_RANGE_CLOEXEC)` | Linux 5.11 (`close_range` 5.9) | `libc::close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)` | Enforced; ignores `ENOSYS` only | Enforced; ignores `ENOSYS` only |
| Landlock ABI v1 (FS base) | Linux 5.13 | `landlock 0.4.8` (`AccessFs::from_all(ABI::V1)`) | `HardRequirement` (`strict_landlock = true`) | `BestEffort` (`strict_landlock = false`) |
| Landlock ABI v2 (`Refer`) | Linux 5.19 | `AccessFs::from_all(ABI::V6)` | Best-effort upgrade | Best-effort upgrade |
| Landlock ABI v3 (`Truncate`) | Linux 6.2 | `AccessFs::from_all(ABI::V6)` | Best-effort upgrade | Best-effort upgrade |
| Landlock ABI v4 (`AccessNet`) | Linux 6.7 | `AccessNet::from_all(ABI::V4)` | `HardRequirement` (`require_landlock_net = true`) | `BestEffort` (`require_landlock_net = false`); seccomp still blocks `AF_INET`/`AF_INET6` |
| Landlock ABI v5 (`IoctlDev`) | Linux 6.10 | `AccessFs::from_all(ABI::V6)` | Best-effort upgrade | Best-effort upgrade |
| Landlock ABI v6 (`Scope`) | Linux 6.12 | `Scope::Signal \| Scope::AbstractUnixSocket` | `HardRequirement` (`require_landlock_scope = true`) | `BestEffort` (`require_landlock_scope = false`) |
| Landlock ABI v7 (`LOG_NEW_EXEC_ON`) | Linux 6.15 | `RulesetCreated::log_new_exec(true)` | `BestEffort` (enabled when supported) | `BestEffort` (enabled when supported) |

## Profile Matrix by Kernel Version

| Kernel Range | `strict` Profile (`src/policy/strict.toml`) | `permissive` Profile (`src/policy/permissive.toml`) | Custom Strict without v4/v6 |
|---|---|---|---|
| `< 5.6` | Fails closed (`openat2` unsupported) | Fails closed (`openat2` unsupported) | Fails closed |
| `5.6 – 5.12` | Fails closed (`strict_landlock = true` requires Landlock v1) | Runs with `openat2`, `rlimit`, `no_new_privs`, `caps`, `seccomp`; Landlock skipped | Runs if `strict_landlock = false` |
| `5.13 – 6.6` | Fails closed because `strict.toml` sets `require_landlock_net = true` and `require_landlock_scope = true` | Runs with Landlock FS (v1–v3) + seccomp network/exec blocks | Runs with Landlock FS + seccomp if `require_landlock_net = false` and `require_landlock_scope = false` |
| `6.7 – 6.11` | Fails closed because `strict.toml` sets `require_landlock_scope = true` | Runs with Landlock FS + TCP net (v4) + seccomp | Runs with Landlock FS + TCP net if `require_landlock_scope = false` |
| `6.12 – 6.14` | Full strict enforcement (Landlock FS + Net v4 + Scope v6 + seccomp) | Full permissive enforcement | Full enforcement |
| `6.15+` (verified on Fedora Linux `7.2.11`) | Full strict enforcement + `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON` | Full permissive enforcement + `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON` | Full enforcement + exec logging |

## Notes on Pre-Exec Discipline & Resource Limits

- **No post-fork heap/ruleset setup:** Policy parsing, seccomp BPF compilation, and Landlock `PathFd` construction all execute in the parent process (`src/sandbox.rs::prepare_sandbox`). `PreparedSandbox::apply_pre_exec` performs only syscall-level operations (`setpgid`, `setrlimit`, `set_no_new_privs`, `caps`, `close_range`, `restrict_self`, `apply_filter`, `execveat`).
- **Shebang (`#!`) scripts and `O_CLOEXEC`:** Linux `execveat(fd, "", ..., AT_EMPTY_PATH)` returns `ENOENT` on `#!` scripts when `fd` has `O_CLOEXEC` set. `strict.toml` sets `allow_shebang = false` and rejects `#!` scripts in `open_validated_binary`; `permissive.toml` clears `FD_CLOEXEC` on `exec_fd` after `close_range` when `allow_shebang = true`.
- **`RLIMIT_NPROC` (`rlimit_nproc = 0`):** Linux enforces `RLIMIT_NPROC` per real UID across all processes of that user rather than per sandboxed child. Both default profiles leave `rlimit_nproc = 0` (disabled) to avoid spurious `EAGAIN` failures on multi-session hosts while capping `rlimit_nofile`, `rlimit_as_mb`, `rlimit_fsize_mb`, and `rlimit_core = 0`.
