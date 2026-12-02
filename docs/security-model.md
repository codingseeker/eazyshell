# Security Model & Threat Mitigations

`eazyshell` is designed for blue-team restricted execution, bastion jump hosts, and auditable automation where untrusted or compromised inputs must fail closed before and after process launch.

## Defense-in-Depth Layers

1. **Parser & Budget Hardening (`src/lexer.rs`, `src/parser.rs`, `src/policy.rs`)**
   - Lexer/parser recursion caps (`MAX_PARSE_DEPTH = 64`, `MAX_PIPE_CMDS = 1024`, `MAX_SCAN_DEPTH = 256`) and policy AST budgets (`max_depth`, `max_nodes`, `max_argv`, `max_word_len`) prevent stack exhaustion and parser-differential smuggling.
   - Strict mode blocks command substitution (`$(...)`), backticks, parameter expansion modifiers (`${PATH:0:1}`), subshell groups, loops, and redirections before expansion ever runs.

2. **Post-Expansion Canonical Gate (`src/policy.rs::Policy::authorize_os_argv`)**
   - Evaluates the exact expanded `Vec<OsString>` rather than raw unexpanded text, defeating glob obfuscation (`/usr/bin/p?ng`), uninitialized-variable splitting (`cat$u /etc$u/passwd$u`), and wrapper spoofing (`exec -a`, `env LD_PRELOAD=...`).
   - Resolves executables against the pinned `PATH` and canonicalizes paths before matching `[[exec.allow]]`, SHA-256 digests, and inode/device pairs.
   - Sanitizes environment variables (`PATH` pinned, `LD_*` and `GCONV_*` stripped, `VAULTSH_*`/`EAZYSHELL_*` audit & policy variables removed).

3. **TOCTOU-Free Binary Opening & Kernel Sandbox (`src/sandbox.rs`)**
   - `open_validated_binary` opens `/`, resolves relative path components via `openat2` with `ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::IN_ROOT`, verifies `S_ISREG` + execute permissions + inode + device + shebang exclusion + SHA-256 on the opened descriptor, and executes that descriptor via `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` with `argv[0]` forced to the canonical path.
   - `PreparedSandbox::apply_pre_exec` enforces:
     - Process group isolation (`setpgid(0, 0)`)
     - Clamped `rlimit` bounds (`RLIMIT_CORE = 0`, `NOFILE`, `AS`, `FSIZE`)
     - `PR_SET_NO_NEW_PRIVS`
     - Capability clearing (`Ambient`, `Effective`, `Permitted`, `Inheritable`, plus `CAP_NET_RAW` dropped from Bounding)
     - `close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)` so parent FDs (such as the audit log FD) never leak to children
     - Landlock filesystem, network (`ABI::V4`), and IPC/signal scope (`ABI::V6`) confinement, plus `log_new_exec(true)` (`ABI::V7`)
     - Allowlist-only `seccomp-bpf` (`SeccompAction::KillProcess` -> `SIGSYS` exit `159`) blocking `fork`/`clone3`/`execve` (unless `allow_exec_child = true`) and blocking `AF_INET`/`AF_INET6`/`SOCK_RAW` sockets (unless `allow_network = true`)

4. **Tamper-Evident Audit Chain (`src/telemetry.rs`, `src/attest.rs`)**
   - Signing key and append-only audit FD reside strictly in the privileged parent process.
   - Every OCSF record is chained with BLAKE3 and signed with Ed25519; `verify-log` detects modified, deleted, reordered, or truncated entries.

## Documented Limitations

- Because `apply_pre_exec` installs seccomp before calling `execveat(exec_fd, "", ..., AT_EMPTY_PATH)`, `SYS_execveat` with `AT_EMPTY_PATH` remains permitted in seccomp alongside `AccessFs::Execute` on `/lib*`, `/usr/lib*`, and `/usr/libexec` needed for dynamic linking.
- On kernels older than Linux 5.9 where `close_range` returns `ENOSYS`, descriptor closure falls back to `O_CLOEXEC` set at open time.
- Built-in commands (`echo`, `pwd`, `export`, etc.) run in-process rather than spawning sandboxed external binaries and do not currently support redirections or pipelines.
- Redirection tokens `>|`, `&>`, and `<<-` are tokenized by `lexer.rs` and rejected fail-closed as syntax errors by `parser.rs`.
