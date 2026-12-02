# Architecture

`eazyshell` is organized as a library crate (`eazyshell`) and a CLI binary (`src/main.rs`) built around a fail-closed, dual-stage policy pipeline, kernel-level child confinement, and tamper-evident OCSF audit logging.

## Execution Pipeline

```text
Raw Input (stdin / SSH channel)
  │
  ├─► Telemetry: raw_input (OCSF 1007)
  ▼
Lexer (src/lexer.rs, src/token.rs)
  │
  ▼
Parser (src/parser.rs, src/ast.rs)
  │
  ├─► Telemetry: parsed_ast (node count, depth, kinds, commands)
  ▼
Stage 1: Pre-Expansion AST Policy Gate (src/policy.rs::Policy::check_ast)
  │   Rejects forbidden syntax, depth/node/argv/word budgets, backticks,
  │   command substitutions, parameter modifiers, redirections, loops, subshells
  ▼
Expansion (src/expansion.rs)
  │   Brace expansion, variable/arithmetic expansion, in-process subshell $(),
  │   IFS field splitting, globbing (disabled for argv[0])
  ▼
Stage 2: Post-Expansion Canonical Gate (src/policy.rs::Policy::authorize_os_argv)
  │   Env hygiene, spoofing checks, PATH resolution, canonicalize(),
  │   SHA-256 + inode + device checks, argument & path prefix validation
  ▼
TOCTOU-Safe Binary Validation (src/sandbox.rs::open_validated_binary)
  │   openat2(RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT)
  │   fstat + shebang check + FD SHA-256 verification
  │
  ├─► Telemetry: expanded_command (canonical path, argv, FD SHA-256)
  ▼
Parent Sandbox Preparation (src/sandbox.rs::prepare_sandbox)
  │   Builds CString argv/envp, clamped Rlimits, Landlock ruleset, seccomp BPF
  ▼
fork() + Async-Signal-Safe pre_exec (src/sandbox.rs::PreparedSandbox::apply_pre_exec)
  │   setpgid -> setrlimit -> PR_SET_NO_NEW_PRIVS -> drop caps ->
  │   close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC) -> landlock_restrict_self ->
  │   seccomp(SECCOMP_SET_MODE_FILTER) -> execveat(fd, "", argv, envp, AT_EMPTY_PATH)
  │
  ├─► Telemetry: process_spawn / spawn_failure -> process_exit
  ▼
BLAKE3 + Ed25519 Audit Chain (src/attest.rs::AuditChain)
```

## Module Layout

| File | Responsibility |
|---|---|
| [src/lib.rs](../src/lib.rs) | Crate root with `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]` |
| [src/main.rs](../src/main.rs) | CLI entrypoint (`run_shell_loop`, `verify-log`, `check-policy`, `dump-profile`, optional `ssh-serve`) |
| [src/lexer.rs](../src/lexer.rs) | Tokenization, quote/escape tracking, balanced `$()` / `$((...))` / `${...}` scanning |
| [src/token.rs](../src/token.rs) | Token types (`Word`, `Assign`, `Var`, `VarBrace`, `Arith`, operators, redirections) |
| [src/parser.rs](../src/parser.rs) | Recursive-descent parser with depth (`64`) and pipeline length (`1024`) caps |
| [src/ast.rs](../src/ast.rs) | AST data structures (`Command`, `Pipeline`, `IfStmt`, `WhileStmt`, `ForStmt`, `AstNode`) |
| [src/expansion.rs](../src/expansion.rs) | Brace, parameter, arithmetic, glob expansion, IFS splitting, and `fork_subshell()` `$()` |
| [src/builtins.rs](../src/builtins.rs) | Builtins (`cd`, `exit`, `pwd`, `export`, `unset`, `echo`, `alias`, `type`, `jobs`, `fg`, `bg`) |
| [src/executor.rs](../src/executor.rs) | AST evaluation, pipelines, background jobs, redirections, and audited process launch |
| [src/shell.rs](../src/shell.rs) | Shell session state, subshell isolation, stdout capture, and synchronized telemetry hooks |
| [src/policy.rs](../src/policy.rs) | Dual-stage TOML policy engine (`Policy`, `PolicyConfig`, `AuthorizedCommand`) |
| [src/sandbox.rs](../src/sandbox.rs) | `openat2` + `execveat` validation, `rlimit`, `no_new_privs`, `caps`, `close_range`, Landlock, seccomp |
| [src/telemetry.rs](../src/telemetry.rs) | OCSF v1.3.0 Process Activity (`class_uid: 1007`) builder and MITRE ATT&CK / heuristic tagging |
| [src/attest.rs](../src/attest.rs) | BLAKE3 chained hash log writer (`AuditChain`) and offline verifier (`verify_log`) |
| [src/ssh.rs](../src/ssh.rs) | Optional `russh >= 0.65.0` zero-trust SSH bastion server (`--features ssh`) |
| [src/error.rs](../src/error.rs) | Structured `ShellError` variants (`Lex`, `Parse`, `Eval`, `Policy`) |

## Workspace & Crate Hygiene

- Every library and binary crate root enforces `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]`.
- Structure-aware fuzzing lives in the excluded `fuzz/` workspace (`lexer`, `parser`, `ast`, `tokens`) using the optional `arbitrary` feature, with minimized regression cases in [tests/fuzz_regressions.rs](../tests/fuzz_regressions.rs).
- All dependency resolution is pinned by `Cargo.lock` and verified with `--locked`.
