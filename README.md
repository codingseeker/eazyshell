# eazyshell

`eazyshell` is a zero-trust, kernel-sandboxed, forensically auditable restricted shell written in Rust.

The project is being built in milestones. Milestone 0 establishes the hardened foundation: a library/binary crate, a no-panic lint policy, structured fuzzing, and supply-chain checks in CI.

## Current Architecture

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
│   └── error.rs
├── fuzz/
│   ├── Cargo.toml
│   ├── fuzz_targets/
│   └── corpus/
├── tests/
│   ├── policy.rs
│   ├── shell_integration.rs
│   └── fuzz_regressions.rs
├── .github/workflows/ci.yml
├── Cargo.toml
└── README.md
```

## Features

* Interactive restricted shell
* Command parsing and tokenization
* Abstract syntax tree
* Pipelines and redirections
* Environment, command, brace, glob, and arithmetic expansion
* Built-in commands
* Control-flow parsing
* Subshell groups and background jobs
* Library API exposing lexer, parser, AST, expansion, and executor
* Structure-aware fuzzing for lexer, parser, and AST
* No-panic lint policy for library and binary crates
* Locked builds, dependency audit, and OSV scanning in CI

## Architecture

```text
Input
  │
  ▼
Lexer
  │
  ▼
Tokens
  │
  ▼
Parser
  │
  ▼
AST
  │
  ▼
Expansion
  │
  ▼
Executor
  │
  ▼
Unix Processes
```

The library crate exposes each stage independently so policy gates and sandbox layers can be inserted between parsing, expansion, and execution.

## Build

Requirements:

* Rust
* Cargo
* Unix-like operating system

Clone the repository:

```bash
git clone git@github.com:codingseeker/eazyshell.git
cd eazyshell
```

Build with the committed lockfile:

```bash
cargo build --locked
```

Run:

```bash
cargo run --locked
```

For an optimized build:

```bash
cargo build --locked --release
```

## Testing

Run the test suite:

```bash
cargo test --locked --all-features
```

Run Clippy with the repository lint policy:

```bash
cargo clippy --locked --all-targets --all-features -- -D warnings
```

Check formatting:

```bash
cargo fmt --all -- --check
```

## Fuzzing

The fuzz workspace contains lexer, parser, AST, and token-stream targets.

```bash
cargo install cargo-fuzz --locked
cargo +nightly fuzz run lexer
cargo +nightly fuzz run parser
cargo +nightly fuzz run ast
cargo +nightly fuzz run tokens
```

Seed inputs live under `fuzz/corpus/`. Newly discovered crashes must be minimized and added to `tests/fuzz_regressions.rs`.

## Supply Chain

Every pull request runs:

* `cargo build --locked`
* `cargo test --locked`
* `cargo clippy --locked`
* `cargo audit`
* `osv-scanner`
* Short fuzzing runs for all targets

## Project Status

Milestone 0 foundation hardening is complete. The dual-stage policy engine, kernel sandbox, and OCSF telemetry milestones build on this base.

## License

MIT OR Apache-2.0
