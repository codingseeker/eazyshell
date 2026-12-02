# Release Checksums & Build Provenance

All builds and releases use the committed `Cargo.lock` (`--locked`) to guarantee deterministic dependency resolution.

## Local Release Artifacts & SHA-256 Checksums

Build release binaries (`eazyshell` and `eazyshell-ssh`), stage policy profiles, and generate `dist/SHA256SUMS`:

```bash
make dist
make verify-checksums
```

`make dist` produces in `dist/`:

- `eazyshell`: default restricted shell binary (`cargo build --locked --release`)
- `eazyshell-ssh`: SSH bastion-enabled binary (`cargo build --locked --release --features ssh`)
- `profiles/strict.toml` and `profiles/permissive.toml`: reference policy profiles
- `eazyshell-linux-x86_64.tar.gz`: release archive containing binaries and profiles
- `SHA256SUMS`: SHA-256 digests verified by `sha256sum -c SHA256SUMS`

## GitHub Actions CI & Signed Provenance

- **Continuous Integration ([.github/workflows/ci.yml](../.github/workflows/ci.yml)):**
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --all-targets --all-features -- -D warnings`
  - `cargo build --locked --all-features` and `cargo test --locked --all-features`
  - `rustsec/audit-check` and `google/osv-scanner-action` (`--lockfile=Cargo.lock`)
  - Short `cargo-fuzz` verification runs across `lexer`, `parser`, `ast`, and `tokens`
- **Release & Signed Provenance ([.github/workflows/release.yml](../.github/workflows/release.yml)):**
  - Triggered on `v*` tags or manual `workflow_dispatch`
  - Runs `fmt`, `clippy`, and `test` gates before packaging `make dist` and running `make verify-checksums`
  - Generates SLSA signed build provenance attestations via `actions/attest-build-provenance@v2` (`id-token: write`, `attestations: write`) over the release binaries, tarball, and `SHA256SUMS`

Verifying a downloaded release artifact with GitHub CLI:

```bash
gh attestation verify dist/eazyshell --owner codingseeker
sha256sum -c dist/SHA256SUMS
```
