CARGO = cargo
CARGO_FLAGS = --locked
DIST_DIR = dist

all:
	$(CARGO) build $(CARGO_FLAGS)

release:
	$(CARGO) build $(CARGO_FLAGS) --release

release-ssh:
	$(CARGO) build $(CARGO_FLAGS) --release --features ssh

test:
	$(CARGO) test $(CARGO_FLAGS) --all-features

clippy:
	$(CARGO) clippy $(CARGO_FLAGS) --all-targets --all-features -- -D warnings

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all -- --check

audit:
	cargo audit

osv:
	osv-scanner --lockfile=Cargo.lock

dist: release
	rm -rf $(DIST_DIR)
	mkdir -p $(DIST_DIR)/profiles
	cp target/release/eazyshell $(DIST_DIR)/eazyshell
	cp src/policy/strict.toml $(DIST_DIR)/profiles/strict.toml
	cp src/policy/permissive.toml $(DIST_DIR)/profiles/permissive.toml
	$(CARGO) build $(CARGO_FLAGS) --release --features ssh --target-dir target/ssh-release
	cp target/ssh-release/release/eazyshell $(DIST_DIR)/eazyshell-ssh
	tar -czf $(DIST_DIR)/eazyshell-linux-x86_64.tar.gz -C $(DIST_DIR) eazyshell eazyshell-ssh profiles
	cd $(DIST_DIR) && sha256sum eazyshell eazyshell-ssh eazyshell-linux-x86_64.tar.gz profiles/strict.toml profiles/permissive.toml > SHA256SUMS

verify-checksums:
	cd $(DIST_DIR) && sha256sum -c SHA256SUMS

fuzz:
	cargo +nightly fuzz run lexer

fuzz-all:
	cargo +nightly fuzz run lexer -- -runs=1000
	cargo +nightly fuzz run parser -- -runs=1000
	cargo +nightly fuzz run ast -- -runs=1000
	cargo +nightly fuzz run tokens -- -runs=1000

clean:
	$(CARGO) clean
	rm -rf $(DIST_DIR)

.PHONY: all release release-ssh test clippy fmt fmt-check audit osv dist verify-checksums fuzz fuzz-all clean
