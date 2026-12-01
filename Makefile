CARGO = cargo
CARGO_FLAGS = --locked

all:
	$(CARGO) build $(CARGO_FLAGS)

release:
	$(CARGO) build $(CARGO_FLAGS) --release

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

fuzz:
	cargo +nightly fuzz run lexer

fuzz-all:
	cargo +nightly fuzz run lexer -- -runs=1000
	cargo +nightly fuzz run parser -- -runs=1000
	cargo +nightly fuzz run ast -- -runs=1000
	cargo +nightly fuzz run tokens -- -runs=1000

clean:
	$(CARGO) clean

.PHONY: all release test clippy fmt fmt-check audit osv fuzz fuzz-all clean
