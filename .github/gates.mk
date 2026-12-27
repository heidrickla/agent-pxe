# The gates CI runs, for the forge's workflow and GitHub's, as a graph: a gate waits only for what it needs,
# the rest runs beside it, and each prints its output whole when it ends. Every gate runs even when one fails.
#
#   make -f .github/gates.mk -j -k --output-sync=target

SHELL := /bin/bash
.SHELLFLAGS := -eo pipefail -c

LOADER := --locked --manifest-path loader/Cargo.toml
XTASK := target/debug/xtask package --scratch ~/.cache/package-verify

.PHONY: gates fmt vendor deny lint build test doc package loader
gates: fmt vendor deny lint build test doc package loader

fmt:
	time cargo fmt --check
	time cargo fmt --check --all --manifest-path loader/Cargo.toml

vendor:
	time vendor/guided-setup/vendor.sh check

deny:
	time cargo deny check

lint:
	time cargo clippy --locked --workspace --all-targets -- -D warnings

# After lint, which holds the same target directory. xtask is built with the tests, so it shares their crates.
build: lint
	time cargo build --locked --workspace --tests --bin xtask

# The tests mostly wait for the bounds they check, so far more of them run at once than there are processors.
test: build
	time cargo nextest run --locked --workspace --test-threads 16

doc: build
	time cargo test --locked --workspace --doc

package: build
	time $(XTASK) --verify
	time $(XTASK) --target aarch64-unknown-linux-musl

loader:
	time cargo clippy $(LOADER) --target x86_64-unknown-uefi -- -D warnings
	time cargo build $(LOADER) --release --target x86_64-unknown-uefi
	time cargo clippy $(LOADER) -p pxe-loader --lib --tests -p loader-e2e -- -D warnings
	time cargo test $(LOADER) -p pxe-loader --lib
