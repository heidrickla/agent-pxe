# Development

## Gates

A change passes these before it lands; `gates.toml` lists them and the forge and GitHub CI run the same steps.

| Gate | Command |
|---|---|
| Format | `cargo fmt --check` and `cargo fmt --check --all --manifest-path loader/Cargo.toml` |
| Lint | `cargo clippy --locked --workspace --all-targets -- -D warnings` |
| Tests | `cargo nextest run --locked --workspace` and `cargo test --locked --workspace --doc` |
| Supply chain | `cargo deny check` |
| Package | `cargo xtask package --verify`, and `cargo xtask package --target aarch64-unknown-linux-musl` |
| Carried crate | `vendor/guided-setup/vendor.sh check` |
| Loader | `cargo clippy` and `cargo build --release` in `loader/` for `x86_64-unknown-uefi`, then the host clippy and `cargo test -p pxe-loader --lib` |

Tests that need a clock take an injected one, so timing tests run in milliseconds.

## End-to-end tests

| Command | Runs |
|---|---|
| `loader-e2e ... all` | Every loader scenario in QEMU with OVMF on QEMU's user network inside `unshare -rn` (no root needed). |
| `cargo xtask e2e multihome` | The server on two bridged VLANs in network namespaces with an address server and a PXE client probe on each, as root. |
| `cargo xtask e2e debian [--install]` | Debian's signed shim and grub, then the installer, booted from the server in QEMU, as root. |
| `cargo xtask e2e unit` | The release tar installed as DEPLOY.md says and started by a real systemd (PID 1 of private namespaces) through its own units, as root. |

The `cargo xtask e2e` tests need `nftables`, `strace` (`unit`), and `xorriso` and `sqv` (`debian --install`). They were written on WSL and need two of its conditions on another system: `net.ipv4.conf.all.rp_filter` and `default.rp_filter` at 0 (Debian and Ubuntu set 2, which drops the offers to a client without an address), and for `unit` a cgroup2 file system mounted at `/sys/fs/cgroup/unified`. A Debian virtual machine with nested virtualization runs all three.

Each run removes what it made on exit, failure or signal and keeps its run directory as evidence. [PLAN.md](PLAN.md) lists what each scenario checks.

## Repository layout

| Path | Content |
|---|---|
| `crates/` | The `agent-pxe` server and its DHCP, TFTP, HTTP, networking, model, wire format and served-root libraries. |
| `loader/` | The UEFI loader, a test EFI application and the QEMU end-to-end harness in a separate workspace. |
| `xtask/` | Server end-to-end tests and release packaging. |
| `deploy/` | Example configuration, templates, protected list, systemd units and the Debian package's scripts. |
| `vendor/guided-setup/` | The crate behind `agent-pxe setup`, exactly as one commit of its own repository has it. Change it there, then `vendor/guided-setup/vendor.sh update <clone>`. |

## Contributing

Open an issue before a large change. A pull request passes the gates above, adds tests for what it changes, and uses Conventional Commits (`type(scope): description`, for example `fix(tftp): refuse a zero blksize`).
