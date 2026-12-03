# agent-pxe

A network boot server and UEFI boot loader in Rust: the server answers PXE and UEFI HTTP boot clients as proxyDHCP beside an existing DHCP server and serves them over TFTP and HTTP, and the loader fetches a menu from it and chainloads installers and utilities.

![The agent-pxe loader's menu in QEMU with OVMF](docs/screenshots/loader-menu.png)

## Install

```sh
cargo install --locked --git https://github.com/heidrickla/agent-pxe agent-pxe
```

The loader is built from a clone:

```sh
cargo build --release --manifest-path loader/Cargo.toml --target x86_64-unknown-uefi
```

It writes `pxe-loader.efi` and `testapp.efi` under `loader/target/x86_64-unknown-uefi/release/`.

## Example

Boot the loader in QEMU with OVMF against a test server, inside a private network namespace (nothing reaches a real interface), from a clone after the loader build above:

```sh
cargo run --release --manifest-path loader/Cargo.toml -p loader-e2e -- --loader loader/target/x86_64-unknown-uefi/release/pxe-loader.efi --testapp loader/target/x86_64-unknown-uefi/release/testapp.efi --work w default-local
```

Expected output, after about a minute:

```text
PASS default-local
1/1 scenarios passed; logs under w
```

`w/default-local/dump-0.ppm` is QEMU's screendump of the menu (the image above), and `serial.log` and `events.log` beside it hold the loader's console and the reports it posted.

## Requirements

| For | Needs |
|---|---|
| Building | Rust 1.98 or newer; the `x86_64-unknown-uefi` target for the loader (`rustup target add x86_64-unknown-uefi`); `x86_64-unknown-linux-musl` for the release tar |
| The server | x86_64 Linux (Ubuntu 24.04 is the deployed target), `nftables`, systemd, one network interface per served VLAN, and an existing DHCP server on each |
| Boot clients | x86_64 UEFI firmware with PXE or UEFI HTTP boot |
| End-to-end tests | Linux with `qemu-system-x86`, `ovmf` and `unshare` (util-linux); `cargo xtask e2e` runs as root |

## Features

| Part | What it does |
|---|---|
| proxyDHCP | Parses and builds BOOTP/DHCP with the PXE options (RFC 2132, 4578, 3396), answers on UDP 67 and 4011 beside the site's DHCP server, and logs the trace of every decision. |
| TFTP | Read-only RFC 1350 server with `blksize`, `tsize`, `timeout` and `windowsize` (RFC 2347 to 2349, 7440). |
| HTTP | HTTP/1.1 GET and HEAD with byte ranges, and the loader's reporting routes (events, console text, screenshots) with per-route body caps. |
| Admission | An answer-only list of MACs and a protected list of MACs and SMBIOS UUIDs decide every DHCP, TFTP and HTTP answer; `hold = true` under `[static]` silences the server. |
| Firewall | `agent-pxe render-firewall` prints the nftables ruleset for the configuration; the server compares the loaded ruleset with it at start and every 2 s and stops answering on a mismatch. |
| Multi-homing | One listener set per served interface, bound with `SO_BINDTODEVICE`; answers leave by the interface the request came in on. |
| Generated content | Vendor configuration (a grub `grub.cfg`, a Debian preseed) rendered from templates per client. |
| Events | Append-only JSON lines of every offer, transfer and report in `<log_dir>/events.jsonl` and on standard output. |
| Self-check | `agent-pxe selfcheck` checks interfaces, forwarding, ports, served roots, the protected list and the ruleset before the unit starts the server. |
| Wake-on-LAN | `agent-pxe wol --vlan <n> --mac <mac>` sends a magic packet on a served VLAN. |
| UEFI loader | Finds the server and its own MAC, fetches the menu over HTTP or TFTP, boots the local disk by default, chainloads an EFI image after its sha256 matches, asks for a typed word before a disk-erasing entry, and reports each step, its console text, Secure Boot state and screenshots. |
| Release tar | `cargo xtask package` builds a reproducible tar (static binary, systemd units, example configuration); `--verify` builds it twice from different roots and requires identical bytes. |

The control CLI and MCP server (`pxectl`), webhooks, the status page, the payload catalog and the machine drivers are specified in [docs/SPEC.md](docs/SPEC.md) and scheduled in [docs/PLAN.md](docs/PLAN.md).

## Run

```sh
agent-pxe selfcheck --config /etc/agent-pxe/agent-pxe.toml --json
agent-pxe render-firewall --config /etc/agent-pxe/agent-pxe.toml
agent-pxe serve --config /etc/agent-pxe/agent-pxe.toml
```

[deploy/agent-pxe.toml](deploy/agent-pxe.toml) is the example configuration for one interface and one answered machine; [docs/DEPLOY.md](docs/DEPLOY.md) installs the release tar with its systemd units on an Ubuntu 24.04 VM.

## Troubleshooting

| Symptom | Fix |
|---|---|
| The loader build stops with ``can't find crate for `core` `` | Add the target: `rustup target add x86_64-unknown-uefi`. |
| `loader-e2e` fails with `path must be shorter than SUN_LEN` | The work directory's path is too long for its Unix sockets; pass a short relative path such as `--work w`. |
| OVMF never sends a DISCOVER under QEMU | OVMF 2025.02 offers network boot only with a random number generator; keep `virtio-rng-pci` on the QEMU line. |
| `agent-pxe selfcheck` reports `<iface> is up with an IPv4 address` failed | The configuration names an interface this host lacks; set `[[interface]] name` and `vlan` to the host's served interface. |

## Layout

| Path | Content |
|---|---|
| `crates/` | The server (`agent-pxe`) and its libraries (`pxe-dhcp`, `pxe-tftp`, `pxe-http`, `pxe-net`, `pxe-model`, `pxe-wire`, `served-root`). |
| `loader/` | The UEFI loader, a test EFI application and the QEMU end-to-end harness, in its own workspace. |
| `xtask/` | Server end-to-end tests in network namespaces with QEMU and OVMF (`cargo xtask e2e multihome`, `debian`, `unit`) and the release tar (`cargo xtask package`). |
| `deploy/` | The example configuration, templates, protected list and systemd units the release tar carries. |

## Documentation

| Document | Content |
|---|---|
| [docs/SPEC.md](docs/SPEC.md) | Goals, decisions, architecture, wire behaviors and the RFCs they follow, configuration, the loader protocol, the control surface, the agent workflow, webhooks, boot visibility, protected machines, Windows, Secure Boot, threat model. |
| [docs/PLAN.md](docs/PLAN.md) | Milestones, how each is verified, the end-to-end test environment. |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Building the release tar and installing it. |
| [docs/development.md](docs/development.md) | Gates, tests and how to contribute. |

## License

MIT, see [LICENSE](LICENSE).
