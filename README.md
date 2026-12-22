# agent-pxe

A network boot server and UEFI boot loader in Rust: the server answers PXE and UEFI HTTP boot clients as proxyDHCP beside an existing DHCP server and serves them over TFTP and HTTP, and the loader fetches a menu from it and chainloads installers and utilities.

![The agent-pxe loader's menu in QEMU with OVMF](docs/screenshots/loader-menu.png)

## Install

On a computer that stays on, with Debian 13 or Ubuntu 24.04 (x86_64 or arm64), on the network of the machines to install:

```sh
curl -fLO "https://github.com/heidrickla/agent-pxe/releases/latest/download/agent-pxe_$(dpkg --print-architecture).deb"
sudo apt install "./agent-pxe_$(dpkg --print-architecture).deb"
sudo agent-pxe setup
```

Setup asks which machines may start from the network (by MAC address) and whether to start the server. It then shows every change it will make and makes none before you say yes. After it, a listed x86_64 UEFI machine that starts from the network gets Debian 13's installer, which asks its questions on that machine's screen.

- Your router keeps giving out addresses; the server only adds the boot files. Setup first asks the network who answers there, and advises against starting beside another boot server.
- Every machine you did not list is ignored.
- Erasing a disk without a question is off. Turning it on takes the machine's MAC address, typed again.
- Run `sudo agent-pxe setup` again to change an answer; the others stay as they are. A run that fails puts everything back.
- It does not run on a computer that passes traffic between networks (a router, a Docker or virtual machine host). A virtual machine of its own is a good place for it.
- While the server runs, the computer accepts only SSH on port 22, port 8080 and network boot on that network. Setup names the programs this cuts off.

`sudo apt remove agent-pxe` stops the server and opens the computer again, and keeps the answers, the installer files and the logs. `sudo apt purge agent-pxe` deletes those too.

To set it up without questions, write the answers to a file. Setup shows its plan for it, and `--yes` carries the plan out:

```toml
interface = "eth0"
machines = ["52:54:00:12:34:56"]
start = true
# To erase the disk and install without a question, list the same machines again, with the
# public key that lets you in as the user debian:
# erase = ["52:54:00:12:34:56"]
# ssh_key = "/home/you/.ssh/id_ed25519.pub"
```

```sh
sudo agent-pxe setup --answers answers.toml --yes
```

To install by hand or serve something other than Debian, see [docs/DEPLOY.md](docs/DEPLOY.md).

## Build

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
| Building | Rust 1.98 or newer; the `x86_64-unknown-uefi` target for the loader (`rustup target add x86_64-unknown-uefi`); `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl` for the packages |
| The server | Debian 13 or Ubuntu 24.04 on x86_64 or arm64, one network interface per served VLAN, and an existing DHCP server on each. By hand: any Linux with systemd and `nftables` |
| Boot clients | x86_64 UEFI firmware with PXE or UEFI HTTP boot |
| End-to-end tests | Linux with `qemu-system-x86`, `ovmf` and `unshare` (util-linux); `cargo xtask e2e` runs as root (see [docs/development.md](docs/development.md)) |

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
| Setup | `agent-pxe setup` asks, checks the computer and the network, shows its plan, and undoes a run that fails. |
| Packages | `cargo xtask package` builds a reproducible Debian package and a tar (static binary, systemd units, example configuration); `--verify` builds them twice from different roots and requires identical bytes. |

The control CLI and MCP server (`pxectl`), webhooks, the status page, the payload catalog and the machine drivers are specified in [docs/SPEC.md](docs/SPEC.md) and scheduled in [docs/PLAN.md](docs/PLAN.md).

## Run

```sh
agent-pxe selfcheck --config /etc/agent-pxe/agent-pxe.toml --json
agent-pxe render-firewall --config /etc/agent-pxe/agent-pxe.toml
agent-pxe serve --config /etc/agent-pxe/agent-pxe.toml
```

[deploy/agent-pxe.toml](deploy/agent-pxe.toml) is the example configuration for one interface and one answered machine; setup writes the same kind of file.

## Troubleshooting

| Symptom | Fix |
|---|---|
| The loader build stops with ``can't find crate for `core` `` | Add the target: `rustup target add x86_64-unknown-uefi`. |
| `loader-e2e` fails with `path must be shorter than SUN_LEN` | The work directory's path is too long for its Unix sockets; pass a short relative path such as `--work w`. |
| OVMF never sends a DISCOVER under QEMU | OVMF 2025.02 offers network boot only with a random number generator; keep `virtio-rng-pci` on the QEMU line. |
| A machine shows "Start PXE over IPv4" and goes on | Its MAC is not the listed one, or it is not in UEFI mode: `sudo nft list table inet agent_pxe` counts what was dropped, `sudo journalctl -u agent-pxe` shows what was answered. |
| `agent-pxe selfcheck` reports `<iface> is up with an IPv4 address` failed | The configuration names an interface this host lacks; set `[[interface]] name` and `vlan` to the host's served interface. |

## Documentation

| Document | Content |
|---|---|
| [docs/SPEC.md](docs/SPEC.md) | Goals, decisions, architecture, wire behaviors and the RFCs they follow, configuration, the loader protocol, the control surface, the agent workflow, webhooks, boot visibility, protected machines, Windows, Secure Boot, threat model. |
| [docs/PLAN.md](docs/PLAN.md) | Milestones, how each is verified, the end-to-end test environment. |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Installing by hand from the release tar, the configuration, and what the service may do. |
| [docs/development.md](docs/development.md) | Gates, tests and how to contribute. |

## License

MIT, see [LICENSE](LICENSE).
