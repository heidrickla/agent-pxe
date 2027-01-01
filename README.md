# agent-pxe

Install Debian on the machines of your network without a USB stick: a network boot server that works beside the DHCP server you have, set up with one command, and a UEFI boot loader, both in Rust.

![The menu of the agent-pxe boot loader, on a virtual machine](docs/screenshots/loader-menu.png)

## Install

On a computer that stays on, with Debian 13 or Ubuntu 24.04 (x86_64 or arm64), on the network of the machines to install:

```sh
curl -fLO "https://github.com/heidrickla/agent-pxe/releases/latest/download/agent-pxe_$(dpkg --print-architecture).deb"
sudo apt install "./agent-pxe_$(dpkg --print-architecture).deb"
sudo agent-pxe setup
```

Setup asks which MAC addresses may boot, shows its plan, and applies it only with your approval. Listed x86_64 UEFI machines receive the interactive Debian 13 installer.

- Your existing DHCP server gives out addresses. Setup checks for competing boot servers before starting.
- Every machine you did not list is ignored.
- Erasing a disk without a question is off. Turning it on takes the machine's MAC address, typed again.
- Run `sudo agent-pxe setup` again to change an answer; the others stay as they are. A run that fails puts everything back.
- Run on a dedicated machine or VM, not a router, Docker or virtualization host forwarding traffic between networks.
- While running, it accepts only SSH (22), HTTP (8080) and network boot on the served network; setup names the affected programs.

`sudo apt remove agent-pxe` stops the server and restores normal access, keeping answers, installer files and logs. `sudo apt purge agent-pxe` deletes those too.

## Install a machine

1. Run `sudo agent-pxe setup` and give it the machine's MAC address, such as `52:54:00:12:34:56`. Say yes to starting the server.
2. On the machine, choose network boot in the firmware's boot menu (often F12). It has to start in UEFI mode.
3. The menu "agent-pxe: Debian 13 installer, asks before it changes the disk" appears and starts after ten seconds. No disk changes before you agree to it there.
4. `sudo journalctl -u agent-pxe` on the server shows what the machine asked for and got.

## Set it up without questions

For unattended server setup, write the answers file; `--yes` approves its plan:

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

## Requirements

| For | Needs |
|---|---|
| The server | Debian 13 or Ubuntu 24.04 on x86_64 or arm64, one network interface per served VLAN, and an existing DHCP server on each. By hand: any Linux with systemd and `nftables` |
| The machines | x86_64 UEFI firmware with PXE or UEFI HTTP boot |
| Building it | Rust 1.98.1 ([docs/development.md](docs/development.md)) |

## Features

| Part | What it does |
|---|---|
| Setup | Checks computer/network, previews changes and rolls back failures. |
| proxyDHCP | Supports PXE and UEFI HTTP boot beside existing DHCP. |
| TFTP/HTTP | Read-only serving, TFTP block/window sizes and HTTP ranges. |
| Client control | Allowlisted clients only; protected MAC addresses and SMBIOS UUIDs always excluded. |
| Firewall | Loads configuration-derived nftables rules; rechecks every two seconds and stops answering on mismatch. |
| Several networks | Per-interface listeners and replies on the receiving interface. |
| Generated files | A grub menu and a Debian preseed made from templates for each machine. |
| Event log | One JSON line for every offer, transfer and report. |
| Self-check | `sudo agent-pxe selfcheck --config /etc/agent-pxe/agent-pxe.toml` checks interfaces, ports, served files and firewall rules, and runs before each start. |
| Wake-on-LAN | `agent-pxe wol --config <file> --vlan <n> --mac <mac>` wakes a machine on a served network. |
| UEFI loader | Fetches menus, defaults to local disk, checks EFI SHA-256, requires typed confirmation for disk erasure and reports progress/screenshots. Build from source. |
| Packages | Debian packages and tar archives for x86_64 and arm64, with one static program. |

## Troubleshooting

| Symptom | Fix |
|---|---|
| A machine shows "Start PXE over IPv4" and goes on | Its MAC address is not the one you listed, or it is not in UEFI mode. `sudo nft list table inet agent_pxe` counts what was dropped, `sudo journalctl -u agent-pxe` shows what was answered. |
| The self-check reports `<iface> is up with an IPv4 address` failed | The interface was renamed or has no address. Run `sudo agent-pxe setup` again and choose the right one. |

## Documentation

| Document | Content |
|---|---|
| [docs/SPEC.md](docs/SPEC.md) | Architecture, protocols, configuration, permissions, threat model and design. |
| [docs/PLAN.md](docs/PLAN.md) | Milestones and end-to-end verification. |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Installing by hand from the release tar, the configuration, and what the service may do. |
| [docs/development.md](docs/development.md) | Contribution guide: building, the boot loader, gates, tests, releases. |
| [CHANGELOG.md](CHANGELOG.md) | Changes by version. |

## License

MIT, see [LICENSE](LICENSE).
