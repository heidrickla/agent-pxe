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

Setup asks which machines may start from the network (by MAC address) and whether to start the server. It then shows every change it will make and makes none before you say yes. After it, a listed x86_64 UEFI machine that starts from the network gets Debian 13's installer, which asks its questions on that machine's screen.

- Your router keeps giving out addresses; the server only adds the boot files. Setup first asks the network who answers there, and advises against starting beside another boot server.
- Every machine you did not list is ignored.
- Erasing a disk without a question is off. Turning it on takes the machine's MAC address, typed again.
- Run `sudo agent-pxe setup` again to change an answer; the others stay as they are. A run that fails puts everything back.
- It does not run on a computer that passes traffic between networks (a router, a Docker or virtual machine host). A virtual machine of its own is a good place for it.
- While the server runs, the computer accepts only SSH on port 22, port 8080 and network boot on that network. Setup names the programs this cuts off.

`sudo apt remove agent-pxe` stops the server and opens the computer again, and keeps the answers, the installer files and the logs. `sudo apt purge agent-pxe` deletes those too.

## Install a machine

1. Run `sudo agent-pxe setup` and give it the machine's MAC address, such as `52:54:00:12:34:56`. Say yes to starting the server.
2. On the machine, choose network boot in the firmware's boot menu (often F12). It has to start in UEFI mode.
3. The menu "agent-pxe: Debian 13 installer, asks before it changes the disk" appears and starts after ten seconds. No disk changes before you agree to it there.
4. `sudo journalctl -u agent-pxe` on the server shows what the machine asked for and got.

## Set it up without questions

Write the answers to a file. Setup shows its plan for it, and `--yes` carries the plan out:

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
| Setup | `agent-pxe setup` asks, checks the computer and the network, shows its plan, and undoes a run that fails. |
| proxyDHCP | Answers PXE and UEFI HTTP boot clients beside your DHCP server, which keeps giving out the addresses. |
| TFTP and HTTP | Read-only file serving, with the TFTP options for block size and window and HTTP byte ranges. |
| Who is answered | Only the machines you list. A protected list of MAC addresses and SMBIOS UUIDs is never answered, whatever else is set. |
| Firewall | nftables rules made from the configuration are loaded with the server. It compares them every 2 seconds and stops answering when they differ. |
| Several networks | One set of listeners per interface; an answer leaves by the interface the request came in on. |
| Generated files | A grub menu and a Debian preseed made from templates for each machine. |
| Event log | One JSON line for every offer, transfer and report. |
| Self-check | `sudo agent-pxe selfcheck --config /etc/agent-pxe/agent-pxe.toml` checks interfaces, ports, served files and firewall rules, and runs before each start. |
| Wake-on-LAN | `agent-pxe wol --config <file> --vlan <n> --mac <mac>` wakes a machine on a served network. |
| UEFI boot loader | Fetches a menu from the server, boots the local disk by default, starts an EFI image only when its SHA-256 matches, asks for a typed word before an entry that erases a disk, and reports each step with screenshots. Built from a clone. |
| Packages | Debian packages and tar archives for x86_64 and arm64, with one static program. |

The control CLI and MCP server (`pxectl`), webhooks, a status page and machine drivers are designed in [docs/SPEC.md](docs/SPEC.md) and scheduled in [docs/PLAN.md](docs/PLAN.md).

## Troubleshooting

| Symptom | Fix |
|---|---|
| A machine shows "Start PXE over IPv4" and goes on | Its MAC address is not the one you listed, or it is not in UEFI mode. `sudo nft list table inet agent_pxe` counts what was dropped, `sudo journalctl -u agent-pxe` shows what was answered. |
| The self-check reports `<iface> is up with an IPv4 address` failed | The interface was renamed or has no address. Run `sudo agent-pxe setup` again and choose the right one. |

## Documentation

| Document | Content |
|---|---|
| [docs/SPEC.md](docs/SPEC.md) | Goals, decisions, architecture, wire behaviors and the RFCs they follow, configuration, the loader protocol, the control surface, the agent workflow, webhooks, boot visibility, protected machines, Windows, Secure Boot, threat model. |
| [docs/PLAN.md](docs/PLAN.md) | Milestones, how each is verified, the end-to-end test environment. |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Installing by hand from the release tar, the configuration, and what the service may do. |
| [docs/development.md](docs/development.md) | Contribution guide: building, the boot loader, gates, tests, releases. |
| [CHANGELOG.md](CHANGELOG.md) | Changes by version. |

## License

MIT, see [LICENSE](LICENSE).
