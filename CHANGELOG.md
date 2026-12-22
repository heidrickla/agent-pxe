# Changelog

## 0.1.0 - 2026-12-22

The first release: a network boot server that installs Debian 13 on the machines you name, beside the DHCP server you already have.

```sh
curl -fLO "https://github.com/heidrickla/agent-pxe/releases/latest/download/agent-pxe_$(dpkg --print-architecture).deb"
sudo apt install "./agent-pxe_$(dpkg --print-architecture).deb"
sudo agent-pxe setup
```

### What it does

- Debian packages for Debian 13 and Ubuntu 24.04, amd64 and arm64, with the systemd units and the server's account. Each release also has a tar for other systems.
- `agent-pxe setup` takes a fresh install to a running server without editing a file. It checks the computer, asks the network which DHCP and boot servers answer there, asks which machines may boot, shows every change, and changes nothing before a yes. A run that fails is undone, and running it again changes one answer without starting over. `--answers <file>` and `--yes` run it without questions.
- A boot menu starts Debian's installer with its questions, so that no disk is changed before someone agrees at the machine. Erasing without a question is a choice, which needs the machine's MAC address typed.
- The server answers PXE and UEFI HTTP boot over proxyDHCP, TFTP and HTTP, only for the machines you list and never for those on its protected list. It loads its own firewall rules, stops when they are changed, and logs every answer.

### If you built it from source before

- Stopping the server used to leave its firewall rules in place, which kept other machines from reaching the computer. They now go with it, and a restart renders them again. To clear rules an older build left: `sudo systemctl stop agent-pxe-firewall`.
- The Debian installer files that `docs/DEPLOY.md` named were deleted by Debian 13.8. The current ones are fetched and checked against Debian's signed index.
- `systemctl start agent-pxe` returns once the listeners are open, and fails when they do not open.
- The generated boot menus and preseed address name the HTTP port, so a port other than 80 works.
- `agent-pxe setup` does not take over an installation made by hand. Keep running that one with `docs/DEPLOY.md`, or take it out first with the Remove steps there and then run setup.
- An installation that asks nothing used to leave out Debian's signed boot loaders, so a machine with Secure Boot on did not start from its new disk. It now installs them.
