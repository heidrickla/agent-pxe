# Changelog

## Unreleased

### Added

- `agent-pxe setup` takes a fresh install to a running server without editing a file. It checks the computer, asks the network which DHCP and boot servers answer there, asks which machines may boot, shows every change, and changes nothing before a yes. A run that fails is undone, and running it again changes one answer without starting over. `--answers <file>` and `--yes` run it without questions.
- Debian packages for amd64 and arm64, with the systemd units and the server's account.
- A boot menu that starts Debian's installer with its questions, so that no disk is changed before someone agrees at the machine. Erasing without a question remains a choice, which needs the machine's MAC address typed.

### Changed

- `systemctl start agent-pxe` returns once the listeners are open, and fails when they do not open.
- The generated boot menus and preseed address name the HTTP port, so a port other than 80 works.

### Fixed

- Stopping the server left its firewall rules in place, which kept other machines from reaching the computer. They now go with it, and a restart renders them again.
- The Debian installer files named in `docs/DEPLOY.md` were deleted by Debian 13.8. The current ones are fetched and checked against Debian's signed index.
