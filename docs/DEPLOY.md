# Installing agent-pxe by hand

`sudo agent-pxe setup` from the Debian package does all of this and is the way to install it (see the README). This is the long way, for another system, for more than one served network, or to serve something other than Debian: a configuration changed by hand is yours, and setup will not touch it.

It installs the server on an Ubuntu 24.04 VM from the release tar, with the Debian 13 netboot chain the end-to-end test boots, answering only the machines in its answer-only list. Every command runs on the VM as a user with sudo, from the directory holding the tar.

## The release tar

Built on a Linux host (WSL Debian works) from the repository:

```sh
cargo xtask package
```

It writes `agent-pxe-<version>-x86_64-unknown-linux-musl.tar.gz` and the Debian package `agent-pxe_amd64.deb`, each with a `.sha256` file, under the target directory's `package/`, and prints `<sha256>  <path>` for both. `--target aarch64-unknown-linux-musl` builds the two for arm64. The musl binary is static and runs on any x86_64 Linux. For a glibc build (dynamically linked against the build host's glibc, which must be no newer than Ubuntu 24.04's 2.39):

```sh
cargo xtask package --target x86_64-unknown-linux-gnu
```

`cargo xtask package --verify` builds the tar twice, from copies of the tree under two different roots, with two different home directories, user names and target directories, offline, and ships it only if the two are byte-identical. Every build refuses a tar whose members hold the build root, a home directory, cargo's or rustup's home, or the user name as a whole path component, or whose headers record an owner name, a non-zero owner or time, or an extended header. CI runs the verify on every push.

The tar holds:

| Path | What |
|---|---|
| `bin/agent-pxe` | The server. |
| `systemd/agent-pxe.service` | The server unit. |
| `systemd/agent-pxe-firewall.service` | The ruleset unit the server unit requires. |
| `systemd/agent-pxe.sysusers` | The static system user `agent-pxe` the server unit runs as. |
| `etc/agent-pxe.toml` | The configuration for one interface and one listed machine. |
| `etc/grub.cfg.in`, `etc/preseed.cfg.in` | The Debian chain's generated grub configuration and preseed. |
| `etc/protected.toml` | An empty protected list. |
| `ruleset.example.nft` | The ruleset the firewall unit renders for the example configuration, with 192.0.2.1 for the interface's address. |
| `DEPLOY.md` | This file. |

## Install

Set the names once (the musl tar shown; the glibc one differs only in its target):

```sh
PKG=agent-pxe-0.1.0-x86_64-unknown-linux-musl
```

Check the tar, unpack it and install the files:

```sh
sha256sum -c "$PKG.tar.gz.sha256"
tar -xzf "$PKG.tar.gz"
sudo apt-get install -y nftables
sudo install -m 0755 "$PKG/bin/agent-pxe" /usr/local/bin/agent-pxe
sudo install -d -m 0755 /etc/agent-pxe /etc/sysusers.d
sudo install -m 0644 "$PKG/etc/agent-pxe.toml" "$PKG/etc/grub.cfg.in" "$PKG/etc/preseed.cfg.in" "$PKG/etc/protected.toml" /etc/agent-pxe/
sudo install -m 0644 "$PKG/systemd/agent-pxe.sysusers" /etc/sysusers.d/agent-pxe.conf
sudo systemd-sysusers agent-pxe.conf
sudo install -m 0644 "$PKG/systemd/agent-pxe.service" "$PKG/systemd/agent-pxe-firewall.service" /etc/systemd/system/
sudo install -d -m 0755 /usr/local/share/doc/agent-pxe
sudo install -m 0644 "$PKG/DEPLOY.md" /usr/local/share/doc/agent-pxe/DEPLOY.md
sudo systemctl daemon-reload
```

`systemd-sysusers` makes the system user `agent-pxe` (no login, no home) and leaves one that already exists as it is; it runs again at every boot from the same file. An install from a package whose unit used a dynamic user moves to the static one with these steps: systemd moves `/var/lib/private/agent-pxe` and `/var/log/private/agent-pxe` back to `/var/lib/agent-pxe` and `/var/log/agent-pxe` at the next start, and a drop-in that set `User=` by hand can be deleted.

## Content: the Debian 13 netboot chain

Debian's network installer as it is now, fetched over HTTPS from deb.debian.org and checked against the archive's signed index. A point release of Debian deletes the files of the one before, so there is no fixed address or hash to give here.

```sh
sudo apt-get install -y curl gpgv debian-archive-keyring
D=https://deb.debian.org/debian/dists/trixie
I=main/installer-amd64/current/images
curl --proto =https --tlsv1.2 -fsSL -o InRelease "$D/InRelease" -o SHA256SUMS "$D/$I/SHA256SUMS" -o netboot.tar.gz "$D/$I/netboot/netboot.tar.gz"
gpgv --keyring /usr/share/keyrings/debian-archive-keyring.gpg --output Release InRelease
grep " $I/SHA256SUMS\$" Release | grep "$(sha256sum < SHA256SUMS | cut -d' ' -f1)"
grep "$(sha256sum < netboot.tar.gz | cut -d' ' -f1)  ./netboot/netboot.tar.gz" SHA256SUMS
sudo install -d -m 0755 /srv/agent-pxe
sudo tar -xzf netboot.tar.gz --no-same-owner --same-permissions -C /srv/agent-pxe
rm InRelease Release SHA256SUMS netboot.tar.gz
```

`gpgv` must name at least one good signature and no bad one; on Ubuntu 24.04 it also says that it lacks the newest of Debian's keys. Each `grep` must print a line: one that prints nothing means the files do not belong together, so stop there.

The chain served from `/srv/agent-pxe/debian-installer`: Debian's signed shim (`bootnetx64.efi`) as the first stage over TFTP, its grub, the `grub.cfg` the server generates from `grub.cfg.in`, then the installer kernel and initrd over HTTP and the preseed from `preseed.cfg.in`. The preseed installs Debian 13 from deb.debian.org on the machine's only disk, erasing it, and powers off. It is for the test VM made for this server, never for a machine with data.

Consoles. The installer runs on the screen (`console=tty0`), which every machine has; the machine needs no serial port, and the default template names none for the kernel. Where a machine has one, grub mirrors its menu there (its `serial` command fails on a machine without one, and the template then leaves the screen as grub's only terminal); the kernel and the installer stay on the screen. Any `console=ttyS0` on the kernel line puts the installer on the serial port whatever the order of the `console=` entries, and a machine without a port then fetches the kernel and initrd and never the preseed. `cargo xtask e2e debian --install --no-serial` boots this template on a guest with no serial port and requires the preseed fetch and the power-off; `cargo xtask e2e debian --install` does the same with one.

## Configure

Edit `/etc/agent-pxe/agent-pxe.toml`:

| Key | Set to |
|---|---|
| `[[interface]] name` | The served NIC (`ip -br link`). |
| `[[interface]] vlan` | Its VLAN. |
| `[clients] answer_only` | The test VM's MAC, the only machine answered. |
| `[[static.client]] mac` | The same MAC, which gives it the Debian first stage. |

The list is required: a configuration without `[clients] answer_only` is refused at load by the server, `selfcheck` and `render-firewall`, and an empty list answers nobody. `require_answer_only` is no longer a key: a configuration that still has it is refused as an unknown key, so delete that line. The server and `selfcheck` always verify the loaded ruleset: the server does not start without it and stops if it goes.

Ports. UDP 61000 to 61999 on each served interface is reserved for TFTP transfers: the server sends transfers from it, and the ruleset drops anything from an unlisted MAC to it, so nothing else on the VM may use that range on a served interface. The HTTP port (80) and the status port (8080) must differ from each other, from SSH (22), from 67, 69, 514 and 4011, and from that range; an overlapping `[ports]` is refused at load.

Events. The server stops when it cannot audit: a write to the event log that fails, a writer that ends, or an event that has waited more than 3 s to be written, whether it is still queued or being written. Lost events stay counted until an `events-lost` line with their count is written. The supervisor checks every 250 ms, so the server stops answering within 3.25 s of handing over an event it cannot write, the same bound as for a lost ruleset.

Listeners. A listener (DHCP 67 or 4011, TFTP, HTTP, syslog) that ends with an error or panics stops the server as a lost ruleset does: answering is revoked, the other listeners stop, the events are flushed with a `listener-failed` line naming the interface, port and error, and the server exits failed, which systemd restarts after 5 s. A server answering on some protocols and not others is not left running.

Forwarding must be off (Ubuntu's default) and the weak-host ARP behavior closed:

```sh
printf 'net.ipv4.ip_forward = 0\nnet.ipv4.conf.all.forwarding = 0\nnet.ipv4.conf.all.rp_filter = 1\nnet.ipv4.conf.all.arp_ignore = 1\nnet.ipv4.conf.all.arp_announce = 2\n' | sudo tee /etc/sysctl.d/60-agent-pxe.conf
sudo sysctl --system
```

Check before the first start (the unit runs the same check before every start):

```sh
sudo agent-pxe selfcheck --config /etc/agent-pxe/agent-pxe.toml --json
```

It reports each interface up with its address, forwarding off, the UDP ports 67, 4011, 69 and 514 and the HTTP port bindable, each served root readable, the protected list readable, and the answer-only list with its MACs, and exits nonzero when any check fails.

## Run

The units are installed and not enabled: the VM runs on demand, and the server starts by hand.

```sh
sudo systemctl start agent-pxe
systemctl status agent-pxe agent-pxe-firewall
sudo nft list table inet agent_pxe
sudo tail -f /var/log/agent-pxe/events.jsonl
```

Starting `agent-pxe` starts `agent-pxe-firewall` first, which renders the ruleset into `/run/agent-pxe-firewall/ruleset.nft` and loads it; stopping or restarting `agent-pxe` does the same to it. `systemctl start` returns once the listeners are open, and fails when they do not open. A machine not on the list shows as `client-not-listed` events (at most one a minute per protocol and machine) and in the drop counter of `nft list table inet agent_pxe`; it gets no answer.

To stop it, and remove the ruleset with it:

```sh
sudo systemctl stop agent-pxe
```

To start the server at every boot instead (not the default): `sudo systemctl enable agent-pxe`.

## What the server unit allows

The static system user `agent-pxe`, with two capabilities: `CAP_NET_BIND_SERVICE` for the ports below 1024, and `CAP_NET_ADMIN` because reading the loaded ruleset (`nft list table inet agent_pxe`) is an nfnetlink request the kernel allows only with it. The self-check and the server compare that table with what the configuration renders: the server will not start without it, and sends its last byte within 3.25 s of it being removed or changed (plus one write already admitted). The server also stops if its event log fails: an unaudited boot server must not serve. agent-pxe writes no network state. `SO_BINDTODEVICE` needs no capability on Linux 5.7 and later (Ubuntu 24.04 runs 6.8). It writes only `/var/lib/agent-pxe` and `/var/log/agent-pxe` (systemd's `StateDirectory` and `LogsDirectory`) and reads `/etc/agent-pxe` and `/srv/agent-pxe`, which must stay world-readable. `ProtectSystem=strict`, `NoNewPrivileges`, private `/tmp` and devices, the kernel tunables read-only, address families limited to IPv4, Unix and netlink, and the `@system-service` system call set without `@privileged` and `@resources`. `/proc/net/arp` and `/proc/sys/net` stay visible: the server reads the neighbour table and the forwarding sysctls before it answers. On failure it restarts after 5 s, at most 5 times in 5 minutes.

Not a dynamic user, and no `RestrictSUIDSGID`: the server opens every served file with `openat2` and `RESOLVE_BENEATH`, and the seccomp filter behind `RestrictSUIDSGID=yes` (which `DynamicUser=yes` turns on) answers every `openat2` with ENOSYS, since it cannot read the mode inside `open_how`. Under that filter the self-check fails each served root with that errno and the server never starts. What leaving it off allows: the server could mark a file it owns in `/var/lib/agent-pxe` or `/var/log/agent-pxe` set-user-ID, which grants only the rights of `agent-pxe`; `NoNewPrivileges` keeps the server itself from gaining any. `RemoveIPC` clears the user's System V and POSIX IPC objects when it stops, as a dynamic user's would be.

`cargo xtask e2e unit` (root in WSL Debian, which mounts cgroup v2 at `/sys/fs/cgroup/unified`; it needs systemd, strace and util-linux installed, not running) installs the package into an overlay of the host, boots systemd as PID 1 there in its own namespaces, and requires: both units start with the self-check passing, the server runs as `agent-pxe` and logs `server-started`, a listed client gets its proxy offer and the first stage over TFTP and HTTP, no system call of the server or its `nft` children is refused under strace through two ruleset rechecks, `systemd-analyze verify` passes both units, and stopping them removes the ruleset.

## Remove

```sh
sudo systemctl stop agent-pxe agent-pxe-firewall
sudo rm /etc/systemd/system/agent-pxe.service /etc/systemd/system/agent-pxe-firewall.service /usr/local/bin/agent-pxe /etc/sysctl.d/60-agent-pxe.conf /etc/sysusers.d/agent-pxe.conf
sudo systemctl daemon-reload
```

`/etc/agent-pxe`, `/srv/agent-pxe`, `/var/lib/agent-pxe`, the logs under `/var/log/agent-pxe` and the user `agent-pxe` are kept until removed by hand (`sudo userdel agent-pxe` once nothing it owns is kept).
