#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs;

use guided_setup::testing::{Recorder, Scripted};
use pxe_wire::sha256::{digest, to_hex};

use super::network::tests::{ADDRESSES, ROUTE};
use super::probe::Offers;
use super::*;

const MACHINE: &str = "52:54:00:00:00:0a";
const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample";
const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const ARCHIVE: &str = "netboot archive";

/// A computer: a file tree for `/`, a recorder for its commands and stand-ins for the ones
/// that write files.
struct Computer {
    root: tempfile::TempDir,
    commands: Recorder,
    offline: bool,
    tampered: bool,
}

impl System for Computer {
    fn run(&mut self, argv: &[&str]) -> guided_setup::Result<String> {
        let sums = format!(
            "{}  ./netboot/netboot.tar.gz\n",
            to_hex(&digest(ARCHIVE.as_bytes()))
        );
        match argv {
            ["curl", .., "-I", _] => return Ok("HTTP/2 200\r\nContent-Length: 55529063\r\n".into()),
            ["curl", .., "-o", to, url] => {
                if self.offline {
                    return Err("could not resolve host".into());
                }
                let body = match url.rsplit('/').next() {
                    Some("SHA256SUMS") => sums.as_str(),
                    Some("netboot.tar.gz") if self.tampered => "something else",
                    Some("netboot.tar.gz") => ARCHIVE,
                    _ => "signed",
                };
                fs::write(to, body).unwrap();
            }
            ["sh", "-c", script, _, _, release, _] if script.starts_with("gpgv") => {
                let hash = to_hex(&digest(sums.as_bytes()));
                fs::write(
                    release,
                    format!(
                        "Version: 13.8\n {hash} 1 main/installer-amd64/current/images/SHA256SUMS\n"
                    ),
                )
                .unwrap();
                return Ok("[GNUPG:] VALIDSIG 4C\n".into());
            }
            ["tar", .., "-C", into, member] => {
                let tree = Path::new(into).join(member).join("amd64");
                fs::create_dir_all(&tree).unwrap();
                fs::write(tree.join("bootnetx64.efi"), "shim").unwrap();
            }
            _ => {}
        }
        self.commands.run(argv)
    }
}

impl Computer {
    fn new() -> Self {
        Self::listening("")
    }

    fn listening(ss: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let put = |path: &str, text: &str| {
            let p = root.path().join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        };
        put("etc/passwd", "root:x:0:0::/:\n");
        put("etc/group", "root:x:0:\n");
        put("etc/sysctl.d/README", "");
        put("srv/x", "");
        put("var/lib/x", "");
        put("run/systemd/system/x", "");
        put("usr/lib/systemd/system/agent-pxe.service", "");
        put("proc/sys/net/ipv4/ip_forward", "0\n");
        for i in ["all", "default", "eth0", "eth1.51"] {
            let dir = format!("proc/sys/net/ipv4/conf/{i}");
            put(&format!("{dir}/forwarding"), "0\n");
            for key in ["rp_filter", "arp_ignore", "arp_announce"] {
                put(&format!("{dir}/{key}"), "0\n");
            }
        }
        Self {
            root,
            commands: Recorder::default()
                .answer("ip -j -4 route", ROUTE)
                .answer("ip -j -d address", ADDRESSES)
                .answer("df ", "Avail\n900000000\n")
                .answer("ss ", ss),
            offline: false,
            tampered: false,
        }
    }

    fn setup(
        &mut self,
        servers: &[(Ipv4Addr, bool, bool)],
        options: &Options,
        typed: &[&str],
    ) -> (Result<(), String>, String) {
        let setup = Setup::at("agent-pxe", self.root.path());
        let servers: Servers = servers
            .iter()
            .map(|&(s, address, boot)| (s, Offers { address, boot }))
            .collect();
        let mut ui = Scripted::new(typed);
        let result = Session {
            setup: &setup,
            ui: &mut ui,
            sys: self,
            ask_network: &|_, _, _| Ok(servers.clone()),
        }
        .run(options);
        assert!(ui.answers.is_empty(), "not asked: {:?}", ui.answers);
        (result, ui.out)
    }

    fn ask(&mut self, typed: &[&str]) -> (Result<(), String>, String) {
        self.setup(&[(ROUTER, true, false)], &Options::default(), typed)
    }

    fn file(&self, path: &str) -> Option<String> {
        fs::read_to_string(self.root.path().join(path)).ok()
    }

    fn untouched(&self) -> bool {
        !self.root.path().join("etc/agent-pxe").exists()
            && !self.root.path().join("srv/agent-pxe").exists()
            && self.file("etc/sysctl.d/60-agent-pxe.conf").is_none()
            && self.commands.changes().iter().all(|c| {
                ["ip ", "df ", "ss ", "curl", "sh -c gpgv", "tar "]
                    .iter()
                    .any(|p| c.starts_with(p))
            })
    }
}

#[test]
fn a_first_run_then_the_same_again_then_one_changed_answer() {
    let mut c = Computer::new();
    // The first network, one machine, asks at the screen, start it, go.
    let (r, out) = c.ask(&["", MACHINE, "", "yes", "yes"]);
    r.unwrap();
    for shown in [
        "192.0.2.0/24 on eth0, the way to the internet",
        "192.0.2.1 gives machines their addresses and offers no boot files",
        "56 MB from deb.debian.org",
        "answer_only = [\"52:54:00:00:00:0a\"]",
        "agent-pxe.service: start it and start it whenever this computer starts",
        "asks before it changes a disk",
        "Done. The boot server runs on 192.0.2.0/24.",
    ] {
        assert!(out.contains(shown), "{shown}\n{out}");
    }
    assert_eq!(c.commands.active, [UNIT]);
    assert_eq!(c.commands.enabled, [UNIT]);
    assert!(c.file("etc/agent-pxe/preseed.cfg.in").is_none());
    assert!(
        c.file("srv/agent-pxe/debian-installer/amd64/bootnetx64.efi")
            .is_some()
    );
    assert!(c.file("srv/agent-pxe/netboot.tar.gz").is_none());

    let (r, out) = c.ask(&["", "", "", ""]);
    r.unwrap();
    assert!(out.contains("nothing to change"), "{out}");

    // One more machine: every other answer stays, and the server is restarted.
    c.commands.ran.clear();
    let two = format!("{MACHINE} 52:54:00:00:00:0b");
    let (r, _) = c.ask(&["", &two, "", "", "yes"]);
    r.unwrap();
    assert!(
        c.commands
            .changes()
            .contains(&"systemctl restart agent-pxe.service")
    );
    assert!(!c.commands.changes().iter().any(|l| l.starts_with("tar ")));

    // Nobody may boot any more: it stops.
    let (r, _) = c.ask(&["", "none", "yes"]);
    r.unwrap();
    assert!(c.commands.active.is_empty() && c.commands.enabled.is_empty());
}

#[test]
fn nothing_changes_before_a_yes() {
    let mut c = Computer::new();
    let (r, out) = c.ask(&["", MACHINE, "", "yes", ""]);
    r.unwrap();
    assert!(out.contains("Nothing was changed."), "{out}");
    assert!(c.untouched(), "{:?}", c.commands.ran);
}

#[test]
fn erasing_a_disk_needs_its_address_typed() {
    let mut c = Computer::new();
    let (r, out) = c.ask(&[
        "",
        MACHINE,
        "yes",
        "yes",
        "52:54:00:00:00:0b",
        MACHINE,
        "hunter2",
        KEY,
        "",
        "yes",
    ]);
    r.unwrap();
    assert!(out.contains("ERASE THE DISK"), "{out}");
    assert!(
        c.file("etc/agent-pxe/preseed.cfg.in")
            .unwrap()
            .contains(KEY)
    );
    // Without a yes to starting, it only is set up.
    assert!(c.commands.active.is_empty() && c.commands.enabled.is_empty());
    // Back to asking: "no" at the address is enough, and the answers to the installer go.
    let (r, _) = c.ask(&["", "", "", "no", "", "yes"]);
    r.unwrap();
    assert!(c.file("etc/agent-pxe/preseed.cfg.in").is_none());
}

#[test]
fn another_boot_server_or_no_dhcp_server_speaks_against_starting() {
    let other = Ipv4Addr::new(192, 0, 2, 9);
    for (servers, says) in [
        (
            &[(ROUTER, true, false), (other, false, true)][..],
            "192.0.2.9 already offers boot files",
        ),
        (
            &[(ROUTER, true, true)],
            "192.0.2.1 already offers boot files",
        ),
        (&[], "no DHCP server answered"),
    ] {
        let mut c = Computer::new();
        let (r, out) = c.setup(servers, &Options::default(), &["", MACHINE, "", "", "yes"]);
        r.unwrap();
        assert!(out.contains(says), "{out}");
        assert!(c.commands.active.is_empty(), "Enter did not start it");

        let file = c.root.path().join("answers.toml");
        fs::write(
            &file,
            format!("interface = \"eth0\"\nmachines = [\"{MACHINE}\"]\nstart = true\n"),
        )
        .unwrap();
        let mut c2 = Computer::new();
        let options = Options {
            answers: Some(file),
            yes: true,
        };
        let e = c2.setup(servers, &options, &[]).0.unwrap_err();
        assert!(e.contains(says) && e.contains("nothing was changed"), "{e}");
        assert!(c2.untouched(), "{:?}", c2.commands.ran);
    }
}

#[test]
fn an_answers_file_asks_nothing_and_without_yes_changes_nothing() {
    let mut c = Computer::new();
    let file = c.root.path().join("answers.toml");
    fs::write(
        &file,
        format!("interface = \"eth1.51\"\nmachines = [\"{MACHINE}\"]\nstart = true\n"),
    )
    .unwrap();
    let mut options = Options {
        answers: Some(file),
        yes: false,
    };
    let router = [(ROUTER, true, false)];
    let (r, out) = c.setup(&router, &options, &[]);
    assert_eq!(r.unwrap_err(), UNATTENDED);
    assert!(out.contains("vlan = 51"), "{out}");
    assert!(c.untouched(), "{:?}", c.commands.ran);
    options.yes = true;
    c.setup(&router, &options, &[]).0.unwrap();
    assert_eq!(c.commands.active, [UNIT]);
    let sysctl = c.file("etc/sysctl.d/60-agent-pxe.conf").unwrap();
    assert!(
        sysctl.contains("net/ipv4/conf/eth1.51/arp_ignore = 1\n"),
        "{sysctl}"
    );
}

#[test]
fn a_computer_that_cannot_take_it_is_told_why_before_any_question() {
    let is = |change: &dyn Fn(&mut Computer), says: &str| {
        let mut c = Computer::new();
        change(&mut c);
        let (r, out) = c.ask(&[]);
        assert!(r.is_err());
        assert!(out.contains(says), "{says}\n{out}");
    };
    let write = |path: &'static str, text: &'static str| {
        move |c: &mut Computer| {
            let p = c.root.path().join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        }
    };
    is(&write("proc/sys/net/ipv4/ip_forward", "1\n"), "Docker");
    is(
        &write("etc/systemd/system/agent-pxe.service", ""),
        "install by hand",
    );
    is(
        &write("etc/agent-pxe/agent-pxe.toml", "# mine\n"),
        "changed by hand",
    );
    is(
        &|c| {
            let unit = "usr/lib/systemd/system/agent-pxe.service";
            fs::remove_file(c.root.path().join(unit)).unwrap();
        },
        "is not installed",
    );
}

#[test]
fn a_held_port_is_named_and_the_web_port_may_move() {
    let mut c = Computer::listening(
        "udp UNCONN 0 0 0.0.0.0:67 0.0.0.0:* users:((\"dnsmasq\",pid=1,fd=4))\n",
    );
    let (r, out) = c.ask(&[""]);
    assert!(r.is_err());
    assert!(out.contains("UDP port 67 is held by dnsmasq"), "{out}");

    let mut c = Computer::listening(
        "tcp LISTEN 0 1 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=1,fd=4))\n\
         tcp LISTEN 0 1 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=2,fd=4))\n",
    );
    let (r, out) = c.ask(&["", MACHINE, "", "8080", "", "", "yes"]);
    r.unwrap();
    assert!(out.contains("nginx already uses port 80"), "{out}");
    assert!(out.contains("listens on port 2222"), "{out}");
    assert!(
        out.contains("cuts off nginx (port 80), sshd (port 2222)"),
        "{out}"
    );
    let config = c.file("etc/agent-pxe/agent-pxe.toml").unwrap();
    assert!(config.contains("http = 8000"), "{config}");
}

#[test]
fn a_failure_partway_leaves_the_computer_as_it_was() {
    for (tampered, fails) in [
        (true, None),
        (false, Some("/usr/lib/systemd/systemd-sysctl")),
        (false, Some("systemctl start agent-pxe")),
    ] {
        let mut c = Computer::new();
        c.tampered = tampered;
        c.commands.fail_on = fails.map(str::to_owned).into_iter().collect();
        let (r, _) = c.ask(&["", MACHINE, "", "yes", "yes"]);
        let e = r.unwrap_err();
        assert!(e.contains("was put back"), "{e}");
        assert!(!c.root.path().join("etc/agent-pxe").exists(), "{fails:?}");
        assert!(!c.root.path().join("srv/agent-pxe").exists(), "{fails:?}");
        assert!(c.file("etc/sysctl.d/60-agent-pxe.conf").is_none());
        assert!(c.commands.active.is_empty() && c.commands.enabled.is_empty());
        let undone = c.commands.ran.iter().any(|l| l.starts_with("sh -c echo"));
        assert_eq!(undone, !tampered);
    }
}

#[test]
fn without_the_internet_the_first_run_stops_and_a_later_one_keeps_what_is_here() {
    let mut c = Computer::new();
    c.offline = true;
    let (r, _) = c.ask(&["", MACHINE, "", ""]);
    assert!(r.unwrap_err().contains("cannot fetch from deb.debian.org"));
    assert!(c.untouched(), "{:?}", c.commands.ran);
    c.offline = false;
    c.ask(&["", MACHINE, "", "", "yes"]).0.unwrap();
    c.offline = true;
    let (r, out) = c.ask(&["", "", "", "yes", "yes"]);
    r.unwrap();
    assert!(out.contains("already stays"), "{out}");
}
