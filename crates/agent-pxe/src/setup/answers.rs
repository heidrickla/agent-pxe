//! The answers, and the configuration they make.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use pxe_model::Mac;
use pxe_wire::sha256::{digest, to_hex};
use serde::{Deserialize, Serialize};

use super::debian::TREE;
use super::network::Link;

pub(super) const STATUS_PORT: u16 = 8080;
/// The machines an answers file may list, as the configuration bounds them.
const MACHINES: usize = crate::admission::IDENTITIES;

/// One answer for each question; also the file `--answers` takes and the one kept for the
/// next run's defaults. Nothing in it is secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Answers {
    /// The interface to serve.
    pub(super) interface: String,
    /// The MACs of the machines that may boot from it; every other machine is ignored.
    #[serde(default)]
    pub(super) machines: Vec<String>,
    /// The same MACs again to erase those machines' disks and install without a question.
    #[serde(default)]
    pub(super) erase: Vec<String>,
    /// The SSH public key, or the path of its file, that lets you into an erased machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) ssh_key: Option<String>,
    #[serde(default = "http_port")]
    pub(super) http_port: u16,
    /// Start the server now and whenever this computer starts.
    #[serde(default)]
    pub(super) start: bool,
}

fn http_port() -> u16 {
    80
}

/// Reads MACs separated by spaces or commas.
pub(super) fn machines(text: &str) -> Result<BTreeSet<Mac>, String> {
    let list = text
        .split([' ', ',', ';'])
        .filter(|w| !w.is_empty())
        .map(|w| match w.parse::<Mac>() {
            // The first octet's low bit marks a group address, which no machine has.
            Ok(m) if m.0.iter().any(|b| *b != 0) && m.0.first().is_none_or(|b| b & 1 == 0) => Ok(m),
            _ => Err(format!(
                "{w:?} is not a machine's address; it looks like 52:54:00:12:34:56."
            )),
        })
        .collect::<Result<BTreeSet<Mac>, String>>()?;
    if list.len() > MACHINES {
        return Err(format!("At most {MACHINES} machines."));
    }
    Ok(list)
}

pub(super) fn names(list: &BTreeSet<Mac>) -> Vec<String> {
    list.iter().map(ToString::to_string).collect()
}

/// The key itself, without its comment, from a public key or the path of its file.
pub(super) fn ssh_key(text: &str) -> Result<String, String> {
    let file;
    let text = if text.starts_with('/') {
        let path = Path::new(text);
        let small = std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() < 16 * 1024);
        file = small
            .then(|| std::fs::read_to_string(path).ok())
            .flatten()
            .ok_or_else(|| format!("{text} cannot be read as a public key file."))?;
        file.as_str()
    } else {
        text
    };
    let mut words = text.split_whitespace();
    let (kind, key) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let known = kind.starts_with("ssh-") || kind.starts_with("ecdsa-") || kind.starts_with("sk-");
    let plain = |s: &str, more: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || more.as_bytes().contains(&b))
    };
    // Every OpenSSH key starts with the length of its type's name.
    if known && plain(kind, "-@.") && plain(key, "+/=") && key.starts_with("AAAA") {
        Ok(format!("{kind} {key}"))
    } else {
        Err("That is not an SSH public key; it is one line that starts with ssh-ed25519 or ssh-rsa, in a file whose name ends in .pub.".into())
    }
}

/// The template's package list: what an installed disk needs to start under Secure Boot.
const LOADERS: &str = "d-i pkgsel/include string shim-signed grub-efi-amd64-signed";

impl Answers {
    /// What an answers file must hold for this computer; the key is replaced by its text.
    pub(super) fn check(&mut self, link: &Link) -> Result<(), String> {
        let machines = machines(&self.machines.join(" "))?;
        if machines.contains(&link.mac) {
            return Err(format!("{} is this computer itself.", link.mac));
        }
        if !self.erase.is_empty() {
            if self::machines(&self.erase.join(" "))? != machines {
                return Err("erase must list exactly the MACs that machines lists, or none".into());
            }
            let key = self
                .ssh_key
                .as_deref()
                .ok_or("erase needs ssh_key, the only way into the installed system")?;
            self.ssh_key = Some(ssh_key(key)?);
        }
        port(self.http_port)?;
        if self.start && machines.is_empty() {
            return Err("start needs a machine in machines; there is nothing to serve yet".into());
        }
        Ok(())
    }

    /// `agent-pxe.toml`.
    pub(super) fn config(&self, link: &Link) -> String {
        let quoted: Vec<String> = self.machines.iter().map(|m| format!("\"{m}\"")).collect();
        let mut out = format!(
            r#"# /usr/share/doc/agent-pxe/DEPLOY.md describes the keys.

[[interface]]
name = "{}"
vlan = {}
management = true

# The only machines that are answered.
[clients]
answer_only = [{}]

[ports]
http = {}
status = {STATUS_PORT}

[static]
protected = "protected.toml"

[[static.stage]]
stage = "vendor:debian-13"
arch = "x64-uefi"
path = "debian-installer/amd64/bootnetx64.efi"

[[static.mount]]
prefix = "debian-installer"
dir = "{TREE}"

[[static.vendor_config]]
path = "debian-installer/amd64/grub/grub.cfg"
template = "grub.cfg.in"
"#,
            link.name,
            link.vlan,
            quoted.join(", "),
            self.http_port,
        );
        if !self.erase.is_empty() {
            out.push_str(
                "\n[[static.vendor_config]]\npath = \"preseed/debian-13.cfg\"\ntemplate = \"preseed.cfg.in\"\n",
            );
        }
        for mac in &quoted {
            let _ = write!(
                out,
                "\n[[static.client]]\nmac = {mac}\nfirst_stage = \"vendor:debian-13\"\n"
            );
        }
        out
    }

    /// The boot menu.
    pub(super) fn grub(&self) -> &'static str {
        if self.erase.is_empty() {
            include_str!("../../../../deploy/grub-ask.cfg.in")
        } else {
            include_str!("../../../../deploy/grub.cfg.in")
        }
    }

    /// The installer's answers, when it asks nothing.
    pub(super) fn preseed(&self) -> Option<String> {
        let key = self.ssh_key.as_deref().filter(|_| !self.erase.is_empty())?;
        let base = include_str!("../../../../deploy/preseed.cfg.in")
            .replace("pxe-test", "debian")
            .replace(LOADERS, &format!("{LOADERS} openssh-server sudo"));
        // The account has no password, so SSH with the key is the only way in, and sudo
        // cannot ask for one. ssh_key() left nothing in the key that a shell or debconf reads.
        Some(format!(
            "{base}d-i preseed/late_command string in-target install -d -m 700 -o debian -g debian /home/debian/.ssh; echo '{key}' > /target/home/debian/.ssh/authorized_keys; in-target chown debian:debian /home/debian/.ssh/authorized_keys; echo 'debian ALL=(ALL) NOPASSWD: ALL' > /target/etc/sudoers.d/debian; in-target chmod 440 /etc/sudoers.d/debian
"
        ))
    }
}

/// A port the HTTP server can have beside every other port of the server.
pub(super) fn port(http: u16) -> Result<u16, String> {
    if http == 0 {
        return Err("Enter a port from 1 to 65535.".into());
    }
    pxe_net::firewall::disjoint(pxe_net::firewall::FirewallPorts {
        http,
        status: STATUS_PORT,
        ssh: pxe_net::firewall::SSH,
    })
    .map(|()| http)
    .map_err(|e| format!("Port {http} is taken: {e}."))
}

const SEAL: &str = "# Written by `agent-pxe setup`; to change it, run that again. Check: ";

/// `text` under a line that tells whether it was changed since.
pub(super) fn seal(text: &str) -> String {
    format!("{SEAL}{}\n{text}", to_hex(&digest(text.as_bytes())))
}

/// Whether a file is as setup wrote it.
pub(super) fn sealed(text: &str) -> bool {
    text.split_once('\n').is_some_and(|(first, rest)| {
        first.strip_prefix(SEAL) == Some(to_hex(&digest(rest.as_bytes())).as_str())
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::Config;

    pub(crate) const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample+/=";
    const MACS: [&str; 2] = ["52:54:00:00:00:0a", "52:54:00:00:00:0b"];

    fn link() -> Link {
        use guided_setup::testing::Recorder;

        use super::super::network::tests::{ADDRESSES, ROUTE};
        let mut sys = Recorder::default()
            .answer("ip -j -4 route", ROUTE)
            .answer("ip -j -d address", ADDRESSES);
        super::super::network::links(&mut sys).unwrap().remove(1)
    }

    fn answers(erase: bool) -> Answers {
        let list = MACS.map(str::to_owned).to_vec();
        Answers {
            interface: "eth1.51".into(),
            machines: list.clone(),
            erase: if erase { list } else { Vec::new() },
            ssh_key: erase.then(|| format!("{KEY} me@example.com")),
            http_port: 8000,
            start: true,
        }
    }

    #[test]
    fn every_kind_of_answers_makes_a_configuration_that_loads() {
        for erase in [false, true] {
            let mut a = answers(erase);
            a.check(&link()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let write = |name: &str, text: &str| {
                std::fs::write(dir.path().join(name), seal(text)).unwrap();
            };
            write("grub.cfg.in", a.grub());
            write("protected.toml", "");
            if let Some(p) = a.preseed() {
                write("preseed.cfg.in", &p);
            }
            let c = Config::parse(&seal(&a.config(&link())), dir.path()).unwrap();
            assert_eq!(names(&c.answer_only), MACS);
            assert_eq!(c.clients.len(), 2);
            assert_eq!(c.interfaces[0].vlan, 51);
            assert_eq!(c.http_port, 8000);
            assert_eq!(c.vendor_configs.len(), 1 + usize::from(erase));
            for v in &c.vendor_configs {
                assert!(v.template.uses("http_port") || v.path[0] == "preseed");
            }
        }
        let mut nobody = answers(false);
        nobody.machines.clear();
        assert!(nobody.check(&link()).is_err(), "start with nobody to serve");
        nobody.start = false;
        nobody.check(&link()).unwrap();
    }

    #[test]
    fn a_disk_is_erased_only_when_both_lists_agree_and_there_is_a_way_in() {
        assert!(answers(false).preseed().is_none());
        assert!(!answers(false).grub().contains("preseed"));
        let mut a = answers(true);
        a.erase.pop();
        assert!(a.check(&link()).unwrap_err().contains("exactly"));
        let mut a = answers(true);
        a.ssh_key = None;
        assert!(a.check(&link()).unwrap_err().contains("ssh_key"));
        let mut a = answers(true);
        a.check(&link()).unwrap();
        let p = a.preseed().unwrap();
        assert!(p.contains(&format!("echo '{KEY}' >")), "{p}");
        assert!(!p.contains("pxe-test") && !p.contains("me@example"), "{p}");
        // debconf keeps only the last answer to a question, so there is one list.
        let lists: Vec<&str> = p.lines().filter(|l| l.contains("pkgsel/include")).collect();
        assert_eq!(lists, [format!("{LOADERS} openssh-server sudo")]);
    }

    #[test]
    fn addresses_no_machine_has_are_refused() {
        assert_eq!(
            names(&machines("52-54-00-00-00-0B, 52:54:00:00:00:0a").unwrap()),
            MACS
        );
        assert!(machines("").unwrap().is_empty());
        for bad in [
            "ff:ff:ff:ff:ff:ff",
            "01:00:5e:00:00:01",
            "00:00:00:00:00:00",
            "eth0",
        ] {
            assert!(machines(bad).is_err(), "{bad}");
        }
        let mut a = answers(false);
        a.machines = vec![link().mac.to_string()];
        assert!(a.check(&link()).unwrap_err().contains("this computer"));
    }

    #[test]
    fn only_a_public_key_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id.pub");
        std::fs::write(&path, format!("{KEY} me@example.com\n")).unwrap();
        assert_eq!(ssh_key(&path.to_string_lossy()).unwrap(), KEY);
        for bad in [
            "",
            "hunter2",
            "ssh-ed25519",
            "ssh-ed25519 AAAA'; reboot; '",
            "/no/such/file",
        ] {
            assert!(ssh_key(bad).is_err(), "{bad}");
        }
        std::fs::write(&path, "some other file\nabc\n").unwrap();
        let e = ssh_key(&path.to_string_lossy()).unwrap_err();
        assert!(!e.contains("abc"), "{e}");
    }

    #[test]
    fn a_change_by_hand_is_seen() {
        let text = seal("a = 1\n");
        assert!(sealed(&text));
        assert!(!sealed(&text.replace("a = 1", "a = 2")));
        assert!(!sealed("a = 1\n"));
    }

    #[test]
    fn ports_the_server_needs_are_refused() {
        assert_eq!(port(8000), Ok(8000));
        for bad in [0, 22, 69, 8080, 61500] {
            assert!(port(bad).is_err(), "{bad}");
        }
    }
}
