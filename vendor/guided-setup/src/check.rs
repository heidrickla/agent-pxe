//! Checks before the first question's answer is used. Each finds one thing out and changes
//! nothing; [`Checks`] shows them together, so a person fixes everything in one go.

use std::path::Path;

use crate::system::euid;
use crate::{Error, Result, System, Ui};

/// The checks made so far.
#[derive(Clone, Debug, Default)]
pub struct Checks {
    lines: Vec<(bool, String)>,
}

impl Checks {
    /// Records one check: what was found, or what is wrong and what to do about it.
    pub fn add(&mut self, found: Result<String>) {
        self.lines.push(match found {
            Ok(s) => (true, s),
            Err(e) => (false, e.to_string()),
        });
    }

    /// Shows every check; an error when any found a problem.
    pub fn finish(self, ui: &mut dyn Ui) -> Result<()> {
        for (ok, line) in &self.lines {
            ui.say(&format!("  {}  {line}", if *ok { "ok  " } else { "stop" }));
        }
        if self.lines.iter().all(|(ok, _)| *ok) {
            Ok(())
        } else {
            Err("fix what the lines marked stop say, then run setup again; nothing changed".into())
        }
    }
}

/// Refuses an account other than root. `command` is what to run with sudo.
pub fn root(command: &str) -> Result<()> {
    if euid() == Some(0) {
        Ok(())
    } else {
        Err(Error::new(format!("run it as root: sudo {command}")))
    }
}

/// Whether this computer runs systemd, by the directory `sd_booted(3)` looks at.
pub fn systemd(root: &Path) -> Result<String> {
    if root.join("run/systemd/system").is_dir() {
        Ok("systemd runs this computer".into())
    } else {
        Err("systemd does not run this computer; setup needs it to start the service".into())
    }
}

/// Whether the file system that holds (or will hold) `path` has `need` bytes free.
pub fn space(sys: &mut dyn System, path: &Path, need: u64) -> Result<String> {
    let there = path.ancestors().find(|p| p.exists()).unwrap_or(path);
    let out = sys.run(&["df", "-B1", "--output=avail", &there.to_string_lossy()])?;
    let free: u64 = out
        .lines()
        .last()
        .and_then(|l| l.trim().parse().ok())
        .ok_or_else(|| Error::new(format!("cannot read the free space from df: {out:?}")))?;
    let mb = |b: u64| b.div_ceil(1_000_000);
    if free >= need {
        Ok(format!("{} MB free for {}", mb(free), path.display()))
    } else {
        Err(Error::new(format!(
            "{} needs {} MB and has {} MB free; make room first",
            path.display(),
            mb(need),
            mb(free)
        )))
    }
}

/// A port some program on this computer listens on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    pub tcp: bool,
    /// The address as `ss` prints it, with `%interface` when bound to one.
    pub address: String,
    pub port: u16,
    /// The program's name; empty when `ss` could not tell.
    pub program: String,
}

impl Listener {
    /// Whether only this computer can reach it.
    pub fn is_local(&self) -> bool {
        let a = self.address.trim_matches(['[', ']']);
        a.starts_with("127.") || a == "::1" || a.ends_with("%lo") || a.starts_with("::ffff:127.")
    }
}

/// Every listening TCP port and bound UDP port, with the program that holds it.
pub fn listeners(sys: &mut dyn System) -> Result<Vec<Listener>> {
    let out = sys.run(&["ss", "-H", "-l", "-n", "-t", "-u", "-p"])?;
    Ok(out.lines().filter_map(listener).collect())
}

/// One line of `ss -Hlntup`: protocol, state, two queues, local address and port, peer, users.
fn listener(line: &str) -> Option<Listener> {
    let mut words = line.split_whitespace();
    let tcp = words.next()? == "tcp";
    let (address, port) = words.nth(3)?.rsplit_once(':')?;
    let program = line
        .split_once("users:((\"")
        .and_then(|(_, u)| u.split('"').next());
    Some(Listener {
        tcp,
        address: address.to_owned(),
        port: port.parse().ok()?,
        program: program.unwrap_or_default().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Recorder, Scripted};

    #[test]
    fn every_problem_is_shown_at_once() {
        let mut c = Checks::default();
        c.add(Ok("systemd runs this computer".into()));
        c.add(Err("port 80 is held by nginx; stop it first".into()));
        c.add(Err("no space".into()));
        let mut ui = Scripted::new(&[]);
        assert!(c.finish(&mut ui).is_err());
        assert_eq!(ui.out.matches("stop  ").count(), 2, "{}", ui.out);
        assert!(ui.out.contains("ok    systemd"));
        assert!(Checks::default().finish(&mut ui).is_ok());
    }

    #[test]
    fn listeners_name_their_programs() {
        let mut sys = Recorder::default().answer(
            "ss ",
            "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=1,fd=13))\n\
             udp UNCONN 0 0 0.0.0.0%br0:67 0.0.0.0:* users:((\"dnsmasq\",pid=2,fd=4))\n\
             tcp LISTEN 0 128 [::]:22 [::]:* users:((\"sshd\",pid=3,fd=4),(\"systemd\",pid=1,fd=9))\n\
             tcp LISTEN 0 128 [::1]:631 [::]:*\n",
        );
        let l = listeners(&mut sys).unwrap();
        let seen: Vec<_> = l
            .iter()
            .map(|l| (l.tcp, l.port, l.program.as_str(), l.is_local()))
            .collect();
        assert_eq!(
            seen,
            [
                (false, 53, "systemd-resolve", true),
                (false, 67, "dnsmasq", false),
                (true, 22, "sshd", false),
                (true, 631, "", true),
            ]
        );
    }

    #[test]
    fn space_compares_with_what_df_says() {
        let mut sys = Recorder::default().answer("df ", "    Avail\n5000000\n");
        let p = Path::new("/no/such/dir");
        assert!(space(&mut sys, p, 5_000_000).is_ok());
        let e = space(&mut sys, p, 5_000_001).unwrap_err().to_string();
        assert!(e.contains("needs 6 MB and has 5 MB"), "{e}");
        assert!(sys.ran[0].ends_with(" /"), "{:?}", sys.ran);
    }
}
