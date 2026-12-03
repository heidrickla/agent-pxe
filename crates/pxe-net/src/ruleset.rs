//! The loaded ruleset against the rendered one (SPEC Answer-only list, the server checks its
//! ruleset). `nft list table` prints the table without comments, with counters' values, and
//! with a one-element set as its element; [`canonical`] reduces both texts to the same form,
//! so a difference is a rule that differs.

#[cfg(target_os = "linux")]
use std::io::Read;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::mpsc;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use crate::firewall::TABLE;

/// Where nftables is on the target (Ubuntu and Debian).
pub const NFT: &str = "/usr/sbin/nft";

/// The rule lines of a ruleset text, in order: trimmed, blank lines, comments and the table's
/// replace preamble dropped, counter values and one-element set braces removed.
pub fn canonical(text: &str) -> Vec<String> {
    let preamble = [
        format!("table inet {TABLE}"),
        format!("delete table inet {TABLE}"),
    ];
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !preamble.iter().any(|p| p == l))
        .map(|l| single_sets(&counters(l)))
        .collect()
}

/// `counter packets N bytes M` as `counter`.
fn counters(line: &str) -> String {
    let words: Vec<&str> = line.split(' ').collect();
    let mut out = Vec::with_capacity(words.len());
    let mut i = 0;
    while let Some(w) = words.get(i) {
        out.push(*w);
        let values = (words.get(i + 1), words.get(i + 3));
        if *w == "counter"
            && matches!(values, (Some(&"packets"), Some(&"bytes")))
            && words.get(i + 2).is_some_and(|n| n.parse::<u64>().is_ok())
            && words.get(i + 4).is_some_and(|n| n.parse::<u64>().is_ok())
        {
            i += 5;
        } else {
            i += 1;
        }
    }
    out.join(" ")
}

/// `{ x }` as `x` where the set holds one element.
fn single_sets(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(open) = rest.find("{ ") {
        let (before, after) = rest.split_at(open);
        out.push_str(before);
        let Some(close) = after.find(" }") else {
            out.push_str(after);
            rest = "";
            break;
        };
        let inner = after.get(2..close).unwrap_or_default();
        if inner.contains(',') || inner.contains('{') || inner.is_empty() {
            out.push_str(after.get(..close + 2).unwrap_or_default());
        } else {
            out.push_str(inner);
        }
        rest = after.get(close + 2..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// Whether the loaded table is the rendered one: the count of matching lines, or the first
/// difference.
pub fn compare(rendered: &str, loaded: &str) -> Result<usize, String> {
    let want = canonical(rendered);
    let have = canonical(loaded);
    for (i, w) in want.iter().enumerate() {
        match have.get(i) {
            Some(h) if h == w => {}
            Some(h) => return Err(format!("line {}: loaded {h:?}, expected {w:?}", i + 1)),
            None => return Err(format!("line {}: loaded nothing, expected {w:?}", i + 1)),
        }
    }
    match have.get(want.len()) {
        Some(extra) => Err(format!(
            "line {}: loaded {extra:?} beyond the expected",
            want.len() + 1
        )),
        None => Ok(want.len()),
    }
}

/// The loaded table as `nft list table inet agent_pxe` prints it. Reading it needs
/// `CAP_NET_ADMIN`: nfnetlink checks it for every request, gets included. A missing table is
/// an error, and so is an nft that has not finished within `bound`: it is killed, and the
/// caller counts the table as lost.
#[cfg(target_os = "linux")]
pub fn read_loaded(bound: Duration) -> Result<String, String> {
    read_bounded(Path::new(NFT), &["list", "table", "inet", TABLE], bound)
}

/// Runs `program` and returns its standard output, or its first line of standard error when
/// it fails. One deadline, `bound` from the start, covers both outputs and the exit; a
/// program not finished by then is killed and is an error, and its waiter thread reaps it.
/// The waiter waits for the exit without reaping and marks it under a lock, so the kill is
/// sent only while the pid is still this child's.
#[cfg(target_os = "linux")]
pub fn read_bounded(program: &Path, args: &[&str], bound: Duration) -> Result<String, String> {
    use nix::errno::Errno;
    use nix::sys::signal::{Signal, kill};
    use nix::sys::wait::{Id, WaitPidFlag, waitid};
    use nix::unistd::Pid;
    use std::sync::{Arc, Mutex};

    let name = program.display();
    let deadline = Instant::now() + bound;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{name}: {e}"))?;
    let pipe = |r: Option<Box<dyn Read + Send>>| {
        let (tx, rx) = mpsc::channel();
        if let Some(mut r) = r {
            std::thread::spawn(move || {
                let mut out = Vec::new();
                let _ = tx.send(r.read_to_end(&mut out).map(|_| out));
            });
        }
        rx
    };
    let out = pipe(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let err = pipe(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let pid = Pid::from_raw(i32::try_from(child.id()).map_err(|e| format!("{name}: {e}"))?);
    let exited = Arc::new(Mutex::new(false));
    let (tx, done) = mpsc::channel();
    let mark = exited.clone();
    std::thread::spawn(move || {
        while waitid(Id::Pid(pid), WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT) == Err(Errno::EINTR)
        {
        }
        if let Ok(mut m) = mark.lock() {
            *m = true;
        }
        let _ = tx.send(child.wait());
    });
    let left = || deadline.saturating_duration_since(Instant::now());
    let finished = out
        .recv_timeout(left())
        .ok()
        .and_then(Result::ok)
        .and_then(|stdout| {
            let stderr = err.recv_timeout(left()).ok().and_then(Result::ok)?;
            let status = done.recv_timeout(left()).ok().and_then(Result::ok)?;
            Some((stdout, stderr, status))
        });
    let Some((stdout, stderr, status)) = finished else {
        if let Ok(m) = exited.lock()
            && !*m
        {
            let _ = kill(pid, Signal::SIGKILL);
        }
        return Err(format!(
            "{name} did not finish within {bound:?}; killed, counted as no table"
        ));
    };
    if status.success() {
        String::from_utf8(stdout).map_err(|e| format!("{name} output: {e}"))
    } else {
        let err = String::from_utf8_lossy(&stderr);
        Err(format!(
            "table inet {TABLE} not readable ({status}): {}",
            err.lines().next().unwrap_or_default().trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;

    use super::*;
    use crate::firewall::{FirewallInterface, FirewallPorts, render};

    /// What nft 1.1.3 listed for [`rendered`]'s ruleset, loaded in a network namespace.
    const LISTED: &str = r#"table inet agent_pxe {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "br-a" jump served_0
	}

	chain served_0 {
		ether saddr != { 52:54:00:e2:e0:01, 52:54:00:e2:e0:03 } udp dport { 67, 69, 514, 4011, 61000-61999 } counter packets 0 bytes 0 drop
		ether saddr != { 52:54:00:e2:e0:01, 52:54:00:e2:e0:03 } tcp dport 80 counter packets 0 bytes 0 drop
		ip daddr 192.0.2.1 tcp dport { 22, 8080 } accept
		ip daddr 192.0.2.1 ct state established,related accept
		ether saddr { 52:54:00:e2:e0:01, 52:54:00:e2:e0:03 } ip daddr 192.0.2.1 udp dport { 67, 69, 514, 4011 } accept
		ether saddr { 52:54:00:e2:e0:01, 52:54:00:e2:e0:03 } ip daddr 255.255.255.255 udp dport 67 accept
		ether saddr { 52:54:00:e2:e0:01, 52:54:00:e2:e0:03 } ip daddr 192.0.2.1 tcp dport 80 accept
		ether saddr { 52:54:00:e2:e0:01, 52:54:00:e2:e0:03 } ip daddr 192.0.2.1 icmp type echo-request accept
		counter packets 12 bytes 3456 drop
	}
}
"#;

    fn rendered(macs: &[&str]) -> String {
        let list: BTreeSet<_> = macs.iter().map(|m| m.parse().unwrap()).collect();
        render(
            &[FirewallInterface {
                name: "br-a".into(),
                vlan: 54,
                address: Ipv4Addr::new(192, 0, 2, 1),
                management: true,
            }],
            FirewallPorts {
                http: 80,
                status: 8080,
                ssh: 22,
            },
            &list,
        )
    }

    #[test]
    fn the_listed_table_matches_its_rendering() {
        let r = rendered(&["52:54:00:e2:e0:01", "52:54:00:e2:e0:03"]);
        assert_eq!(compare(&r, LISTED), Ok(17));
    }

    #[test]
    fn a_changed_removed_or_added_rule_is_a_difference() {
        let r = rendered(&["52:54:00:e2:e0:01", "52:54:00:e2:e0:03"]);
        let changed = LISTED.replace("52:54:00:e2:e0:03 } udp", "52:54:00:e2:e0:04 } udp");
        assert!(compare(&r, &changed).unwrap_err().contains("line 7"));
        let removed = LISTED.replace(
            "\t\tip daddr 192.0.2.1 ct state established,related accept\n",
            "",
        );
        assert!(compare(&r, &removed).is_err());
        let added = LISTED.replace(
            "\tchain input {\n",
            "\tchain input {\n\t\tip saddr 198.51.100.1 accept\n",
        );
        assert!(compare(&r, &added).is_err());
        assert!(compare(&r, "").unwrap_err().contains("loaded nothing"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_reader_that_does_not_answer_in_time_is_killed_and_an_error() {
        let started = Instant::now();
        let r = read_bounded(Path::new("/bin/sleep"), &["10"], Duration::from_millis(300));
        assert!(r.unwrap_err().contains("did not finish"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        let ok = read_bounded(Path::new("/bin/echo"), &["table"], Duration::from_secs(5));
        assert_eq!(ok.unwrap(), "table\n");
        let failed = read_bounded(
            Path::new("/bin/sh"),
            &["-c", "echo gone >&2; exit 1"],
            Duration::from_secs(5),
        );
        assert!(failed.unwrap_err().contains("gone"));
    }

    /// The state letter of `pid` in /proc, or `None` once it is gone (reaped).
    #[cfg(target_os = "linux")]
    fn state(pid: &str) -> Option<char> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit(')').next()?.trim_start().chars().next()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_reader_that_closes_its_output_and_hangs_is_killed_within_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pid");
        let script = format!("echo $$ > {}; exec >&- 2>&-; exec sleep 10", file.display());
        let started = Instant::now();
        let r = read_bounded(
            Path::new("/bin/sh"),
            &["-c", &script],
            Duration::from_millis(300),
        );
        let took = started.elapsed();
        assert!(r.unwrap_err().contains("did not finish"));
        assert!(took < Duration::from_millis(800), "{took:?}");
        let pid = std::fs::read_to_string(&file).unwrap().trim().to_owned();
        // The kill was sent before the call returned; the waiter reaps it.
        let gone = Instant::now() + Duration::from_secs(2);
        while state(&pid).is_some_and(|s| s != 'Z') && Instant::now() < gone {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            state(&pid).is_none_or(|s| s == 'Z'),
            "pid {pid} still runs: {:?}",
            state(&pid)
        );
    }

    #[test]
    fn a_one_element_set_is_listed_as_its_element() {
        let r = rendered(&["52:54:00:e2:e0:01"]);
        let listed = LISTED.replace(
            "{ 52:54:00:e2:e0:01, 52:54:00:e2:e0:03 }",
            "52:54:00:e2:e0:01",
        );
        assert_eq!(compare(&r, &listed), Ok(17));
    }
}
