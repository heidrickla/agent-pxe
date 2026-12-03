//! The test network and the processes in it. Everything made here is registered as it is made,
//! and torn down on drop, on error and on SIGINT or SIGTERM: processes killed by pid, then the
//! namespaces deleted, then `ip netns list` checked.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Namespace names all start with this, so a leftover from an earlier run is recognized.
pub(crate) const PREFIX: &str = "pxe-e2e";

/// What exists now and must be removed.
#[derive(Debug, Default)]
struct Made {
    pids: BTreeSet<u32>,
    namespaces: Vec<String>,
}

fn made() -> &'static Mutex<Made> {
    static MADE: OnceLock<Mutex<Made>> = OnceLock::new();
    MADE.get_or_init(Mutex::default)
}

/// Runs a command to completion within 60 s; its output, or its output on failure.
pub(crate) fn run(program: &str, args: &[&str]) -> Result<String, String> {
    run_bounded(program, args, Duration::from_secs(60))
}

/// Runs a command to completion within `bound`, which `timeout` enforces.
pub(crate) fn run_bounded(program: &str, args: &[&str], bound: Duration) -> Result<String, String> {
    let out = Command::new("timeout")
        .arg(bound.as_secs().max(1).to_string())
        .arg(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{program} {}: {}{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

/// `ip` with arguments.
pub(crate) fn ip(args: &[&str]) -> Result<String, String> {
    run("ip", args)
}

/// Removes every registered process and namespace. Safe to call more than once.
pub(crate) fn teardown() -> Vec<String> {
    let (pids, namespaces) = {
        let Ok(mut m) = made().lock() else {
            return vec!["cleanup registry poisoned".into()];
        };
        (
            std::mem::take(&mut m.pids),
            std::mem::take(&mut m.namespaces),
        )
    };
    let mut problems = Vec::new();
    for pid in pids {
        // The pid is ours only while the child has not been reaped; reaped ones are gone.
        // Each started process leads its own group, so the group's kill reaches what it forked
        // (QEMU under `timeout`).
        kill_group(pid);
    }
    for ns in namespaces.iter().rev() {
        if let Err(e) = ip(&["netns", "del", ns]) {
            problems.push(e);
        }
    }
    match ip(&["netns", "list"]) {
        Ok(list) if list.lines().any(|l| l.starts_with(PREFIX)) => {
            problems.push(format!("namespaces left: {list}"));
        }
        Ok(_) => {}
        Err(e) => problems.push(e),
    }
    problems
}

/// Installs the SIGINT and SIGTERM handler once: tear down, then exit 130.
pub(crate) fn on_signal() {
    let _ = ctrlc::set_handler(|| {
        for p in teardown() {
            eprintln!("xtask: cleanup: {p}");
        }
        std::process::exit(130);
    });
}

/// Deletes namespaces left by an earlier run that died without its teardown.
pub(crate) fn clear_leftovers() -> Result<(), String> {
    for line in ip(&["netns", "list"])?.lines() {
        let name = line.split_whitespace().next().unwrap_or_default();
        if name.starts_with(PREFIX) {
            ip(&["netns", "del", name])?;
        }
    }
    Ok(())
}

/// Adds a namespace with loopback up and forwarding off.
pub(crate) fn namespace(name: &str) -> Result<(), String> {
    ip(&["netns", "add", name])?;
    made()
        .lock()
        .map_err(|_| "registry poisoned")?
        .namespaces
        .push(name.to_owned());
    ip(&["-n", name, "link", "set", "lo", "up"])?;
    sysctl(name, "net.ipv4.ip_forward", "0")?;
    Ok(())
}

/// Sets a sysctl inside a namespace.
pub(crate) fn sysctl(ns: &str, key: &str, value: &str) -> Result<(), String> {
    run(
        "ip",
        &[
            "netns",
            "exec",
            ns,
            "sysctl",
            "-qw",
            &format!("{key}={value}"),
        ],
    )
    .map(|_| ())
}

/// A bridge in `ns` with an address, up.
pub(crate) fn bridge(ns: &str, name: &str, cidr: &str) -> Result<(), String> {
    ip(&["-n", ns, "link", "add", name, "type", "bridge"])?;
    ip(&["-n", ns, "addr", "add", cidr, "dev", name])?;
    ip(&["-n", ns, "link", "set", name, "up"])?;
    Ok(())
}

/// A veth pair: `port` enslaved to `bridge` in `ns`, `end` moved to `peer_ns`, both up.
pub(crate) fn veth(
    ns: &str,
    bridge: &str,
    port: &str,
    peer_ns: &str,
    end: &str,
) -> Result<(), String> {
    ip(&[
        "-n", ns, "link", "add", port, "type", "veth", "peer", "name", end, "netns", peer_ns,
    ])?;
    ip(&["-n", ns, "link", "set", port, "master", bridge, "up"])?;
    ip(&["-n", peer_ns, "link", "set", end, "up"])?;
    Ok(())
}

/// A tap device enslaved to `bridge`, for a QEMU guest.
pub(crate) fn tap(ns: &str, bridge: &str, name: &str) -> Result<(), String> {
    ip(&["-n", ns, "tuntap", "add", "dev", name, "mode", "tap"])?;
    ip(&["-n", ns, "link", "set", name, "master", bridge, "up"])?;
    Ok(())
}

/// A long-running process in a namespace whose standard output arrives as lines, each also
/// written to its log file.
#[derive(Debug)]
pub(crate) struct Proc {
    pub(crate) name: String,
    child: Child,
    lines: Receiver<String>,
}

impl Proc {
    /// Starts `program` in `ns`, logging its standard output to `log` and its standard error to
    /// `log` with `.err` appended. With `bound`, `timeout` ends it after that long.
    pub(crate) fn start(
        name: &str,
        ns: &str,
        program: &Path,
        args: &[String],
        log: &Path,
        bound: Option<Duration>,
    ) -> Result<Proc, String> {
        let err_log = File::create(log.with_extension("err")).map_err(|e| e.to_string())?;
        let mut command = Command::new("ip");
        command.args(["netns", "exec", ns]);
        if let Some(b) = bound {
            command.args(["timeout", "--kill-after=2", &b.as_secs().max(1).to_string()]);
        }
        let mut child = command
            .arg(program)
            .args(args)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(err_log)
            .spawn()
            .map_err(|e| format!("{name}: {e}"))?;
        made()
            .lock()
            .map_err(|_| "registry poisoned")?
            .pids
            .insert(child.id());
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let (tx, rx) = channel();
        let mut file = File::create(log).map_err(|e| e.to_string())?;
        // A line ends at a newline, and an escape sequence starts a new one: a full-screen
        // program (the Debian installer on a serial console) draws for minutes without a
        // newline, and its screen must still arrive as it is drawn.
        std::thread::spawn(move || {
            let mut stdout = stdout;
            let mut buf = [0u8; 8192];
            let mut raw = Vec::new();
            let send = |raw: &mut Vec<u8>| -> bool {
                let line = String::from_utf8_lossy(raw).trim_end().to_owned();
                raw.clear();
                line.is_empty() || tx.send(line).is_ok()
            };
            while let Ok(n) = stdout.read(&mut buf) {
                let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                    break;
                };
                let _ = file.write_all(chunk);
                for &b in chunk {
                    if b == b'\n' {
                        if !send(&mut raw) {
                            return;
                        }
                    } else {
                        if b == 0x1b && !raw.is_empty() && !send(&mut raw) {
                            return;
                        }
                        raw.push(b);
                    }
                }
            }
            send(&mut raw);
        });
        Ok(Proc {
            name: name.to_owned(),
            child,
            lines: rx,
        })
    }

    /// The first line matching `pred` before `deadline`; the lines read on the way are kept in
    /// `seen`. An error names what was awaited.
    /// The next line within `bound`: `Ok(None)` when none came in time, `Err` once the
    /// process has ended and every line is read.
    pub(crate) fn line_within(&self, bound: Duration) -> Result<Option<String>, String> {
        match self.lines.recv_timeout(bound) {
            Ok(line) => Ok(Some(line)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(format!("{} ended", self.name)),
        }
    }

    /// The lines received so far, without waiting.
    pub(crate) fn drain(&self) -> Vec<String> {
        self.lines.try_iter().collect()
    }

    pub(crate) fn wait_for(
        &self,
        what: &str,
        deadline: Instant,
        seen: &mut Vec<String>,
        pred: impl Fn(&str) -> bool,
    ) -> Result<String, String> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    let hit = pred(&line);
                    seen.push(line.clone());
                    if hit {
                        return Ok(line);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(format!("{}: no {what} before the deadline", self.name));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(format!("{}: ended before {what}", self.name));
                }
            }
        }
    }

    /// Waits for a process started with a bound to end, then returns its exit code and every
    /// line it wrote that was not yet read.
    pub(crate) fn finish(mut self) -> (Option<i32>, Vec<String>) {
        let code = self.child.wait().ok().and_then(|s| s.code());
        if let Ok(mut m) = made().lock() {
            m.pids.remove(&self.child.id());
        }
        // The reader ends at end of file, shortly after the exit.
        let mut rest = Vec::new();
        while let Ok(line) = self.lines.recv_timeout(Duration::from_secs(2)) {
            rest.push(line);
        }
        (code, rest)
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            kill_group(self.child.id());
        }
        let _ = self.child.wait();
        if let Ok(mut m) = made().lock() {
            m.pids.remove(&self.child.id());
        }
    }
}

/// Kills the process group `pid` leads: the started program and everything it forked.
fn kill_group(pid: u32) {
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Runs a short command in a namespace and returns its standard output lines.
pub(crate) fn exec(
    ns: &str,
    program: &Path,
    args: &[String],
    bound: Duration,
) -> Result<Vec<String>, String> {
    let secs = bound.as_secs().max(1).to_string();
    let mut all: Vec<&str> = vec!["netns", "exec", ns, "timeout", &secs];
    let program = program.to_string_lossy().into_owned();
    all.push(&program);
    all.extend(args.iter().map(String::as_str));
    let out = Command::new("ip")
        .args(&all)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect())
}

/// The run directory for one scenario's logs, outside the repository.
pub(crate) fn run_dir(scenario: &str) -> Result<PathBuf, String> {
    let base = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/root"), PathBuf::from);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let dir = base
        .join(".cache/agent-pxe-e2e/runs")
        .join(format!("{scenario}-{stamp}"));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

/// Shared handle for a scenario's teardown at scope end.
#[derive(Debug)]
pub(crate) struct Lab;

impl Drop for Lab {
    fn drop(&mut self) {
        for p in teardown() {
            eprintln!("xtask: cleanup: {p}");
        }
    }
}
