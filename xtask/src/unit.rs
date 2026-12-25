//! `cargo xtask e2e unit` (SPEC Deployment): the shipped package installed as `docs/DEPLOY.md`
//! installs it, started by a real systemd through its own units, with their whole sandbox.
//!
//! WSL Debian does not run systemd as its init, so this boots one: systemd as PID 1 of private
//! PID, mount, cgroup, UTS and IPC namespaces, inside the test's server network namespace, over
//! an overlay of the host's root whose writes land on a tmpfs. Its bounding set lacks the
//! capabilities that reach the host beyond those namespaces (modules, clock, reboot, raw I/O),
//! and `/proc/sys` and `/sys` are read-only to it. Its console is the scenario's log.
//!
//! ```text
//! pxe-e2e (systemd, agent-pxe.service)             pxe-e2e-pr
//! br-a 192.0.2.1/24 ------------------------------- pr-a 192.0.2.50, a listed MAC
//! ```

// serde_json's `Value` indexing yields `Null` for a missing key and cannot panic.
#![allow(clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::lab::{self, Lab, Proc};
use crate::report::Checks;

const SERVER_NS: &str = "pxe-e2e";
const PROBE_NS: &str = "pxe-e2e-pr";
const BRIDGE: &str = "br-a";
const SERVER: &str = "192.0.2.1";
/// The probe's MAC, put on the answer-only list in place of the example's.
const LISTED: &str = "52:54:00:e2:e0:5d";
/// The deployment example's interface and listed MAC, replaced as DEPLOY.md says.
const EXAMPLE_INTERFACE: &str = "ens192";
const EXAMPLE_MAC: &str = "52:54:00:e2:e0:01";
/// The example's first stage, served from a stand-in file.
const STAGE: &str = "debian-installer/amd64/bootnetx64.efi";
/// Where the booted system's root is built; a fixed path, so a leftover is recognized.
const ROOT: &str = "/root/.cache/agent-pxe-e2e/unit-root";
/// The cgroup the booted systemd runs beneath, removed after it.
const CGROUP: &str = "/sys/fs/cgroup/unified/pxe-e2e-unit";
/// The target the booted systemd starts: the server unit and nothing else of ours.
const TARGET: &str = "agent-pxe-e2e.target";
/// Names the booted PID 1 on the host.
const MARK: &str = "--unit=agent-pxe-e2e.target";
/// What the booted system's bounding set lacks.
const DROPPED: &str = "-sys_module,-sys_time,-sys_boot,-sys_rawio,-wake_alarm,-syslog,\
                       -mac_admin,-mac_override,-sys_pacct,-audit_control,-block_suspend";

fn json(line: &str) -> Value {
    serde_json::from_str(line).unwrap_or(Value::Null)
}

/// Runs a command on the host within `bound`; its output either way, and whether it passed.
fn host(program: &str, args: &[&str], bound: Duration) -> (bool, String) {
    match lab::run_bounded(program, args, bound) {
        Ok(out) => (true, out),
        Err(e) => (false, e),
    }
}

/// The first process matching `pattern` that runs in the scenario's cgroup tree, as the host
/// numbers it: another systemd or server on the host never matches.
fn ours(pattern: &str) -> Option<String> {
    let (_, out) = host("pgrep", &["-f", "--", pattern], Duration::from_secs(5));
    let tree = CGROUP.trim_start_matches("/sys/fs/cgroup/unified");
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
        .find(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/cgroup")).is_ok_and(|c| {
                c.lines()
                    .any(|l| l.strip_prefix("0::").is_some_and(|p| p.starts_with(tree)))
            })
        })
        .map(str::to_owned)
}

/// The booted PID 1, as the host numbers it.
fn pid1() -> Option<String> {
    ours(MARK)
}

/// Runs `args` inside the booted system: its mount, PID and UTS namespaces and its root.
fn inside(pid: &str, args: &[&str]) -> (bool, String) {
    let mut all = vec!["-t", pid, "-m", "-p", "-u", "-r", "-w"];
    all.extend_from_slice(args);
    host("nsenter", &all, Duration::from_secs(20))
}

/// `systemctl show` of one property of a unit inside the booted system.
fn show(pid: &str, unit: &str, property: &str) -> String {
    let (_, out) = inside(pid, &["systemctl", "show", unit, "-p", property, "--value"]);
    out.trim().to_owned()
}

/// What the scenario made outside the lab's registry: the booted system, its root and its
/// cgroup. Removed on drop, PID 1 first, so its whole PID namespace ends with it.
struct Booted;

impl Drop for Booted {
    fn drop(&mut self) {
        for p in teardown() {
            eprintln!("xtask: cleanup: {p}");
        }
    }
}

/// Kills the booted system, waits for its namespace to empty, and removes its cgroup and
/// root. What could not be removed is returned.
fn teardown() -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(pid) = pid1() {
        let _ = host("kill", &["-KILL", &pid], Duration::from_secs(5));
        // The namespace's processes are gone once its PID 1 is reaped; `tail --pid` waits for
        // that without polling a file.
        let _ = host(
            "tail",
            &["--pid", &pid, "-f", "/dev/null"],
            Duration::from_secs(10),
        );
    }
    let (_, dirs) = host(
        "find",
        &[CGROUP, "-depth", "-type", "d"],
        Duration::from_secs(10),
    );
    for d in dirs.lines().filter(|d| d.starts_with(CGROUP)) {
        if let Err(e) = std::fs::remove_dir(d) {
            problems.push(format!("{d}: {e}"));
        }
    }
    let up = Path::new(ROOT).join("up");
    let _ = host("umount", &[&up.to_string_lossy()], Duration::from_secs(10));
    if Path::new(ROOT).exists()
        && let Err(e) = std::fs::remove_dir_all(ROOT)
    {
        problems.push(format!("{ROOT}: {e}"));
    }
    problems
}

/// The server namespace with one bridge, and the probe namespace on it with the listed MAC.
fn topology() -> Result<(), String> {
    lab::namespace(SERVER_NS)?;
    lab::namespace(PROBE_NS)?;
    lab::sysctl(SERVER_NS, "net.ipv4.conf.all.forwarding", "0")?;
    lab::bridge(SERVER_NS, BRIDGE, &format!("{SERVER}/24"))?;
    lab::veth(SERVER_NS, BRIDGE, "pr-a-p", PROBE_NS, "pr-a")?;
    lab::ip(&["-n", PROBE_NS, "link", "set", "pr-a", "address", LISTED])?;
    lab::ip(&[
        "-n",
        PROBE_NS,
        "addr",
        "add",
        "192.0.2.50/24",
        "dev",
        "pr-a",
    ])?;
    Ok(())
}

fn install_file(from: &Path, to: &Path, mode: &str) -> Result<(), String> {
    lab::run(
        "install",
        &[
            "-D",
            "-m",
            mode,
            &from.to_string_lossy(),
            &to.to_string_lossy(),
        ],
    )
    .map(|_| ())
}

/// Installs the unpacked package `pkg` into `root` as DEPLOY.md's Install section does, with
/// the configuration's interface and MAC replaced for the test network, and a stand-in first
/// stage under the served root.
fn install(pkg: &Path, root: &Path) -> Result<(), String> {
    install_file(
        &pkg.join("bin/agent-pxe"),
        &root.join("usr/local/bin/agent-pxe"),
        "0755",
    )?;
    for name in [
        "agent-pxe.toml",
        "grub.cfg.in",
        "preseed.cfg.in",
        "protected.toml",
    ] {
        install_file(
            &pkg.join("etc").join(name),
            &root.join("etc/agent-pxe").join(name),
            "0644",
        )?;
    }
    for unit in ["agent-pxe.service", "agent-pxe-firewall.service"] {
        install_file(
            &pkg.join("systemd").join(unit),
            &root.join("etc/systemd/system").join(unit),
            "0644",
        )?;
    }
    install_file(
        &pkg.join("systemd/agent-pxe.sysusers"),
        &root.join("etc/sysusers.d/agent-pxe.conf"),
        "0644",
    )?;
    install_file(
        &pkg.join("DEPLOY.md"),
        &root.join("usr/local/share/doc/agent-pxe/DEPLOY.md"),
        "0644",
    )?;
    let config = root.join("etc/agent-pxe/agent-pxe.toml");
    let text = std::fs::read_to_string(&config).map_err(|e| e.to_string())?;
    if !text.contains(EXAMPLE_INTERFACE) || !text.contains(EXAMPLE_MAC) {
        return Err("the example configuration no longer names its interface and MAC".into());
    }
    let text = text
        .replace(EXAMPLE_INTERFACE, BRIDGE)
        .replace(EXAMPLE_MAC, LISTED);
    std::fs::write(&config, text).map_err(|e| e.to_string())?;
    let stage = root.join("srv/agent-pxe").join(STAGE);
    if let Some(parent) = stage.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&stage, b"stand-in first stage\n").map_err(|e| e.to_string())?;
    std::fs::write(
        root.join("etc/systemd/system").join(TARGET),
        "[Unit]\nDescription=agent-pxe under its own units\nRequires=agent-pxe.service\n\
         After=agent-pxe.service\n",
    )
    .map_err(|e| e.to_string())
}

/// The scripts that boot systemd: `outer.sh` on the host side (cgroup, the tmpfs for the
/// overlay's writes, a pseudo-terminal for the console), `inner.sh` as the new PID 1 until it
/// becomes systemd.
fn scripts(dir: &Path) -> Result<PathBuf, String> {
    let root = Path::new(ROOT);
    let inner = format!(
        r#"set -eu
mount --make-rprivate /
M={root}/root
mount -t overlay overlay -o lowerdir=/,upperdir={root}/up/upper,workdir={root}/up/work "$M"
mount -t proc proc "$M/proc"
mount -o bind,ro /proc/sys "$M/proc/sys"
mount -t sysfs -o ro sysfs "$M/sys"
mount -t cgroup2 cgroup2 "$M/sys/fs/cgroup"
mount -t tmpfs -o mode=755 tmpfs "$M/dev"
for d in null zero full random urandom tty; do touch "$M/dev/$d"; mount --bind "/dev/$d" "$M/dev/$d"; done
mkdir -p "$M/dev/pts" "$M/dev/shm"
mount -t devpts -o newinstance,ptmxmode=0666 devpts "$M/dev/pts"
ln -s pts/ptmx "$M/dev/ptmx"
touch "$M/dev/console"
mount --bind "$(tty)" "$M/dev/console"
mount -t tmpfs tmpfs "$M/run"
mount -t tmpfs tmpfs "$M/tmp"
cd "$M"
exec setpriv --bounding-set {DROPPED} chroot . env -i container=agent-pxe-e2e SYSTEMD_COLORS=0 \
  /lib/systemd/systemd --log-target=console --log-level=info {MARK}
"#,
        root = root.display()
    );
    let inner_path = dir.join("inner.sh");
    std::fs::write(&inner_path, inner).map_err(|e| e.to_string())?;
    let outer = format!(
        r#"set -eu
# `ip netns exec` gives a mount namespace with its own /sys, which hides the cgroup tree and
# keeps the overlay from the host; the network namespace stays, the mounts are xtask's.
[ "$(readlink /proc/self/ns/mnt)" = "$(readlink /proc/{xtask}/ns/mnt)" ] || exec nsenter --mount=/proc/{xtask}/ns/mnt -- /bin/bash "$0"
mkdir -p {CGROUP}
echo $$ > {CGROUP}/cgroup.procs
mkdir -p {root}/up {root}/root
mount -t tmpfs -o mode=755 tmpfs {root}/up
mkdir -p {root}/up/upper {root}/up/work
mv {root}/staged/* {root}/up/upper/
exec script -q -f -e -c "unshare --pid --fork --mount --cgroup --uts --ipc bash {inner}" {console} < /dev/null
"#,
        root = root.display(),
        xtask = std::process::id(),
        inner = inner_path.display(),
        console = dir.join("console.typescript").display(),
    );
    let outer_path = dir.join("outer.sh");
    std::fs::write(&outer_path, outer).map_err(|e| e.to_string())?;
    Ok(outer_path)
}

/// One probe subcommand from the probe namespace; its JSON lines.
fn probe(xtask: &Path, args: &[String], bound: Duration) -> Result<Vec<Value>, String> {
    Ok(lab::exec(PROBE_NS, xtask, args, bound)?
        .iter()
        .map(|l| json(l))
        .collect())
}

/// Builds the package, unpacks it and installs it into the staged root; the boot script.
fn prepare(dir: &Path) -> Result<PathBuf, String> {
    let (tar, sum) = crate::package::run(crate::package::DEFAULT_TARGET, false, None, None)?
        .into_iter()
        .next()
        .ok_or("no tar was built")?;
    eprintln!("xtask: installing {sum}  {}", tar.display());
    let unpacked = dir.join("package");
    std::fs::create_dir_all(&unpacked).map_err(|e| e.to_string())?;
    lab::run(
        "tar",
        &[
            "-xzf",
            &tar.to_string_lossy(),
            "-C",
            &unpacked.to_string_lossy(),
        ],
    )?;
    let pkg = std::fs::read_dir(&unpacked)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .ok_or("the package unpacked to no directory")?;
    install(&pkg, &Path::new(ROOT).join("staged"))?;
    scripts(dir)
}

/// The events the server wrote to its log, as the overlay holds them.
fn events() -> Vec<Value> {
    let path = Path::new(ROOT).join("up/upper/var/log/agent-pxe/events.jsonl");
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(json)
        .collect()
}

/// Whether the server unit started, as whom, and with its log written; true when it started.
fn check_started(
    dir: &Path,
    pid: &str,
    checks: &mut Checks,
    outcome: &Result<String, String>,
) -> Result<bool, String> {
    let started = outcome
        .as_ref()
        .is_ok_and(|l| l.contains("Started agent-pxe.service"));
    let (_, status) = inside(pid, &["systemctl", "--no-pager", "status", "agent-pxe"]);
    std::fs::write(dir.join("status-started.txt"), &status).map_err(|e| e.to_string())?;
    // The self-check's own lines say why a start failed; they are in the journal.
    let (_, journal) = inside(
        pid,
        &["journalctl", "--no-pager", "-o", "cat", "-u", "agent-pxe"],
    );
    std::fs::write(dir.join("journal.txt"), &journal).map_err(|e| e.to_string())?;
    let failed: Vec<&str> = journal
        .lines()
        .filter(|l| l.contains("FAIL") || l.contains("openat2"))
        .take(3)
        .collect();
    checks.add(
        "under systemd: agent-pxe.service starts, its ExecStartPre self-check passing",
        started,
        format!("{outcome:?}, failed lines {failed:?}"),
    );
    if !started {
        return Ok(false);
    }
    let user = show(pid, "agent-pxe", "User");
    let main = show(pid, "agent-pxe", "MainPID");
    let (_, owner) = inside(pid, &["ps", "-o", "user=", "-p", &main]);
    checks.add(
        "under systemd: the server runs as the static user agent-pxe",
        user == "agent-pxe" && owner.trim() == "agent-pxe",
        format!("User={user}, process {main} runs as {}", owner.trim()),
    );
    let log = events();
    checks.add(
        "under systemd: server-started is in /var/log/agent-pxe/events.jsonl",
        log.iter().any(|j| j["kind"] == "server-started"),
        format!("{} events logged", log.len()),
    );
    Ok(true)
}

/// A proxy offer, then TFTP and HTTP of the first stage, from the listed probe: the outcomes.
fn boot_paths(xtask: &Path, dir: &Path) -> Result<(usize, String, String), String> {
    let dhcp = probe(
        xtask,
        &[
            "dhcp-probe".into(),
            "--interface".into(),
            "pr-a".into(),
            "--mac".into(),
            LISTED.into(),
            "--window-ms".into(),
            "3000".into(),
        ],
        Duration::from_secs(10),
    )?;
    let seen: Vec<String> = dhcp.iter().map(Value::to_string).collect();
    std::fs::write(dir.join("dhcp-probe.jsonl"), seen.join("\n")).map_err(|e| e.to_string())?;
    let offers = dhcp
        .iter()
        .filter(|j| j["kind"] == "dhcp-reply" && j["file"].is_string())
        .count();
    let lines = probe(
        xtask,
        &[
            "boot-probe".into(),
            "--interface".into(),
            "pr-a".into(),
            "--server".into(),
            SERVER.into(),
            "--tftp".into(),
            STAGE.into(),
            "--http".into(),
            format!("/{STAGE}"),
            "--window-ms".into(),
            "2000".into(),
        ],
        Duration::from_secs(15),
    )?;
    let outcome_of = |kind: &str| {
        lines
            .iter()
            .find(|j| j["kind"] == kind)
            .map(|j| {
                format!(
                    "{} {}",
                    j["outcome"].as_str().unwrap_or("?"),
                    j["status_line"].as_str().unwrap_or("")
                )
                .trim()
                .to_owned()
            })
            .unwrap_or_default()
    };
    Ok((offers, outcome_of("tftp-probe"), outcome_of("http-probe")))
}

/// Every send and read path the self-check does not reach, with the server traced from the
/// host: a call the system call filter refuses fails with EPERM (SystemCallErrorNumber=EPERM).
/// The trace runs until two ruleset rechecks have each run an `nft` child.
fn check_paths(xtask: &Path, dir: &Path, pid: &str, checks: &mut Checks) -> Result<(), String> {
    let server = ours("agent-pxe serve --config /etc/agent-pxe/agent-pxe.toml")
        .ok_or("the server is not running in the booted system")?;
    let traced = dir.join("strace.log");
    let strace = Proc::start(
        "strace",
        SERVER_NS,
        Path::new("/bin/sh"),
        &[
            "-c".into(),
            format!("exec strace -f -s 64 -p {server} 2>&1"),
        ],
        &traced,
        Some(Duration::from_secs(60)),
    )?;
    let attached = strace.wait_for(
        "the attach",
        Instant::now() + Duration::from_secs(10),
        &mut Vec::new(),
        |l| l.contains("attached"),
    );
    let (offers, tftp, http) = boot_paths(xtask, dir)?;
    checks.add(
        "under systemd: a listed client gets the proxy offer, the first stage over TFTP and over HTTP",
        offers == 1 && tftp == "reply" && http.starts_with("reply HTTP/1.1 200"),
        format!("proxy offers {offers}, tftp {tftp}, http {http}"),
    );
    let execs = std::cell::Cell::new(0u32);
    let rechecked = strace.wait_for(
        "two nft rechecks",
        Instant::now() + Duration::from_secs(10),
        &mut Vec::new(),
        |l| {
            // strace splits a child's execve into a start line and a resumed line; the
            // result is checked over the whole trace below.
            if l.contains("execve(\"/usr/sbin/nft\"") {
                execs.set(execs.get() + 1);
            }
            execs.get() >= 2
        },
    );
    drop(strace);
    let trace = std::fs::read_to_string(&traced).unwrap_or_default();
    let refused: Vec<&str> = trace
        .lines()
        .filter(|l| l.contains("EPERM") || (l.contains("execve") && l.contains("= -1")))
        .collect();
    checks.add(
        "under systemd: no system call of the server or its nft children is refused by the filter",
        attached.is_ok() && rechecked.is_ok() && refused.is_empty(),
        format!(
            "attached {}, {} lines traced, nft children {}, refused: {refused:?}",
            attached.is_ok(),
            trace.lines().count(),
            execs.get()
        ),
    );
    let active = show(pid, "agent-pxe", "ActiveState");
    let restarts = show(pid, "agent-pxe", "NRestarts");
    let faults: Vec<String> = events()
        .into_iter()
        .filter(|j| {
            ["firewall-lost", "event-log-failed", "listener-failed"]
                .contains(&j["kind"].as_str().unwrap_or_default())
        })
        .map(|j| j.to_string())
        .collect();
    checks.add(
        "under systemd: after the rechecks the server is still active, never restarted, no listener or other fault",
        active == "active" && restarts == "0" && faults.is_empty(),
        format!("{active}, restarts {restarts}, faults {faults:?}"),
    );
    Ok(())
}

/// The installed units verify, and stopping them ends the server and removes the ruleset.
fn check_stop(pid: &str, checks: &mut Checks) {
    let (verified, why) = inside(
        pid,
        &[
            "systemd-analyze",
            "verify",
            "/etc/systemd/system/agent-pxe.service",
            "/etc/systemd/system/agent-pxe-firewall.service",
        ],
    );
    checks.add(
        "under systemd: systemd-analyze verify accepts both installed units",
        verified,
        why.trim().to_owned(),
    );
    let (stopped, why) = inside(
        pid,
        &["systemctl", "stop", "agent-pxe", "agent-pxe-firewall"],
    );
    let result = show(pid, "agent-pxe", "Result");
    let table = Command::new("ip")
        .args([
            "netns",
            "exec",
            SERVER_NS,
            "nft",
            "list",
            "table",
            "inet",
            "agent_pxe",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    checks.add(
        "under systemd: stopping both units ends the server cleanly and removes the ruleset",
        stopped && result == "success" && !table,
        format!("stop {stopped} {why}, Result={result}, table still loaded {table}"),
    );
}

/// The scenario; the checks report each outcome.
pub(crate) fn run(xtask: &Path) -> Result<Checks, String> {
    lab::clear_leftovers()?;
    let _lab = Lab;
    let _ = teardown();
    let _booted = Booted;
    let dir = lab::run_dir("unit")?;
    eprintln!("xtask: logs in {}", dir.display());
    let mut checks = Checks::new(dir.clone());
    let outer = prepare(&dir)?;
    topology()?;
    let boot = Proc::start(
        "systemd",
        SERVER_NS,
        Path::new("/bin/bash"),
        &[outer.to_string_lossy().into_owned()],
        &dir.join("console.log"),
        None,
    )?;
    let outcome = boot.wait_for(
        "the server unit's start or failure",
        Instant::now() + Duration::from_secs(90),
        &mut Vec::new(),
        |l| {
            l.contains("Started agent-pxe.service")
                || l.contains("Failed to start agent-pxe.service")
                || l.contains("Dependency failed for agent-pxe")
                || l.contains("Freezing execution")
        },
    );
    let pid = pid1().ok_or("the booted systemd is not running")?;
    if check_started(&dir, &pid, &mut checks, &outcome)? {
        check_paths(xtask, &dir, &pid, &mut checks)?;
        check_stop(&pid, &mut checks);
    }
    let _ = std::fs::copy(
        Path::new(ROOT).join("up/upper/var/log/agent-pxe/events.jsonl"),
        dir.join("events.jsonl"),
    );
    drop(boot);
    Ok(checks)
}
