//! `cargo xtask e2e debian` (PLAN milestone 13): a QEMU OVMF client with Secure Boot and
//! Microsoft's keys, in the test namespace, gets our proxyDHCP answer, boots Debian's signed
//! shim and grub from our TFTP, reads the `grub.cfg` we generate, and starts the Debian
//! installer kernel and initrd over our HTTP, all from the shipped `deploy/grub.cfg.in`. With
//! `--install` it keeps going with the shipped preseed (its archive this server's `/debian`)
//! and requires the guest's power-off. With `--no-serial` the guest has no serial port, as a
//! virtual machine made without one, and the steps are read from the server's events and QEMU's exit.
//! With `--reinstall` the guest boots the installer a second time over the disk and variable
//! store the first install left, and that install must reach power-off too.

// serde_json's `Value` indexing yields `Null` for a missing key and cannot panic.
#![allow(clippy::indexing_slicing)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::lab::{self, Lab, Proc};
use crate::multihome::{GW_NS, SERVER_NS, load_firewall, start_server};
use crate::report::Checks;

/// Debian 13's netboot tree, verified when pinned: the archive's `InRelease` (signed by the
/// Debian trixie stable and automatic archive keys, checked with `gpgv`) lists
/// `main/installer-amd64/20250803+deb13u8/images/SHA256SUMS` as cf5f674a…c4c1, and that file
/// lists this tarball's sha256.
const NETBOOT_URL: &str = "https://deb.debian.org/debian/dists/trixie/main/installer-amd64/20250803%2Bdeb13u8/images/netboot/netboot.tar.gz";
const NETBOOT_SHA256: &str = "d458e18257374a123a507c20b64d1f4706cd2a4495401a140b9c4407925c7796";

/// The netinst image whose archive (`dists/trixie`, the base system's pool) the install reads
/// from our HTTP at `/debian`. Its kernel ABI (6.12.117+deb13) matches the netboot installer's.
/// cdimage redirects to an HTTPS mirror of its own.
const NETINST_URL: &str = "https://cdimage.debian.org/cdimage/release/13.8.0/amd64/iso-cd/debian-13.8.0-amd64-netinst.iso";
/// From cdimage's `SHA256SUMS` for 13.8.0, read 2026-12-22.
const NETINST_SHA256: &str = "3770c7a54890f7574a68a8b402e553806a81d6bccfb379554caad3a9a857931e";

const OVMF_CODE: &str = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd";
const OVMF_VARS: &str = "/usr/share/OVMF/OVMF_VARS_4M.ms.fd";
const MAC: &str = "52:54:00:e2:e0:01";
/// The second guest, which the answer-only list does not hold.
const UNLISTED: &str = "52:54:00:e2:e0:02";
const SERVER: &str = "192.0.2.1";

const SHIM: &str = "debian-installer/amd64/bootnetx64.efi";
const GRUB: &str = "debian-installer/amd64/grubx64.efi";
const GRUB_CFG: &str = "debian-installer/amd64/grub/grub.cfg";
const KERNEL: &str = "/debian-installer/amd64/linux";
const INITRD: &str = "/debian-installer/amd64/initrd.gz";
const PRESEED: &str = "/preseed/debian-13.cfg";

fn cache() -> PathBuf {
    std::env::var_os("HOME")
        .map_or_else(|| PathBuf::from("/root"), PathBuf::from)
        .join(".cache/agent-pxe-e2e/debian")
}

pub(crate) fn sha256(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = std::io::Read::read(&mut f, &mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n).unwrap_or_default());
    }
    Ok(h.finalize().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    }))
}

/// The extracted netboot tree in the cache, downloaded and checked against the pinned hash
/// when absent.
fn netboot() -> Result<PathBuf, String> {
    let dir = cache();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let tree = dir.join(format!("netboot-{}", &NETBOOT_SHA256[..12]));
    if tree.join(SHIM).is_file() {
        return Ok(tree);
    }
    let tarball = dir.join("netboot.tar.gz");
    if !tarball.is_file() || sha256(&tarball)? != NETBOOT_SHA256 {
        let part = dir.join("netboot.tar.gz.part");
        lab::run_bounded(
            "curl",
            &[
                "--proto",
                "=https",
                "--tlsv1.2",
                "-sSf",
                "-o",
                &part.to_string_lossy(),
                NETBOOT_URL,
            ],
            Duration::from_mins(15),
        )?;
        let got = sha256(&part)?;
        if got != NETBOOT_SHA256 {
            let _ = std::fs::remove_file(&part);
            return Err(format!(
                "netboot.tar.gz sha256 {got}, pinned {NETBOOT_SHA256}"
            ));
        }
        std::fs::rename(&part, &tarball).map_err(|e| e.to_string())?;
    }
    let staging = dir.join("netboot.staging");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    lab::run(
        "tar",
        &[
            "-xzf",
            &tarball.to_string_lossy(),
            "-C",
            &staging.to_string_lossy(),
        ],
    )?;
    std::fs::rename(&staging, &tree).map_err(|e| e.to_string())?;
    Ok(tree)
}

/// The netinst's files extracted in the cache, downloaded and checked against the pinned hash
/// when absent. The extract holds only real files and relative links (`debian -> .`,
/// `dists/stable -> trixie`), which served-root follows beneath the root.
fn netinst() -> Result<PathBuf, String> {
    let dir = cache();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let tree = dir.join(format!("netinst-{}", &NETINST_SHA256[..12]));
    if tree.join("dists/trixie/Release").is_file() {
        return Ok(tree);
    }
    let iso = dir.join("debian-13.8.0-amd64-netinst.iso");
    if !iso.is_file() || sha256(&iso)? != NETINST_SHA256 {
        let part = dir.join("netinst.iso.part");
        lab::run_bounded(
            "curl",
            &[
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--tlsv1.2",
                "-sSfL",
                "-o",
                &part.to_string_lossy(),
                NETINST_URL,
            ],
            Duration::from_mins(30),
        )?;
        let got = sha256(&part)?;
        if got != NETINST_SHA256 {
            let _ = std::fs::remove_file(&part);
            return Err(format!("netinst sha256 {got}, pinned {NETINST_SHA256}"));
        }
        std::fs::rename(&part, &iso).map_err(|e| e.to_string())?;
    }
    let staging = dir.join("netinst.staging");
    if staging.exists() {
        // xorriso extracts read-only directories; make them removable first.
        lab::run("chmod", &["-R", "u+w", &staging.to_string_lossy()])?;
        std::fs::remove_dir_all(&staging).map_err(|e| e.to_string())?;
    }
    lab::run_bounded(
        "xorriso",
        &[
            "-osirrox",
            "on",
            "-indev",
            &iso.to_string_lossy(),
            "-extract",
            "/",
            &staging.to_string_lossy(),
        ],
        Duration::from_mins(10),
    )?;
    lab::run("chmod", &["-R", "u+w", &staging.to_string_lossy()])?;
    std::fs::rename(&staging, &tree).map_err(|e| e.to_string())?;
    Ok(tree)
}

/// The shipped grub configuration, booted as the deployment boots it: the e2e tests the
/// template the package installs, never a copy of its own.
const GRUB_TEMPLATE: &str = include_str!("../../deploy/grub.cfg.in");

/// The shipped preseed with one change: the archive is this server's `/debian`, since the test
/// namespace has no route to deb.debian.org.
fn preseed_template() -> Result<String, String> {
    const SHIPPED: &str = include_str!("../../deploy/preseed.cfg.in");
    const MIRROR: &str = "d-i mirror/http/hostname string deb.debian.org\n";
    if !SHIPPED.contains(MIRROR) {
        return Err("deploy/preseed.cfg.in names no deb.debian.org mirror to replace".into());
    }
    Ok(SHIPPED.replace(MIRROR, "d-i mirror/http/hostname string {{server}}\n"))
}

fn config(dir: &Path, tree: &Path, archive: Option<&Path>) -> Result<PathBuf, String> {
    let w = |name: &str, text: &str| {
        std::fs::write(dir.join(name), text).map_err(|e| format!("{name}: {e}"))
    };
    w("protected.toml", "")?;
    w("grub.cfg.in", GRUB_TEMPLATE)?;
    w("preseed.cfg.in", &preseed_template()?)?;
    w(
        "server.toml",
        &format!(
            r#"[[interface]]
name = "br-a"
vlan = 51
management = true

[visibility]
log_dir = "log"

[clients]
answer_only = ["{MAC}"]

[static]
protected = "protected.toml"

[[static.stage]]
stage = "vendor:debian-13"
arch = "x64-uefi"
path = "{SHIM}"

[[static.client]]
mac = "{MAC}"
first_stage = "vendor:debian-13"
note = "the end-to-end guest"

[[static.mount]]
prefix = "debian-installer"
dir = "{tree}/debian-installer"

{archive}[[static.vendor_config]]
path = "{GRUB_CFG}"
template = "grub.cfg.in"

[[static.vendor_config]]
path = "{PRESEED}"
template = "preseed.cfg.in"
"#,
            tree = tree.display(),
            archive = archive.map_or_else(String::new, |a| format!(
                "[[static.mount]]\nprefix = \"debian\"\ndir = \"{}\"\n\n",
                a.display()
            )),
        ),
    )?;
    Ok(dir.join("server.toml"))
}

fn json(line: &str) -> Value {
    serde_json::from_str(line).unwrap_or(Value::Null)
}

/// One expected step: a server event or a serial line.
struct Step {
    name: &'static str,
    serial: bool,
    hit: fn(&Value, &str) -> bool,
}

fn fetched_tftp(j: &Value, path: &str) -> bool {
    j["kind"] == "tftp-done"
        && j["detail"]["path"]
            .as_str()
            .is_some_and(|p| p.trim_start_matches('/') == path)
}

fn fetched_http(j: &Value, path: &str) -> bool {
    j["kind"] == "http-fetch"
        && j["detail"]["path"] == path
        && j["detail"]["status"] == 200
        && j["detail"]["method"] == "GET"
}

const STEPS: &[Step] = &[
    Step {
        name: "proxyDHCP offer of Debian's signed shim",
        serial: false,
        hit: |j, _| j["kind"] == "offer-sent" && j["mac"] == MAC && j["detail"]["file"] == SHIM,
    },
    Step {
        name: "shim fetched over TFTP",
        serial: false,
        hit: |j, _| fetched_tftp(j, SHIM),
    },
    Step {
        name: "grub fetched over TFTP",
        serial: false,
        hit: |j, _| fetched_tftp(j, GRUB),
    },
    Step {
        name: "generated grub.cfg fetched",
        serial: false,
        hit: |j, _| fetched_tftp(j, GRUB_CFG) || fetched_http(j, &format!("/{GRUB_CFG}")),
    },
    Step {
        name: "installer kernel fetched over HTTP",
        serial: false,
        hit: |j, _| fetched_http(j, KERNEL),
    },
    Step {
        name: "installer initrd fetched over HTTP",
        serial: false,
        hit: |j, _| fetched_http(j, INITRD),
    },
    Step {
        name: "grub's serial output shows our grub.cfg",
        serial: true,
        hit: |_, l| l.contains("agent-pxe: grub.cfg generated by 192.0.2.1"),
    },
];

/// Waits for the steps in order on their streams; each passed step's evidence line is recorded.
/// A guest with no serial port has only the server's steps.
fn follow(
    server: &Proc,
    qemu: &Proc,
    serial: bool,
    round: &str,
    deadline: Instant,
    checks: &mut Checks,
) -> bool {
    let mut serial_seen = Vec::new();
    for step in STEPS.iter().filter(|s| serial || !s.serial) {
        let mut seen = Vec::new();
        let got = if step.serial {
            qemu.wait_for(step.name, deadline, &mut seen, |l| {
                (step.hit)(&Value::Null, l)
            })
        } else {
            server.wait_for(step.name, deadline, &mut seen, |l| (step.hit)(&json(l), l))
        };
        if step.serial {
            serial_seen.extend(seen);
        }
        match got {
            Ok(line) => checks.add(&format!("{round}{}", step.name), true, line),
            Err(e) => {
                let tail: Vec<&String> = serial_seen.iter().rev().take(20).collect();
                checks.add(
                    &format!("{round}{}", step.name),
                    false,
                    format!("{e}; last serial lines {tail:?}"),
                );
                return false;
            }
        }
    }
    true
}

/// One guest on the test bridge.
struct Guest {
    name: &'static str,
    tap: &'static str,
    mac: &'static str,
    cpus: &'static str,
    memory: &'static str,
}

const LISTED_GUEST: Guest = Guest {
    name: "qemu",
    tap: "tap-a0",
    mac: MAC,
    cpus: "2",
    memory: "1536",
};

const UNLISTED_GUEST: Guest = Guest {
    name: "qemu-unlisted",
    tap: "tap-a1",
    mac: UNLISTED,
    cpus: "1",
    memory: "512",
};

/// The guest: OVMF with Secure Boot and Microsoft's keys, a VGA screen, serial on standard
/// output or with `serial` false no serial port at all, the NIC on the test bridge with no
/// option ROM, and with `install` an empty disk.
fn qemu_args(
    dir: &Path,
    guest: &Guest,
    install: bool,
    serial: bool,
) -> Result<Vec<String>, String> {
    // A second boot of the same guest keeps its variable store and disk, as a real machine
    // keeps its NVRAM (with the installed system's boot entry) and its install.
    let vars = dir.join(format!("{}-vars.fd", guest.name));
    if !vars.is_file() {
        std::fs::copy(OVMF_VARS, &vars).map_err(|e| format!("{OVMF_VARS}: {e}"))?;
    }
    let _ = std::fs::remove_file(dir.join(format!("{}-mon.sock", guest.name)));
    let mut args: Vec<String> = [
        "-machine",
        "q35,smm=on",
        "-accel",
        "tcg,thread=multi",
        "-global",
        "driver=cfi.pflash01,property=secure,value=on",
        "-global",
        "ICH9-LPC.disable_s3=1",
        "-display",
        "none",
        "-vga",
        "std",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    if serial {
        args.extend(
            [
                "-chardev",
                "stdio,id=ser0,signal=off",
                "-serial",
                "chardev:ser0",
            ]
            .map(str::to_owned),
        );
    } else {
        args.extend(["-serial", "none"].map(str::to_owned));
    }
    args.push("-drive".into());
    args.splice(
        4..4,
        ["-smp", guest.cpus, "-m", guest.memory].map(str::to_owned),
    );
    args.push(format!(
        "if=pflash,format=raw,unit=0,readonly=on,file={OVMF_CODE}"
    ));
    args.push("-drive".into());
    args.push(format!(
        "if=pflash,format=raw,unit=1,file={}",
        vars.display()
    ));
    args.push("-monitor".into());
    args.push(format!(
        "unix:{},server=on,wait=off",
        dir.join(format!("{}-mon.sock", guest.name)).display()
    ));
    args.push("-netdev".into());
    args.push(format!(
        "tap,id=n0,ifname={},script=no,downscript=no",
        guest.tap
    ));
    args.push("-device".into());
    args.push(format!(
        "virtio-net-pci,netdev=n0,romfile=,mac={}",
        guest.mac
    ));
    // OVMF 2025.02 offers no network boot without a random number generator (Debian NEWS,
    // LP: #2069439): without one the firmware finds no bootable option.
    args.extend(["-device", "virtio-rng-pci"].map(str::to_owned));
    if install {
        let disk = dir.join("disk.qcow2");
        if !disk.is_file() {
            lab::run(
                "qemu-img",
                &["create", "-q", "-f", "qcow2", &disk.to_string_lossy(), "8G"],
            )?;
        }
        args.push("-drive".into());
        args.push(format!("if=virtio,format=qcow2,file={}", disk.display()));
        args.extend(["-boot", "order=n"].map(str::to_owned));
    }
    Ok(args)
}

pub(crate) fn run(
    xtask: &Path,
    agent_pxe: &Path,
    install: bool,
    serial: bool,
    reinstall: bool,
    max_minutes: Option<u64>,
) -> Result<Checks, String> {
    let tree = netboot()?;
    let archive = if install {
        Some(crate::archive::mirror(&netinst()?, &cache())?)
    } else {
        None
    };
    lab::clear_leftovers()?;
    let _lab = Lab;
    let dir = lab::run_dir(&format!(
        "debian{}{}{}",
        if install { "-install" } else { "" },
        if reinstall { "-reinstall" } else { "" },
        if serial { "" } else { "-no-serial" }
    ))?;
    eprintln!("xtask: logs in {}", dir.display());
    lab::namespace(SERVER_NS)?;
    lab::namespace(GW_NS)?;
    lab::bridge(SERVER_NS, "br-a", &format!("{SERVER}/24"))?;
    lab::veth(SERVER_NS, "br-a", "gw-a-p", GW_NS, "gw-a")?;
    lab::ip(&["-n", GW_NS, "addr", "add", "192.0.2.254/24", "dev", "gw-a"])?;
    lab::tap(SERVER_NS, "br-a", LISTED_GUEST.tap)?;
    lab::tap(SERVER_NS, "br-a", UNLISTED_GUEST.tap)?;

    let gw = Proc::start(
        "addr-server",
        GW_NS,
        xtask,
        &[
            "addr-server".into(),
            "--interface".into(),
            "gw-a".into(),
            "--server".into(),
            "192.0.2.254".into(),
            "--pool".into(),
            "192.0.2.100-192.0.2.150".into(),
        ],
        &dir.join("addr-server.log"),
        None,
    )?;
    gw.wait_for(
        "ready",
        Instant::now() + Duration::from_secs(10),
        &mut Vec::new(),
        |l| l.contains("addr-server-ready"),
    )?;
    let config = config(&dir, &tree, archive.as_deref())?;
    // The deployment's ruleset, source MACs matched as the answer-only list sets them, loaded
    // first: the server does not start without it.
    load_firewall(agent_pxe, &config, &dir)?;
    let server = start_server(agent_pxe, &dir, &config, 1)?;

    let minutes = max_minutes.unwrap_or(if install { 240 } else { 15 });
    // The installer's syslog goes to the test gateway, where it is kept for reading a failure;
    // the server's own UDP 514 attributes datagrams to jobs, which arrive with milestone 6.
    let _syslog = Proc::start(
        "syslog-sink",
        GW_NS,
        xtask,
        &[
            "syslog-sink".into(),
            "--interface".into(),
            "gw-a".into(),
            "--window-ms".into(),
            (minutes * 60_000).to_string(),
        ],
        &dir.join("installer-syslog.log"),
        Some(Duration::from_secs(minutes * 60 + 30)),
    )?;
    let deadline = Instant::now() + Duration::from_secs(minutes * 60);
    let bound = Some(Duration::from_secs(minutes * 60 + 30));
    let capture = start_capture(xtask, &dir, minutes, bound)?;
    let unlisted = Proc::start(
        UNLISTED_GUEST.name,
        SERVER_NS,
        Path::new("qemu-system-x86_64"),
        &qemu_args(&dir, &UNLISTED_GUEST, false, true)?,
        &dir.join("serial-unlisted.log"),
        bound,
    )?;
    let qemu = Proc::start(
        LISTED_GUEST.name,
        SERVER_NS,
        Path::new("qemu-system-x86_64"),
        &qemu_args(&dir, &LISTED_GUEST, install, serial)?,
        &dir.join("serial.log"),
        bound,
    )?;
    let mut checks = Checks::new(dir.clone());
    let booted = follow(&server, &qemu, serial, "", deadline, &mut checks);
    report_unlisted(&dir, &capture, unlisted, &mut checks);
    let preseeded = booted && fetched_preseed(&server, &dir, "", deadline, &mut checks);
    let installed =
        preseeded && install && report_install(&dir, &server, qemu, "", deadline, &mut checks);
    if installed && reinstall {
        reinstall_over(&dir, &server, serial, bound, deadline, &mut checks)?;
    }
    drop(gw);
    Ok(checks)
}

/// The same guest booted again with its disk and variable store as the first install left
/// them, network first: the installer must reinstall over the earlier system unattended and
/// power off again. This is the server's main use, a machine that already holds a system.
fn reinstall_over(
    dir: &Path,
    server: &Proc,
    serial: bool,
    bound: Option<Duration>,
    deadline: Instant,
    checks: &mut Checks,
) -> Result<(), String> {
    let round = "second install over the first: ";
    let qemu = Proc::start(
        LISTED_GUEST.name,
        SERVER_NS,
        Path::new("qemu-system-x86_64"),
        &qemu_args(dir, &LISTED_GUEST, true, serial)?,
        &dir.join("serial-2.log"),
        bound,
    )?;
    if follow(server, &qemu, serial, round, deadline, checks)
        && fetched_preseed(server, dir, round, deadline, checks)
    {
        report_install(dir, server, qemu, round, deadline, checks);
    }
    Ok(())
}

/// Whether the installer fetched our preseed within 10 minutes; if not, the guest's screen is
/// saved, since the installer's console is the screen.
fn fetched_preseed(
    server: &Proc,
    dir: &Path,
    round: &str,
    deadline: Instant,
    checks: &mut Checks,
) -> bool {
    let preseed = server.wait_for(
        "preseed fetch",
        deadline.min(Instant::now() + Duration::from_secs(600)),
        &mut Vec::new(),
        |l| fetched_http(&json(l), PRESEED),
    );
    let fetched = preseed.is_ok();
    let evidence = preseed.unwrap_or_else(|e| format!("{e}; {}", screendump(dir, &LISTED_GUEST)));
    checks.add(
        &format!("{round}the installer fetched our preseed over HTTP"),
        fetched,
        evidence,
    );
    fetched
}

/// Captures everything the server sends out of the unlisted guest's port, from before the guest
/// starts until the run ends.
fn start_capture(
    xtask: &Path,
    dir: &Path,
    minutes: u64,
    bound: Option<Duration>,
) -> Result<Proc, String> {
    let capture = Proc::start(
        "capture",
        SERVER_NS,
        xtask,
        &[
            "capture".into(),
            "--interface".into(),
            UNLISTED_GUEST.tap.into(),
            "--server".into(),
            SERVER.into(),
            "--watch".into(),
            UNLISTED.into(),
            "--window-ms".into(),
            (minutes * 60_000).to_string(),
        ],
        &dir.join("capture-unlisted.log"),
        bound,
    )?;
    capture.wait_for(
        "ready",
        Instant::now() + Duration::from_secs(5),
        &mut Vec::new(),
        |l| l.contains("capture-ready"),
    )?;
    Ok(capture)
}

/// The unlisted guest, run alongside the listed one until its boot steps are done: the server
/// logged its requests as dropped, and the capture on its port holds no IP packet toward it.
fn report_unlisted(dir: &Path, capture: &Proc, unlisted: Proc, checks: &mut Checks) {
    let alive = unlisted.line_within(Duration::ZERO).is_ok();
    drop(unlisted);
    let frames: Vec<Value> = capture
        .drain()
        .iter()
        .map(|l| json(l))
        .filter(|j| j["kind"] == "frame")
        .collect();
    let toward: Vec<&Value> = frames
        .iter()
        .filter(|f| f["toward"] == true && f["proto"] != "arp")
        .collect();
    checks.add(
        "the capture on the unlisted guest's port holds no IP packet from the server toward it",
        toward.is_empty(),
        format!(
            "{} frames from the server seen on {}, {} toward {UNLISTED}: {toward:?}; guest running at the end: {alive}",
            frames.len(),
            UNLISTED_GUEST.tap,
            toward.len()
        ),
    );
    // With the ruleset loaded the unlisted guest's requests stop at the firewall, so the
    // address server's log shows that it asked, and the server's that it answered nothing.
    let pxe_class = "505845436c69656e74"; // "PXEClient"
    let gw = std::fs::read_to_string(dir.join("addr-server.log")).unwrap_or_default();
    let asked = gw
        .lines()
        .map(json)
        .filter(|j| {
            j["mac"] == UNLISTED && j["hex"].as_str().is_some_and(|h| h.contains(pxe_class))
        })
        .count();
    let log = std::fs::read_to_string(dir.join("agent-pxe.log")).unwrap_or_default();
    let answered: Vec<&str> = log
        .lines()
        .filter(|l| {
            let j = json(l);
            j["mac"] == UNLISTED && j["kind"] != "client-not-listed"
        })
        .collect();
    checks.add(
        "the unlisted guest asked for a PXE boot and the server logged nothing it sent it",
        asked > 0 && answered.is_empty(),
        format!("{asked} PXE requests from {UNLISTED} on the segment; server lines for it beyond drops: {answered:?}"),
    );
}

/// The longest an install may go with no line from the guest's serial port and no server
/// event before it is called stalled.
const INSTALL_SILENCE: Duration = Duration::from_mins(10);

/// Each wait for the next serial line; server events are read between them.
const INSTALL_TICK: Duration = Duration::from_secs(1);

/// The guest's screen saved through its QEMU monitor as `<name>-screen.ppm` in the run's
/// directory, then the fourth virtual terminal as `<name>-vt4.ppm`, where the Debian installer
/// shows its log: the installer's console is the screen, so these are what it last showed.
fn screendump(dir: &Path, guest: &Guest) -> String {
    let socket = dir.join(format!("{}-mon.sock", guest.name));
    let screen = dir.join(format!("{}-screen.ppm", guest.name));
    let vt4 = dir.join(format!("{}-vt4.ppm", guest.name));
    let commands = [
        format!("screendump {}", screen.display()),
        "sendkey alt-f4".to_owned(),
        format!("screendump {}", vt4.display()),
        "sendkey alt-f1".to_owned(),
    ];
    match monitor(&socket, &commands) {
        Ok(()) if screen.is_file() => format!(
            "the guest's screen is in {}, its fourth terminal in {}",
            screen.display(),
            vt4.display()
        ),
        Ok(()) => "the monitor wrote no screen".to_owned(),
        Err(e) => format!("no screen from the monitor: {e}"),
    }
}

/// Runs `commands` on a QEMU human monitor socket, each after the prompt that ends the one
/// before, with a pause after a key so the guest redraws before the next dump.
fn monitor(socket: &Path, commands: &[String]) -> std::io::Result<()> {
    use std::io::{Read as _, Write as _};
    let mut monitor = std::os::unix::net::UnixStream::connect(socket)?;
    monitor.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = [0u8; 4096];
    let mut prompt = |monitor: &mut std::os::unix::net::UnixStream| -> std::io::Result<()> {
        let mut seen = Vec::new();
        while !seen.windows(6).any(|w| w == b"(qemu)") {
            let n = monitor.read(&mut buf)?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            seen.extend_from_slice(buf.get(..n).unwrap_or_default());
        }
        Ok(())
    };
    prompt(&mut monitor)?;
    for command in commands {
        monitor.write_all(format!("{command}\n").as_bytes())?;
        prompt(&mut monitor)?;
        if command.starts_with("sendkey") {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    Ok(())
}

/// How an install ended.
enum InstallEnd {
    PoweredOff(String),
    Silent,
    Deadline,
    QemuEnded(Option<i32>),
}

/// Follows the install until the guest powers off (the kernel's `reboot: Power down` on a
/// serial port, or QEMU exiting 0, which it does only at the guest's power-off), goes silent
/// for `INSTALL_SILENCE`, or reaches the deadline. The installer's own console is the screen,
/// so a stopped install leaves its screen in the run's directory.
fn report_install(
    dir: &Path,
    server: &Proc,
    qemu: Proc,
    round: &str,
    deadline: Instant,
    checks: &mut Checks,
) -> bool {
    let started = Instant::now();
    let mut last_activity = Instant::now();
    let mut last_fetch = String::new();
    let mut fetches = 0usize;
    let end = loop {
        let now = Instant::now();
        if now >= deadline {
            break InstallEnd::Deadline;
        }
        if now.duration_since(last_activity) >= INSTALL_SILENCE {
            break InstallEnd::Silent;
        }
        for event in server.drain() {
            last_activity = Instant::now();
            if json(&event)["kind"] == "http-fetch" {
                fetches += 1;
                last_fetch = event;
            }
        }
        let line = match qemu.line_within(INSTALL_TICK.min(deadline.saturating_duration_since(now)))
        {
            Ok(Some(line)) => line,
            Ok(None) => continue,
            Err(_) => break InstallEnd::QemuEnded(None),
        };
        last_activity = Instant::now();
        if line.contains("reboot: Power down") || line.contains("System halted") {
            break InstallEnd::PoweredOff(line);
        }
    };
    let screen = match end {
        InstallEnd::Silent | InstallEnd::Deadline => screendump(dir, &LISTED_GUEST),
        _ => String::new(),
    };
    let end = match end {
        InstallEnd::QemuEnded(_) => match qemu.finish().0 {
            Some(0) => InstallEnd::PoweredOff("QEMU exited 0 at the guest's power-off".into()),
            code => InstallEnd::QemuEnded(code),
        },
        other => other,
    };
    let (pass, why) = match end {
        InstallEnd::PoweredOff(line) => (true, format!("powered off: {line}")),
        InstallEnd::Silent => (
            false,
            format!(
                "no serial line or server event for {} minutes; {screen}",
                INSTALL_SILENCE.as_secs() / 60
            ),
        ),
        InstallEnd::Deadline => (false, format!("the run's deadline passed; {screen}")),
        InstallEnd::QemuEnded(code) => (
            false,
            format!("QEMU ended with {code:?} before a power-off"),
        ),
    };
    checks.add(
        &format!("{round}preseeded install reached power-off"),
        pass,
        format!(
            "{why} {} s after the preseed fetch; {fetches} HTTP fetches during the install, the last: {last_fetch}",
            started.elapsed().as_secs()
        ),
    );
    pass
}
