//! The harness: scenarios, the test server, QEMU and its sockets.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pxe_wire::doc::{Document, Entry, Image, Kind, VideoMode};
use pxe_wire::location::Location;
use pxe_wire::{event, frame, sha256};

const MAC: &str = "52:54:00:e2:e0:01";
const MAC_SEG: &str = "52-54-00-e2-e0-01";
const UUID: &str = "4c4c4544-0000-1111-2222-333344445555";
const SERIAL: &str = "E2E-SERIAL-1";
const OVMF_CODE: &str = "/usr/share/OVMF/OVMF_CODE_4M.fd";
/// Secure Boot capable firmware; with the plain variable store no keys are enrolled, so
/// `SecureBoot` reads 0 and an unsigned loader still runs.
const OVMF_CODE_SECBOOT: &str = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd";
const OVMF_VARS: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";
const QEMU: &str = "/usr/bin/qemu-system-x86_64";
/// OVMF reaches the loader in about a minute under TCG; a scenario's own waits come on top.
const BOOT: Duration = Duration::from_secs(240);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    DefaultLocal,
    Chainload,
    HashMismatch,
    Confirm,
    Stall,
    Capture,
    VideoMode,
    Tftp,
    Oversize,
    Huge,
    Withhold,
    Returns,
    ReportsFail,
    ReportClosed,
    Trickle,
    TimeoutZero,
}

const ALL: [Scenario; 16] = [
    Scenario::DefaultLocal,
    Scenario::Chainload,
    Scenario::HashMismatch,
    Scenario::Confirm,
    Scenario::Stall,
    Scenario::Capture,
    Scenario::VideoMode,
    Scenario::Tftp,
    Scenario::Oversize,
    Scenario::Huge,
    Scenario::Withhold,
    Scenario::Returns,
    Scenario::ReportsFail,
    Scenario::ReportClosed,
    Scenario::Trickle,
    Scenario::TimeoutZero,
];

impl Scenario {
    fn name(self) -> &'static str {
        match self {
            Scenario::DefaultLocal => "default-local",
            Scenario::Chainload => "chainload",
            Scenario::HashMismatch => "hash-mismatch",
            Scenario::Confirm => "confirm",
            Scenario::Stall => "stall",
            Scenario::Capture => "capture",
            Scenario::VideoMode => "video-mode",
            Scenario::Tftp => "tftp",
            Scenario::Oversize => "oversize",
            Scenario::Huge => "huge",
            Scenario::Withhold => "withhold",
            Scenario::Returns => "returns",
            Scenario::ReportsFail => "reports-fail",
            Scenario::ReportClosed => "report-closed",
            Scenario::Trickle => "trickle",
            Scenario::TimeoutZero => "timeout-zero",
        }
    }

    /// The whole scenario's bound, after which its QEMU is killed and it fails.
    fn limit(self) -> Duration {
        match self {
            Scenario::Confirm | Scenario::Huge => Duration::from_secs(600),
            _ => Duration::from_secs(420),
        }
    }
}

struct Args {
    loader: PathBuf,
    testapp: PathBuf,
    work: PathBuf,
    inside: bool,
    which: String,
}

fn args() -> Result<Args, String> {
    let mut a = std::env::args().skip(1);
    let (mut loader, mut testapp, mut work, mut inside, mut which) =
        (None, None, None, false, None);
    while let Some(x) = a.next() {
        match x.as_str() {
            "--loader" => loader = a.next().map(PathBuf::from),
            "--testapp" => testapp = a.next().map(PathBuf::from),
            "--work" => work = a.next().map(PathBuf::from),
            "--inside" => inside = true,
            _ => which = Some(x),
        }
    }
    Ok(Args {
        loader: loader.ok_or("--loader <pxe-loader.efi>")?,
        testapp: testapp.ok_or("--testapp <testapp.efi>")?,
        work: work.ok_or("--work <dir>")?,
        inside,
        which: which.ok_or("a scenario name or all")?,
    })
}

pub fn main() -> ExitCode {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!(
                "usage: loader-e2e --loader <efi> --testapp <efi> --work <dir> <scenario|all>: {e}"
            );
            return ExitCode::FAILURE;
        }
    };
    let chosen: Vec<Scenario> = if a.which == "all" {
        ALL.to_vec()
    } else {
        ALL.iter()
            .copied()
            .filter(|s| s.name() == a.which)
            .collect()
    };
    if chosen.is_empty() {
        eprintln!("unknown scenario {}", a.which);
        return ExitCode::FAILURE;
    }
    if a.inside {
        let [s] = chosen.as_slice() else {
            return ExitCode::FAILURE;
        };
        return match inside(*s, &a) {
            Ok(()) => {
                println!("PASS {}", s.name());
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!("FAIL {}: {e}", s.name());
                ExitCode::FAILURE
            }
        };
    }
    outside(&chosen, &a)
}

/// Runs each scenario in its own namespace, all at once, each under its limit.
fn outside(chosen: &[Scenario], a: &Args) -> ExitCode {
    let Ok(exe) = std::env::current_exe() else {
        return ExitCode::FAILURE;
    };
    let (tx, rx) = channel();
    let mut pids = Vec::new();
    for &s in chosen {
        let dir = a.work.join(s.name());
        let _ = fs::remove_dir_all(&dir);
        if fs::create_dir_all(&dir).is_err() {
            eprintln!("cannot create {}", dir.display());
            return ExitCode::FAILURE;
        }
        let log = fs::File::create(dir.join("harness.log")).ok();
        let child = Command::new("unshare")
            .args(["--net", "--map-root-user"])
            .arg(&exe)
            .arg("--inside")
            .arg("--loader")
            .arg(&a.loader)
            .arg("--testapp")
            .arg(&a.testapp)
            .arg("--work")
            .arg(&dir)
            .arg(s.name())
            .stdin(Stdio::null())
            .stdout(log.map_or_else(Stdio::null, Stdio::from))
            .stderr(Stdio::inherit())
            .spawn();
        let Ok(mut child) = child else {
            eprintln!("cannot start unshare for {}", s.name());
            return ExitCode::FAILURE;
        };
        pids.push((s, child.id()));
        let tx = tx.clone();
        thread::spawn(move || {
            let ok = child.wait().is_ok_and(|st| st.success());
            let _ = tx.send((s, ok));
        });
    }
    drop(tx);
    let deadline = Instant::now()
        + chosen.iter().map(|s| s.limit()).max().unwrap_or_default()
        + Duration::from_secs(30);
    let mut results: HashMap<&'static str, bool> = HashMap::new();
    while results.len() < chosen.len() {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok((s, ok)) => {
                println!("{} {}", if ok { "PASS" } else { "FAIL" }, s.name());
                results.insert(s.name(), ok);
            }
            Err(_) => break,
        }
    }
    for (s, pid) in pids {
        if !results.contains_key(s.name()) {
            println!("FAIL {} (killed at the harness bound)", s.name());
            let _ = Command::new("kill").arg("-9").arg(pid.to_string()).status();
        }
    }
    let passed = results.values().filter(|ok| **ok).count();
    println!(
        "{passed}/{} scenarios passed; logs under {}",
        chosen.len(),
        a.work.display()
    );
    if passed == chosen.len() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[derive(Clone, Debug)]
enum Ev {
    Serial(String),
    Loader {
        kind: String,
        detail: String,
    },
    Console(String),
    Shot {
        width: u32,
        height: u32,
        dump: Option<Result<(), String>>,
    },
    Get(String),
    /// A POST's head arrived; its body is still on the way.
    PostHead(String),
    PollOpen,
    QemuExit,
}

/// What the test server serves and how it answers.
struct Ctl {
    menu: Option<Vec<u8>>,
    files: HashMap<String, Vec<u8>>,
    stall: HashSet<String>,
    /// Paths answered with only a head: status and advertised `Content-Length`, no body.
    heads: HashMap<String, (u16, u64)>,
    /// Hold the `menu-shown` event's post without answering.
    withhold_menu_shown: bool,
    /// Answer every report with 500.
    fail_reports: bool,
    /// Take the `loader-started` report and close the connection without a response head.
    close_started: bool,
    compare: AtomicBool,
    capture: Mutex<bool>,
    cv: Condvar,
    tx: Sender<Ev>,
    qmp: Arc<Mutex<Option<Qmp>>>,
    work: PathBuf,
    dumps: AtomicUsize,
}

struct Qmp {
    r: BufReader<UnixStream>,
    w: UnixStream,
}

impl Qmp {
    fn new(s: UnixStream) -> Result<Qmp, String> {
        s.set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|e| e.to_string())?;
        let w = s.try_clone().map_err(|e| e.to_string())?;
        let mut q = Qmp {
            r: BufReader::new(s),
            w,
        };
        let mut greeting = String::new();
        q.r.read_line(&mut greeting)
            .map_err(|e| format!("QMP greeting: {e}"))?;
        q.cmd(r#"{"execute":"qmp_capabilities"}"#)?;
        Ok(q)
    }

    fn cmd(&mut self, json: &str) -> Result<String, String> {
        writeln!(self.w, "{json}").map_err(|e| e.to_string())?;
        loop {
            let mut line = String::new();
            let n = self
                .r
                .read_line(&mut line)
                .map_err(|e| format!("QMP read: {e}"))?;
            if n == 0 {
                return Err(String::from("QMP closed"));
            }
            if line.contains("\"return\"") {
                return Ok(line);
            }
            if line.contains("\"error\"") {
                return Err(line);
            }
        }
    }

    fn sendkey(&mut self, key: &str) -> Result<(), String> {
        self.cmd(&format!(
            r#"{{"execute":"human-monitor-command","arguments":{{"command-line":"sendkey {key}"}}}}"#
        ))
        .map(|_| ())
    }

    fn screendump(&mut self, path: &Path) -> Result<(), String> {
        self.cmd(&format!(
            r#"{{"execute":"screendump","arguments":{{"filename":"{}"}}}}"#,
            path.display()
        ))
        .map(|_| ())
    }
}

fn digest_hex(b: &[u8]) -> [u8; 32] {
    sha256::digest(b)
}

fn image(path: &str, sha: [u8; 32]) -> Option<Image> {
    Some(Image {
        location: Location::parse(path).ok()?,
        sha256: sha,
    })
}

fn local() -> Entry {
    let mut e = Entry::new("local", Kind::LocalDisk);
    e.label = String::from("Boot from local disk");
    e
}

fn app(id: &str, path: &str, sha: [u8; 32], cmdline: &str) -> Entry {
    let mut e = Entry::new(id, Kind::Efi);
    e.label = format!("Test application {id}");
    e.efi = image(path, sha);
    e.cmdline = String::from(cmdline);
    e
}

struct Setup {
    doc: Document,
    http: bool,
    stall: Vec<&'static str>,
}

/// Advertised sizes the loader must refuse without dying: over the guest's memory, and one it
/// can allocate but that would leave too little for its `LoadImage` copy (QEMU has 512 MiB).
const HUGE_LEN: u64 = 1000 << 20;
const ROOMY_LEN: u64 = 300 << 20;
/// A screenshot of this mode takes seconds, not tens of seconds, over slirp under TCG.
const SMALL_MODE: VideoMode = VideoMode::Size {
    width: 640,
    height: 480,
};

/// Served after `SLOW_HEAD`, longer than the firmware's own 5 s wait for a response head.
const SLOW: &str = "/p/slow.efi";
const SLOW_HEAD: Duration = Duration::from_secs(12);
/// Sent with its head at once, then one body byte every `TRICKLE_EVERY` (inside the loader's
/// 60 s progress bound), at most `TRICKLE_BYTES` of them.
const TRICKLE: &str = "/p/trickle.efi";
const TRICKLE_EVERY: Duration = Duration::from_secs(20);
const TRICKLE_BYTES: usize = 15;

fn setup(s: Scenario, testapp: &[u8]) -> Result<Setup, String> {
    let good = digest_hex(testapp);
    let two =
        |path: &str, digest: [u8; 32]| vec![local(), app("app", path, digest, "chainload-ok")];
    let auto = Some(("app", 1));
    let unchanged = VideoMode::Unchanged;
    let (timeout, auto, vm, entries) = match s {
        // Reports made during the menu end at its deadline, so a menu whose screenshot is
        // checked lasts longer than that screenshot takes to post under TCG.
        Scenario::DefaultLocal => (45, None, unchanged, two("/p/testapp.efi", good)),
        Scenario::Chainload => (10, auto, unchanged, two(SLOW, good)),
        Scenario::HashMismatch => (
            2,
            auto,
            unchanged,
            two("/p/testapp.efi", digest_hex(b"not the testapp")),
        ),
        Scenario::Confirm => {
            let mut wipe = app("wipe", "/p/testapp.efi", good, "wiped");
            wipe.erases_disk = true;
            wipe.confirm = Some(String::from("erase"));
            let mut entries = two("/p/testapp.efi", good);
            entries.push(wipe);
            (60, None, unchanged, entries)
        }
        Scenario::Stall => (3, auto, unchanged, two("/p/stall.efi", good)),
        Scenario::Trickle => (3, auto, unchanged, two(TRICKLE, good)),
        // A menu that has ended when it is shown: no long-poll may start.
        Scenario::TimeoutZero => (0, None, SMALL_MODE, two("/p/testapp.efi", good)),
        Scenario::Capture => (90, None, unchanged, two("/p/testapp.efi", good)),
        Scenario::VideoMode => (
            30,
            None,
            VideoMode::Size {
                width: 800,
                height: 600,
            },
            two("/p/testapp.efi", good),
        ),
        Scenario::Oversize => (3, auto, unchanged, two("/p/testapp.efi", good)),
        Scenario::Tftp => (10, auto, unchanged, two("/testapp.efi", good)),
        Scenario::Huge => {
            let mut entries = two("/p/huge.efi", good);
            entries.push(app("missing", "/p/missing.efi", good, ""));
            entries.push(app("roomy", "/p/roomy.efi", good, ""));
            (60, auto, SMALL_MODE, entries)
        }
        Scenario::Withhold => (15, None, SMALL_MODE, two("/p/testapp.efi", good)),
        Scenario::ReportsFail | Scenario::ReportClosed => (
            30,
            Some(("app", 20)),
            SMALL_MODE,
            two("/p/testapp.efi", good),
        ),
        Scenario::Returns => (
            10,
            Some(("ret", 1)),
            SMALL_MODE,
            vec![local(), app("ret", "/p/testapp.efi", good, "return")],
        ),
    };
    let doc = Document::new(timeout, "local", auto, vm, entries).map_err(|e| e.to_string())?;
    Ok(Setup {
        doc,
        http: s != Scenario::Tftp,
        stall: if s == Scenario::Stall {
            vec!["/p/stall.efi"]
        } else {
            vec![]
        },
    })
}

fn inside(s: Scenario, a: &Args) -> Result<(), String> {
    let up = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status()
        .map_err(|e| e.to_string())?;
    if !up.success() {
        return Err(String::from("ip link set lo up failed"));
    }
    let work = a.work.clone();
    let loader = fs::read(&a.loader).map_err(|e| format!("{}: {e}", a.loader.display()))?;
    let testapp = fs::read(&a.testapp).map_err(|e| format!("{}: {e}", a.testapp.display()))?;
    let setup = setup(s, &testapp)?;
    let tftp = work.join("tftp");
    let esp = work.join("esp");
    fs::create_dir_all(tftp.join(format!("v1/boot/{MAC_SEG}"))).map_err(|e| e.to_string())?;
    fs::create_dir_all(esp.join("EFI/BOOT")).map_err(|e| e.to_string())?;
    fs::write(tftp.join("pxe-loader.efi"), &loader).map_err(|e| e.to_string())?;
    fs::write(tftp.join("testapp.efi"), &testapp).map_err(|e| e.to_string())?;
    fs::write(esp.join("EFI/BOOT/BOOTX64.EFI"), &testapp).map_err(|e| e.to_string())?;
    let mut menu = setup.doc.render();
    // Over the 64 KiB document cap; the loader must refuse it by its Content-Length.
    if s == Scenario::Oversize {
        while menu.len() <= pxe_wire::doc::MAX_DOCUMENT {
            menu.push_str("# padding past the document cap\n");
        }
    }
    fs::write(work.join("menu.txt"), &menu).map_err(|e| e.to_string())?;
    if !setup.http {
        fs::write(tftp.join(format!("v1/boot/{MAC_SEG}/menu")), &menu)
            .map_err(|e| e.to_string())?;
    }
    fs::copy(OVMF_VARS, work.join("vars.fd")).map_err(|e| e.to_string())?;

    let (tx, rx) = channel();
    let qmp = Arc::new(Mutex::new(None));
    let ctl = Arc::new(Ctl {
        menu: Some(menu.into_bytes()),
        files: HashMap::from([
            (String::from("/p/testapp.efi"), testapp.clone()),
            (String::from(SLOW), testapp.clone()),
            (String::from(TRICKLE), testapp.clone()),
        ]),
        stall: setup.stall.iter().map(|p| String::from(*p)).collect(),
        heads: if s == Scenario::Huge {
            HashMap::from([
                (String::from("/p/huge.efi"), (200, HUGE_LEN)),
                (String::from("/p/missing.efi"), (404, HUGE_LEN)),
                (String::from("/p/roomy.efi"), (200, ROOMY_LEN)),
            ])
        } else {
            HashMap::new()
        },
        withhold_menu_shown: s == Scenario::Withhold,
        fail_reports: s == Scenario::ReportsFail,
        close_started: s == Scenario::ReportClosed,
        compare: AtomicBool::new(matches!(s, Scenario::DefaultLocal | Scenario::VideoMode)),
        capture: Mutex::new(false),
        cv: Condvar::new(),
        tx: tx.clone(),
        qmp: Arc::clone(&qmp),
        work: work.clone(),
        dumps: AtomicUsize::new(0),
    });
    if setup.http {
        let listener =
            TcpListener::bind("127.0.0.1:80").map_err(|e| format!("bind 127.0.0.1:80: {e}"))?;
        let c = Arc::clone(&ctl);
        thread::spawn(move || serve(&listener, &c));
    }
    let serial_sock = work.join("serial.sock");
    let qmp_sock = work.join("qmp.sock");
    let serial_l = UnixListener::bind(&serial_sock).map_err(|e| e.to_string())?;
    let qmp_l = UnixListener::bind(&qmp_sock).map_err(|e| e.to_string())?;
    let qemu = spawn_qemu(
        s == Scenario::Chainload,
        &work,
        &tftp,
        &esp,
        &serial_sock,
        &qmp_sock,
    )?;
    let pid = qemu.id();
    let mut run = Run {
        rx,
        start: Instant::now(),
        seen: Vec::new(),
        qmp,
        ctl: Arc::clone(&ctl),
        pid,
        exited: false,
        deadline: Instant::now() + s.limit(),
        transcript: fs::File::create(work.join("events.log")).ok(),
    };
    let waiter_tx = tx.clone();
    thread::spawn(move || {
        let mut q = qemu;
        let _ = q.wait();
        let _ = waiter_tx.send(Ev::QemuExit);
    });
    let result = accept_sockets(&serial_l, &qmp_l, &run.qmp, &work, &tx)
        .and_then(|()| scenario(s, &mut run));
    run.stop();
    result
}

fn spawn_qemu(
    secboot: bool,
    work: &Path,
    tftp: &Path,
    esp: &Path,
    serial: &Path,
    qmp: &Path,
) -> Result<Child, String> {
    let err = fs::File::create(work.join("qemu.stderr")).map_err(|e| e.to_string())?;
    let (machine, code) = if secboot {
        ("q35,smm=on", OVMF_CODE_SECBOOT)
    } else {
        ("q35", OVMF_CODE)
    };
    let mut cmd = Command::new(QEMU);
    if secboot {
        cmd.args(["-global", "driver=cfi.pflash01,property=secure,value=on"]);
    }
    cmd.args([
        "-machine",
        machine,
        "-accel",
        "tcg",
        "-m",
        "512",
        "-smp",
        "1",
        "-display",
        "none",
        "-vga",
        "std",
        "-no-reboot",
    ])
    // OVMF 2025.02 offers network boot only with a random number generator.
    .args(["-device", "virtio-rng-pci"])
    .args(["-uuid", UUID, "-smbios", &format!("type=1,serial={SERIAL}")])
    .arg("-drive")
    .arg(format!(
        "if=pflash,format=raw,unit=0,readonly=on,file={code}"
    ))
    .arg("-drive")
    .arg(format!(
        "if=pflash,format=raw,unit=1,file={}",
        work.join("vars.fd").display()
    ))
    .arg("-netdev")
    .arg(format!(
        "user,id=n0,tftp={},bootfile=pxe-loader.efi",
        tftp.display()
    ))
    .arg("-device")
    .arg(format!(
        "virtio-net-pci,netdev=n0,romfile=,mac={MAC},bootindex=1"
    ))
    .arg("-drive")
    .arg(format!(
        "if=none,id=d0,format=raw,readonly=on,file=fat:{}",
        esp.display()
    ))
    .args(["-device", "virtio-blk-pci,drive=d0,bootindex=2"])
    .arg("-chardev")
    .arg(format!("socket,id=ser,path={}", serial.display()))
    .args(["-serial", "chardev:ser"])
    .arg("-chardev")
    .arg(format!("socket,id=mon,path={}", qmp.display()))
    .args(["-mon", "chardev=mon,mode=control"])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::from(err))
    .spawn()
    .map_err(|e| format!("start QEMU: {e}"))
}

/// QEMU connects to both sockets as it starts; each accept has a deadline.
fn accept_sockets(
    serial: &UnixListener,
    qmp: &UnixListener,
    q: &Arc<Mutex<Option<Qmp>>>,
    work: &Path,
    tx: &Sender<Ev>,
) -> Result<(), String> {
    let s = accept_within(serial, Duration::from_secs(30))
        .map_err(|e| format!("serial socket: {e}"))?;
    let log = fs::File::create(work.join("serial.log")).map_err(|e| e.to_string())?;
    let tx = tx.clone();
    thread::spawn(move || read_serial(s, log, &tx));
    let m = accept_within(qmp, Duration::from_secs(30)).map_err(|e| format!("QMP socket: {e}"))?;
    let qm = Qmp::new(m)?;
    if let Ok(mut g) = q.lock() {
        *g = Some(qm);
    }
    Ok(())
}

fn accept_within(l: &UnixListener, d: Duration) -> Result<UnixStream, String> {
    let (tx, rx) = channel();
    let l = l.try_clone().map_err(|e| e.to_string())?;
    thread::spawn(move || {
        let _ = tx.send(l.accept().map(|(s, _)| s));
    });
    match rx.recv_timeout(d) {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(String::from("QEMU did not connect")),
    }
}

/// Serial lines with terminal escapes removed.
fn read_serial(mut s: UnixStream, mut log: fs::File, tx: &Sender<Ev>) {
    let mut buf = [0u8; 4096];
    let mut line = Vec::new();
    let mut esc = false;
    loop {
        let n = match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let chunk = buf.get(..n).unwrap_or(&[]);
        let _ = log.write_all(chunk);
        for &b in chunk {
            if esc {
                // A cursor move or clear starts a new line of text.
                if b.is_ascii_alphabetic() {
                    esc = false;
                    if matches!(b, b'H' | b'J' | b'f') {
                        flush_line(&mut line, tx);
                    }
                }
                continue;
            }
            match b {
                0x1b => esc = true,
                b'\n' => flush_line(&mut line, tx),
                b if b >= 0x20 => line.push(b),
                _ => {}
            }
        }
    }
}

fn flush_line(line: &mut Vec<u8>, tx: &Sender<Ev>) {
    let text = String::from_utf8_lossy(line).trim().to_string();
    line.clear();
    if !text.is_empty() {
        let _ = tx.send(Ev::Serial(text));
    }
}

fn serve(l: &TcpListener, ctl: &Arc<Ctl>) {
    for stream in l.incoming() {
        let Ok(stream) = stream else { continue };
        let c = Arc::clone(ctl);
        thread::spawn(move || {
            let _ = conn(stream, &c);
        });
    }
}

struct Req {
    method: String,
    target: String,
    body: Vec<u8>,
}

fn read_req(
    r: &mut BufReader<TcpStream>,
    on_head: impl Fn(&str, &str),
) -> Result<Option<Req>, String> {
    let mut head = Vec::new();
    loop {
        let mut line = String::new();
        let n = r.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        head.push(line);
        if head.len() > 100 {
            return Err(String::from("too many header lines"));
        }
    }
    let first = head.first().ok_or("empty request")?.clone();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut len = 0usize;
    for h in head.iter().skip(1) {
        if let Some((k, v)) = h.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            len = v.trim().parse().map_err(|_| "bad content-length")?;
        }
    }
    if len > 20 * 1024 * 1024 {
        return Err(String::from("body too large"));
    }
    on_head(&method, &target);
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok(Some(Req {
        method,
        target,
        body,
    }))
}

fn respond(w: &mut TcpStream, code: u16, body: &[u8]) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    write!(
        w,
        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\n\r\n",
        body.len()
    )?;
    w.write_all(body)?;
    w.flush()
}

/// A head promising the testapp's length, then one byte per `TRICKLE_EVERY`: each receive
/// makes progress, so only a fixed end for the body can end the fetch. Held at most
/// `TRICKLE_BYTES` times `TRICKLE_EVERY`.
fn trickle(ctl: &Ctl, w: &mut TcpStream) -> Result<(), String> {
    let len = ctl.files.get(TRICKLE).map_or(0, Vec::len);
    write!(
        w,
        "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    for _ in 0..TRICKLE_BYTES.min(len) {
        let g = ctl.capture.lock().map_err(|e| e.to_string())?;
        let _ = ctl.cv.wait_timeout_while(g, TRICKLE_EVERY, |_| true);
        if w.write_all(b"M").and_then(|()| w.flush()).is_err() {
            let _ = ctl.tx.send(Ev::Serial(String::from(
                "HARNESS trickle closed by the loader",
            )));
            return Ok(());
        }
    }
    Ok(())
}

/// Passes an event post on; true when its answer is withheld (the connection then ends).
fn take_event(ctl: &Ctl, body: &[u8]) -> Result<bool, String> {
    if ctl.close_started && body.starts_with(b"loader-started") {
        let _ = ctl.tx.send(Ev::Serial(String::from(
            "HARNESS closed loader-started without a head",
        )));
        return Ok(true);
    }
    match event::parse(body) {
        Ok((kind, detail)) => {
            let held = ctl.withhold_menu_shown && kind.as_str() == "menu-shown";
            let _ = ctl.tx.send(Ev::Loader {
                kind: kind.as_str().to_string(),
                detail: detail.to_string(),
            });
            if held {
                // Accepted and never answered; held at most 200 s.
                let g = ctl.capture.lock().map_err(|e| e.to_string())?;
                let _ = ctl
                    .cv
                    .wait_timeout_while(g, Duration::from_secs(200), |_| true);
            }
            Ok(held)
        }
        Err(e) => {
            let _ = ctl
                .tx
                .send(Ev::Serial(format!("HARNESS bad event body {e:?}")));
            Ok(false)
        }
    }
}

/// A screenshot post as an event, compared with QEMU's screendump when the scenario asks.
fn take_frame(ctl: &Ctl, body: &[u8]) -> Ev {
    match frame::parse(body) {
        Ok(f) => {
            let dump = ctl
                .compare
                .load(Ordering::Relaxed)
                .then(|| compare_with_dump(ctl, &f));
            Ev::Shot {
                width: f.width,
                height: f.height,
                dump,
            }
        }
        Err(e) => Ev::Serial(format!("HARNESS bad frame {e:?}")),
    }
}

fn conn(stream: TcpStream, ctl: &Ctl) -> Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(300)))
        .map_err(|e| e.to_string())?;
    let mut w = stream.try_clone().map_err(|e| e.to_string())?;
    let mut r = BufReader::new(stream);
    let boot = format!("/v1/boot/{MAC_SEG}/");
    let head = |method: &str, target: &str| {
        if method == "POST" {
            let _ = ctl.tx.send(Ev::PostHead(target.to_string()));
        }
    };
    while let Some(req) = read_req(&mut r, head)? {
        let path = req.target.split('?').next().unwrap_or("").to_string();
        let leaf = path.strip_prefix(&boot);
        let reply: (u16, Vec<u8>) = match (req.method.as_str(), leaf) {
            ("POST", _) if ctl.fail_reports => {
                let refused = format!("HARNESS refused report {path}");
                let _ = ctl.tx.send(Ev::Serial(refused));
                (500, vec![])
            }
            ("GET", Some("menu")) => {
                let _ = ctl.tx.send(Ev::Get(req.target.clone()));
                ctl.menu.clone().map_or((404, vec![]), |m| (200, m))
            }
            ("GET", Some("poll")) => {
                let wait = req
                    .target
                    .split("wait=")
                    .nth(1)
                    .and_then(|w| w.parse::<u64>().ok())
                    .unwrap_or(1)
                    .min(300);
                let _ = ctl.tx.send(Ev::PollOpen);
                (200, poll(ctl, Duration::from_secs(wait)))
            }
            ("POST", Some("event")) => {
                if take_event(ctl, &req.body)? {
                    return Ok(());
                }
                (200, vec![])
            }
            ("POST", Some("console")) => {
                let _ = ctl
                    .tx
                    .send(Ev::Console(String::from_utf8_lossy(&req.body).into_owned()));
                (200, vec![])
            }
            ("POST", Some("screenshot")) => {
                let _ = ctl.tx.send(take_frame(ctl, &req.body));
                (200, vec![])
            }
            ("GET", None) if ctl.heads.contains_key(&path) => {
                let _ = ctl.tx.send(Ev::Get(req.target.clone()));
                let (code, len) = ctl.heads.get(&path).copied().unwrap_or((404, 0));
                // A head that promises a body never sent; held at most 120 s.
                write!(
                    w,
                    "HTTP/1.1 {code} X\r\nContent-Length: {len}\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .map_err(|e| e.to_string())?;
                let g = ctl.capture.lock().map_err(|e| e.to_string())?;
                let _ = ctl
                    .cv
                    .wait_timeout_while(g, Duration::from_secs(120), |_| true);
                return Ok(());
            }
            ("GET", None) if path == TRICKLE => {
                let _ = ctl.tx.send(Ev::Get(req.target.clone()));
                return trickle(ctl, &mut w);
            }
            ("GET", None) if ctl.stall.contains(&path) => {
                let _ = ctl.tx.send(Ev::Get(req.target.clone()));
                // Never answers; the loader's bound must end the fetch. Held at most 200 s.
                let g = ctl.capture.lock().map_err(|e| e.to_string())?;
                let _ = ctl
                    .cv
                    .wait_timeout_while(g, Duration::from_secs(200), |_| true);
                return Ok(());
            }
            ("GET", None) => {
                let _ = ctl.tx.send(Ev::Get(req.target.clone()));
                if path == SLOW {
                    // Holds the head back for exactly SLOW_HEAD; nothing signals this wait.
                    let g = ctl.capture.lock().map_err(|e| e.to_string())?;
                    let _ = ctl.cv.wait_timeout_while(g, SLOW_HEAD, |_| true);
                }
                ctl.files
                    .get(&path)
                    .map_or((404, vec![]), |f| (200, f.clone()))
            }
            _ => (404, vec![]),
        };
        respond(&mut w, reply.0, &reply.1).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Answers a long-poll at once when a capture is requested, else empty at its bound.
fn poll(ctl: &Ctl, wait: Duration) -> Vec<u8> {
    let Ok(g) = ctl.capture.lock() else {
        return vec![];
    };
    let Ok((mut g, _)) = ctl.cv.wait_timeout_while(g, wait, |requested| !*requested) else {
        return vec![];
    };
    if *g {
        *g = false;
        b"screenshot".to_vec()
    } else {
        vec![]
    }
}

fn compare_with_dump(ctl: &Ctl, f: &frame::Frame<'_>) -> Result<(), String> {
    let n = ctl.dumps.fetch_add(1, Ordering::Relaxed);
    let path = ctl.work.join(format!("dump-{n}.ppm"));
    {
        let mut g = ctl.qmp.lock().map_err(|e| e.to_string())?;
        let q = g.as_mut().ok_or("no QMP")?;
        q.screendump(&path)?;
    }
    let ppm = fs::read(&path).map_err(|e| e.to_string())?;
    let (w, h, rgb) = parse_ppm(&ppm)?;
    if (w, h) != (f.width, f.height) {
        return Err(format!("dump {w}x{h}, capture {}x{}", f.width, f.height));
    }
    let mut differ = 0usize;
    for (px, bgrx) in rgb
        .as_chunks::<3>()
        .0
        .iter()
        .zip(f.pixels.as_chunks::<4>().0)
    {
        if px.first() != bgrx.get(2) || px.get(1) != bgrx.get(1) || px.get(2) != bgrx.first() {
            differ += 1;
        }
    }
    if differ == 0 {
        Ok(())
    } else {
        Err(format!("{differ} pixels differ"))
    }
}

fn parse_ppm(b: &[u8]) -> Result<(u32, u32, &[u8]), String> {
    let mut fields = Vec::new();
    let mut at = 0usize;
    while fields.len() < 4 {
        while b.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        let start = at;
        while b.get(at).is_some_and(|c| !c.is_ascii_whitespace()) {
            at += 1;
        }
        fields.push(String::from_utf8_lossy(b.get(start..at).ok_or("ppm")?).into_owned());
    }
    at += 1;
    if fields.first().map(String::as_str) != Some("P6") {
        return Err(String::from("not a P6 ppm"));
    }
    let num = |i: usize| {
        fields
            .get(i)
            .and_then(|f| f.parse::<u32>().ok())
            .ok_or("ppm header")
    };
    let (w, h) = (num(1)?, num(2)?);
    let rgb = b.get(at..).ok_or("ppm pixels")?;
    if rgb.len() != (w as usize) * (h as usize) * 3 {
        return Err(String::from("ppm length"));
    }
    Ok((w, h, rgb))
}

/// A screenshot's size and, when compared, how it matched QEMU's screendump.
type Shot = (u32, u32, Option<Result<(), String>>);

struct Run {
    rx: Receiver<Ev>,
    start: Instant,
    seen: Vec<(Duration, Ev)>,
    qmp: Arc<Mutex<Option<Qmp>>>,
    ctl: Arc<Ctl>,
    pid: u32,
    exited: bool,
    deadline: Instant,
    transcript: Option<fs::File>,
}

impl Run {
    fn note(&mut self, ev: &Ev) {
        let t = self.start.elapsed();
        if let Some(f) = &mut self.transcript {
            let line = match ev {
                Ev::Shot {
                    width,
                    height,
                    dump,
                } => format!("shot {width}x{height} dump={dump:?}"),
                Ev::Console(c) => format!("console {} bytes", c.len()),
                other => format!("{other:?}"),
            };
            let _ = writeln!(f, "{:>8.1} {line}", t.as_secs_f64());
        }
        if matches!(ev, Ev::QemuExit) {
            self.exited = true;
        }
        self.seen.push((t, ev.clone()));
    }

    /// The first event `f` accepts, within `within` and the scenario's limit.
    fn expect<T>(
        &mut self,
        what: &str,
        within: Duration,
        mut f: impl FnMut(&Ev) -> Option<T>,
    ) -> Result<(Duration, T), String> {
        let until = (Instant::now() + within).min(self.deadline);
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(left) {
                Ok(ev) => {
                    self.note(&ev);
                    if let Some(v) = f(&ev) {
                        return Ok((self.start.elapsed(), v));
                    }
                    if matches!(ev, Ev::QemuExit) {
                        return Err(format!("QEMU exited while waiting for {what}"));
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(format!("no {what} within {}s", within.as_secs()));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(format!("event channel closed waiting for {what}"));
                }
            }
        }
    }

    fn loader(
        &mut self,
        kind: &str,
        within: Duration,
        contains: &str,
    ) -> Result<(Duration, String), String> {
        let what = format!("loader event {kind} containing {contains:?}");
        self.expect(&what, within, |ev| match ev {
            Ev::Loader { kind: k, detail } if k == kind && detail.contains(contains) => {
                Some(detail.clone())
            }
            _ => None,
        })
    }

    fn serial(&mut self, contains: &str, within: Duration) -> Result<(Duration, String), String> {
        let what = format!("serial line containing {contains:?}");
        self.expect(&what, within, |ev| match ev {
            Ev::Serial(l) if l.contains(contains) => Some(l.clone()),
            _ => None,
        })
    }

    fn shot(&mut self, within: Duration) -> Result<(Duration, Shot), String> {
        self.expect("screenshot", within, |ev| match ev {
            Ev::Shot {
                width,
                height,
                dump,
            } => Some((*width, *height, dump.clone())),
            _ => None,
        })
    }

    fn keys(&mut self, keys: &[&str]) -> Result<(), String> {
        let mut g = self.qmp.lock().map_err(|e| e.to_string())?;
        let q = g.as_mut().ok_or("no QMP")?;
        for k in keys {
            q.sendkey(k)?;
        }
        Ok(())
    }

    /// No event so far matches `f`.
    fn never(&self, what: &str, f: impl Fn(&Ev) -> bool) -> Result<(), String> {
        match self.seen.iter().find(|(_, e)| f(e)) {
            Some((t, e)) => Err(format!("{what}: {e:?} at {:.1}s", t.as_secs_f64())),
            None => Ok(()),
        }
    }

    fn stop(&mut self) {
        if !self.exited {
            let _ = Command::new("kill")
                .arg("-9")
                .arg(self.pid.to_string())
                .status();
            let until = Instant::now() + Duration::from_secs(15);
            while !self.exited {
                match self
                    .rx
                    .recv_timeout(until.saturating_duration_since(Instant::now()))
                {
                    Ok(ev) => self.note(&ev),
                    Err(_) => break,
                }
            }
        }
        self.ctl.cv.notify_all();
    }
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn scenario(s: Scenario, run: &mut Run) -> Result<(), String> {
    if s == Scenario::Tftp {
        return tftp(run);
    }
    if s == Scenario::ReportsFail {
        return reports_fail(run);
    }
    if s == Scenario::ReportClosed {
        return report_closed(run);
    }
    let (_, started) = run.loader("loader-started", BOOT, "")?;
    let mac = format!("mac={MAC_SEG}");
    let uuid = format!("uuid={UUID}");
    let serial = format!("serial={SERIAL}");
    for want in [
        mac.as_str(),
        "server=10.0.2.2",
        "transport=http",
        if s == Scenario::Chainload {
            "secure-boot=off"
        } else {
            "secure-boot=absent"
        },
        uuid.as_str(),
        serial.as_str(),
        "gop-mode=",
        "gop-modes=",
        // TCG does not offer invariant TSC (CPUID 80000007H EDX bit 8), so the loader must
        // fall back to the firmware timer.
        "clock=timer",
    ] {
        if !started.contains(want) {
            return Err(format!("loader-started lacks {want}: {started}"));
        }
    }
    match s {
        Scenario::DefaultLocal => default_local(run, &started),
        Scenario::Chainload => chainload(run),
        Scenario::HashMismatch => hash_mismatch(run),
        Scenario::Confirm => confirm(run),
        Scenario::Stall => stall(run),
        Scenario::Trickle => trickle_ends(run),
        Scenario::TimeoutZero => timeout_zero(run),
        Scenario::Capture => capture(run),
        Scenario::VideoMode => video_mode(run, &started),
        Scenario::Tftp => Ok(()),
        Scenario::Oversize => oversize(run),
        Scenario::Huge => huge(run),
        Scenario::Withhold => withhold(run),
        Scenario::Returns => returns(run),
        Scenario::ReportsFail => reports_fail(run),
        Scenario::ReportClosed => report_closed(run),
    }
}

fn menu_query_carries_identity(run: &Run) -> Result<(), String> {
    let get = run
        .seen
        .iter()
        .find_map(|(_, e)| match e {
            Ev::Get(t) if t.contains("/menu") => Some(t.clone()),
            _ => None,
        })
        .ok_or("no menu request")?;
    if get.contains(&format!("uuid={UUID}")) && get.contains(&format!("serial={SERIAL}")) {
        Ok(())
    } else {
        Err(format!("menu request lacks the SMBIOS identity: {get}"))
    }
}

/// The default path: menu shown and captured pixel for pixel, local disk at the timeout.
fn default_local(run: &mut Run, started: &str) -> Result<(), String> {
    let (shown_at, _) = run.loader("menu-shown", secs(60), "timeout=45")?;
    menu_query_carries_identity(run)?;
    let (_, (w, h, dump)) = run.shot(secs(60))?;
    match dump {
        Some(Ok(())) => {}
        other => return Err(format!("menu screenshot against screendump: {other:?}")),
    }
    let firmware_mode = format!("gop-mode={w}x{h}");
    if !started.contains(&firmware_mode) {
        return Err(format!(
            "unchanged mode: capture {w}x{h}, loader-started {started}"
        ));
    }
    let (chosen_at, _) = run.loader("entry-chosen", secs(60), "local local-disk timeout")?;
    if chosen_at.saturating_sub(shown_at) < secs(44) {
        return Err(format!(
            "local disk chosen {:?} after the menu, before its 45 s timeout",
            chosen_at.saturating_sub(shown_at)
        ));
    }
    run.loader("chainload", secs(60), "local-disk")?;
    let (_, line) = run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    if line.trim_end() != "AGENT-PXE-TESTAPP options=" {
        return Err(format!("local disk boot carried options: {line}"));
    }
    Ok(())
}

fn chainload(run: &mut Run) -> Result<(), String> {
    run.loader("menu-shown", secs(60), "auto=app 1")?;
    run.loader("entry-chosen", secs(60), "app efi auto")?;
    let (asked, _) = run.loader("fetch", secs(30), "app http://10.0.2.2/p/slow.efi sha256=")?;
    let (ran, _) = run.loader("chainload", secs(120), "app http://10.0.2.2/p/slow.efi")?;
    // The head came after the firmware's own 5 s wait, inside the loader's 30 s bound.
    if ran.saturating_sub(asked) < SLOW_HEAD {
        return Err(String::from(
            "the slow image arrived before the server sent it",
        ));
    }
    run.serial("AGENT-PXE-TESTAPP options=chainload-ok", secs(120))?;
    run.never(
        "hash mismatch",
        |e| matches!(e, Ev::Loader { kind, .. } if kind == "hash-mismatch"),
    )
}

fn hash_mismatch(run: &mut Run) -> Result<(), String> {
    run.loader("entry-chosen", BOOT, "app efi auto")?;
    run.loader("fetch", secs(30), "app")?;
    run.loader(
        "hash-mismatch",
        secs(120),
        "app http://10.0.2.2/p/testapp.efi expected=",
    )?;
    run.loader("error", secs(30), "app refused: sha256 mismatch")?;
    run.shot(secs(60))?;
    run.loader("entry-chosen", secs(60), "local local-disk timeout")?;
    let (_, line) = run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    if line.contains("chainload-ok") {
        return Err(String::from("the mismatched image ran"));
    }
    run.never("chainload of the mismatched image", |e| matches!(e, Ev::Loader { kind, detail } if kind == "chainload" && detail.starts_with("app")))?;
    run.never(
        "the mismatched image ran",
        |e| matches!(e, Ev::Serial(l) if l.contains("chainload-ok")),
    )
}

fn confirm(run: &mut Run) -> Result<(), String> {
    run.loader("menu-shown", BOOT, "timeout=60")?;
    run.shot(secs(60))?;
    // A wrong word is refused.
    run.keys(&["3", "n", "o", "p", "e", "ret"])?;
    run.loader("error", secs(60), "confirm-refused wipe")?;
    // No word at all: the prompt returns to the menu at its 120 s bound.
    run.keys(&["3"])?;
    let typed_at = run.start.elapsed();
    let (refused_at, _) = run.loader("error", secs(200), "confirm-timeout wipe")?;
    let waited = refused_at.saturating_sub(typed_at);
    if waited < secs(115) {
        return Err(format!(
            "confirmation ended after {waited:?}, before its 120 s bound"
        ));
    }
    run.never(
        "an erasing boot without its word",
        |e| matches!(e, Ev::Loader { kind, .. } if kind == "chainload" || kind == "entry-chosen"),
    )?;
    // The word boots it.
    run.keys(&["3", "e", "r", "a", "s", "e", "ret"])?;
    run.loader("entry-chosen", secs(60), "wipe efi operator")?;
    run.loader("chainload", secs(120), "wipe")?;
    run.serial("AGENT-PXE-TESTAPP options=wiped", secs(120))?;
    Ok(())
}

fn stall(run: &mut Run) -> Result<(), String> {
    run.loader("entry-chosen", BOOT, "app efi auto")?;
    let (fetch_at, _) = run.loader("fetch", secs(30), "app http://10.0.2.2/p/stall.efi")?;
    let (error_at, detail) = run.loader("error", secs(120), "fetch app")?;
    let waited = error_at.saturating_sub(fetch_at);
    if waited < secs(25) || waited > secs(75) {
        return Err(format!(
            "stalled fetch ended after {waited:?} ({detail}); the bound is 30 s to the response head"
        ));
    }
    run.shot(secs(60))?;
    run.loader("entry-chosen", secs(60), "local local-disk timeout")?;
    let (_, line) = run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    if line.contains("chainload-ok") {
        return Err(String::from("a stalled image ran"));
    }
    Ok(())
}

/// A body that keeps arriving a byte at a time still ends at its fixed end: 30 s plus its
/// length at 1 MiB/s after the head.
fn trickle_ends(run: &mut Run) -> Result<(), String> {
    run.loader("entry-chosen", BOOT, "app efi auto")?;
    let (fetch_at, _) = run.loader("fetch", secs(30), "app http://10.0.2.2/p/trickle.efi")?;
    let (error_at, detail) = run.loader("error", secs(150), "fetch app")?;
    let waited = error_at.saturating_sub(fetch_at);
    if !detail.contains("response body") || waited < secs(25) || waited > secs(75) {
        return Err(format!(
            "trickled fetch ended after {waited:?} ({detail}); its end is 30 s after the head"
        ));
    }
    run.loader("entry-chosen", secs(60), "local local-disk timeout")?;
    let (_, line) = run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    if line.contains("chainload-ok") {
        return Err(String::from("a trickled image ran"));
    }
    Ok(())
}

fn capture(run: &mut Run) -> Result<(), String> {
    run.loader("menu-shown", BOOT, "timeout=90")?;
    run.shot(secs(60))?;
    run.expect("poll opened", secs(30), |e| {
        matches!(e, Ev::PollOpen).then_some(())
    })?;
    // The poll is held open past the firmware's own 5 s head wait, not reopened.
    if let Ok((t, ())) = run.expect("a second poll", secs(8), |e| {
        matches!(e, Ev::PollOpen).then_some(())
    }) {
        return Err(format!("the poll was reopened at {:.1}s", t.as_secs_f64()));
    }
    let asked = run.start.elapsed();
    if let Ok(mut g) = run.ctl.capture.lock() {
        *g = true;
    }
    run.ctl.cv.notify_all();
    // "At once" is the loader starting its post; the body's transfer time is the link's.
    let (began, ()) = run.expect("screenshot post begun", secs(30), |e| {
        matches!(e, Ev::PostHead(t) if t.ends_with("/screenshot")).then_some(())
    })?;
    let (got, _) = run.shot(secs(120))?;
    run.never(
        "menu timing out before the capture",
        |e| matches!(e, Ev::Loader { kind, .. } if kind == "entry-chosen"),
    )?;
    let start = began.saturating_sub(asked);
    if start > secs(5) {
        return Err(format!("capture post began {start:?} after the request"));
    }
    println!(
        "capture post began {:.1}s and arrived {:.1}s after the request",
        start.as_secs_f64(),
        got.saturating_sub(asked).as_secs_f64()
    );
    run.loader("entry-chosen", secs(60), "local local-disk timeout")?;
    run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    Ok(())
}

fn video_mode(run: &mut Run, started: &str) -> Result<(), String> {
    if !started.contains("800x600") {
        return Err(format!("800x600 is not a listed mode: {started}"));
    }
    run.loader("menu-shown", secs(60), "")?;
    let (_, (w, h, dump)) = run.shot(secs(60))?;
    if (w, h) != (800, 600) {
        return Err(format!("screenshot {w}x{h}, want 800x600"));
    }
    match dump {
        Some(Ok(())) => {}
        other => return Err(format!("800x600 menu against screendump: {other:?}")),
    }
    run.loader("entry-chosen", secs(60), "local local-disk timeout")?;
    run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    Ok(())
}

/// A menu response over its cap is refused before it is read, and the local disk boots.
fn oversize(run: &mut Run) -> Result<(), String> {
    run.loader("error", secs(60), "over its cap")?;
    run.shot(secs(60))?;
    run.loader("chainload", secs(60), "local-disk")?;
    let (_, line) = run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    if line.contains("chainload-ok") {
        return Err(String::from("an entry of the oversized menu ran"));
    }
    run.never(
        "a menu shown from the oversized document",
        |e| matches!(e, Ev::Loader { kind, .. } if kind == "menu-shown"),
    )
}

/// Sizes a server advertises are refused by the memory they need, without killing the loader,
/// and an error status is refused before anything is sized from it.
fn huge(run: &mut Run) -> Result<(), String> {
    run.loader("entry-chosen", BOOT, "app efi auto")?;
    run.loader(
        "error",
        secs(120),
        &format!("no memory for {HUGE_LEN} bytes"),
    )?;
    run.loader("menu-shown", secs(120), "entries=4")?;
    run.keys(&["3"])?;
    run.loader("entry-chosen", secs(120), "missing efi operator")?;
    run.loader("error", secs(120), "missing HTTP status 404")?;
    run.loader("menu-shown", secs(120), "entries=4")?;
    run.keys(&["4"])?;
    run.loader("entry-chosen", secs(120), "roomy efi operator")?;
    run.loader(
        "error",
        secs(120),
        &format!("{ROOMY_LEN} bytes would leave too little memory"),
    )?;
    run.loader("entry-chosen", secs(180), "local local-disk timeout")?;
    run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    let starts = run
        .seen
        .iter()
        .filter(|(_, e)| matches!(e, Ev::Loader { kind, .. } if kind == "loader-started"))
        .count();
    if starts != 1 {
        return Err(format!(
            "the loader started {starts} times; it must not die"
        ));
    }
    Ok(())
}

/// A server that takes the menu's first report and never answers cannot stretch the menu:
/// local disk is chosen at the menu's timeout, measured from when the menu was shown.
fn withhold(run: &mut Run) -> Result<(), String> {
    let (shown_at, _) = run.loader("menu-shown", BOOT, "timeout=15")?;
    let (chosen_at, _) = run.loader("entry-chosen", secs(120), "local local-disk timeout")?;
    let took = chosen_at.saturating_sub(shown_at);
    if took < secs(14) || took > secs(25) {
        return Err(format!(
            "local disk chosen {took:?} after the menu was shown; its timeout is 15 s"
        ));
    }
    println!(
        "withheld report: local disk chosen {:.1}s after the menu was shown",
        took.as_secs_f64()
    );
    run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    Ok(())
}

/// Reports that keep failing end reporting, not the transport: the entry still comes over HTTP.
fn reports_fail(run: &mut Run) -> Result<(), String> {
    run.serial("loader-started", BOOT)?;
    let refused = |run: &Run| {
        run.seen
            .iter()
            .filter(|(_, e)| matches!(e, Ev::Serial(l) if l.starts_with("HARNESS refused report")))
            .count()
    };
    run.serial("reporting stops for this boot", BOOT)?;
    if refused(run) != 3 {
        return Err(format!(
            "{} reports refused before reporting stopped",
            refused(run)
        ));
    }
    run.serial("AGENT-PXE-TESTAPP options=chainload-ok", secs(180))?;
    let fetched = run
        .seen
        .iter()
        .any(|(_, e)| matches!(e, Ev::Get(t) if t == "/p/testapp.efi"));
    if !fetched {
        return Err(String::from("the image did not come over HTTP"));
    }
    if refused(run) != 3 {
        return Err(format!(
            "{} reports refused; reporting went on",
            refused(run)
        ));
    }
    Ok(())
}

/// A server that took the connection and closed it without answering is not unreachable: the
/// transport stays HTTP and the entry still comes over it.
fn report_closed(run: &mut Run) -> Result<(), String> {
    run.serial("HARNESS closed loader-started without a head", BOOT)?;
    run.serial("AGENT-PXE-TESTAPP options=chainload-ok", secs(180))?;
    let fetched = run
        .seen
        .iter()
        .any(|(_, e)| matches!(e, Ev::Get(t) if t == "/p/testapp.efi"));
    if !fetched {
        return Err(String::from("the image did not come over HTTP"));
    }
    let tftp = run.seen.iter().any(|(_, e)| {
        matches!(e, Ev::Serial(l) if l.contains("transport tftp") || l.contains("trying TFTP"))
    });
    if tftp {
        return Err(String::from("the transport moved to TFTP"));
    }
    Ok(())
}

/// An image that returns is released, and the menu comes back.
fn returns(run: &mut Run) -> Result<(), String> {
    run.loader("chainload", BOOT, "ret http://10.0.2.2/p/testapp.efi")?;
    run.serial("AGENT-PXE-TESTAPP options=return", secs(60))?;
    let (_, detail) = run.loader("error", secs(120), "ret image returned success")?;
    if !detail.contains("unloaded by the firmware") {
        return Err(format!(
            "returned image not released by the firmware: {detail}"
        ));
    }
    println!("returned image: {detail}");
    run.loader("menu-shown", secs(120), "auto=ret")?;
    run.loader("entry-chosen", secs(120), "local local-disk timeout")?;
    let (_, line) = run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    if line.contains("return") {
        return Err(String::from("the returning image ran again"));
    }
    Ok(())
}

/// A menu whose timeout is 0 has ended when it is shown: it boots local disk at once and no
/// long-poll starts, since every start is gated by the menu's deadline.
fn timeout_zero(run: &mut Run) -> Result<(), String> {
    // The menu's end refused its own reports; their console text reaches the next post.
    run.expect(
        "console text with the unposted menu-shown",
        secs(60),
        |e| match e {
            Ev::Console(c) if c.contains("menu-shown entries=2 timeout=0") => Some(()),
            _ => None,
        },
    )?;
    run.loader("entry-chosen", secs(60), "local local-disk timeout")?;
    run.loader("chainload", secs(60), "local-disk")?;
    run.serial("AGENT-PXE-TESTAPP options=", secs(120))?;
    run.never("a poll for a menu that had ended", |e| {
        matches!(e, Ev::PollOpen)
    })?;
    run.never(
        "reporting stopped",
        |e| matches!(e, Ev::Serial(l) if l.contains("reporting stops")),
    )
}

fn tftp(run: &mut Run) -> Result<(), String> {
    // Without an HTTP server nothing is posted; the serial console carries the steps.
    run.serial("transport tftp", BOOT)
        .or_else(|_| run.serial("trying TFTP", secs(5)))?;
    run.serial("chainload app tftp://10.0.2.2/testapp.efi", secs(120))?;
    run.serial("AGENT-PXE-TESTAPP options=chainload-ok", secs(120))?;
    let mut s = String::new();
    for (t, e) in &run.seen {
        if let Ev::Loader { kind, .. } = e {
            let _ = write!(s, "{kind}@{t:?} ");
        }
    }
    if s.is_empty() {
        Ok(())
    } else {
        Err(format!("events posted without a server: {s}"))
    }
}
