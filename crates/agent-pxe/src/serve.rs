//! The listeners (SPEC Multi-homing invariants): per served interface, UDP 67, 4011, 69 and
//! 514 and TCP HTTP, each bound to the interface with `SO_BINDTODEVICE`, and a thread for each.
//! The protected list is read before any listener opens. With an answer-only list the
//! loaded ruleset is compared with the rendered one before any socket is bound, and again
//! every `firewall::RECHECK`. A supervisor watches that and the event writer: on a lost
//! ruleset or a failed writer it revokes the server's permission to answer, which every send
//! path asks before each write, then stops the listeners, then flushes the events, and the
//! server exits failed. A listener that ends with an error or panics does the same: a server
//! answering on some protocols and not others is a degraded state nobody sees, and systemd's
//! restart brings it back whole.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use pxe_model::ProtectedList;
use pxe_net::sock;
use serde_json::json;
use served_root::{ServedRoot, Site};

use crate::admission::{Admit, Drops, Identities, Revocation};
use crate::config::{Config, Interface};
use crate::content::{Generated, NoReports, Sink};
use crate::dhcp::Listener;
use crate::events::{Closed, EventLog, Events, Health, QUEUE, Queued, STALLED_AFTER};
use crate::firewall;
use crate::host::{Gate, Host, Kernel};

const DHCP: u16 = 67;
const PROXY: u16 = 4011;
const TFTP: u16 = 69;
const SYSLOG: u16 = 514;

/// Set only after a service failure has revoked answering; otherwise the server runs until
/// it is signalled, and holds no state a signal could lose.
static STOP: AtomicBool = AtomicBool::new(false);

/// How often the supervisor looks at the event writer.
const SUPERVISE: Duration = Duration::from_millis(250);

/// How long the event writer gets to write what it holds when the server stops itself.
const FLUSH: Duration = Duration::from_secs(2);

fn any(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)
}

/// Shared by every interface.
struct Common {
    config: Config,
    host: Arc<dyn Host>,
    events: Arc<dyn Events>,
    policy: Arc<pxe_model::PolicySnapshot>,
    roots: Vec<(String, ServedRoot)>,
    configs: Arc<Vec<crate::config::VendorConfig>>,
    drops: Arc<Drops>,
    identities: Arc<Identities>,
    /// The next transfer port to try first, rotating through `TRANSFER_PORTS`.
    next_port: Arc<AtomicU16>,
    revocation: Arc<Revocation>,
    queue: Arc<Queued>,
    /// The service failure that stopped the server, once there is one.
    fault: std::sync::Mutex<Option<String>>,
}

/// The loaded ruleset against the rendered one, read through nft within its bound (SPEC
/// Answer-only list).
fn ruleset(config: &Config) -> Result<String, String> {
    let address = |n: &str| pxe_net::iface::ipv4_address(n).ok().flatten();
    firewall::verify(
        config,
        &address,
        pxe_net::ruleset::read_loaded(firewall::READ_BOUND),
    )
}

/// Runs the server until the process ends, or until a service failure stops it. The exit
/// is a failure unless the event writer drained everything it held.
pub fn serve(config: Config) -> Result<(), String> {
    let log = Arc::new(
        EventLog::open(&config.log_dir, true)
            .map_err(|e| format!("event log in {}: {e}", config.log_dir.display()))?,
    );
    let queue = Arc::new(Queued::new(log, QUEUE));
    let result = run(config, queue.clone());
    let closed = queue.close(FLUSH);
    let lost = queue.lost();
    match (result, closed) {
        (Err(e), Closed::Completed) => Err(e),
        (Err(e), c) => Err(format!(
            "{e}; the event log closed {c:?} with {lost} events lost"
        )),
        (Ok(()), Closed::Completed) if queue.health() == Health::Closed => Ok(()),
        (Ok(()), c) => Err(format!(
            "the event log closed {c:?} ({:?}) with {lost} events lost",
            queue.health()
        )),
    }
}

fn run(config: Config, queue: Arc<Queued>) -> Result<(), String> {
    let events: Arc<dyn Events> = queue.clone();
    // Every configuration has an answer-only list, which the ruleset enforces first; no
    // socket is bound until the loaded table is the rendered one.
    if let Err(e) = ruleset(&config) {
        events.emit("firewall-refused", None, None, json!({ "reason": e }));
        return Err(format!("ruleset: {e}"));
    }
    let policy = Arc::new(config.policy());
    let protected = match &policy.policy().protected {
        ProtectedList::Readable(entries) => json!({ "readable": true, "entries": entries.len() }),
        ProtectedList::Unreadable(reason) => json!({ "readable": false, "reason": reason }),
    };
    let mut roots = Vec::new();
    for m in &config.mounts {
        let root = ServedRoot::new(&m.dir)
            .map_err(|e| format!("mount {} at {}: {e}", m.dir.display(), m.prefix))?;
        roots.push((m.prefix.clone(), root));
    }
    let names: Vec<&str> = config.interfaces.iter().map(|i| i.name.as_str()).collect();
    events.emit(
        "server-started",
        None,
        None,
        json!({ "interfaces": names, "protected": protected, "hold": policy.policy().hold }),
    );
    let host: Arc<dyn Host> = Arc::new(Kernel::new(names.iter().copied()));
    let common = Arc::new(Common {
        configs: Arc::new(config.vendor_configs.clone()),
        config,
        host,
        events,
        policy,
        roots,
        drops: Arc::new(Drops::default()),
        identities: Arc::new(Identities::default()),
        next_port: Arc::new(AtomicU16::new(*pxe_net::firewall::TRANSFER_PORTS.start())),
        revocation: Arc::new(Revocation::default()),
        queue,
        fault: std::sync::Mutex::new(None),
    });
    let mut threads = Vec::new();
    for iface in &common.config.interfaces {
        match open(&common, iface) {
            Ok(mut started) => threads.append(&mut started),
            Err(e) => common.events.emit(
                "interface-error",
                Some(&iface.name),
                None,
                json!({ "error": e }),
            ),
        }
    }
    if threads.is_empty() {
        return Err("no served interface could be opened".to_owned());
    }
    supervise(&common);
    ready();
    for t in threads {
        let _ = t.join();
    }
    match common.fault.lock().ok().and_then(|f| f.clone()) {
        Some(fault) => Err(fault),
        None if STOP.load(Ordering::SeqCst) => Err("stopped by a service failure".to_owned()),
        None => Ok(()),
    }
}

/// Tells systemd that the listeners are open (`sd_notify(3)`), so starting the unit fails when
/// they do not open. Outside systemd there is nobody to tell.
fn ready() {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let told = match path.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(&path),
    }
    .and_then(|to| UnixDatagram::unbound()?.send_to_addr(b"READY=1", &to));
    if let Err(e) = told {
        eprintln!("agent-pxe: cannot tell systemd that it is ready: {e}");
    }
}

/// Stops the server for a service failure: answering is revoked first, so every in-flight
/// transfer and response stops at its next write; then the listeners stop within their poll
/// bound; the events are flushed once they have.
fn fail(common: &Common, kind: &str, reason: &str) {
    common.revocation.revoke();
    eprintln!("agent-pxe: {kind}: {reason}");
    common
        .events
        .emit(kind, None, None, json!({ "reason": reason }));
    if let Ok(mut f) = common.fault.lock() {
        f.get_or_insert(format!("{kind}: {reason}"));
    }
    STOP.store(true, Ordering::SeqCst);
}

/// Watches the event writer every `SUPERVISE` and the loaded ruleset every `RECHECK` (each read bounded by `READ_BOUND`). The first failure stops the
/// server: an unaudited boot server must not serve, nor one without its ruleset.
fn supervise(common: &Arc<Common>) {
    let common = common.clone();
    std::thread::spawn(move || {
        let mut checked = std::time::Instant::now();
        while !STOP.load(Ordering::SeqCst) {
            std::thread::sleep(SUPERVISE);
            // A stop during the sleep closes the queue; closed is not a fault then.
            if STOP.load(Ordering::SeqCst) {
                break;
            }
            if let Some(fault) = common.queue.fault(STALLED_AFTER) {
                return fail(&common, "event-log-failed", &fault);
            }
            if checked.elapsed() >= firewall::RECHECK {
                checked = std::time::Instant::now();
                if let Err(e) = ruleset(&common.config) {
                    return fail(&common, "firewall-lost", &e);
                }
            }
        }
    });
}

/// Runs one listener on its own thread. A listener returns only once the server is stopping;
/// one that ends with an error or panics hands `failed` the reason, which stops the server.
fn spawn(
    interface: &str,
    port: u16,
    run: impl FnOnce() -> std::io::Result<()> + Send + 'static,
    failed: impl FnOnce(String) + Send + 'static,
) -> JoinHandle<()> {
    let name = interface.to_owned();
    std::thread::spawn(move || {
        let reason = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
            Ok(Ok(())) => return,
            Ok(Err(e)) => format!("{name} port {port}: {e}"),
            Err(_) => format!("{name} port {port}: the listener panicked"),
        };
        failed(reason);
    })
}

/// What a listener of `common` calls when it fails: the server stops as for a lost ruleset.
fn stops(common: &Arc<Common>) -> impl FnOnce(String) + Send + 'static {
    let common = common.clone();
    move |reason| fail(&common, "listener-failed", &reason)
}

/// Opens every socket of one interface, then starts its threads; a socket that does not open
/// leaves the whole interface unserved.
fn open(common: &Arc<Common>, iface: &Interface) -> Result<Vec<JoinHandle<()>>, String> {
    let name = iface.name.clone();
    let bind = |port: u16| sock::udp(&name, any(port)).map_err(|e| format!("UDP {port}: {e}"));
    let dhcp = bind(DHCP)?;
    let proxy = bind(PROXY)?;
    let tftp = bind(TFTP)?;
    let syslog = bind(SYSLOG)?;
    let http_port = common.config.http_port;
    let http =
        sock::tcp_listener(&name, any(http_port)).map_err(|e| format!("TCP {http_port}: {e}"))?;

    let gate = Arc::new(Gate::new(&name));
    let sink = Arc::new(Sink {
        interface: name.clone(),
        host: common.host.clone(),
        events: common.events.clone(),
    });
    let mut site = Site::new(Arc::new(Generated {
        interface: name.clone(),
        configs: common.configs.clone(),
        http_port,
        host: common.host.clone(),
    }));
    for (prefix, root) in &common.roots {
        site = site
            .mount(prefix, root.clone())
            .map_err(|e| format!("mount {prefix}: {e}"))?;
    }
    let site = Arc::new(site);

    let mut threads = Vec::new();
    for (socket, role) in [(dhcp, DHCP), (proxy, PROXY)] {
        let listener = Listener {
            socket,
            interface: name.clone(),
            role,
            gate: gate.clone(),
            host: common.host.clone(),
            policy: common.policy.clone(),
            events: common.events.clone(),
            drops: common.drops.clone(),
            identities: common.identities.clone(),
            revocation: common.revocation.clone(),
        };
        threads.push(spawn(
            &name,
            role,
            move || listener.run(&STOP),
            stops(common),
        ));
    }

    // Each transfer gets its own socket on the interface's current address and a port of
    // the transfer range, which the ruleset guards by MAC ahead of established (SPEC TFTP).
    let host = common.host.clone();
    let n = name.clone();
    let next = common.next_port.clone();
    let transfer = Arc::new(move || {
        let addr = host.address(&n).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no interface address")
        })?;
        let ports = pxe_net::firewall::TRANSFER_PORTS;
        let first = next.fetch_add(1, Ordering::SeqCst);
        let socket = sock::udp_transfer(&n, addr, ports.clone(), first)?;
        if let Ok(local) = socket.local_addr() {
            let after = local.port().checked_add(1).filter(|p| ports.contains(p));
            next.store(after.unwrap_or(*ports.start()), Ordering::SeqCst);
        }
        Ok(socket)
    });
    let tftp = pxe_tftp::Server::new(
        tftp,
        transfer,
        site.clone(),
        common.config.tftp,
        common.config.tftp_transfers,
        sink.clone(),
    )
    .map_err(|e| format!("tftp: {e}"))?
    .with_admission(admission(common, &name, "tftp"));
    threads.push(spawn(&name, TFTP, move || tftp.run(&STOP), stops(common)));

    let http = pxe_http::Server::new(
        http,
        site,
        Arc::new(NoReports),
        common.config.http_config(),
        sink,
    )
    .map_err(|e| format!("http: {e}"))?
    .with_admission(admission(common, &name, "http"));
    threads.push(spawn(
        &name,
        http_port,
        move || http.run(&STOP),
        stops(common),
    ));
    threads.push(spawn(&name, SYSLOG, move || drain(&syslog), stops(common)));
    common.events.emit(
        "interface-opened",
        Some(&name),
        None,
        json!({ "vlan": iface.vlan, "address": common.host.address(&name).map(|a| a.to_string()) }),
    );
    Ok(threads)
}

/// The admission TFTP or HTTP asks before reading a peer's request and before each send
/// (SPEC Answer-only list): the peer's MAC from the neighbour table of this interface, then
/// the same policy decision the DHCP listener makes.
fn admission(
    common: &Common,
    interface: &str,
    protocol: &'static str,
) -> Arc<dyn Fn(std::net::SocketAddr, std::time::Instant) -> bool + Send + Sync> {
    let admit = Admit {
        interface: interface.to_owned(),
        protocol,
        host: common.host.clone(),
        policy: common.policy.clone(),
        identities: common.identities.clone(),
        events: common.events.clone(),
        drops: common.drops.clone(),
        revocation: common.revocation.clone(),
    };
    Arc::new(move |peer, by| admit.admit(peer, by))
}

/// Syslog is attributed to jobs from milestone 10; until then every datagram is dropped. Like
/// every listener it looks at the stop flag at least every 250 ms.
fn drain(socket: &UdpSocket) -> std::io::Result<()> {
    let mut buf = [0u8; 2048];
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    while !STOP.load(Ordering::SeqCst) {
        match socket.recv_from(&mut buf) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::spawn;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    /// The reason a listener thread hands on, if any, once it has ended.
    fn ended(run: impl FnOnce() -> std::io::Result<()> + Send + 'static) -> Option<String> {
        let (tx, rx) = channel();
        spawn("br-a", 67, run, move |reason| tx.send(reason).unwrap())
            .join()
            .unwrap();
        rx.recv_timeout(Duration::from_secs(1)).ok()
    }

    /// A listener that dies stops the server (answering on some protocols and not others is a
    /// degraded state nobody sees); one that returns because the server is stopping does not.
    #[test]
    fn a_listener_that_fails_or_panics_stops_the_server() {
        let failed = ended(|| Err(std::io::Error::from_raw_os_error(9))).unwrap();
        assert!(
            failed.contains("br-a port 67") && failed.contains("os error 9"),
            "{failed}"
        );
        let panicked = ended(|| panic!("listener bug")).unwrap();
        assert!(panicked.contains("panicked"), "{panicked}");
        assert_eq!(ended(|| Ok(())), None);
    }
}
