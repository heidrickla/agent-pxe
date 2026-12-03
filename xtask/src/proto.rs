//! The test-only peers in the namespaces: an address server playing the `UniFi` gateway's role,
//! a PXE client probe, a DHCP and Wake-on-LAN listener, and a UDP probe for the firewall. Each
//! prints one JSON line per thing it sees; each listening probe ends after its window.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pxe_dhcp::{Packet, build, opt, parse};
use pxe_model::Mac;
use pxe_net::sock;
use serde_json::json;

const BOOTREPLY: u8 = 2;
const LEASE_SECS: u32 = 3600;
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_LEASE_TIME: u8 = 51;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn mac_of(p: &Packet) -> Option<Mac> {
    p.chaddr.first_chunk::<6>().map(|m| Mac(*m))
}

/// A DHCP address server on `interface`: leases from `first..=last`, never a boot file, every
/// reply broadcast. Runs until killed; prints each request with its raw octets.
pub(crate) fn addr_server(
    interface: &str,
    server: Ipv4Addr,
    first: Ipv4Addr,
    last: Ipv4Addr,
) -> Result<(), String> {
    let socket = sock::udp(interface, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67))
        .map_err(|e| format!("{interface}: {e}"))?;
    let mut leases: BTreeMap<Mac, Ipv4Addr> = BTreeMap::new();
    let mut next = u32::from(first);
    let mut buf = [0u8; 4096];
    println!(
        "{}",
        json!({ "kind": "addr-server-ready", "interface": interface })
    );
    loop {
        let (n, _) = socket.recv_from(&mut buf).map_err(|e| e.to_string())?;
        let raw = buf.get(..n).unwrap_or_default();
        let Ok(request) = parse(raw) else { continue };
        let Some(mac) = mac_of(&request).filter(|_| request.op == 1) else {
            continue;
        };
        let kind = match opt::message_type(&request.options) {
            Some(opt::DISCOVER) => "discover",
            Some(opt::REQUEST) => "request",
            _ => continue,
        };
        println!(
            "{}",
            json!({ "kind": kind, "mac": mac.to_string(), "hex": hex(raw) })
        );
        // A REQUEST naming another server's offer is not ours to answer.
        if kind == "request"
            && request
                .options
                .get(opt::SERVER_ID)
                .is_some_and(|id| id != server.octets())
        {
            continue;
        }
        let lease = if let Some(l) = leases.get(&mac) {
            *l
        } else {
            if next > u32::from(last) {
                println!("{}", json!({ "kind": "pool-exhausted" }));
                continue;
            }
            let l = Ipv4Addr::from(next);
            next += 1;
            leases.insert(mac, l);
            l
        };
        let mut reply = Packet::empty();
        reply.op = BOOTREPLY;
        reply.htype = request.htype;
        reply.hlen = request.hlen;
        reply.xid = request.xid;
        reply.flags = request.flags;
        reply.chaddr = request.chaddr;
        reply.yiaddr = lease;
        let answer = if kind == "discover" {
            opt::OFFER
        } else {
            opt::ACK
        };
        reply.options.set(opt::MESSAGE_TYPE, [answer]);
        reply.options.set(opt::SERVER_ID, server.octets());
        reply.options.set(OPT_LEASE_TIME, LEASE_SECS.to_be_bytes());
        reply.options.set(OPT_SUBNET_MASK, [255, 255, 255, 0]);
        // The gateway's role: without a router or a name server the Debian installer stops at
        // a question. Nothing answers DNS here, so a lookup is refused at once.
        reply.options.set(OPT_ROUTER, server.octets());
        reply.options.set(OPT_DNS, server.octets());
        let bytes = build(&reply).map_err(|e| format!("{e:?}"))?;
        socket
            .send_to(&bytes, SocketAddrV4::new(Ipv4Addr::BROADCAST, 68))
            .map_err(|e| e.to_string())?;
        let sent = if answer == opt::OFFER { "offer" } else { "ack" };
        println!(
            "{}",
            json!({ "kind": sent, "mac": mac.to_string(), "yiaddr": lease.to_string() })
        );
    }
}

/// A fresh transaction id from the clock and the process id.
fn xid() -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    nanos ^ std::process::id().rotate_left(16)
}

/// An EDK2-like x64 UEFI PXE DISCOVER.
fn discover(mac: Mac, xid: u32) -> Result<Vec<u8>, String> {
    let mut p = Packet::empty();
    p.op = 1;
    p.htype = 1;
    p.hlen = 6;
    p.xid = xid;
    p.flags = 0x8000;
    if let Some(c) = p.chaddr.get_mut(..6) {
        c.copy_from_slice(&mac.0);
    }
    p.options.set(opt::MESSAGE_TYPE, [opt::DISCOVER]);
    p.options
        .set(opt::PARAMETER_REQUEST_LIST, [1, 3, 6, 43, 60, 66, 67, 97]);
    p.options
        .set(opt::VENDOR_CLASS, "PXEClient:Arch:00007:UNDI:003016");
    p.options.set(opt::CLIENT_ARCH, [0, 7]);
    p.options.set(opt::CLIENT_NDI, [1, 3, 16]);
    let mut uuid = vec![0u8];
    uuid.extend_from_slice(&[0x11; 10]);
    uuid.extend_from_slice(&mac.0);
    p.options.set(opt::CLIENT_MACHINE_ID, uuid);
    build(&p).map_err(|e| format!("{e:?}"))
}

/// Receives on `socket` until `window` passes, calling `each` per datagram.
fn listen(
    socket: &UdpSocket,
    window: Duration,
    mut each: impl FnMut(&[u8], SocketAddr),
) -> Result<(), String> {
    let deadline = Instant::now() + window;
    let mut buf = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        socket
            .set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => each(buf.get(..n).unwrap_or_default(), from),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// On `interface`'s port 68: with `mac`, sends a PXE DISCOVER first; then prints every DHCP
/// reply seen within `window`, marking those for its own transaction.
pub(crate) fn dhcp_probe(
    interface: &str,
    mac: Option<Mac>,
    window: Duration,
) -> Result<(), String> {
    let socket = sock::udp(interface, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68))
        .map_err(|e| format!("{interface}: {e}"))?;
    let sent = if let Some(mac) = mac {
        let x = xid();
        socket
            .send_to(
                &discover(mac, x)?,
                SocketAddrV4::new(Ipv4Addr::BROADCAST, 67),
            )
            .map_err(|e| e.to_string())?;
        println!(
            "{}",
            json!({ "kind": "discover-sent", "interface": interface, "xid": x })
        );
        Some(x)
    } else {
        println!(
            "{}",
            json!({ "kind": "dhcp-listening", "interface": interface })
        );
        None
    };
    listen(&socket, window, |bytes, from| {
        let Ok(p) = parse(bytes) else { return };
        let text = |code| {
            p.options
                .get(code)
                .map(|v| String::from_utf8_lossy(v).into_owned())
        };
        println!(
            "{}",
            json!({
                "kind": "dhcp-reply",
                "interface": interface,
                "from": from.to_string(),
                "xid": p.xid,
                "mine": sent == Some(p.xid),
                "message_type": opt::message_type(&p.options),
                "yiaddr": p.yiaddr.to_string(),
                "siaddr": p.siaddr.to_string(),
                "server_id": p.options.get(opt::SERVER_ID).and_then(|v| <[u8; 4]>::try_from(v).ok()).map(|o| Ipv4Addr::from(o).to_string()),
                "vendor_class": text(opt::VENDOR_CLASS),
                "file": text(opt::BOOTFILE_NAME),
            })
        );
    })
}

/// Prints every Wake-on-LAN magic packet arriving on `interface`'s UDP port 9 within `window`.
/// Prints each syslog datagram on UDP 514 as a line, for the window: where the Debian
/// installer's own log goes in the end-to-end install (`log_host` names the test gateway).
pub(crate) fn syslog_sink(interface: &str, window: Duration) -> Result<(), String> {
    let socket = sock::udp(interface, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 514))
        .map_err(|e| format!("{interface}: {e}"))?;
    println!(
        "{}",
        json!({ "kind": "syslog-listening", "interface": interface })
    );
    listen(&socket, window, |bytes, _| {
        println!("{}", String::from_utf8_lossy(bytes).trim_end());
    })
}

pub(crate) fn wol_listen(interface: &str, window: Duration) -> Result<(), String> {
    let socket = sock::udp(
        interface,
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, pxe_net::wol::PORT),
    )
    .map_err(|e| format!("{interface}: {e}"))?;
    println!(
        "{}",
        json!({ "kind": "wol-listening", "interface": interface })
    );
    listen(&socket, window, |bytes, from| {
        let mac = bytes
            .get(6..12)
            .and_then(|m| <[u8; 6]>::try_from(m).ok())
            .map(Mac)
            .filter(|m| pxe_net::magic_packet(*m) == bytes);
        println!(
            "{}",
            json!({ "kind": "wol-seen", "interface": interface, "from": from.to_string(), "mac": mac.map(|m| m.to_string()) })
        );
    })
}

/// Sends a TFTP read request from `interface` to `to` and reports whether anything answers
/// within `window`: `reply` or `silent`.
pub(crate) fn udp_probe(interface: &str, to: SocketAddrV4, window: Duration) -> Result<(), String> {
    let socket = sock::udp(interface, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| format!("{interface}: {e}"))?;
    let mut rrq = vec![0, 1];
    rrq.extend_from_slice(b"agent-pxe-probe\0octet\0");
    socket.send_to(&rrq, to).map_err(|e| e.to_string())?;
    let mut answered = None;
    listen(&socket, window, |_, from| {
        answered.get_or_insert(from);
    })?;
    println!(
        "{}",
        json!({
            "kind": "udp-probe",
            "interface": interface,
            "to": to.to_string(),
            "outcome": if answered.is_some() { "reply" } else { "silent" },
            "from": answered.map(|a| a.to_string()),
        })
    );
    Ok(())
}

/// A TFTP read request and an HTTP GET from `interface`'s address to `server`, each reported
/// as one line: TFTP `reply` or `silent`; HTTP `reply` (with the status line), `closed-empty`
/// (accepted, then closed with no byte), `reset` or `silent` (no handshake within `window`).
pub(crate) fn boot_probe(
    interface: &str,
    server: Ipv4Addr,
    tftp_path: &str,
    http_path: &str,
    window: Duration,
) -> Result<(), String> {
    use std::io::{Read as _, Write as _};
    let socket = sock::udp(interface, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| format!("{interface}: {e}"))?;
    let mut rrq = vec![0, 1];
    rrq.extend_from_slice(tftp_path.as_bytes());
    rrq.extend_from_slice(b"\0octet\0");
    socket
        .send_to(&rrq, SocketAddrV4::new(server, 69))
        .map_err(|e| e.to_string())?;
    let mut answered = None;
    listen(&socket, window, |bytes, from| {
        answered.get_or_insert((from, bytes.len()));
    })?;
    println!(
        "{}",
        json!({
            "kind": "tftp-probe",
            "outcome": if answered.is_some() { "reply" } else { "silent" },
            "from": answered.map(|a| a.0.to_string()),
            "octets": answered.map(|a| a.1),
        })
    );
    let to = SocketAddr::V4(SocketAddrV4::new(server, 80));
    let (outcome, first) = match std::net::TcpStream::connect_timeout(&to, window) {
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => ("reset", String::new()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            ("silent", String::new())
        }
        Err(e) => return Err(format!("connect {to}: {e}")),
        Ok(mut s) => {
            s.set_read_timeout(Some(window))
                .map_err(|e| e.to_string())?;
            s.set_write_timeout(Some(window))
                .map_err(|e| e.to_string())?;
            // The write may fail once the server has closed; what counts is what comes back.
            let _ = s.write_all(
                format!("GET {http_path} HTTP/1.1\r\nHost: {server}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
            let mut got = Vec::new();
            let _ = s.take(4096).read_to_end(&mut got);
            if got.is_empty() {
                ("closed-empty", String::new())
            } else {
                let text = String::from_utf8_lossy(&got).into_owned();
                ("reply", text.lines().next().unwrap_or_default().to_owned())
            }
        }
    };
    println!(
        "{}",
        json!({ "kind": "http-probe", "outcome": outcome, "status_line": first })
    );
    Ok(())
}

/// A TFTP read held between two blocks: block 1 is acknowledged, block 2 received, then
/// `tftp-paused` is printed and the probe waits `pause` (the scenario changes the neighbour
/// entry meanwhile), discards whatever arrived, acknowledges block 2 and counts the DATA
/// packets that arrive within `window`. One `tftp-hold` line reports the count.
pub(crate) fn tftp_hold(
    interface: &str,
    server: Ipv4Addr,
    path: &str,
    pause: Duration,
    window: Duration,
) -> Result<(), String> {
    use std::io::Write as _;
    let socket = sock::udp(interface, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| format!("{interface}: {e}"))?;
    let rrq = read_request(path);
    socket
        .set_read_timeout(Some(RETRANSMIT))
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1024];
    let mut block = |want: u16| -> Result<SocketAddr, String> {
        loop {
            let (n, from) = socket
                .recv_from(&mut buf)
                .map_err(|e| format!("block {want}: {e}"))?;
            let [hi, lo] = want.to_be_bytes();
            if n >= 4 && buf.get(..4) == Some(&[0, 3, hi, lo][..]) {
                return Ok(from);
            }
        }
    };
    // As a firmware client does, the request is sent again when no block 1 comes.
    let mut tid = Err(String::new());
    for _ in 0..REQUESTS {
        socket
            .send_to(&rrq, SocketAddrV4::new(server, 69))
            .map_err(|e| e.to_string())?;
        tid = block(1);
        if tid.is_ok() {
            break;
        }
    }
    let tid = tid?;
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    socket
        .send_to(&[0, 4, 0, 1], tid)
        .map_err(|e| e.to_string())?;
    let tid = block(2)?;
    println!(
        "{}",
        json!({ "kind": "tftp-paused", "from": tid.to_string() })
    );
    let _ = std::io::stdout().flush();
    std::thread::sleep(pause);
    socket.set_nonblocking(true).map_err(|e| e.to_string())?;
    let mut discarded = 0;
    while socket.recv_from(&mut buf).is_ok() {
        discarded += 1;
    }
    socket.set_nonblocking(false).map_err(|e| e.to_string())?;
    socket
        .send_to(&[0, 4, 0, 2], tid)
        .map_err(|e| e.to_string())?;
    let mut after = 0;
    listen(&socket, window, |bytes, _| {
        if bytes.get(..2) == Some(&[0, 3]) {
            after += 1;
        }
    })?;
    println!(
        "{}",
        json!({ "kind": "tftp-hold", "discarded": discarded, "after": after })
    );
    Ok(())
}

/// How long a probe waits for block 1 before it sends its read request again, and how many
/// times it sends it.
const RETRANSMIT: Duration = Duration::from_secs(1);
const REQUESTS: u32 = 4;

/// A TFTP read request for `path` in octet mode.
fn read_request(path: &str) -> Vec<u8> {
    let mut rrq = vec![0, 1];
    rrq.extend_from_slice(path.as_bytes());
    rrq.extend_from_slice(b"\0octet\0");
    rrq
}

/// The wall clock in milliseconds since the epoch; the namespaces share one clock.
pub(crate) fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A TFTP transfer acknowledged one block per `gap`, so it stays in flight. Prints
/// `tftp-slow-started` once block 3 has arrived, then, when `window` ends, the blocks received,
/// the wall-clock time of the last DATA and whether the transfer completed.
pub(crate) fn tftp_slow(
    interface: &str,
    server: Ipv4Addr,
    path: &str,
    gap: Duration,
    window: Duration,
) -> Result<(), String> {
    use std::io::Write as _;
    let socket = sock::udp(interface, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| format!("{interface}: {e}"))?;
    let rrq = read_request(path);
    let mut sent = 0;
    let mut resend = Instant::now();
    let mut want: u16 = 1;
    let mut last_ms = 0u64;
    let mut complete = false;
    let mut pending: Option<(Instant, SocketAddr, u16)> = None;
    let deadline = Instant::now() + window;
    let mut buf = [0u8; 1024];
    while !complete {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        // Until block 1 comes the request is sent again each `RETRANSMIT`, as firmware does.
        if want == 1 && now >= resend && sent < REQUESTS {
            socket
                .send_to(&rrq, SocketAddrV4::new(server, 69))
                .map_err(|e| e.to_string())?;
            sent += 1;
            resend = now + RETRANSMIT;
        }
        // The next acknowledgement is due at its time; until then, and after, read.
        let wake = pending.map_or(deadline, |(due, _, _)| due.min(deadline));
        let wake = if want == 1 { wake.min(resend) } else { wake };
        if let Some((due, to, block)) = pending
            && now >= due
        {
            let [hi, lo] = block.to_be_bytes();
            socket
                .send_to(&[0, 4, hi, lo], to)
                .map_err(|e| e.to_string())?;
            pending = None;
            continue;
        }
        let left = wake
            .saturating_duration_since(now)
            .max(Duration::from_millis(1));
        socket
            .set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                let [hi, lo] = want.to_be_bytes();
                if n >= 4 && buf.get(..4) == Some(&[0, 3, hi, lo][..]) {
                    last_ms = epoch_ms();
                    if want == 3 {
                        println!("{}", json!({ "kind": "tftp-slow-started" }));
                        let _ = std::io::stdout().flush();
                    }
                    complete = n < 4 + 512;
                    pending = Some((Instant::now() + gap, from, want));
                    want = want.wrapping_add(1);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    println!(
        "{}",
        json!({
            "kind": "tftp-slow",
            "blocks": want.saturating_sub(1),
            "last_ms": last_ms,
            "complete": complete,
        })
    );
    Ok(())
}

/// One frame's IPv4 facts, for the capture.
struct Frame {
    dst: [u8; 6],
    src_ip: Option<Ipv4Addr>,
    dst_ip: Option<Ipv4Addr>,
    kind: &'static str,
    ports: Option<(u16, u16)>,
    chaddr: Option<[u8; 6]>,
    payload: usize,
}

/// Reads an Ethernet frame: ARP, or IPv4 with its UDP or TCP ports, a BOOTP reply's client
/// hardware address and the transport payload length.
fn frame(b: &[u8]) -> Option<Frame> {
    let dst: [u8; 6] = b.get(0..6)?.try_into().ok()?;
    let ethertype = u16::from_be_bytes(b.get(12..14)?.try_into().ok()?);
    let ip4 = |r: std::ops::Range<usize>| -> Option<Ipv4Addr> {
        let o: [u8; 4] = b.get(r)?.try_into().ok()?;
        Some(Ipv4Addr::from(o))
    };
    match ethertype {
        0x0806 => Some(Frame {
            dst,
            src_ip: ip4(28..32),
            dst_ip: ip4(38..42),
            kind: "arp",
            ports: None,
            chaddr: b.get(32..38).and_then(|m| m.try_into().ok()),
            payload: 0,
        }),
        0x0800 => {
            let ihl = usize::from(b.get(14)? & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes(b.get(16..18)?.try_into().ok()?));
            let proto = *b.get(23)?;
            let t = 14 + ihl;
            let port = |at: usize| -> Option<u16> {
                Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
            };
            let (kind, ports, header) = match proto {
                17 => ("udp", Some((port(t)?, port(t + 2)?)), 8),
                6 => (
                    "tcp",
                    Some((port(t)?, port(t + 2)?)),
                    usize::from(b.get(t + 12)? >> 4) * 4,
                ),
                1 => ("icmp", None, 0),
                _ => ("ipv4", None, 0),
            };
            let chaddr = match ports {
                Some((67 | 4011, 68 | 4011)) => b
                    .get(t + 8 + 28..t + 8 + 34)
                    .and_then(|m| m.try_into().ok()),
                _ => None,
            };
            Some(Frame {
                dst,
                src_ip: ip4(26..30),
                dst_ip: ip4(30..34),
                kind,
                ports,
                chaddr,
                payload: total.saturating_sub(ihl + header),
            })
        }
        _ => None,
    }
}

/// Captures, on `interface` in this namespace, every frame the host sends out of it whose
/// sender is `server` (IPv4 source or ARP sender address), for `window`. Each is one line,
/// marked `toward` when it is addressed to `watch`: its destination MAC, a BOOTP reply's
/// client hardware address, or an ARP reply's target.
pub(crate) fn capture(
    interface: &str,
    server: Ipv4Addr,
    watch: Mac,
    window: Duration,
) -> Result<(), String> {
    use nix::sys::socket::{
        AddressFamily, SockFlag, SockProtocol, SockType, SockaddrStorage, recvfrom, setsockopt,
        socket, sockopt,
    };
    use std::os::fd::AsRawFd as _;
    let index =
        nix::net::if_::if_nametoindex(interface).map_err(|e| format!("{interface}: {e}"))?;
    let fd = socket(
        AddressFamily::Packet,
        SockType::Raw,
        SockFlag::empty(),
        SockProtocol::EthAll,
    )
    .map_err(|e| format!("packet socket: {e}"))?;
    println!(
        "{}",
        json!({ "kind": "capture-ready", "interface": interface })
    );
    let deadline = Instant::now() + window;
    let mut buf = vec![0u8; 65_536];
    let (mut seen, mut toward) = (0u64, 0u64);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let tick = left.min(Duration::from_millis(500));
        setsockopt(
            &fd,
            sockopt::ReceiveTimeout,
            &nix::sys::time::TimeVal::new(
                i64::try_from(tick.as_secs()).unwrap_or(0),
                i64::from(tick.subsec_micros()),
            ),
        )
        .map_err(|e| e.to_string())?;
        let (n, from) = match recvfrom::<SockaddrStorage>(fd.as_raw_fd(), &mut buf) {
            Ok(got) => got,
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(e.to_string()),
        };
        let Some(link) = from.as_ref().and_then(|f| f.as_link_addr()) else {
            continue;
        };
        // PACKET_OUTGOING: a frame this host sends out of the port, toward the guest.
        if link.ifindex() != usize::try_from(index).unwrap_or(0) || link.pkttype() != 4 {
            continue;
        }
        let Some(f) = buf.get(..n).and_then(frame) else {
            continue;
        };
        if f.src_ip != Some(server) {
            continue;
        }
        seen += 1;
        let at = f.dst == watch.0 || f.chaddr == Some(watch.0);
        toward += u64::from(at);
        println!(
            "{}",
            json!({
                "kind": "frame",
                "proto": f.kind,
                "dst_mac": Mac(f.dst).to_string(),
                "dst_ip": f.dst_ip.map(|a| a.to_string()),
                "ports": f.ports,
                "chaddr": f.chaddr.map(|m| Mac(m).to_string()),
                "payload": f.payload,
                "toward": at,
            })
        );
    }
    println!(
        "{}",
        json!({ "kind": "capture-done", "interface": interface, "from_server": seen, "toward": toward })
    );
    Ok(())
}
