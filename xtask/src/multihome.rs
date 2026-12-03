//! `cargo xtask e2e multihome` (PLAN milestone 5): two bridges as two VLANs in a server
//! namespace, an address server for each in a gateway namespace and a PXE client probe for each
//! in a client namespace, no link to anything else.
//!
//! ```text
//! pxe-e2e-gw          pxe-e2e (agent-pxe)                pxe-e2e-cl, pxe-e2e-pr
//! gw-a 192.0.2.254 -- br-a 192.0.2.1/24      -- cl-a; pr-a 192.0.2.50
//! gw-b 198.51.100.254 -- br-b 198.51.100.1/24 -- cl-b
//! ```

// serde_json's `Value` indexing yields `Null` for a missing key and cannot panic.
#![allow(clippy::indexing_slicing)]

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::lab::{self, Lab, Proc};
use crate::proto;
use crate::report::Checks;

pub(crate) const SERVER_NS: &str = "pxe-e2e";
pub(crate) const GW_NS: &str = "pxe-e2e-gw";
const CLIENT_NS: &str = "pxe-e2e-cl";
/// The probe interface's own namespace: its address must not be the source the kernel picks
/// for the client probes' DISCOVERs, which a client with no address sends from 0.0.0.0.
const PROBE_NS: &str = "pxe-e2e-pr";

/// One test VLAN.
struct Segment {
    tag: char,
    vlan: u16,
    server: Ipv4Addr,
    gateway: Ipv4Addr,
    first: Ipv4Addr,
    last: Ipv4Addr,
    client_mac: &'static str,
}

impl Segment {
    fn bridge(&self) -> String {
        format!("br-{}", self.tag)
    }
    fn end(&self, role: &str) -> String {
        format!("{role}-{}", self.tag)
    }
    fn port(&self, role: &str) -> String {
        format!("{role}-{}-p", self.tag)
    }
}

const A: Segment = Segment {
    tag: 'a',
    vlan: 51,
    server: Ipv4Addr::new(192, 0, 2, 1),
    gateway: Ipv4Addr::new(192, 0, 2, 254),
    first: Ipv4Addr::new(192, 0, 2, 100),
    last: Ipv4Addr::new(192, 0, 2, 150),
    client_mac: "52:54:00:e2:e0:0a",
};

const B: Segment = Segment {
    tag: 'b',
    vlan: 52,
    server: Ipv4Addr::new(198, 51, 100, 1),
    gateway: Ipv4Addr::new(198, 51, 100, 254),
    first: Ipv4Addr::new(198, 51, 100, 100),
    last: Ipv4Addr::new(198, 51, 100, 150),
    client_mac: "52:54:00:e2:e0:0b",
};

const STAGE: &str = "fs/x64-uefi/pxe-loader.efi";
/// How long a probe listens for replies.
const WINDOW: Duration = Duration::from_secs(3);

/// Builds the namespaces, bridges and veth pairs.
fn topology() -> Result<(), String> {
    for ns in [SERVER_NS, GW_NS, CLIENT_NS, PROBE_NS] {
        lab::namespace(ns)?;
    }
    for v in [&A, &B] {
        let br = v.bridge();
        lab::bridge(SERVER_NS, &br, &format!("{}/24", v.server))?;
        lab::veth(SERVER_NS, &br, &v.port("gw"), GW_NS, &v.end("gw"))?;
        lab::ip(&[
            "-n",
            GW_NS,
            "addr",
            "add",
            &format!("{}/24", v.gateway),
            "dev",
            &v.end("gw"),
        ])?;
        lab::veth(SERVER_NS, &br, &v.port("cl"), CLIENT_NS, &v.end("cl"))?;
        // The probe's frames carry the MAC its DISCOVER names, as a real client's do; the
        // answer-only ruleset matches the frame's source.
        lab::ip(&[
            "-n",
            CLIENT_NS,
            "link",
            "set",
            &v.end("cl"),
            "address",
            v.client_mac,
        ])?;
    }
    // The firewall probe: an address on VLAN A, routed to VLAN B through the server.
    lab::veth(
        SERVER_NS,
        &A.bridge(),
        &A.port("pr"),
        PROBE_NS,
        &A.end("pr"),
    )?;
    lab::ip(&[
        "-n",
        PROBE_NS,
        "addr",
        "add",
        "192.0.2.50/24",
        "dev",
        &A.end("pr"),
    ])?;
    lab::ip(&[
        "-n",
        PROBE_NS,
        "route",
        "add",
        "198.51.100.0/24",
        "via",
        &A.server.to_string(),
    ])?;
    Ok(())
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn server_config(dir: &Path, extra: &str) -> Result<PathBuf, String> {
    write(&dir.join("protected.toml"), "")?;
    write(&dir.join("root").join(STAGE), "stand-in first stage\n")?;
    let config = dir.join("server.toml");
    write(
        &config,
        &format!(
            r#"[[interface]]
name = "{a}"
vlan = {va}
management = true

[[interface]]
name = "{b}"
vlan = {vb}

[first_stage]
"x64-uefi" = "ours"

[visibility]
log_dir = "log"

[static]
protected = "protected.toml"

[[static.stage]]
stage = "ours"
arch = "x64-uefi"
path = "{STAGE}"

[[static.mount]]
prefix = "fs"
dir = "root/fs"
{extra}"#,
            a = A.bridge(),
            va = A.vlan,
            b = B.bridge(),
            vb = B.vlan,
        ),
    )?;
    Ok(config)
}

fn json(line: &str) -> Value {
    serde_json::from_str(line).unwrap_or(Value::Null)
}

/// Starts the address server for one VLAN and waits for it to listen.
fn address_server(xtask: &Path, dir: &Path, v: &Segment) -> Result<Proc, String> {
    let p = Proc::start(
        &format!("addr-server-{}", v.tag),
        GW_NS,
        xtask,
        &[
            "addr-server".into(),
            "--interface".into(),
            v.end("gw"),
            "--server".into(),
            v.gateway.to_string(),
            "--pool".into(),
            format!("{}-{}", v.first, v.last),
        ],
        &dir.join(format!("addr-server-{}.log", v.tag)),
        None,
    )?;
    p.wait_for(
        "ready",
        Instant::now() + Duration::from_secs(10),
        &mut Vec::new(),
        |l| l.contains("addr-server-ready"),
    )?;
    Ok(p)
}

/// Starts agent-pxe and waits until both interfaces are open.
pub(crate) fn start_server(
    agent_pxe: &Path,
    dir: &Path,
    config: &Path,
    interfaces: usize,
) -> Result<Proc, String> {
    let server = Proc::start(
        "agent-pxe",
        SERVER_NS,
        agent_pxe,
        &["--config".into(), config.to_string_lossy().into_owned()],
        &dir.join("agent-pxe.log"),
        None,
    )?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = Vec::new();
    for _ in 0..interfaces {
        server.wait_for("interface-opened", deadline, &mut seen, |l| {
            json(l)["kind"] == "interface-opened"
        })?;
    }
    Ok(server)
}

/// Runs a DHCP probe on VLAN `v` while a listener on the other VLAN watches; returns the
/// probe's replies and the other VLAN's.
fn probe_pair(
    xtask: &Path,
    dir: &Path,
    v: &Segment,
    other: &Segment,
    step: &str,
) -> Result<(Vec<Value>, Vec<Value>), String> {
    let window = WINDOW.as_millis().to_string();
    let listener = Proc::start(
        &format!("listen-{}", other.tag),
        CLIENT_NS,
        xtask,
        &[
            "dhcp-probe".into(),
            "--interface".into(),
            other.end("cl"),
            "--window-ms".into(),
            window.clone(),
        ],
        &dir.join(format!("{step}-listen-{}.log", other.tag)),
        Some(WINDOW + Duration::from_secs(5)),
    )?;
    listener.wait_for(
        "listening",
        Instant::now() + Duration::from_secs(5),
        &mut Vec::new(),
        |l| l.contains("dhcp-listening"),
    )?;
    let probe = lab::exec(
        CLIENT_NS,
        xtask,
        &[
            "dhcp-probe".into(),
            "--interface".into(),
            v.end("cl"),
            "--mac".into(),
            v.client_mac.into(),
            "--window-ms".into(),
            window,
        ],
        WINDOW + Duration::from_secs(5),
    )?;
    std::fs::write(
        dir.join(format!("{step}-probe-{}.log", v.tag)),
        probe.join("\n"),
    )
    .map_err(|e| e.to_string())?;
    let (_, heard) = listener.finish();
    let parse = |lines: &[String]| -> Vec<Value> {
        lines
            .iter()
            .map(|l| json(l))
            .filter(|j| j["kind"] == "dhcp-reply")
            .collect()
    };
    Ok((parse(&probe), parse(&heard)))
}

/// The proxy offers among `replies` for this probe's own transaction.
fn proxy_offers(replies: &[Value]) -> Vec<&Value> {
    replies
        .iter()
        .filter(|r| r["mine"] == true && r["vendor_class"] == "PXEClient")
        .collect()
}

fn address_offers(replies: &[Value]) -> Vec<&Value> {
    replies
        .iter()
        .filter(|r| r["mine"] == true && r["vendor_class"].is_null() && r["yiaddr"] != "0.0.0.0")
        .collect()
}

/// Offers on both VLANs: each carries its own bridge's address and is heard only there.
fn check_offers(xtask: &Path, dir: &Path, checks: &mut Checks, step: &str) -> Result<(), String> {
    for (v, other) in [(&A, &B), (&B, &A)] {
        let (replies, heard) = probe_pair(xtask, dir, v, other, step)?;
        let proxies = proxy_offers(&replies);
        let own = v.server.to_string();
        let right = proxies.len() == 1
            && proxies.iter().all(|p| {
                p["siaddr"] == own.as_str() && p["server_id"] == own.as_str() && p["file"] == STAGE
            });
        checks.add(
            &format!("{step}: proxy offer on {} carries {own}", v.bridge()),
            right,
            format!("{proxies:?}"),
        );
        let addressed = address_offers(&replies);
        checks.add(
            &format!(
                "{step}: address offer on {} from its address server",
                v.bridge()
            ),
            addressed.len() == 1
                && addressed
                    .iter()
                    .all(|a| a["server_id"] == v.gateway.to_string().as_str()),
            format!("{addressed:?}"),
        );
        let probe_xids: Vec<&Value> = replies
            .iter()
            .filter(|r| r["mine"] == true)
            .map(|r| &r["xid"])
            .collect();
        let leaked: Vec<&Value> = heard
            .iter()
            .filter(|h| probe_xids.contains(&&h["xid"]))
            .collect();
        checks.add(
            &format!(
                "{step}: nothing for {}'s client is heard on {}",
                v.bridge(),
                other.bridge()
            ),
            leaked.is_empty() && !probe_xids.is_empty(),
            format!("heard on {}: {heard:?}", other.bridge()),
        );
    }
    Ok(())
}

/// With forwarding on, both interfaces are refused; with it off again, both answer.
fn check_forwarding(
    xtask: &Path,
    dir: &Path,
    server: &Proc,
    checks: &mut Checks,
) -> Result<(), String> {
    lab::sysctl(SERVER_NS, "net.ipv4.ip_forward", "1")?;
    let mut refused = Vec::new();
    for (v, other) in [(&A, &B), (&B, &A)] {
        let (replies, _) = probe_pair(xtask, dir, v, other, "forwarding-on")?;
        let proxies = proxy_offers(&replies);
        checks.add(
            &format!("forwarding on: no proxy offer on {}", v.bridge()),
            proxies.is_empty() && !address_offers(&replies).is_empty(),
            format!("{proxies:?}"),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let line = server.wait_for("interface-refused", deadline, &mut Vec::new(), |l| {
            let j = json(l);
            j["kind"] == "interface-refused" && j["interface"] == v.bridge().as_str()
        });
        refused.push(line.is_ok());
        checks.add(
            &format!("forwarding on: {} refused with an event", v.bridge()),
            line.is_ok(),
            line.unwrap_or_else(|e| e),
        );
    }
    lab::sysctl(SERVER_NS, "net.ipv4.ip_forward", "0")?;
    check_offers(xtask, dir, checks, "forwarding-off")
}

/// A Wake-on-LAN for a machine on VLAN B reaches B's client and not A's.
fn check_wol(
    xtask: &Path,
    agent_pxe: &Path,
    config: &Path,
    dir: &Path,
    checks: &mut Checks,
) -> Result<(), String> {
    let window = Duration::from_secs(3);
    let mut listeners = Vec::new();
    for v in [&A, &B] {
        let p = Proc::start(
            &format!("wol-{}", v.tag),
            CLIENT_NS,
            xtask,
            &[
                "wol-listen".into(),
                "--interface".into(),
                v.end("cl"),
                "--window-ms".into(),
                window.as_millis().to_string(),
            ],
            &dir.join(format!("wol-{}.log", v.tag)),
            Some(window + Duration::from_secs(5)),
        )?;
        p.wait_for(
            "listening",
            Instant::now() + Duration::from_secs(5),
            &mut Vec::new(),
            |l| l.contains("wol-listening"),
        )?;
        listeners.push((v, p));
    }
    let mac = "52:54:00:e2:e0:5b";
    let sent = lab::exec(
        SERVER_NS,
        agent_pxe,
        &[
            "wol".into(),
            "--config".into(),
            config.to_string_lossy().into_owned(),
            "--vlan".into(),
            B.vlan.to_string(),
            "--mac".into(),
            mac.into(),
        ],
        Duration::from_secs(10),
    )?;
    for (v, p) in listeners {
        let (_, lines) = p.finish();
        let got: Vec<Value> = lines
            .iter()
            .map(|l| json(l))
            .filter(|j| j["kind"] == "wol-seen")
            .collect();
        let expected = v.tag == 'b';
        let pass = if expected {
            got.len() == 1 && got.iter().all(|g| g["mac"] == mac)
        } else {
            got.is_empty()
        };
        checks.add(
            &format!(
                "WoL for VLAN {} {} on {}",
                B.vlan,
                if expected { "arrives" } else { "is absent" },
                v.bridge()
            ),
            pass,
            format!("sent {sent:?}; seen {got:?}"),
        );
    }
    Ok(())
}

/// The cross-VLAN probe's outcome: `reply` or `silent`.
fn cross_probe(xtask: &Path) -> Result<String, String> {
    let lines = lab::exec(
        PROBE_NS,
        xtask,
        &[
            "udp-probe".into(),
            "--interface".into(),
            A.end("pr"),
            "--to".into(),
            SocketAddrV4::new(B.server, 69).to_string(),
            "--window-ms".into(),
            "2000".into(),
        ],
        Duration::from_secs(10),
    )?;
    Ok(lines
        .iter()
        .map(|l| json(l))
        .find(|j| j["kind"] == "udp-probe")
        .and_then(|j| j["outcome"].as_str().map(str::to_owned))
        .unwrap_or_default())
}

/// The packet count of the drop rule in VLAN A's chain.
fn drop_count() -> Result<u64, String> {
    let text = lab::run(
        "ip",
        &[
            "netns",
            "exec",
            SERVER_NS,
            "nft",
            "-j",
            "list",
            "chain",
            "inet",
            "agent_pxe",
            "served_0",
        ],
    )?;
    let j: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let rules = j["nftables"].as_array().cloned().unwrap_or_default();
    Ok(rules
        .iter()
        .filter_map(|r| r["rule"]["expr"].as_array())
        .filter(|expr| expr.iter().any(|e| e.get("drop").is_some()))
        .filter_map(|expr| expr.iter().find_map(|e| e["counter"]["packets"].as_u64()))
        .sum())
}

/// Renders the server's ruleset from `config` into `dir` and loads it in the server namespace.
pub(crate) fn load_firewall(agent_pxe: &Path, config: &Path, dir: &Path) -> Result<(), String> {
    let rules = lab::exec(
        SERVER_NS,
        agent_pxe,
        &[
            "render-firewall".into(),
            "--config".into(),
            config.to_string_lossy().into_owned(),
        ],
        Duration::from_secs(10),
    )?;
    let file = dir.join("ruleset.nft");
    std::fs::write(&file, rules.join("\n") + "\n").map_err(|e| e.to_string())?;
    lab::run(
        "ip",
        &[
            "netns",
            "exec",
            SERVER_NS,
            "nft",
            "-f",
            &file.to_string_lossy(),
        ],
    )
    .map(|_| ())
}

/// With the ruleset loaded, a packet from a listed MAC on VLAN A to the server's VLAN B
/// address is dropped and counted (the listeners hold the wildcard address, so without the
/// ruleset the weak host model would answer it), and boot still works.
fn check_firewall(xtask: &Path, dir: &Path, checks: &mut Checks) -> Result<(), String> {
    probe_mac(LISTED)?;
    let counted = drop_count()?;
    let after = cross_probe(xtask)?;
    let dropped = drop_count()? - counted;
    checks.add(
        "with the ruleset that packet is dropped on br-a",
        after == "silent" && dropped >= 1,
        format!("outcome {after}, drop counter +{dropped}"),
    );
    check_offers(xtask, dir, checks, "ruleset-loaded")
}

/// The scenario; the checks report each outcome.
pub(crate) fn run(xtask: &Path, agent_pxe: &Path) -> Result<Checks, String> {
    lab::clear_leftovers()?;
    let _lab = Lab;
    let dir = lab::run_dir("multihome")?;
    eprintln!("xtask: logs in {}", dir.display());
    topology()?;
    let config = server_config(
        &dir,
        &format!(
            "\n[clients]\nanswer_only = [\"{}\", \"{}\", \"{LISTED}\"]\n",
            A.client_mac, B.client_mac
        ),
    )?;
    let _gw: Vec<Proc> = [&A, &B]
        .iter()
        .map(|v| address_server(xtask, &dir, v))
        .collect::<Result<_, _>>()?;
    let mut checks = Checks::new(dir.clone());
    check_refuses_without_list(agent_pxe, &dir, &mut checks)?;
    // The server verifies its ruleset before it binds, so the ruleset is loaded first.
    load_firewall(agent_pxe, &config, &dir)?;
    let server = start_server(agent_pxe, &dir, &config, 2)?;
    check_offers(xtask, &dir, &mut checks, "offers")?;
    check_forwarding(xtask, &dir, &server, &mut checks)?;
    check_wol(xtask, agent_pxe, &config, &dir, &mut checks)?;
    check_firewall(xtask, &dir, &mut checks)?;
    drop(server);
    check_answer_only(xtask, agent_pxe, &dir, &mut checks)?;
    Ok(checks)
}

/// The probe's MAC while it plays a client the answer-only list does not hold, and one it does.
const UNLISTED: &str = "52:54:00:e2:e0:5c";
const LISTED: &str = "52:54:00:e2:e0:5d";
/// A MAC the answer-only list holds and the protected list protects: the ruleset passes it,
/// and the server refuses it.
const PROTECTED: &str = "52:54:00:e2:e0:5e";
/// How long each capture runs; the probes of one phase finish well inside it.
const CAPTURE: Duration = Duration::from_secs(20);

/// Gives the probe interface `mac` and clears both sides' neighbour entries for it, so the
/// server's next lookup sees the new MAC.
fn probe_mac(mac: &str) -> Result<(), String> {
    lab::ip(&["-n", PROBE_NS, "link", "set", &A.end("pr"), "address", mac])?;
    lab::ip(&["-n", PROBE_NS, "neigh", "flush", "dev", &A.end("pr")])?;
    lab::ip(&["-n", SERVER_NS, "neigh", "flush", "dev", &A.bridge()])?;
    Ok(())
}

/// TFTP and HTTP from the probe interface: the two outcomes.
fn boot_probe(xtask: &Path) -> Result<(String, String), String> {
    let lines = lab::exec(
        PROBE_NS,
        xtask,
        &[
            "boot-probe".into(),
            "--interface".into(),
            A.end("pr"),
            "--server".into(),
            A.server.to_string(),
            "--tftp".into(),
            STAGE.into(),
            "--http".into(),
            format!("/{STAGE}"),
            "--window-ms".into(),
            "2000".into(),
        ],
        Duration::from_secs(15),
    )?;
    let outcome = |kind: &str| {
        lines
            .iter()
            .map(|l| json(l))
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
    Ok((outcome("tftp-probe"), outcome("http-probe")))
}

/// A PXE DISCOVER from the probe interface with `mac`: the proxy offers it got.
fn dhcp_from_probe(xtask: &Path, mac: &str) -> Result<usize, String> {
    let lines = lab::exec(
        PROBE_NS,
        xtask,
        &[
            "dhcp-probe".into(),
            "--interface".into(),
            A.end("pr"),
            "--mac".into(),
            mac.into(),
            "--window-ms".into(),
            WINDOW.as_millis().to_string(),
        ],
        WINDOW + Duration::from_secs(5),
    )?;
    let replies: Vec<Value> = lines
        .iter()
        .map(|l| json(l))
        .filter(|j| j["kind"] == "dhcp-reply")
        .collect();
    Ok(proxy_offers(&replies).len())
}

/// Starts a capture of what the server sends out of the probe's bridge port.
fn start_capture(
    xtask: &Path,
    dir: &Path,
    name: &str,
    watch: &str,
) -> Result<(Proc, Instant), String> {
    let p = Proc::start(
        name,
        SERVER_NS,
        xtask,
        &[
            "capture".into(),
            "--interface".into(),
            A.port("pr"),
            "--server".into(),
            A.server.to_string(),
            "--watch".into(),
            watch.into(),
            "--window-ms".into(),
            CAPTURE.as_millis().to_string(),
        ],
        &dir.join(format!("{name}.log")),
        Some(CAPTURE + Duration::from_secs(5)),
    )?;
    p.wait_for(
        "ready",
        Instant::now() + Duration::from_secs(5),
        &mut Vec::new(),
        |l| l.contains("capture-ready"),
    )?;
    Ok((p, Instant::now()))
}

/// Ends a capture and returns the frames toward the unlisted MAC, or an error when the probes
/// ran past its window (a capture that ended early would show nothing).
fn finish_capture(p: Proc, started: Instant) -> Result<Vec<Value>, String> {
    let ran = started.elapsed();
    if ran + Duration::from_secs(2) >= CAPTURE {
        return Err(format!("the probes took {ran:?}, past the capture window"));
    }
    let (_, lines) = p.finish();
    if !lines.iter().any(|l| json(l)["kind"] == "capture-done") {
        return Err("the capture did not finish".to_owned());
    }
    Ok(lines
        .iter()
        .map(|l| json(l))
        .filter(|j| j["kind"] == "frame" && j["toward"] == true)
        .collect())
}

/// Waits for the server's `client-not-listed` event for `protocol` and the unlisted MAC.
/// Waits for the refusal event `kind` for `mac` on `protocol`.
fn refused_event(server: &Proc, kind: &str, mac: &str, protocol: &str) -> Result<String, String> {
    server.wait_for(
        &format!("{kind} for {protocol}"),
        Instant::now() + Duration::from_secs(5),
        &mut Vec::new(),
        |l| {
            let j = json(l);
            j["kind"] == kind && j["mac"] == mac && j["detail"]["protocol"] == protocol
        },
    )
}

/// A file long enough that a transfer is still running when it is held after block 2.
const BIG: &str = "fs/big.bin";

/// Deletes the ruleset in the server namespace, if one is loaded.
fn delete_firewall() -> Result<String, String> {
    lab::run(
        "ip",
        &[
            "netns",
            "exec",
            SERVER_NS,
            "nft",
            "delete",
            "table",
            "inet",
            "agent_pxe",
        ],
    )
}

/// A TFTP transfer from a listed MAC held after block 2, while the probe's interface and the
/// server's neighbour entry for it change to `to`. The DATA packets the probe got after it
/// acknowledged block 2, and the UDP frames the capture saw toward `to`.
fn mid_transfer(
    xtask: &Path,
    dir: &Path,
    step: &str,
    to: &str,
) -> Result<(u64, Vec<Value>), String> {
    probe_mac(LISTED)?;
    let (capture, started) = start_capture(xtask, dir, &format!("capture-{step}"), to)?;
    let hold = Proc::start(
        &format!("tftp-hold-{step}"),
        PROBE_NS,
        xtask,
        &[
            "tftp-hold".into(),
            "--interface".into(),
            A.end("pr"),
            "--server".into(),
            A.server.to_string(),
            "--path".into(),
            BIG.into(),
            "--pause-ms".into(),
            "3000".into(),
            "--window-ms".into(),
            "4000".into(),
        ],
        &dir.join(format!("tftp-hold-{step}.log")),
        Some(Duration::from_secs(20)),
    )?;
    hold.wait_for(
        "tftp-paused",
        Instant::now() + Duration::from_secs(10),
        &mut Vec::new(),
        |l| json(l)["kind"] == "tftp-paused",
    )?;
    let probe = Ipv4Addr::new(192, 0, 2, 50).to_string();
    lab::ip(&["-n", PROBE_NS, "link", "set", &A.end("pr"), "address", to])?;
    lab::ip(&[
        "-n",
        SERVER_NS,
        "neigh",
        "replace",
        &probe,
        "lladdr",
        to,
        "dev",
        &A.bridge(),
        "nud",
        "reachable",
    ])?;
    let (_, lines) = hold.finish();
    let after = lines
        .iter()
        .map(|l| json(l))
        .find(|j| j["kind"] == "tftp-hold")
        .and_then(|j| j["after"].as_u64())
        .ok_or("the hold probe reported no count")?;
    let udp = finish_capture(capture, started)?
        .into_iter()
        .filter(|f| f["proto"] == "udp")
        .collect();
    Ok((after, udp))
}

/// Waits for `kind` from the server within `bound`.
fn server_event(server: &Proc, kind: &str, bound: Duration) -> Result<String, String> {
    server.wait_for(kind, Instant::now() + bound, &mut Vec::new(), |l| {
        json(l)["kind"] == kind
    })
}

/// The answer-only list (SPEC Answer-only list). The server verifies its ruleset, so it does
/// not start without one. With the ruleset loaded: a client the list does not hold gets nothing on any boot path, shown by a
/// capture on its bridge port; a client it holds is answered; a listed client the protected
/// list holds passes the ruleset and is refused by the server itself, at the request and at
/// each send of a transfer. Removing the ruleset stops the server.
fn check_answer_only(
    xtask: &Path,
    agent_pxe: &Path,
    dir: &Path,
    checks: &mut Checks,
) -> Result<(), String> {
    let sub = dir.join("answer-only");
    let _ = delete_firewall();
    let list = format!(
        "\n[clients]\nanswer_only = [\"{}\", \"{}\", \"{LISTED}\", \"{PROTECTED}\"]\n",
        A.client_mac, B.client_mac
    );
    let config = server_config(&sub, &list)?;
    write(
        &sub.join("protected.toml"),
        &format!("[[entry]]\nname = \"held\"\nmacs = [\"{PROTECTED}\"]\n"),
    )?;
    std::fs::write(sub.join("root").join(BIG), vec![0x5a; 64 * 1024]).map_err(|e| e.to_string())?;
    check_refuses_without_ruleset(agent_pxe, &sub, &config, checks)?;
    load_firewall(agent_pxe, &config, &sub)?;
    let server = start_server(agent_pxe, &sub, &config, 2)?;
    check_with_ruleset(xtask, &sub, &server, checks)?;
    check_listed_but_protected(xtask, &sub, &server, checks)?;
    check_ruleset_removed(xtask, &sub, server, checks)
}

/// A listed client the protected list holds: the ruleset passes its frames, and the server's
/// own checks refuse it, at the request and at each send of a transfer turned to it.
fn check_listed_but_protected(
    xtask: &Path,
    dir: &Path,
    server: &Proc,
    checks: &mut Checks,
) -> Result<(), String> {
    probe_mac(PROTECTED)?;
    let (capture, started) = start_capture(xtask, dir, "capture-protected", PROTECTED)?;
    let offers = dhcp_from_probe(xtask, PROTECTED)?;
    let (tftp, http) = boot_probe(xtask)?;
    let frames = finish_capture(capture, started)?;
    checks.add(
        "answer-only, listed but protected: no proxy offer, TFTP or HTTP body",
        offers == 0 && tftp == "silent" && http == "closed-empty",
        format!("proxy offers {offers}, tftp {tftp}, http {http}"),
    );
    // The ruleset passes a listed MAC, so the kernel completes the TCP handshake; no UDP
    // datagram and no TCP byte reaches the client.
    let carrying: Vec<&Value> = frames
        .iter()
        .filter(|f| !(f["proto"] == "arp" || (f["proto"] == "tcp" && f["payload"] == 0)))
        .collect();
    checks.add(
        "answer-only, listed but protected: the capture holds no UDP datagram and no TCP byte toward it",
        carrying.is_empty(),
        format!("{} frames toward it, carrying data: {carrying:?}", frames.len()),
    );
    for protocol in ["tftp", "http"] {
        let event = refused_event(server, "payload-refused", PROTECTED, protocol);
        checks.add(
            &format!(
                "answer-only, listed but protected: the {protocol} drop is a payload-refused event"
            ),
            event.is_ok(),
            event.unwrap_or_else(|e| e),
        );
    }
    let (after, udp) = mid_transfer(xtask, dir, "mid-transfer-protected", PROTECTED)?;
    let refused = server_event(server, "tftp-refused", Duration::from_secs(5));
    checks.add(
        "answer-only, the server's own check: a transfer whose peer turns protected mid-transfer sends no further datagram",
        after == 0 && udp.is_empty() && refused.is_ok(),
        format!(
            "DATA after the switch {after}, UDP frames toward the protected MAC {}, tftp-refused {}",
            udp.len(),
            refused.is_ok()
        ),
    );
    Ok(())
}

/// A configuration without `[clients] answer_only` is refused: the server exits failed before
/// it opens any interface, and `render-firewall` renders nothing.
fn check_refuses_without_list(
    agent_pxe: &Path,
    dir: &Path,
    checks: &mut Checks,
) -> Result<(), String> {
    let sub = dir.join("no-list");
    let config = server_config(&sub, "")?;
    let p = Proc::start(
        "agent-pxe-no-list",
        SERVER_NS,
        agent_pxe,
        &["--config".into(), config.to_string_lossy().into_owned()],
        &sub.join("agent-pxe-no-list.log"),
        Some(Duration::from_secs(15)),
    )?;
    let (code, lines) = p.finish();
    let opened = lines.iter().any(|l| json(l)["kind"] == "interface-opened");
    let said = std::fs::read_to_string(sub.join("agent-pxe-no-list.err"))
        .is_ok_and(|e| e.contains("answer_only is required"));
    checks.add(
        "no answer-only list: the server refuses the configuration and opens nothing",
        code.is_some_and(|c| c != 0 && c != 124) && !opened && said,
        format!("exit {code:?}, interface opened {opened}, reason given {said}"),
    );
    let rendered = lab::exec(
        SERVER_NS,
        agent_pxe,
        &[
            "render-firewall".into(),
            "--config".into(),
            config.to_string_lossy().into_owned(),
        ],
        Duration::from_secs(10),
    );
    checks.add(
        "no answer-only list: render-firewall refuses the configuration",
        rendered
            .as_ref()
            .is_err_and(|e| e.contains("answer_only is required")),
        format!("{rendered:?}"),
    );
    Ok(())
}

/// With no table loaded, the server exits failed with `firewall-refused` and opens no
/// interface.
fn check_refuses_without_ruleset(
    agent_pxe: &Path,
    dir: &Path,
    config: &Path,
    checks: &mut Checks,
) -> Result<(), String> {
    let _ = delete_firewall();
    let p = Proc::start(
        "agent-pxe-unruled",
        SERVER_NS,
        agent_pxe,
        &["--config".into(), config.to_string_lossy().into_owned()],
        &dir.join("agent-pxe-unruled.log"),
        Some(Duration::from_secs(15)),
    )?;
    let (code, lines) = p.finish();
    let kinds: Vec<String> = lines
        .iter()
        .filter_map(|l| json(l)["kind"].as_str().map(str::to_owned))
        .collect();
    checks.add(
        "answer-only: with no ruleset loaded the server refuses to start",
        code.is_some_and(|c| c != 0 && c != 124)
            && kinds.iter().any(|k| k == "firewall-refused")
            && !kinds.iter().any(|k| k == "interface-opened"),
        format!("exit {code:?}, events {kinds:?}"),
    );
    Ok(())
}

/// With the ruleset loaded: the unlisted client gets no IP packet, the listed one every
/// answer, and a transfer turned unlisted gets nothing more.
fn check_with_ruleset(
    xtask: &Path,
    dir: &Path,
    server: &Proc,
    checks: &mut Checks,
) -> Result<(), String> {
    probe_mac(UNLISTED)?;
    let (capture, started) = start_capture(xtask, dir, "capture-ruleset", UNLISTED)?;
    let offers = dhcp_from_probe(xtask, UNLISTED)?;
    let (tftp, http) = boot_probe(xtask)?;
    let frames = finish_capture(capture, started)?;
    checks.add(
        "answer-only with the ruleset: an unlisted client gets no offer and no TFTP or TCP answer",
        offers == 0 && tftp == "silent" && http == "silent",
        format!("proxy offers {offers}, tftp {tftp}, http {http}"),
    );
    let ip: Vec<&Value> = frames.iter().filter(|f| f["proto"] != "arp").collect();
    checks.add(
        "answer-only with the ruleset: the capture holds no IP packet toward the unlisted client",
        ip.is_empty(),
        format!("{} frames toward it, IP: {ip:?}", frames.len()),
    );

    probe_mac(LISTED)?;
    let offers = dhcp_from_probe(xtask, LISTED)?;
    let (tftp, http) = boot_probe(xtask)?;
    checks.add(
        "answer-only with the ruleset: a listed client gets the offer, TFTP and HTTP",
        offers == 1 && tftp == "reply" && http.starts_with("reply HTTP/1.1 200"),
        format!("proxy offers {offers}, tftp {tftp}, http {http}"),
    );
    let (after, udp) = mid_transfer(xtask, dir, "mid-transfer-ruleset", UNLISTED)?;
    let refused = server_event(server, "tftp-refused", Duration::from_secs(10));
    checks.add(
        "answer-only with the ruleset: a transfer whose peer turns unlisted mid-transfer sends no further datagram",
        after == 0 && udp.is_empty() && refused.is_ok(),
        format!(
            "DATA after the switch {after}, UDP frames toward the unlisted MAC {}, tftp-refused {}",
            udp.len(),
            refused.is_ok()
        ),
    );
    check_offers(xtask, dir, checks, "answer-only-listed")
}

/// Removing the table under a running server with a listed client's transfer in flight:
/// `firewall-lost`, the server exits failed, and the last DATA reaches the client within
/// `REVOKED_WITHIN` of the removal (plus one admitted datagram and the clock's resolution).
fn check_ruleset_removed(
    xtask: &Path,
    dir: &Path,
    server: Proc,
    checks: &mut Checks,
) -> Result<(), String> {
    probe_mac(LISTED)?;
    let slow = Proc::start(
        "tftp-slow-removal",
        PROBE_NS,
        xtask,
        &[
            "tftp-slow".into(),
            "--interface".into(),
            A.end("pr"),
            "--server".into(),
            A.server.to_string(),
            "--path".into(),
            BIG.into(),
            "--gap-ms".into(),
            "100".into(),
            "--window-ms".into(),
            "9000".into(),
        ],
        &dir.join("tftp-slow-removal.log"),
        Some(Duration::from_secs(20)),
    )?;
    slow.wait_for(
        "tftp-slow-started",
        Instant::now() + Duration::from_secs(10),
        &mut Vec::new(),
        |l| json(l)["kind"] == "tftp-slow-started",
    )?;
    // Both clocks are read before the removal starts, so each interval includes it.
    let removed_ms = proto::epoch_ms();
    let removed = Instant::now();
    delete_firewall()?;
    let lost = server_event(&server, "firewall-lost", Duration::from_secs(8));
    let seen = removed.elapsed();
    let ended = server.wait_for(
        "its exit",
        Instant::now() + Duration::from_secs(3),
        &mut Vec::new(),
        |_| false,
    );
    let exited = ended.as_ref().is_err_and(|e| e.contains("ended"));
    let code = if exited { server.finish().0 } else { None };
    let bound = agent_pxe::firewall::REVOKED_WITHIN;
    checks.add(
        "answer-only: removing the ruleset stops the running server within the revocation bound",
        lost.is_ok() && seen <= bound && exited && code.is_some_and(|c| c != 0),
        format!(
            "firewall-lost {} after {seen:?} (bound {bound:?}), exited {exited}, code {code:?}",
            lost.is_ok()
        ),
    );
    let (_, lines) = slow.finish();
    let report = lines
        .iter()
        .map(|l| json(l))
        .find(|j| j["kind"] == "tftp-slow")
        .ok_or("the slow transfer reported nothing")?;
    let last_ms = report["last_ms"].as_u64().unwrap_or(0);
    let after = Duration::from_millis(last_ms.saturating_sub(removed_ms));
    // One datagram admitted before the flag flipped may still be sent; the clock reads in ms.
    let limit = bound + Duration::from_millis(50);
    checks.add(
        "answer-only: a transfer in flight when the ruleset is removed gets its last DATA within the revocation bound",
        report["complete"] == false && last_ms > 0 && after <= limit,
        format!(
            "last DATA {after:?} after the removal (limit {limit:?}), blocks {}, complete {}",
            report["blocks"], report["complete"]
        ),
    );
    Ok(())
}
