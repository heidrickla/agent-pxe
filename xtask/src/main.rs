//! End-to-end tests in a network namespace with QEMU and OVMF.
//!
//! ```text
//! cargo xtask e2e multihome
//! cargo xtask e2e debian [--install [--reinstall]] [--no-serial] [--max-minutes <n>]
//! cargo xtask e2e unit
//! cargo xtask package [--target <triple>] [--verify]
//! ```
//!
//! Run as root in WSL Debian or another Linux host. The test network has no link to any real
//! interface; everything it makes is removed on exit, failure or signal. The other subcommands
//! are the test peers the scenarios start inside the namespaces.

#[cfg(target_os = "linux")]
mod archive;
#[cfg(target_os = "linux")]
mod debian;
#[cfg(target_os = "linux")]
mod lab;
#[cfg(target_os = "linux")]
mod multihome;
#[cfg(target_os = "linux")]
mod package;
#[cfg(target_os = "linux")]
mod proto;
#[cfg(target_os = "linux")]
mod report;
#[cfg(target_os = "linux")]
mod unit;

use std::process::ExitCode;

const USAGE: &str = "usage: cargo xtask e2e multihome
       cargo xtask e2e debian [--install [--reinstall]] [--no-serial] [--max-minutes <n>]
       cargo xtask e2e unit
       cargo xtask package [--target <triple>] [--verify] [--scratch <dir>]
       xtask addr-server --interface <if> --server <ip> --pool <first>-<last>
       xtask dhcp-probe --interface <if> [--mac <mac>] --window-ms <n>
       xtask wol-listen --interface <if> --window-ms <n>
       xtask syslog-sink --interface <if> --window-ms <n>
       xtask udp-probe --interface <if> --to <ip:port> --window-ms <n>
       xtask boot-probe --interface <if> --server <ip> --tftp <path> --http <path> --window-ms <n>
       xtask capture --interface <if> --server <ip> --watch <mac> --window-ms <n>
       xtask tftp-hold --interface <if> --server <ip> --path <path> --pause-ms <n> --window-ms <n>
       xtask tftp-slow --interface <if> --server <ip> --path <path> --gap-ms <n> --window-ms <n>";

/// Flag values by name, from `--name value` pairs and bare `--switch` flags.
#[cfg(target_os = "linux")]
struct Flags(Vec<(String, Option<String>)>);

#[cfg(target_os = "linux")]
impl Flags {
    fn parse(args: &[String], switches: &[&str]) -> Result<Flags, String> {
        let mut out = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let name = a
                .strip_prefix("--")
                .ok_or_else(|| format!("unexpected argument {a}"))?;
            if switches.contains(&name) {
                out.push((name.to_owned(), None));
            } else {
                let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
                out.push((name.to_owned(), Some(v.clone())));
            }
        }
        Ok(Flags(out))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.as_deref())
    }

    fn need(&self, name: &str) -> Result<&str, String> {
        self.get(name)
            .ok_or_else(|| format!("--{name} is required"))
    }

    fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(n, _)| n == name)
    }

    fn millis(&self, name: &str) -> Result<std::time::Duration, String> {
        let v: u64 = self
            .need(name)?
            .parse()
            .map_err(|e| format!("--{name}: {e}"))?;
        Ok(std::time::Duration::from_millis(v))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("xtask: {e}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run(_args: &[String]) -> Result<bool, String> {
    Err("the end-to-end tests run on Linux as root".to_owned())
}

/// Builds the server binary and returns it with this program's own path.
#[cfg(target_os = "linux")]
fn binaries() -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
    let status =
        std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .args([
                "build",
                "--quiet",
                "--package",
                "agent-pxe",
                "--bin",
                "agent-pxe",
            ])
            .stdin(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("cargo build: {e}"))?;
    if !status.success() {
        return Err("cargo build of agent-pxe failed".to_owned());
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = me.parent().ok_or("no directory for this program")?;
    let server = dir.join("agent-pxe");
    if !server.is_file() {
        return Err(format!("{} is missing after the build", server.display()));
    }
    Ok((me, server))
}

#[cfg(target_os = "linux")]
fn run(args: &[String]) -> Result<bool, String> {
    let (verb, rest) = args.split_first().ok_or("no subcommand")?;
    match verb.as_str() {
        "e2e" => {
            let (scenario, rest) = rest.split_first().ok_or("no scenario")?;
            let flags = Flags::parse(rest, &["install", "keep", "no-serial", "reinstall"])?;
            lab::on_signal();
            let (xtask, server) = binaries()?;
            let checks = match scenario.as_str() {
                "multihome" => multihome::run(&xtask, &server)?,
                "debian" => {
                    let max = flags
                        .get("max-minutes")
                        .map(str::parse::<u64>)
                        .transpose()
                        .map_err(|e| format!("--max-minutes: {e}"))?;
                    debian::run(
                        &xtask,
                        &server,
                        flags.has("install"),
                        !flags.has("no-serial"),
                        flags.has("reinstall"),
                        max,
                    )?
                }
                "unit" => unit::run(&xtask)?,
                other => return Err(format!("unknown scenario {other}")),
            };
            Ok(checks.finish())
        }
        "package" => {
            let f = Flags::parse(rest, &["verify"])?;
            let place = match (f.get("root"), f.get("targets")) {
                (Some(root), Some(targets)) => Some((root.into(), targets.into())),
                (None, None) => None,
                _ => return Err("--root and --targets go together".into()),
            };
            for (file, sum) in package::run(
                f.get("target").unwrap_or(package::DEFAULT_TARGET),
                f.has("verify"),
                place,
                f.get("scratch").map(Into::into),
            )? {
                println!("{sum}  {}", file.display());
            }
            Ok(true)
        }
        "addr-server" => {
            let f = Flags::parse(rest, &[])?;
            let pool = f.need("pool")?;
            let (first, last) = pool.split_once('-').ok_or("--pool is <first>-<last>")?;
            let ip = |s: &str| s.parse().map_err(|e| format!("{s}: {e}"));
            proto::addr_server(
                f.need("interface")?,
                ip(f.need("server")?)?,
                ip(first)?,
                ip(last)?,
            )?;
            Ok(true)
        }
        "dhcp-probe" => {
            let f = Flags::parse(rest, &[])?;
            let mac = f
                .get("mac")
                .map(|m| m.parse().map_err(|e| format!("--mac: {e}")))
                .transpose()?;
            proto::dhcp_probe(f.need("interface")?, mac, f.millis("window-ms")?)?;
            Ok(true)
        }
        "wol-listen" => {
            let f = Flags::parse(rest, &[])?;
            proto::wol_listen(f.need("interface")?, f.millis("window-ms")?)?;
            Ok(true)
        }
        "syslog-sink" => {
            let f = Flags::parse(rest, &[])?;
            proto::syslog_sink(f.need("interface")?, f.millis("window-ms")?)?;
            Ok(true)
        }
        "udp-probe" => {
            let f = Flags::parse(rest, &[])?;
            let to = f.need("to")?.parse().map_err(|e| format!("--to: {e}"))?;
            proto::udp_probe(f.need("interface")?, to, f.millis("window-ms")?)?;
            Ok(true)
        }
        "boot-probe" | "tftp-hold" | "tftp-slow" | "capture" => probe(verb, rest),
        other => Err(format!("unknown subcommand {other}")),
    }
}

/// The boot-path probes the answer-only checks use.
#[cfg(target_os = "linux")]
fn probe(verb: &str, rest: &[String]) -> Result<bool, String> {
    match verb {
        "boot-probe" => {
            let f = Flags::parse(rest, &[])?;
            let server = f
                .need("server")?
                .parse()
                .map_err(|e| format!("--server: {e}"))?;
            proto::boot_probe(
                f.need("interface")?,
                server,
                f.need("tftp")?,
                f.need("http")?,
                f.millis("window-ms")?,
            )?;
            Ok(true)
        }
        "tftp-slow" => {
            let f = Flags::parse(rest, &[])?;
            let server = f
                .need("server")?
                .parse()
                .map_err(|e| format!("--server: {e}"))?;
            proto::tftp_slow(
                f.need("interface")?,
                server,
                f.need("path")?,
                f.millis("gap-ms")?,
                f.millis("window-ms")?,
            )?;
            Ok(true)
        }
        "tftp-hold" => {
            let f = Flags::parse(rest, &[])?;
            let server = f
                .need("server")?
                .parse()
                .map_err(|e| format!("--server: {e}"))?;
            proto::tftp_hold(
                f.need("interface")?,
                server,
                f.need("path")?,
                f.millis("pause-ms")?,
                f.millis("window-ms")?,
            )?;
            Ok(true)
        }
        "capture" => {
            let f = Flags::parse(rest, &[])?;
            let server = f
                .need("server")?
                .parse()
                .map_err(|e| format!("--server: {e}"))?;
            let watch = f
                .need("watch")?
                .parse()
                .map_err(|e| format!("--watch: {e}"))?;
            proto::capture(f.need("interface")?, server, watch, f.millis("window-ms")?)?;
            Ok(true)
        }
        other => Err(format!("unknown probe {other}")),
    }
}
