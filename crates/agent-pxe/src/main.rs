//! The agent-pxe server: proxyDHCP, TFTP, HTTP, the control socket and the status page.
//!
//! ```text
//! agent-pxe setup [--answers <file> [--yes]]
//! agent-pxe [serve] --config <file>
//! agent-pxe render-firewall --config <file>
//! agent-pxe selfcheck --config <file> [--json]
//! agent-pxe wol --config <file> --vlan <n> --mac <mac>
//! ```

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: agent-pxe setup [--answers <file> [--yes]]
       agent-pxe [serve] --config <file>
       agent-pxe render-firewall --config <file>
       agent-pxe selfcheck --config <file> [--json]
       agent-pxe wol --config <file> --vlan <n> --mac <mac>";

/// The parsed command line.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Setup {
        answers: Option<PathBuf>,
        yes: bool,
    },
    Serve(PathBuf),
    RenderFirewall(PathBuf),
    SelfCheck {
        config: PathBuf,
        json: bool,
    },
    Wol {
        config: PathBuf,
        vlan: u16,
        mac: pxe_model::Mac,
    },
}

fn parse(args: &[String]) -> Result<Command, String> {
    let (verb, rest) = match args.split_first() {
        Some((v, rest)) if !v.starts_with('-') => (v.as_str(), rest),
        _ => ("serve", args),
    };
    if verb == "setup" {
        return match rest {
            [] => Ok(Command::Setup {
                answers: None,
                yes: false,
            }),
            [flag, file, more @ ..]
                if flag == "--answers" && (more.is_empty() || more == ["--yes"]) =>
            {
                Ok(Command::Setup {
                    answers: Some(file.into()),
                    yes: !more.is_empty(),
                })
            }
            _ => Err("setup takes nothing, or --answers <file>, or that and --yes".into()),
        };
    }
    let mut config = None;
    let mut vlan = None;
    let mut mac = None;
    let mut json = false;
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--config" => config = Some(PathBuf::from(value)),
            "--vlan" => vlan = Some(value.parse::<u16>().map_err(|e| format!("--vlan: {e}"))?),
            "--mac" => mac = Some(value.parse().map_err(|e| format!("--mac: {e}"))?),
            other => return Err(format!("unknown flag {other}")),
        }
    }
    let config = config.ok_or("--config is required")?;
    let plain = vlan.is_none() && mac.is_none();
    match verb {
        "serve" if plain && !json => Ok(Command::Serve(config)),
        "render-firewall" if plain && !json => Ok(Command::RenderFirewall(config)),
        "selfcheck" if plain => Ok(Command::SelfCheck { config, json }),
        "wol" if !json => Ok(Command::Wol {
            config,
            vlan: vlan.ok_or("--vlan is required")?,
            mac: mac.ok_or("--mac is required")?,
        }),
        other => Err(format!("unknown command or flags for {other}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("agent-pxe: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agent-pxe: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn run(command: Command) -> Result<(), String> {
    let load = agent_pxe::config::Config::load;
    match command {
        Command::Setup { answers, yes } => {
            agent_pxe::setup::run(&agent_pxe::setup::Options { answers, yes })
        }
        Command::Serve(path) => agent_pxe::serve::serve(load(&path)?),
        Command::RenderFirewall(path) => {
            let config = load(&path)?;
            let address = |name: &str| pxe_net::iface::ipv4_address(name).ok().flatten();
            print!("{}", agent_pxe::firewall::expected(&config, &address)?);
            Ok(())
        }
        Command::SelfCheck { config, json } => {
            let report = agent_pxe::selfcheck::run(&load(&config)?, &agent_pxe::selfcheck::Host);
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&report).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", report.text());
            }
            if report.pass {
                Ok(())
            } else {
                Err("a self-check failed".to_owned())
            }
        }
        Command::Wol { config, vlan, mac } => {
            let config = load(&config)?;
            let iface = config
                .interface_for_vlan(vlan)
                .ok_or_else(|| format!("no served interface is on VLAN {vlan}"))?;
            pxe_net::wol::send(&iface.name, mac).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({ "kind": "wol-sent", "interface": iface.name, "vlan": vlan, "mac": mac.to_string() })
            );
            Ok(())
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run(_command: Command) -> Result<(), String> {
    Err("the server runs on Linux only".to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn command_lines() {
        assert_eq!(
            parse(&args("--config /e/s.toml")),
            Ok(Command::Serve("/e/s.toml".into()))
        );
        assert_eq!(
            parse(&args("render-firewall --config c")),
            Ok(Command::RenderFirewall("c".into()))
        );
        assert_eq!(
            parse(&args("wol --config c --vlan 51 --mac 52:54:00:e2:e0:02")),
            Ok(Command::Wol {
                config: "c".into(),
                vlan: 51,
                mac: "52:54:00:e2:e0:02".parse().unwrap()
            })
        );
        assert_eq!(
            parse(&args("selfcheck --config c --json")),
            Ok(Command::SelfCheck {
                config: "c".into(),
                json: true
            })
        );
        assert_eq!(
            parse(&args("selfcheck --json --config c")),
            parse(&args("selfcheck --config c --json"))
        );
        assert_eq!(
            parse(&args("setup --answers a.toml --yes")),
            Ok(Command::Setup {
                answers: Some("a.toml".into()),
                yes: true
            })
        );
        assert!(parse(&args("setup")).is_ok());
        for bad in [
            "",
            "setup --yes",
            "setup --answers",
            "setup --answers a --config c",
            "serve --config c --json",
            "selfcheck --config c --vlan 1",
            "wol --config c --vlan 51",
            "serve --config",
            "x --config c",
            "--config c --vlan 1",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
