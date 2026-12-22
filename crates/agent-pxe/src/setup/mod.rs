//! `agent-pxe setup`: from an installed package to a server that boots the listed machines
//! into Debian's installer, without editing a file. It asks, shows every change, and changes
//! nothing before a yes; a run that fails is undone (the `guided-setup` crate).
//!
//! A boot server can disturb a whole network, so setup first asks the network who answers
//! machines that start from it. The server only ever adds boot files beside the site's DHCP
//! server (proxy DHCP), answers the listed machines alone, and is not started where another
//! boot server answers unless the person says so.

mod answers;
mod debian;
mod network;
mod probe;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use guided_setup::check::{self, Checks, Listener};
use guided_setup::ui::Question;
use guided_setup::{
    Action, Contents, Outcome, Owner, Plan, Real, Recovered, Setup, System, Terminal, Ui,
};
use pxe_model::Mac;

use self::answers::{Answers, STATUS_PORT};
use self::debian::BootFiles;
use self::network::Link;
use self::probe::Servers;
use crate::selfcheck::UDP_PORTS;

const DIR: &str = "/etc/agent-pxe";
const ANSWERS: &str = "/etc/agent-pxe/setup.toml";
const SYSCTL: &str = "/etc/sysctl.d/60-agent-pxe.conf";
const UNIT: &str = "agent-pxe.service";
/// Room for the installer's archive and the files unpacked from it.
const SPACE: u64 = 250_000_000;
const UNATTENDED: &str = "nothing was changed: run setup in a terminal, or give it an answers file with --answers and, to make the changes it shows, --yes";

/// The command line's choices.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Take the answers from this file and ask nothing.
    pub answers: Option<PathBuf>,
    /// Make the changes without asking for a yes.
    pub yes: bool,
}

/// Runs setup on this computer.
pub fn run(options: &Options) -> Result<(), String> {
    check::root("agent-pxe setup")?;
    if options.answers.is_none() && !Terminal::present() {
        return Err(UNATTENDED.into());
    }
    let setup = Setup::new("agent-pxe");
    let _lock = setup.lock()?;
    Session {
        setup: &setup,
        ui: &mut Terminal,
        sys: &mut Real,
        ask_network: &probe::servers,
    }
    .run(options)
}

type AskNetwork<'a> = dyn Fn(&str, Ipv4Addr, &BTreeSet<Mac>) -> Result<Servers, String> + 'a;

/// One run: the person, the computer and the network.
struct Session<'a> {
    setup: &'a Setup,
    ui: &'a mut dyn Ui,
    sys: &'a mut dyn System,
    ask_network: &'a AskNetwork<'a>,
}

/// What the network and this computer say about starting the server.
struct Findings {
    servers: Vec<String>,
    /// Reasons not to start it.
    against: Vec<String>,
}

impl Session<'_> {
    fn run(&mut self, options: &Options) -> Result<(), String> {
        if self.setup.recover(self.sys)? == Recovered::Undone {
            self.ui
                .say("An earlier setup stopped partway. What it had changed was put back.\n");
        }
        self.ui.say("Checking this computer");
        let links = self.computer()?;
        let saved = self.at(ANSWERS);
        let saved: Option<Answers> = if saved.exists() {
            Some(guided_setup::answers::read(&saved)?)
        } else {
            None
        };
        let given: Option<Answers> = options
            .answers
            .as_deref()
            .map(guided_setup::answers::read)
            .transpose()?;

        let link = self.link(&links, given.as_ref(), saved.as_ref())?;
        let listeners = check::listeners(self.sys)?;
        self.ui
            .say(&format!("\nChecking {} on {}", link.network(), link.name));
        self.ports(&listeners, &link)?;

        let (answers, findings) = if let Some(mut a) = given {
            a.check(&link)?;
            if let Some(p) = network::holder(&listeners, &link, true, a.http_port) {
                return Err(format!(
                    "port {} is held by {p}; give another http_port",
                    a.http_port
                ));
            }
            let findings = self.findings(&link, &a, &listeners)?;
            if a.start && !findings.against.is_empty() {
                return Err(format!(
                    "the server was not started and nothing was changed: {}. Set start = false to set it up without starting it",
                    findings.against.join("; ")
                ));
            }
            (a, findings)
        } else {
            self.ask(&link, saved, &listeners)?
        };

        let files = self.boot_files()?;
        let plan = self.plan(&answers, &link, files);
        self.summary(&answers, &link, &findings, &listeners);
        match self
            .setup
            .carry_out(&plan, options.yes, self.ui, self.sys)
            .map_err(|e| explain(options, e))?
        {
            Outcome::Declined => {}
            Outcome::Applied | Outcome::Unchanged => self.finish(&answers, &link),
        }
        Ok(())
    }

    fn at(&self, path: &str) -> PathBuf {
        self.setup.root().join(path.trim_start_matches('/'))
    }

    /// What has to hold before any question; the networks this computer can serve.
    fn computer(&mut self) -> Result<Vec<Link>, String> {
        let mut checks = Checks::default();
        checks.add(check::systemd(self.setup.root()));
        checks.add(self.service().map_err(Into::into));
        checks.add(self.untouched().map_err(Into::into));
        let forwarding = pxe_net::Sysctls::at(self.at("/proc/sys/net/ipv4"));
        checks.add(match forwarding.check_forwarding("default") {
            Ok(()) => Ok("this computer does not pass traffic between networks".into()),
            Err(e) => Err(format!(
                "this computer passes traffic between networks, as Docker, virtual machine hosts and routers do ({e}); agent-pxe never runs on such a one, so use another computer or a virtual machine"
            )
            .into()),
        });
        checks.add(check::space(self.sys, Path::new(debian::SERVED), SPACE));
        let links = network::links(self.sys)?;
        checks.add(if links.is_empty() {
            Err("no network interface is up with an IPv4 address; connect one first".into())
        } else {
            let names: Vec<_> = links.iter().map(|l| l.name.as_str()).collect();
            Ok(format!("connected by {}", names.join(", ")))
        });
        checks.finish(self.ui)?;
        Ok(links)
    }

    /// The package's service, and no older one by hand in front of it.
    fn service(&self) -> Result<String, String> {
        let own = format!("/etc/systemd/system/{UNIT}");
        if self.at(&own).exists() {
            return Err(format!(
                "{own} is from an install by hand; take that out first with the Remove steps of /usr/share/doc/agent-pxe/DEPLOY.md"
            ));
        }
        let packaged = ["/usr/lib/systemd/system", "/lib/systemd/system"]
            .iter()
            .any(|d| self.at(&format!("{d}/{UNIT}")).exists());
        if packaged {
            Ok("the agent-pxe service is installed".into())
        } else {
            Err("the agent-pxe service is not installed; install the .deb package".into())
        }
    }

    /// Setup replaces its own files only.
    fn untouched(&self) -> Result<String, String> {
        for name in ["agent-pxe.toml", "grub.cfg.in", "preseed.cfg.in"] {
            let path = self.at(DIR).join(name);
            let Ok(text) = std::fs::read(&path) else {
                continue;
            };
            if !answers::sealed(&String::from_utf8_lossy(&text)) {
                return Err(format!(
                    "{DIR}/{name} was changed by hand, and setup would undo that; keep editing it by hand, or move it away and run setup again"
                ));
            }
        }
        Ok("no configuration that was changed by hand".into())
    }

    /// The network to serve.
    fn link(
        &mut self,
        links: &[Link],
        given: Option<&Answers>,
        saved: Option<&Answers>,
    ) -> Result<Link, String> {
        let named = |name: &str| links.iter().position(|l| l.name == name);
        if let Some(a) = given {
            return named(&a.interface)
                .and_then(|i| links.get(i))
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "interface {:?} is not up with an IPv4 address on this computer",
                        a.interface
                    )
                });
        }
        if let [only] = links {
            return Ok(only.clone());
        }
        let options: Vec<String> = links
            .iter()
            .map(|l| {
                let internet = if l.default_route {
                    ", the way to the internet"
                } else {
                    ""
                };
                format!("{} on {}{internet}", l.network(), l.name)
            })
            .collect();
        let default = saved.and_then(|a| named(&a.interface)).unwrap_or(0);
        let i = self.ui.choose(
            "Network",
            "Which network are the machines on that will boot from this computer?",
            &options,
            default,
        )?;
        links
            .get(i)
            .cloned()
            .ok_or_else(|| "no such network".into())
    }

    /// The ports the server cannot do without.
    fn ports(&mut self, listeners: &[Listener], link: &Link) -> Result<(), String> {
        let mut checks = Checks::default();
        checks.add(
            pxe_net::Sysctls::at(self.at("/proc/sys/net/ipv4"))
                .check_forwarding(&link.name)
                .map(|()| format!("{} does not pass traffic on", link.name))
                .map_err(|e| {
                    format!("{} passes traffic on ({e}); turn that off", link.name).into()
                }),
        );
        let mut free = true;
        for port in UDP_PORTS {
            if let Some(p) = network::holder(listeners, link, false, port) {
                free = false;
                checks.add(Err(format!(
                    "UDP port {port} is held by {p}, and network boot needs it; stop {p}, or use another computer"
                )
                .into()));
            }
        }
        if free {
            checks.add(Ok("the ports for network boot are free".into()));
        }
        checks.finish(self.ui)?;
        Ok(())
    }

    /// Asks every question that is needed; each default is the last run's answer.
    fn ask(
        &mut self,
        link: &Link,
        saved: Option<Answers>,
        listeners: &[Listener],
    ) -> Result<(Answers, Findings), String> {
        let mut a = saved.unwrap_or_else(|| Answers {
            interface: String::new(),
            machines: Vec::new(),
            erase: Vec::new(),
            ssh_key: None,
            http_port: 80,
            start: false,
        });
        a.interface.clone_from(&link.name);
        let erased = !a.erase.is_empty();
        let before = if a.machines.is_empty() {
            "none".to_owned()
        } else {
            a.machines.join(" ")
        };
        let own = link.mac;
        let machines = self.ui.ask(
            Question {
                ask: "Machines",
                help: "Which machines may boot from this computer? Give the MAC address of each one's network card, with spaces between; its firmware shows it when it starts from the network. Every other machine is ignored.",
                default: &before,
            },
            |t| match t {
                "none" => Ok(BTreeSet::new()),
                t => answers::machines(t).and_then(|m| {
                    if m.contains(&own) {
                        Err(format!("{own} is this computer itself."))
                    } else {
                        Ok(m)
                    }
                }),
            },
        )?;
        a.machines = answers::names(&machines);
        a.erase.clear();
        if !machines.is_empty() && self.erase(&machines, erased)? {
            a.erase.clone_from(&a.machines);
            let key = self.ui.ask(
                Question {
                    ask: "SSH public key",
                    help: "The installed system has one user, debian, without a password. Only this key lets you in, by SSH. Paste the public key, or give the full path of its .pub file.",
                    default: a.ssh_key.as_deref().unwrap_or(""),
                },
                answers::ssh_key,
            )?;
            a.ssh_key = Some(key);
        }
        if let Some(p) = network::holder(listeners, link, true, a.http_port) {
            let help = format!(
                "{p} already uses port {}. Which other port may the server send the installer from?",
                a.http_port
            );
            a.http_port = self.ui.ask(
                Question {
                    ask: "Port",
                    help: &help,
                    default: "8000",
                },
                |t| {
                    let port = t
                        .parse()
                        .map_err(|_| "Enter a port from 1 to 65535.".to_owned())
                        .and_then(answers::port)?;
                    match network::holder(listeners, link, true, port) {
                        Some(p) => Err(format!("Port {port} is held by {p}.")),
                        None => Ok(port),
                    }
                },
            )?;
        }
        let findings = self.findings(link, &a, listeners)?;
        if machines.is_empty() {
            a.start = false;
            return Ok((a, findings));
        }
        for why in &findings.against {
            self.ui.say(&format!("\nBefore you start it: {why}."));
        }
        a.start = self.ui.confirm(
            "Start it?",
            &format!(
                "Start the boot server now, and whenever this computer starts? It serves {} and answers only {}.",
                link.network(),
                a.machines.join(", ")
            ),
            a.start && findings.against.is_empty(),
        )?;
        Ok((a, findings))
    }

    /// Whether the machines are installed without a question; a yes needs their addresses.
    fn erase(&mut self, machines: &BTreeSet<Mac>, before: bool) -> Result<bool, String> {
        let wanted = self.ui.confirm(
            "Erase and install by itself?",
            "Debian's installer normally asks its questions on the machine's own screen, and changes no disk before you agree there. Say yes to have it ask nothing, erase the disk and install Debian, every time one of these machines starts from the network.",
            before,
        )?;
        if !wanted {
            return Ok(false);
        }
        Ok(self.ui.ask(
            Question {
                ask: "Type the MAC address of every machine whose disk may be erased, or no",
                help: "",
                default: "",
            },
            |t| match t {
                "no" => Ok(false),
                t if answers::machines(t)? == *machines => Ok(true),
                _ => Err(format!(
                    "That is not the list you gave ({}).",
                    answers::names(machines).join(" ")
                )),
            },
        )?)
    }

    /// Asks the network who answers, and what else speaks against starting.
    fn findings(
        &mut self,
        link: &Link,
        a: &Answers,
        listeners: &[Listener],
    ) -> Result<Findings, String> {
        self.ui.say(&format!(
            "\nAsking {} for a few seconds who answers machines that start from the network",
            link.network()
        ));
        let mut macs = answers::machines(&a.machines.join(" "))?;
        macs.insert(link.mac);
        let found = (self.ask_network)(&link.name, link.address, &macs)?;
        let mut f = Findings {
            servers: Vec::new(),
            against: Vec::new(),
        };
        for (server, offers) in &found {
            let what = match (offers.address, offers.boot) {
                (true, false) => {
                    "gives machines their addresses and offers no boot files; it keeps that job"
                }
                (true, true) => "gives machines their addresses and boot files",
                _ => "offers machines boot files",
            };
            f.servers.push(format!("{server} {what}"));
            if offers.boot {
                f.against.push(format!(
                    "{server} already offers boot files here, and a machine may take its instead of this server's; turn network boot off there first"
                ));
            }
        }
        if !found.values().any(|o| o.address) {
            f.servers
                .push("nothing on this network gives machines an address".into());
            f.against.push(
                "no DHCP server answered, and a machine needs an address from one to boot; agent-pxe never gives out addresses".into(),
            );
        }
        for s in &f.servers {
            self.ui.say(&format!("  {s}"));
        }
        // The server's rules leave SSH open on port 22 alone.
        let ssh: Vec<u16> = listeners
            .iter()
            .filter(|l| l.tcp && l.program == "sshd" && network::reachable(l, link))
            .map(|l| l.port)
            .collect();
        if !ssh.is_empty() && !ssh.contains(&pxe_net::firewall::SSH) {
            f.against.push(format!(
                "SSH on this computer listens on port {}, and while the server runs only port 22 stays open on {}, so you would be locked out",
                ssh.first().copied().unwrap_or_default(),
                link.name
            ));
        }
        Ok(f)
    }

    /// The installer to fetch: what Debian has now, or nothing when it cannot be asked and an
    /// earlier run's files are there.
    fn boot_files(&mut self) -> Result<Option<BootFiles>, String> {
        self.ui.say("\nLooking up Debian's current installer");
        match BootFiles::current(self.sys) {
            Ok(f) => Ok(Some(f)),
            Err(e) if BootFiles::present(self.setup.root()) => {
                self.ui.say(&format!(
                    "  {e}\n  The installer that is here already stays."
                ));
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn plan(&self, a: &Answers, link: &Link, files: Option<BootFiles>) -> Plan {
        let file = |path: String, text: String, show| Action::File {
            path: path.into(),
            contents: Contents::Text(text),
            mode: 0o644,
            owner: Owner::root(),
            show,
            keep_existing: false,
        };
        let dir = |path: &str| Action::Dir {
            path: path.into(),
            mode: 0o755,
            owner: Owner::root(),
        };
        let mut actions = vec![dir(debian::SERVED)];
        if let Some(f) = files {
            actions.push(Action::Step(Box::new(f)));
        }
        actions.push(dir(DIR));
        actions.push(file(
            format!("{DIR}/agent-pxe.toml"),
            answers::seal(&a.config(link)),
            true,
        ));
        actions.push(file(
            format!("{DIR}/grub.cfg.in"),
            answers::seal(a.grub()),
            false,
        ));
        actions.push(match a.preseed() {
            Some(p) => file(format!("{DIR}/preseed.cfg.in"), answers::seal(&p), false),
            None => Action::Remove {
                path: format!("{DIR}/preseed.cfg.in").into(),
            },
        });
        // A list the person keeps: machines that must never be answered.
        actions.push(Action::File {
            path: format!("{DIR}/protected.toml").into(),
            contents: Contents::Text(include_str!("../../../../deploy/protected.toml").into()),
            mode: 0o644,
            owner: Owner::root(),
            show: false,
            keep_existing: true,
        });
        let kernel = KernelSettings::new(self.setup.root(), &link.name);
        actions.push(file(SYSCTL.into(), kernel.file(), true));
        if !kernel.in_effect() {
            actions.push(kernel.apply());
        }
        actions.push(file(
            ANSWERS.into(),
            guided_setup::answers::text(a).unwrap_or_default(),
            false,
        ));
        actions.push(Action::Unit {
            name: UNIT.into(),
            enabled: a.start,
            running: a.start,
        });
        Plan { actions }
    }

    /// In plain words what the plan comes to.
    fn summary(&mut self, a: &Answers, link: &Link, found: &Findings, listeners: &[Listener]) {
        let machines = if a.machines.is_empty() {
            "no machine yet".to_owned()
        } else {
            a.machines.join(", ")
        };
        let does = if a.erase.is_empty() {
            "start Debian's installer, which asks before it changes a disk"
        } else {
            "ERASE THE DISK and install Debian, each time one starts from the network"
        };
        let mut s = format!(
            "\nThe network:   {} on {}, this computer is {}\nWho is there:  {}\nAnswered:      {machines}; every other machine is ignored\nThey will:     {does}\n",
            link.network(),
            link.name,
            link.address,
            found.servers.join("; ")
        );
        if link.leased {
            s.push_str("Note:          this computer's address is leased; reserve it in your router, and restart agent-pxe if it changes\n");
        }
        if !a.machines.is_empty() {
            let cut = cut_off(listeners, link);
            let _ = writeln!(
                s,
                "While it runs: other machines reach only SSH (port 22), port {STATUS_PORT} and network boot on {}, and IPv6 stops there{}",
                link.name,
                if cut.is_empty() {
                    String::new()
                } else {
                    format!("; this cuts off {}", cut.join(", "))
                }
            );
        }
        self.ui.say(&s);
    }

    /// What is left for the person to do.
    fn finish(&mut self, a: &Answers, link: &Link) {
        let again = "sudo agent-pxe setup";
        let next = if a.machines.is_empty() {
            format!(
                "\nDone. No machine is listed yet, so the server is not started. When you know a machine's MAC address, run {again} again."
            )
        } else {
            let state = if a.start {
                format!("\nDone. The boot server runs on {}.", link.network())
            } else {
                format!(
                    "\nDone. The boot server is set up and not started; run {again} again to start it."
                )
            };
            let last = if a.erase.is_empty() {
                "Debian's installer then starts on its screen.".to_owned()
            } else {
                "Debian installs by itself in ten minutes or so and the machine turns off. Set it to start from its disk again before you turn it on: from the network it would be erased again. Then: ssh debian@<its address>".to_owned()
            };
            format!(
                "{state}\n\nOn the machine to install, {}:\n  1. In its firmware settings turn on network boot (PXE) for IPv4, in UEFI mode.\n  2. Start it from the network once, usually from the boot menu on F12, F11 or F8.\n{last}\n\nTo watch it: sudo journalctl -fu agent-pxe",
                a.machines.join(" or ")
            )
        };
        self.ui.say(&next);
    }
}

/// The question for a yes has nobody to answer it when input is not a terminal.
fn explain(options: &Options, e: guided_setup::Error) -> String {
    if options.answers.is_some() && e.to_string().starts_with("input ended") {
        UNATTENDED.into()
    } else {
        e.into()
    }
}

/// The programs other machines can reach now and not while the server runs.
fn cut_off(listeners: &[Listener], link: &Link) -> Vec<String> {
    let list: BTreeSet<String> = listeners
        .iter()
        .filter(|l| network::reachable(l, link) && l.program != "agent-pxe")
        .filter(|l| !(l.tcp && [pxe_net::firewall::SSH, STATUS_PORT].contains(&l.port)))
        // This computer's own DHCP clients.
        .filter(|l| l.tcp || ![68, 546].contains(&l.port))
        .map(|l| match l.program.as_str() {
            "" => format!("port {}", l.port),
            p => format!("{p} (port {})", l.port),
        })
        .collect();
    list.into_iter().collect()
}

/// The interface's settings that keep one network's requests from being answered on another
/// (SPEC Multi-homing invariants); no other interface is touched.
struct KernelSettings {
    interface: String,
    /// Each setting with its value now and the one it gets.
    values: Vec<(String, String, &'static str)>,
}

impl KernelSettings {
    fn new(root: &Path, interface: &str) -> Self {
        let values = [
            ("rp_filter", "1"),
            ("arp_ignore", "1"),
            ("arp_announce", "2"),
        ]
        .map(|(key, value)| {
            let key = format!("net/ipv4/conf/{interface}/{key}");
            let now = std::fs::read_to_string(root.join("proc/sys").join(&key));
            (key, now.unwrap_or_default().trim().to_owned(), value)
        })
        .to_vec();
        Self {
            interface: interface.into(),
            values,
        }
    }

    fn file(&self) -> String {
        let mut out = format!(
            "# agent-pxe: {} answers only for its own address. Written by `agent-pxe setup`.\n",
            self.interface
        );
        for (key, _, value) in &self.values {
            // With a slash first, a dot in the interface's name stays a dot.
            let _ = writeln!(out, "{key} = {value}");
        }
        out
    }

    fn in_effect(&self) -> bool {
        self.values.iter().all(|(_, now, value)| now == value)
    }

    fn apply(&self) -> Action {
        let undo = self
            .values
            .iter()
            .map(|(key, now, _)| ["echo '", now, "' > '/proc/sys/", key, "'"].concat())
            .collect::<Vec<_>>()
            .join("; ");
        let argv = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect();
        Action::Command {
            argv: argv(&["/usr/lib/systemd/systemd-sysctl", SYSCTL]),
            undo: Some(argv(&["sh", "-c", &undo])),
        }
    }
}

#[cfg(test)]
mod tests;
