//! `server.toml` (SPEC Configuration), read at start and validated whole before anything opens.
//!
//! The `[static]` section stands in for the documents the control surface (milestone 6) will
//! hold: the protected list as a file, client settings, first-stage files, mounted directories
//! and generated vendor configs. It goes when the state store replaces it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use pxe_model::{
    BootArch, ClientSetting, FirstStage, Mac, Policy, PolicySnapshot, ProtectedEntry,
    ProtectedList, StageFile, Uuid,
};
use serde::Deserialize;

/// The file as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(rename = "interface", default)]
    interfaces: Vec<RawInterface>,
    #[serde(default)]
    ports: RawPorts,
    #[serde(default)]
    tftp: RawTftp,
    #[serde(default)]
    limits: RawLimits,
    #[serde(default)]
    first_stage: BTreeMap<String, String>,
    #[serde(default)]
    visibility: RawVisibility,
    #[serde(rename = "static", default)]
    fixed: RawStatic,
    clients: Option<RawClients>,
    // Read by later milestones (store, approvals, overrides, webhooks); accepted so the SPEC
    // example loads, and not interpreted here.
    #[serde(rename = "state_dir")]
    _state_dir: Option<toml::Value>,
    #[serde(rename = "payload_dir")]
    _payload_dir: Option<toml::Value>,
    #[serde(rename = "approval")]
    _approval: Option<toml::Value>,
    #[serde(rename = "override")]
    _override: Option<toml::Value>,
    #[serde(rename = "webhooks")]
    _webhooks: Option<toml::Value>,
}

/// `[clients]`: which machines the server may answer at all.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClients {
    /// The only MACs answered on any boot path; empty answers nobody.
    answer_only: Option<Vec<String>>,
}

/// Why a configuration without `[clients] answer_only` is refused.
const LIST_REQUIRED: &str = "[clients] answer_only is required: list the machines to answer \
                             (an empty list answers nobody)";

/// The parsed list; an error for a missing list, a bad MAC or a list longer than
/// `crate::admission::IDENTITIES`.
fn answer_only(clients: Option<&RawClients>) -> Result<BTreeSet<Mac>, String> {
    let macs = clients
        .and_then(|c| c.answer_only.as_ref())
        .ok_or(LIST_REQUIRED)?;
    let list = macs
        .iter()
        .map(|m| {
            m.parse::<Mac>()
                .map_err(|e| format!("[clients] answer_only {m:?}: {e}"))
        })
        .collect::<Result<BTreeSet<Mac>, String>>()?;
    // The identity store holds one record per answered MAC and only listed MACs are
    // answered, so this bound is the store's.
    if list.len() > crate::admission::IDENTITIES {
        return Err(format!(
            "[clients] answer_only lists {} machines; at most {} keep their identity records",
            list.len(),
            crate::admission::IDENTITIES
        ));
    }
    Ok(list)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInterface {
    name: String,
    vlan: u16,
    #[serde(default)]
    management: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawPorts {
    http: u16,
    status: u16,
}

impl Default for RawPorts {
    fn default() -> Self {
        RawPorts {
            http: 80,
            status: 8080,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawTftp {
    max_blksize: u16,
    max_windowsize: u16,
    retransmit_ms: u64,
    retries: u32,
    min_bytes_per_s: u64,
    max_transfer: String,
}

impl RawTftp {
    fn into_config(self) -> Result<pxe_tftp::Config, String> {
        Ok(pxe_tftp::Config {
            max_blksize: self.max_blksize,
            max_windowsize: self.max_windowsize,
            retransmit: std::time::Duration::from_millis(self.retransmit_ms),
            retries: self.retries,
            min_rate: self.min_bytes_per_s,
            max_transfer: parse_duration(&self.max_transfer)
                .map_err(|e| format!("[tftp] max_transfer: {e}"))?,
        })
    }
}

impl Default for RawTftp {
    fn default() -> Self {
        let d = pxe_tftp::Config::default();
        RawTftp {
            max_blksize: d.max_blksize,
            max_windowsize: d.max_windowsize,
            retransmit_ms: u64::try_from(d.retransmit.as_millis()).unwrap_or(1000),
            retries: d.retries,
            min_bytes_per_s: d.min_rate,
            max_transfer: "1h".to_owned(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawLimits {
    tftp_transfers: usize,
    http_connections: usize,
    http_min_bytes_per_s: u64,
    http_max_transfer: String,
}

impl Default for RawLimits {
    fn default() -> Self {
        RawLimits {
            tftp_transfers: 64,
            http_connections: 64,
            http_min_bytes_per_s: pxe_http::Config::default().min_rate,
            http_max_transfer: "24h".to_owned(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVisibility {
    log_dir: Option<PathBuf>,
    // Milestone 10.
    #[serde(rename = "console_bytes_per_job")]
    _console_bytes_per_job: Option<toml::Value>,
    #[serde(rename = "screenshots_per_job")]
    _screenshots_per_job: Option<toml::Value>,
    #[serde(rename = "stall_after")]
    _stall_after: Option<toml::Value>,
    #[serde(rename = "retention")]
    _retention: Option<toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStatic {
    protected: Option<PathBuf>,
    #[serde(default)]
    hold: bool,
    #[serde(rename = "stage", default)]
    stages: Vec<RawStage>,
    #[serde(rename = "client", default)]
    clients: Vec<RawClient>,
    #[serde(rename = "mount", default)]
    mounts: Vec<RawMount>,
    #[serde(rename = "vendor_config", default)]
    vendor_configs: Vec<RawVendorConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStage {
    stage: String,
    arch: String,
    path: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClient {
    mac: String,
    first_stage: String,
    #[serde(default)]
    note: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMount {
    prefix: String,
    dir: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVendorConfig {
    path: String,
    template: PathBuf,
}

/// One served interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub vlan: u16,
    pub management: bool,
}

/// A directory served under a path prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub prefix: String,
    pub dir: PathBuf,
}

/// A generated config for a third-party chain, at a fixed served path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VendorConfig {
    /// The served path, normalized.
    pub path: Vec<String>,
    pub template: Template,
}

/// A validated configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub interfaces: Vec<Interface>,
    pub http_port: u16,
    pub status_port: u16,
    pub tftp: pxe_tftp::Config,
    pub tftp_transfers: usize,
    pub http_connections: usize,
    /// `[limits] http_min_bytes_per_s`.
    pub http_min_rate: u64,
    /// `[limits] http_max_transfer`.
    pub http_max_transfer: std::time::Duration,
    pub log_dir: PathBuf,
    pub defaults: BTreeMap<BootArch, FirstStage>,
    pub protected_file: Option<PathBuf>,
    pub hold: bool,
    pub stage_files: Vec<StageFile>,
    pub clients: BTreeMap<Mac, ClientSetting>,
    pub mounts: Vec<Mount>,
    pub vendor_configs: Vec<VendorConfig>,
    /// `[clients] answer_only`: the only MACs answered on any boot path.
    pub answer_only: BTreeSet<Mac>,
}

/// The names a template may use (SPEC Configuration: server facts).
pub const TEMPLATE_NAMES: [&str; 3] = ["server", "mac", "http_port"];

/// A `{{name}}` template whose names were checked at load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    text: String,
    names: BTreeSet<String>,
}

impl Template {
    /// Parses `text`; every `{{name}}` must be one of `TEMPLATE_NAMES`.
    pub fn parse(text: &str) -> Result<Template, String> {
        let mut names = BTreeSet::new();
        let mut rest = text;
        while let Some(open) = rest.find("{{") {
            let after = rest.get(open + 2..).unwrap_or_default();
            let close = after
                .find("}}")
                .ok_or_else(|| "a {{ is not closed".to_owned())?;
            let name = after.get(..close).unwrap_or_default();
            if !TEMPLATE_NAMES.contains(&name) {
                return Err(format!("unknown template name {name:?}"));
            }
            names.insert(name.to_owned());
            rest = after.get(close + 2..).unwrap_or_default();
        }
        Ok(Template {
            text: text.to_owned(),
            names,
        })
    }

    /// Whether the template uses `name`.
    pub fn uses(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    /// The text with each `{{name}}` replaced; `None` when a used name has no value.
    pub fn render(&self, values: &BTreeMap<&str, String>) -> Option<String> {
        let mut out = self.text.clone();
        for name in &self.names {
            out = out.replace(&format!("{{{{{name}}}}}"), values.get(name.as_str())?);
        }
        Some(out)
    }
}

/// The default directory of the event log.
const LOG_DIR: &str = "/var/log/agent-pxe";

impl Config {
    /// Reads and validates the file at `path`. Relative paths inside it are taken from the
    /// file's directory.
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        Config::parse(&text, base)
    }

    /// Validates `text`, resolving relative paths against `base`.
    pub fn parse(text: &str, base: &Path) -> Result<Config, String> {
        let raw: Raw = toml::from_str(text).map_err(|e| e.to_string())?;
        let mut names = BTreeSet::new();
        let mut vlans = BTreeSet::new();
        let mut interfaces = Vec::new();
        for i in raw.interfaces {
            if !pxe_net::valid_interface_name(&i.name) {
                return Err(format!("interface name {:?} is not valid", i.name));
            }
            if !names.insert(i.name.clone()) {
                return Err(format!("interface {} is listed twice", i.name));
            }
            if !vlans.insert(i.vlan) {
                return Err(format!("VLAN {} is listed twice", i.vlan));
            }
            interfaces.push(Interface {
                name: i.name,
                vlan: i.vlan,
                management: i.management,
            });
        }
        if interfaces.is_empty() {
            return Err("no [[interface]] is configured".to_owned());
        }
        let mut defaults = BTreeMap::new();
        for (arch, stage) in raw.first_stage {
            defaults.insert(arch.parse::<BootArch>()?, stage.parse::<FirstStage>()?);
        }
        let fixed = raw.fixed;
        let answer_only = answer_only(raw.clients.as_ref())?;
        let mut stage_files = Vec::new();
        for s in fixed.stages {
            served_root::normalize(s.path.as_bytes())
                .map_err(|e| format!("stage path {:?}: {e}", s.path))?;
            stage_files.push(StageFile {
                stage: s.stage.parse()?,
                arch: s.arch.parse()?,
                path: s.path.trim_start_matches('/').to_owned(),
            });
        }
        let mut clients = BTreeMap::new();
        for c in fixed.clients {
            let mac: Mac = c.mac.parse().map_err(|e| format!("{e}"))?;
            let first_stage = c.first_stage.parse()?;
            clients.insert(
                mac,
                ClientSetting {
                    mac,
                    first_stage,
                    note: c.note,
                },
            );
        }
        let mut mounts = Vec::new();
        for m in fixed.mounts {
            served_root::normalize(m.prefix.as_bytes())
                .map_err(|e| format!("mount prefix {:?}: {e}", m.prefix))?;
            mounts.push(Mount {
                prefix: m.prefix,
                dir: base.join(m.dir),
            });
        }
        let mut vendor_configs = Vec::new();
        for v in fixed.vendor_configs {
            let path = served_root::normalize(v.path.as_bytes())
                .map_err(|e| format!("vendor config path {:?}: {e}", v.path))?;
            let file = base.join(&v.template);
            let text = std::fs::read_to_string(&file)
                .map_err(|e| format!("cannot read template {}: {e}", file.display()))?;
            let template =
                Template::parse(&text).map_err(|e| format!("template {}: {e}", file.display()))?;
            vendor_configs.push(VendorConfig { path, template });
        }
        Config {
            interfaces,
            http_port: raw.ports.http,
            status_port: raw.ports.status,
            tftp: raw.tftp.into_config()?,
            tftp_transfers: raw.limits.tftp_transfers,
            http_connections: raw.limits.http_connections,
            http_min_rate: raw.limits.http_min_bytes_per_s,
            http_max_transfer: parse_duration(&raw.limits.http_max_transfer)
                .map_err(|e| format!("[limits] http_max_transfer: {e}"))?,
            log_dir: raw
                .visibility
                .log_dir
                .map_or_else(|| PathBuf::from(LOG_DIR), |d| base.join(d)),
            defaults,
            protected_file: fixed.protected.map(|p| base.join(p)),
            hold: fixed.hold,
            answer_only,
            stage_files,
            clients,
            mounts,
            vendor_configs,
        }
        .validate()
    }

    /// The HTTP server's settings from `[limits]`.
    pub fn http_config(&self) -> pxe_http::Config {
        pxe_http::Config {
            max_connections: self.http_connections,
            min_rate: self.http_min_rate,
            max_transfer: self.http_max_transfer,
            ..pxe_http::Config::default()
        }
    }

    /// The servers' own range checks, run at load so a bad value stops the configuration
    /// check rather than the start of one interface.
    fn validate(self) -> Result<Config, String> {
        self.tftp.validate().map_err(|e| format!("[tftp]: {e}"))?;
        self.http_config()
            .validate()
            .map_err(|e| format!("[limits]: {e}"))?;
        if self.tftp_transfers == 0 || self.http_connections == 0 {
            return Err("[limits] tftp_transfers and http_connections must be at least 1".into());
        }
        // The ruleset's order is right only for distinct ports (SPEC Answer-only list).
        pxe_net::firewall::disjoint(pxe_net::firewall::FirewallPorts {
            http: self.http_port,
            status: self.status_port,
            ssh: pxe_net::firewall::SSH,
        })
        .map_err(|e| format!("[ports]: {e}"))?;
        Ok(self)
    }

    /// The interface serving `vlan`.
    pub fn interface_for_vlan(&self, vlan: u16) -> Option<&Interface> {
        self.interfaces.iter().find(|i| i.vlan == vlan)
    }

    /// The policy snapshot: the protected list is read now, and anything short of a readable,
    /// valid file silences every client (SPEC Protected machines).
    pub fn policy(&self) -> PolicySnapshot {
        PolicySnapshot::new(Policy {
            hold: self.hold,
            protected: self.protected_file.as_deref().map_or_else(
                || ProtectedList::Unreadable("no protected list is configured".to_owned()),
                load_protected,
            ),
            clients: self.clients.clone(),
            jobs: Vec::new(),
            defaults: self.defaults.clone(),
            stage_files: self.stage_files.clone(),
            http_port: self.http_port,
            answer_only: self.answer_only.clone(),
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProtected {
    #[serde(rename = "entry", default)]
    entries: Vec<RawEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    name: String,
    #[serde(default)]
    macs: Vec<String>,
    #[serde(default)]
    uuids: Vec<String>,
    #[serde(default)]
    note: String,
}

/// A duration written as a whole number and one unit: `s`, `m`, `h` or `d` (SPEC Configuration).
pub fn parse_duration(text: &str) -> Result<std::time::Duration, String> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("{text:?} has no unit (s, m, h or d)"))?;
    let (digits, unit) = text.split_at(split);
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("{text:?} does not start with a whole number"))?;
    let secs = match unit {
        "s" => Some(n),
        "m" => n.checked_mul(60),
        "h" => n.checked_mul(3600),
        "d" => n.checked_mul(86_400),
        _ => return Err(format!("{text:?} has unit {unit:?}; use s, m, h or d")),
    }
    .ok_or_else(|| format!("{text:?} is too long"))?;
    if secs == 0 {
        return Err(format!("{text:?} must be above zero"));
    }
    Ok(std::time::Duration::from_secs(secs))
}

/// The protected list stand-in: a file of `[[entry]]` tables. Any fault is unreadable.
pub fn load_protected(path: &Path) -> ProtectedList {
    let read = || -> Result<Vec<ProtectedEntry>, String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let raw: RawProtected = toml::from_str(&text).map_err(|e| e.to_string())?;
        raw.entries
            .into_iter()
            .map(|e| {
                // The MAC is the identity the boot paths can trust; a UUID is what the client
                // says, so it only corroborates.
                if e.macs.is_empty() {
                    return Err(format!(
                        "entry {} names no MAC; every protected machine is named by its MACs",
                        e.name
                    ));
                }
                Ok(ProtectedEntry {
                    macs: e
                        .macs
                        .iter()
                        .map(|m| m.parse::<Mac>().map_err(|x| x.to_string()))
                        .collect::<Result<_, String>>()?,
                    uuids: e
                        .uuids
                        .iter()
                        .map(|u| u.parse::<Uuid>().map_err(|x| x.to_string()))
                        .collect::<Result<_, String>>()?,
                    name: e.name,
                    note: e.note,
                })
            })
            .collect()
    };
    match read() {
        Ok(entries) => ProtectedList::Readable(entries),
        Err(e) => ProtectedList::Unreadable(format!("{}: {e}", path.display())),
    }
}

/// The values a vendor config renders with for one request.
pub fn template_values(
    server: Ipv4Addr,
    mac: Option<Mac>,
    http_port: u16,
) -> BTreeMap<&'static str, String> {
    let mut values = BTreeMap::new();
    values.insert("server", server.to_string());
    values.insert("http_port", http_port.to_string());
    if let Some(mac) = mac {
        values.insert("mac", mac.to_string());
    }
    values
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const SPEC_EXAMPLE: &str = r#"
state_dir = "/var/lib/agent-pxe"
payload_dir = "/srv/pxe"

[[interface]]
name = "ens160"
vlan = 54
management = true

[clients]
answer_only = ["52:54:00:e2:e0:01"]

[[interface]]
name = "ens192"
vlan = 51

[ports]
http = 80
status = 8080

[tftp]
max_blksize = 1468
max_windowsize = 16
retransmit_ms = 1000
retries = 5
min_bytes_per_s = 16384
max_transfer = "1h"

[limits]
tftp_transfers = 64
http_connections = 64
http_min_bytes_per_s = 262144
http_max_transfer = "24h"

[first_stage]
"x64-uefi" = "ours"
"x64-uefi-http" = "ours"

[approval]
public_key = "ed25519:..."
max_validity = "24h"

[override]
actors = ["builder", "reviewer"]
max_validity = "2h"

[visibility]
console_bytes_per_job = "16MiB"
screenshots_per_job = 200
stall_after = "10m"
retention = "30d"
log_dir = "/var/log/agent-pxe"

[webhooks]
allow = ["192.0.2.10:8790", "192.0.2.20:8123"]
timeout = "10s"
retry = ["5s", "15s", "1m", "5m", "15m", "1h"]
"#;

    #[test]
    fn spec_example_loads() {
        let c = Config::parse(SPEC_EXAMPLE, Path::new("/etc/agent-pxe")).unwrap();
        assert_eq!(c.interfaces.len(), 2);
        assert_eq!(
            c.interface_for_vlan(51).map(|i| i.name.as_str()),
            Some("ens192")
        );
        assert_eq!(c.defaults.get(&BootArch::X64Uefi), Some(&FirstStage::Ours));
        assert_eq!(c.log_dir, PathBuf::from("/var/log/agent-pxe"));
        assert_eq!(c.tftp.min_rate, 16384);
        assert_eq!(c.http_min_rate, 262_144);
        assert_eq!(c.http_max_transfer, std::time::Duration::from_hours(24));
        assert_eq!(c.tftp.max_transfer, std::time::Duration::from_hours(1));
    }

    #[test]
    fn transfer_bounds_refuse_zero_and_bad_durations() {
        let zero = SPEC_EXAMPLE.replace("min_bytes_per_s = 16384", "min_bytes_per_s = 0");
        assert!(Config::parse(&zero, Path::new("/etc")).is_err());
        for bad in ["\"0h\"", "\"24\"", "\"h\"", "\"1w\"", "\"-1h\""] {
            let text = SPEC_EXAMPLE.replace(
                "http_max_transfer = \"24h\"",
                &format!("http_max_transfer = {bad}"),
            );
            assert!(Config::parse(&text, Path::new("/etc")).is_err(), "{bad}");
        }
        assert_eq!(
            parse_duration("90s"),
            Ok(std::time::Duration::from_secs(90))
        );
        assert_eq!(
            parse_duration("2d"),
            Ok(std::time::Duration::from_hours(48))
        );
    }

    #[test]
    fn no_protected_file_silences_everyone() {
        let c = Config::parse(SPEC_EXAMPLE, Path::new("/etc")).unwrap();
        assert!(matches!(
            c.policy().policy().protected,
            ProtectedList::Unreadable(_)
        ));
    }

    #[test]
    fn protected_file_faults_are_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("protected.toml");
        assert!(matches!(load_protected(&p), ProtectedList::Unreadable(_)));
        std::fs::write(&p, "[[entry]]\nname = \"nas\"\nmacs = [\"zz\"]\n").unwrap();
        assert!(matches!(load_protected(&p), ProtectedList::Unreadable(_)));
        std::fs::write(
            &p,
            "[[entry]]\nname = \"nas\"\nmacs = [\"52:54:00:00:00:01\"]\n",
        )
        .unwrap();
        let ProtectedList::Readable(entries) = load_protected(&p) else {
            panic!("readable expected");
        };
        assert_eq!(entries.len(), 1);
        std::fs::write(&p, "").unwrap();
        assert_eq!(load_protected(&p), ProtectedList::Readable(Vec::new()));
    }

    #[test]
    fn an_entry_without_a_mac_is_refused_and_no_setting_admits_it() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("protected.toml");
        let uuid = "uuids = [\"00112233-4455-6677-8899-aabbccddeeff\"]";
        std::fs::write(&p, format!("[[entry]]\nname = \"nas\"\n{uuid}\n")).unwrap();
        let ProtectedList::Unreadable(why) = load_protected(&p) else {
            panic!("a UUID-only entry is refused");
        };
        assert!(why.contains("names no MAC"), "{why}");
        std::fs::write(
            &p,
            format!("[[entry]]\nname = \"nas\"\n{uuid}\nallow_uuid_only = true\n"),
        )
        .unwrap();
        assert!(
            matches!(load_protected(&p), ProtectedList::Unreadable(_)),
            "the old setting is no longer a key"
        );
        std::fs::write(
            &p,
            format!("[[entry]]\nname = \"nas\"\nmacs = [\"52:54:00:e2:e0:01\"]\n{uuid}\n"),
        )
        .unwrap();
        assert!(matches!(load_protected(&p), ProtectedList::Readable(_)));
    }

    #[test]
    fn an_answer_only_list_longer_than_the_identity_store_is_refused() {
        let macs = |n: usize| {
            (0..n)
                .map(|i| format!("\"52:54:00:00:{:02x}:{:02x}\"", i / 256, i % 256))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let clients = |n: usize| -> RawClients {
            toml::from_str(&format!("answer_only = [{}]\n", macs(n))).unwrap()
        };
        let at = crate::admission::IDENTITIES;
        assert_eq!(answer_only(Some(&clients(at))).unwrap().len(), at);
        let over = answer_only(Some(&clients(at + 1))).unwrap_err();
        assert!(over.contains("identity records"), "{over}");
    }

    #[test]
    fn interface_faults_refused() {
        for bad in [
            "[[interface]]\nname = \"a/b\"\nvlan = 1\n",
            "[[interface]]\nname = \"a\"\nvlan = 1\n[[interface]]\nname = \"a\"\nvlan = 2\n",
            "[[interface]]\nname = \"a\"\nvlan = 1\n[[interface]]\nname = \"b\"\nvlan = 1\n",
            "",
            "[[interface]]\nname = \"a\"\nvlan = 1\nbogus = 2\n",
        ] {
            let text = format!("{bad}\n{LIST}");
            assert!(Config::parse(&text, Path::new(".")).is_err(), "{bad}");
        }
    }

    /// The smallest answer-only list, for tests about other settings.
    const LIST: &str = "[clients]\nanswer_only = []\n";

    #[test]
    fn overlapping_ports_are_refused_at_load() {
        let base = &format!("[[interface]]\nname = \"a\"\nvlan = 1\n{LIST}");
        assert!(Config::parse(base, Path::new(".")).is_ok());
        for ports in [
            "http = 8080\nstatus = 8080\n",
            "http = 61000\n",
            "status = 4011\n",
            "status = 22\n",
            "http = 69\n",
        ] {
            let e = Config::parse(&format!("{base}[ports]\n{ports}"), Path::new(".")).unwrap_err();
            assert!(
                e.contains("[ports]") && e.contains("overlaps"),
                "{ports}: {e}"
            );
        }
    }

    #[test]
    fn the_answer_only_list_is_required_and_may_be_empty() {
        let base = "[[interface]]\nname = \"a\"\nvlan = 1\n";
        for missing in ["", "[clients]\n"] {
            let e = Config::parse(&format!("{base}{missing}"), Path::new(".")).unwrap_err();
            assert!(e.contains("answer_only is required"), "{missing:?}: {e}");
        }
        let one = Config::parse(
            &format!("{base}[clients]\nanswer_only = [\"52-54-00-E2-E0-01\"]\n"),
            Path::new("."),
        )
        .unwrap();
        let mac: Mac = "52:54:00:e2:e0:01".parse().unwrap();
        assert_eq!(one.answer_only, BTreeSet::from([mac]));
        assert_eq!(one.policy().policy().answer_only, BTreeSet::from([mac]));
        let empty = Config::parse(&format!("{base}{LIST}"), Path::new(".")).unwrap();
        assert_eq!(
            empty.answer_only,
            BTreeSet::new(),
            "an empty list answers nobody"
        );
        for bad in [
            "[clients]\nanswer_only = []\nrequire_answer_only = true\n",
            "[clients]\nanswer_only = [\"zz\"]\n",
            "[clients]\nanswer_only = []\nbogus = 1\n",
        ] {
            assert!(
                Config::parse(&format!("{base}{bad}"), Path::new(".")).is_err(),
                "{bad}"
            );
        }
    }

    /// Any `console=ttyS0` on the kernel line puts the Debian installer on the serial port, and
    /// a machine without one boots the kernel and initrd and never fetches the preseed
    /// (measured on a hypervisor VM and in `cargo xtask e2e debian --no-serial`).
    #[test]
    fn the_shipped_grub_template_boots_a_machine_without_a_serial_port() {
        let template = include_str!("../../../deploy/grub.cfg.in");
        let kernel: Vec<&str> = template
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("linux "))
            .collect();
        assert_eq!(kernel.len(), 1, "{kernel:?}");
        for line in kernel {
            assert!(!line.contains("console=ttyS"), "{line}");
            assert!(line.contains("console=tty0"), "{line}");
        }
        // grub's own serial terminal is set only where `serial` finds a port.
        assert!(template.contains("if serial --unit=0"), "{template}");
    }

    #[test]
    fn the_deployment_example_loads_and_answers_one_machine() {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in [
            ("grub.cfg.in", include_str!("../../../deploy/grub.cfg.in")),
            (
                "preseed.cfg.in",
                include_str!("../../../deploy/preseed.cfg.in"),
            ),
            ("protected.toml", ""),
        ] {
            std::fs::write(dir.path().join(name), text).unwrap();
        }
        let c = Config::parse(include_str!("../../../deploy/agent-pxe.toml"), dir.path()).unwrap();
        assert_eq!(c.interfaces.len(), 1);
        let mac: Mac = "52:54:00:e2:e0:01".parse().unwrap();
        assert_eq!(c.answer_only, BTreeSet::from([mac]));
        assert!(
            c.clients.contains_key(&mac),
            "the listed machine has its first stage"
        );
        assert!(matches!(
            c.policy().policy().protected,
            ProtectedList::Readable(_)
        ));
        assert!(c.log_dir.ends_with("var/log/agent-pxe"), "{:?}", c.log_dir);
    }

    #[test]
    fn templates() {
        let t = Template::parse("linux (http,{{server}})/k mac={{mac}}").unwrap();
        assert!(t.uses("mac"));
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            t.render(&template_values(ip, "52:54:00:e2:e0:01".parse().ok(), 80))
                .as_deref(),
            Some("linux (http,192.0.2.1)/k mac=52:54:00:e2:e0:01")
        );
        assert_eq!(t.render(&template_values(ip, None, 80)), None);
        assert!(Template::parse("{{password}}").is_err());
        assert!(Template::parse("{{server").is_err());
    }
}
