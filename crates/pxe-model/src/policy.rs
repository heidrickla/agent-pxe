//! The policy snapshot the proxyDHCP decision reads: hold, protected list, client settings,
//! active jobs and the first stage per architecture.

use core::fmt;
use core::str::FromStr;
use std::collections::{BTreeMap, BTreeSet};

use crate::ident::{Mac, Uuid};

/// An architecture row that can be handed a first stage (SPEC Architecture types).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BootArch {
    /// 0x0000, the legacy BIOS seam.
    X86Bios,
    /// 0x0007, and 0x0009 as some x64 firmware sends it.
    X64Uefi,
    /// 0x0010, x64 UEFI HTTP boot.
    X64UefiHttp,
}

impl BootArch {
    /// The row for an RFC 4578 / IANA client architecture code; `None` has no first stage.
    pub fn from_code(code: u16) -> Option<BootArch> {
        match code {
            0x0000 => Some(BootArch::X86Bios),
            0x0007 | 0x0009 => Some(BootArch::X64Uefi),
            0x0010 => Some(BootArch::X64UefiHttp),
            _ => None,
        }
    }

    /// The configuration key, also the directory under `/fs/`.
    pub fn key(self) -> &'static str {
        match self {
            BootArch::X86Bios => "x86-bios",
            BootArch::X64Uefi => "x64-uefi",
            BootArch::X64UefiHttp => "x64-uefi-http",
        }
    }
}

impl FromStr for BootArch {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        [BootArch::X86Bios, BootArch::X64Uefi, BootArch::X64UefiHttp]
            .into_iter()
            .find(|a| a.key() == s)
            .ok_or_else(|| format!("unknown architecture key {s:?}"))
    }
}

/// The first-stage chain a client is handed (SPEC Client setting, Secure Boot).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstStage {
    /// Our loader.
    Ours,
    /// A distro shim that loads our loader signed with our MOK key.
    ShimOurs,
    /// A third-party signed chain fed configs we generate, named by its recipe.
    Vendor(String),
    /// A signed iPXE build fed a script we generate.
    SignedIpxe,
}

impl FromStr for FirstStage {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ours" => Ok(FirstStage::Ours),
            "shim+ours" => Ok(FirstStage::ShimOurs),
            "signed-ipxe" => Ok(FirstStage::SignedIpxe),
            _ => match s.strip_prefix("vendor:") {
                Some(recipe) if !recipe.is_empty() => Ok(FirstStage::Vendor(recipe.to_owned())),
                _ => Err(format!("unknown first stage {s:?}")),
            },
        }
    }
}

impl fmt::Display for FirstStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FirstStage::Ours => f.write_str("ours"),
            FirstStage::ShimOurs => f.write_str("shim+ours"),
            FirstStage::Vendor(recipe) => write!(f, "vendor:{recipe}"),
            FirstStage::SignedIpxe => f.write_str("signed-ipxe"),
        }
    }
}

/// The served path of one first stage for one architecture, relative to the served root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageFile {
    pub stage: FirstStage,
    pub arch: BootArch,
    pub path: String,
}

/// A protected machine: every MAC it has and, where known, its SMBIOS UUIDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedEntry {
    pub name: String,
    pub macs: Vec<Mac>,
    pub uuids: Vec<Uuid>,
    pub note: String,
}

/// The protected list as loaded. Unreadable is the default, so a snapshot built before the
/// list was verified silences everyone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtectedList {
    Readable(Vec<ProtectedEntry>),
    Unreadable(String),
}

impl Default for ProtectedList {
    fn default() -> Self {
        ProtectedList::Unreadable("not loaded".to_owned())
    }
}

/// A client's standing first-stage setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSetting {
    pub mac: Mac,
    pub first_stage: FirstStage,
    pub note: String,
}

/// What lets a job boot a protected machine. An approval or override is granted for one
/// protected entry, and carries that entry's name so it answers for no other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobAuthorization {
    /// None: enough for an unprotected machine only.
    None,
    /// A verified passkey approval for the named protected entry.
    Approved { entry: String },
    /// A break-glass override for the named protected entry.
    Override { entry: String },
}

impl JobAuthorization {
    /// The protected entry this authorization was granted for.
    pub fn entry(&self) -> Option<&str> {
        match self {
            JobAuthorization::None => None,
            JobAuthorization::Approved { entry } | JobAuthorization::Override { entry } => {
                Some(entry)
            }
        }
    }
}

/// A job that is active now, as the decision needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveJob {
    pub id: String,
    pub mac: Mac,
    pub uuid: Option<Uuid>,
    /// The first stage from the job's recipe `chain`, if it sets one.
    pub chain: Option<FirstStage>,
    pub authorization: JobAuthorization,
}

/// Everything the proxyDHCP decision reads, as loaded. A decision reads it only through a
/// [`PolicySnapshot`], which checks it once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub hold: bool,
    pub protected: ProtectedList,
    pub clients: BTreeMap<Mac, ClientSetting>,
    pub jobs: Vec<ActiveJob>,
    pub defaults: BTreeMap<BootArch, FirstStage>,
    pub stage_files: Vec<StageFile>,
    /// The HTTP port written into HTTP boot URLs.
    pub http_port: u16,
    /// The answer-only list: the only MACs answered on any boot path; an empty list answers
    /// nobody. Every configuration carries one (SPEC Answer-only list).
    pub answer_only: BTreeSet<Mac>,
}

impl Policy {
    /// The served path of a first stage for an architecture.
    pub fn stage_file(&self, stage: &FirstStage, arch: BootArch) -> Option<&str> {
        self.stage_files
            .iter()
            .find(|f| &f.stage == stage && f.arch == arch)
            .map(|f| f.path.as_str())
    }
}

/// What a request's identity names: its protected entry, if any, and its job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing<'a> {
    /// No protected entry; the one job the MAC or UUID names, if any.
    Unprotected(Option<&'a ActiveJob>),
    /// The protected entry, and the job authorized for that entry and this MAC.
    Authorized {
        entry: &'a ProtectedEntry,
        job: &'a ActiveJob,
    },
}

/// Why a request's identity gets no boot answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal<'a> {
    /// The protected list is unreadable, or the policy is inconsistent, so nobody can be told
    /// apart.
    Unreadable,
    /// Protected, with no approved or override job for this entry and MAC.
    Protected(&'a ProtectedEntry),
    /// The request's identifiers, with its job's, name more than one entry or job, the job
    /// holds another UUID than the request, or the request's UUID is not its entry's.
    Conflict(String),
    /// The answer-only list does not hold this MAC, or the MAC is not known.
    NotListed,
    /// A payload request whose peer has no known MAC: protection cannot be settled.
    Unidentified,
    /// A payload request with no proxyDHCP UUIDs on record while an entry names any UUID:
    /// what its DHCP request carried, which could have named a protected entry, is unknown.
    Unsettled,
}

/// The policy, checked once: entry names unique, every MAC and UUID in at most one entry and
/// one job, every job's identifiers naming at most one entry. Each job is resolved to that
/// entry here, so a request can only confirm a resolution, never make one. An inconsistent
/// policy is held as an unreadable protected list and silences everyone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySnapshot {
    policy: Policy,
    /// Per job: the index of the protected entry its identifiers name, if any.
    job_entry: Vec<Option<usize>>,
}

/// Whether a MAC or one of `uuids` is among an entry's or job's identifiers.
fn names(macs: &[Mac], ids: &[Uuid], mac: Mac, uuids: &[Uuid]) -> bool {
    macs.contains(&mac) || ids.iter().any(|u| uuids.contains(u))
}

impl PolicySnapshot {
    pub fn new(mut policy: Policy) -> PolicySnapshot {
        match resolve(&policy) {
            Ok(job_entry) => PolicySnapshot { policy, job_entry },
            Err(why) => {
                policy.protected = ProtectedList::Unreadable(format!("policy inconsistent: {why}"));
                PolicySnapshot {
                    policy,
                    job_entry: Vec::new(),
                }
            }
        }
    }

    /// The policy as checked; an inconsistent one reads as an unreadable protected list.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The served path of a first stage for an architecture.
    pub fn stage_file(&self, stage: &FirstStage, arch: BootArch) -> Option<&str> {
        self.policy.stage_file(stage, arch)
    }

    /// Whether the answer-only list lets a boot path answer `mac`: only a known MAC on it.
    /// TFTP and HTTP know a peer only by address, so they pass the MAC the neighbour table
    /// holds for it, or `None`.
    pub fn listed(&self, mac: Option<Mac>) -> Result<(), Refusal<'_>> {
        if mac.is_some_and(|m| self.policy.answer_only.contains(&m)) {
            Ok(())
        } else {
            Err(Refusal::NotListed)
        }
    }

    /// The one boot-admission decision for the payload paths (TFTP and HTTP), which know a
    /// peer by its MAC (from the neighbour table) and the UUIDs its answered proxyDHCP request
    /// carried, if one is on record. It is [`PolicySnapshot::standing`], the decision the DHCP
    /// path makes, with what cannot be settled refused: no MAC, or no UUIDs on record while
    /// some protected entry names a machine by UUID.
    pub fn payload_standing(
        &self,
        mac: Option<Mac>,
        uuids: Option<&[Uuid]>,
    ) -> Result<Standing<'_>, Refusal<'_>> {
        if let ProtectedList::Unreadable(_) = self.policy.protected {
            return Err(Refusal::Unreadable);
        }
        let Some(mac) = mac else {
            return Err(Refusal::Unidentified);
        };
        let uuids = match uuids {
            Some(u) => u,
            None if self.names_uuids() => return Err(Refusal::Unsettled),
            None => &[],
        };
        self.standing(mac, uuids)
    }

    /// Whether any protected entry names a machine by UUID.
    fn names_uuids(&self) -> bool {
        matches!(&self.policy.protected, ProtectedList::Readable(e) if e.iter().any(|e| !e.uuids.is_empty()))
    }

    /// Resolves a request's MAC and UUIDs for protection and job choice together. Exactly one
    /// job may match the request; the entries the request names and the entry of that job
    /// must be at most one entry. A protected machine is answered only for a job whose MAC
    /// is the request's and whose approval or override was granted for that entry. Every
    /// entry names its machine by MAC (`resolve` refuses one that does not), so the MAC
    /// decides protection; a UUID only corroborates. It can add a refusal (it names a
    /// protected entry, or it differs from the UUIDs of the entry the MAC names) and never
    /// remove one, since a client chooses what it sends in option 97.
    pub fn standing(&self, mac: Mac, uuids: &[Uuid]) -> Result<Standing<'_>, Refusal<'_>> {
        let ProtectedList::Readable(entries) = &self.policy.protected else {
            return Err(Refusal::Unreadable);
        };
        let mut named: Vec<usize> = (0..entries.len())
            .filter(|&i| {
                entries
                    .get(i)
                    .is_some_and(|e| names(&e.macs, &e.uuids, mac, uuids))
            })
            .collect();
        let matching: Vec<usize> = (0..self.policy.jobs.len())
            .filter(|&i| {
                self.policy
                    .jobs
                    .get(i)
                    .is_some_and(|j| names(&[j.mac], j.uuid.as_slice(), mac, uuids))
            })
            .collect();
        let job = match matching.as_slice() {
            [] => None,
            [i] => Some(*i),
            _ => {
                return Err(Refusal::Conflict(
                    "the MAC and the UUID name different jobs".to_owned(),
                ));
            }
        };
        if let Some(i) = job {
            let found = self.policy.jobs.get(i);
            if found.is_some_and(|j| {
                j.mac == mac
                    && j.uuid
                        .is_some_and(|u| !uuids.is_empty() && !uuids.contains(&u))
            }) {
                return Err(Refusal::Conflict(
                    "the MAC's job holds another UUID".to_owned(),
                ));
            }
            named.extend(self.job_entry.get(i).copied().flatten());
        }
        named.sort_unstable();
        named.dedup();
        let entry = match named.as_slice() {
            [] => None,
            [e] => entries.get(*e).map(|entry| (*e, entry)),
            _ => {
                return Err(Refusal::Conflict(
                    "the request and its job name more than one protected entry".to_owned(),
                ));
            }
        };
        if let Some((_, entry)) = entry
            && !uuids.is_empty()
            && !entry.uuids.is_empty()
            && !uuids.iter().any(|u| entry.uuids.contains(u))
        {
            return Err(Refusal::Conflict(format!(
                "the request's UUID is not one of protected entry {}'s",
                entry.name
            )));
        }
        let job_at = |i: usize| self.policy.jobs.get(i);
        // Protection decides first: a protected machine without its authorized job is
        // refused as protected whether or not the answer-only list holds it.
        let standing = match entry {
            None => Standing::Unprotected(job.and_then(job_at)),
            Some((e, entry)) => job
                .filter(|&i| self.job_entry.get(i) == Some(&Some(e)))
                .and_then(job_at)
                .filter(|j| j.mac == mac && j.authorization.entry() == Some(entry.name.as_str()))
                .map(|job| Standing::Authorized { entry, job })
                .ok_or(Refusal::Protected(entry))?,
        };
        self.listed(Some(mac))?;
        Ok(standing)
    }
}

/// Checks a policy and resolves each job to the protected entry its identifiers name.
fn resolve(policy: &Policy) -> Result<Vec<Option<usize>>, String> {
    let ProtectedList::Readable(entries) = &policy.protected else {
        return Ok(vec![None; policy.jobs.len()]);
    };
    for (i, e) in entries.iter().enumerate() {
        if e.macs.is_empty() {
            return Err(format!(
                "protected entry {} names no MAC; a UUID alone cannot identify a machine",
                e.name
            ));
        }
        for other in entries.iter().skip(i + 1) {
            if other.name == e.name {
                return Err(format!("two protected entries are named {}", e.name));
            }
            if e.macs.iter().any(|m| other.macs.contains(m))
                || e.uuids.iter().any(|u| other.uuids.contains(u))
            {
                return Err(format!(
                    "entries {} and {} share an identifier",
                    e.name, other.name
                ));
            }
        }
    }
    let jobs = &policy.jobs;
    for (i, j) in jobs.iter().enumerate() {
        for other in jobs.iter().skip(i + 1) {
            if other.mac == j.mac || other.uuid.is_some() && other.uuid == j.uuid {
                return Err(format!("jobs {} and {} claim one machine", j.id, other.id));
            }
        }
    }
    jobs.iter()
        .map(|j| {
            let hits: Vec<usize> = (0..entries.len())
                .filter(|&e| {
                    entries.get(e).is_some_and(|entry| {
                        names(&entry.macs, &entry.uuids, j.mac, j.uuid.as_slice())
                    })
                })
                .collect();
            match hits.as_slice() {
                [] => Ok(None),
                [e] => Ok(Some(*e)),
                _ => Err(format!("job {} names more than one protected entry", j.id)),
            }
        })
        .collect()
}
