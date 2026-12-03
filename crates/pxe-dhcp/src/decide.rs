//! The proxyDHCP decision (SPEC Wire behaviors, rules 1 to 12): pure, with its trace.

use std::net::{Ipv4Addr, SocketAddrV4};

use pxe_model::{ActiveJob, BootArch, FirstStage, Mac, PolicySnapshot, Refusal, Standing, Uuid};

use crate::codec::{BOOTREPLY, BOOTREQUEST, Packet, encode};
use crate::opt;

/// Where a request arrived: the interface, its address and the port it came in on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arrival {
    pub interface: String,
    pub address: Ipv4Addr,
    /// 67 or 4011.
    pub port: u16,
    /// The request's source address and port.
    pub source: SocketAddrV4,
}

/// PXE or HTTP boot, from the prefix of option 60.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientClass {
    Pxe,
    Http,
}

impl ClientClass {
    /// The vendor class sent back in option 60.
    pub fn name(self) -> &'static str {
        match self {
            ClientClass::Pxe => "PXEClient",
            ClientClass::Http => "HTTPClient",
        }
    }
}

/// What the request says about the client, for events and `seen`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientFacts {
    pub mac: Option<Mac>,
    pub message_type: Option<u8>,
    pub class: Option<ClientClass>,
    pub vendor_class: Option<String>,
    /// The architecture code as sent, before 9 is mapped to 7.
    pub arch: Option<u16>,
    /// Both readings of option 97's octets (`Uuid::wire_candidates`).
    pub uuids: Vec<Uuid>,
    pub parameter_requests: Vec<u8>,
    pub network_interface: Option<(u8, u8, u8)>,
}

/// Why a request got no answer. Each names the rule that stopped it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IgnoreReason {
    /// Rule 1: not a BOOTREQUEST for a 6-octet Ethernet address.
    NotBootRequest,
    /// Rule 2: a message type this port does not take (or none).
    WrongPort { port: u16, message_type: Option<u8> },
    /// Rule 3: relayed (`giaddr` set).
    Relayed { giaddr: Ipv4Addr },
    /// Rule 4: option 60 is not `PXEClient` or `HTTPClient`. Counted, not logged.
    NotPxeClient,
    /// Rule 5: no architecture in option 93 or option 60.
    NoArchitecture,
    /// Rule 6.
    Hold,
    /// Rule 7.
    ProtectedListUnreadable,
    /// Rule 8: on the protected list with no approved or override job for that entry and MAC.
    Protected { entry: String },
    /// Rule 8: the MAC and the UUID name different protected entries or different jobs.
    IdentityConflict { note: String },
    /// Rule 8: the answer-only list does not hold the MAC.
    NotListed,
    /// Rule 9.
    OurLoader,
    /// Rule 10: no first stage for this architecture and machine.
    NoFirstStage { arch: u16 },
    /// Rule 11: the reply would exceed the client's maximum message size.
    ReplyTooLarge { size: usize, limit: usize },
}

impl IgnoreReason {
    /// The SPEC rule number.
    pub fn rule(&self) -> u8 {
        match self {
            IgnoreReason::NotBootRequest => 1,
            IgnoreReason::WrongPort { .. } => 2,
            IgnoreReason::Relayed { .. } => 3,
            IgnoreReason::NotPxeClient => 4,
            IgnoreReason::NoArchitecture => 5,
            IgnoreReason::Hold => 6,
            IgnoreReason::ProtectedListUnreadable => 7,
            IgnoreReason::Protected { .. }
            | IgnoreReason::IdentityConflict { .. }
            | IgnoreReason::NotListed => 8,
            IgnoreReason::OurLoader => 9,
            IgnoreReason::NoFirstStage { .. } => 10,
            IgnoreReason::ReplyTooLarge { .. } => 11,
        }
    }
}

/// One rule as it was evaluated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub rule: u8,
    pub passed: bool,
    pub note: String,
}

/// The answer, or the reason for silence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Ignore(IgnoreReason),
    Reply {
        packet: Box<Packet>,
        bytes: Vec<u8>,
        destination: SocketAddrV4,
    },
}

/// A decision with the trace `explain` shows and the facts events record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    pub trace: Vec<Step>,
    pub facts: ClientFacts,
}

impl Decision {
    /// Whether the client's event timeline records this decision: everything about a PXE or
    /// HTTP boot client; other DHCP traffic is only counted.
    pub fn is_logged(&self) -> bool {
        self.facts.class.is_some()
    }
}

/// Decides what to answer to one request.
pub fn decide(request: &Packet, arrival: &Arrival, policy: &PolicySnapshot) -> Decision {
    let facts = facts(request);
    let mut trace = Vec::new();
    let verdict = match evaluate(request, arrival, policy, &facts, &mut trace) {
        Ok((packet, bytes, destination)) => Verdict::Reply {
            packet: Box::new(packet),
            bytes,
            destination,
        },
        Err(reason) => {
            trace.push(Step {
                rule: reason.rule(),
                passed: false,
                note: describe(&reason),
            });
            Verdict::Ignore(reason)
        }
    };
    Decision {
        verdict,
        trace,
        facts,
    }
}

fn facts(request: &Packet) -> ClientFacts {
    let o = &request.options;
    let vendor_class = o.get(opt::VENDOR_CLASS);
    let class = vendor_class.and_then(|v| {
        if v.starts_with(b"PXEClient") {
            Some(ClientClass::Pxe)
        } else if v.starts_with(b"HTTPClient") {
            Some(ClientClass::Http)
        } else {
            None
        }
    });
    let ethernet = request.htype == 1 && request.hlen == 6;
    let mac = request
        .chaddr
        .first_chunk::<6>()
        .filter(|_| ethernet)
        .map(|m| Mac(*m));
    ClientFacts {
        mac,
        message_type: opt::message_type(o),
        class,
        vendor_class: vendor_class.map(|v| String::from_utf8_lossy(v).into_owned()),
        arch: opt::client_arch(o).or_else(|| vendor_class.and_then(opt::vendor_class_arch)),
        uuids: opt::machine_id(o)
            .map(Uuid::wire_candidates)
            .map(Vec::from)
            .unwrap_or_default(),
        parameter_requests: o
            .get(opt::PARAMETER_REQUEST_LIST)
            .map(<[u8]>::to_vec)
            .unwrap_or_default(),
        network_interface: opt::network_interface(o),
    }
}

fn pass(trace: &mut Vec<Step>, rule: u8, note: impl Into<String>) {
    trace.push(Step {
        rule,
        passed: true,
        note: note.into(),
    });
}

/// Rules 1 to 12 in order; the first that fails is the reason for silence.
fn evaluate(
    request: &Packet,
    arrival: &Arrival,
    policy: &PolicySnapshot,
    facts: &ClientFacts,
    trace: &mut Vec<Step>,
) -> Result<(Packet, Vec<u8>, SocketAddrV4), IgnoreReason> {
    // 1
    let Some(mac) = facts.mac.filter(|_| request.op == BOOTREQUEST) else {
        return Err(IgnoreReason::NotBootRequest);
    };
    pass(trace, 1, format!("BOOTREQUEST from {mac}"));

    // 2: REQUESTs on 67 belong to the address server.
    let message_type = facts.message_type;
    let reply_type = match (arrival.port, message_type) {
        (PORT_DHCP, Some(opt::DISCOVER)) => opt::OFFER,
        (PORT_PROXY, Some(opt::REQUEST | opt::INFORM)) => opt::ACK,
        (port, _) => return Err(IgnoreReason::WrongPort { port, message_type }),
    };
    pass(
        trace,
        2,
        format!("message type {message_type:?} on port {}", arrival.port),
    );

    // 3
    if !request.giaddr.is_unspecified() {
        return Err(IgnoreReason::Relayed {
            giaddr: request.giaddr,
        });
    }
    pass(trace, 3, "on-link (giaddr 0)");

    // 4
    let Some(class) = facts.class else {
        return Err(IgnoreReason::NotPxeClient);
    };
    pass(trace, 4, class.name());

    // 5
    let Some(arch) = facts.arch else {
        return Err(IgnoreReason::NoArchitecture);
    };
    pass(trace, 5, format!("architecture {arch:#06x}"));

    // 6
    if policy.policy().hold {
        return Err(IgnoreReason::Hold);
    }
    pass(trace, 6, "hold off");

    // 7, 8: one resolution of the identity decides protection and the job together.
    let standing = policy.standing(mac, &facts.uuids);
    if standing == Err(Refusal::Unreadable) {
        return Err(IgnoreReason::ProtectedListUnreadable);
    }
    pass(trace, 7, "protected list readable");
    let job = match standing {
        Ok(Standing::Unprotected(job)) => {
            pass(trace, 8, "not protected");
            job
        }
        Ok(Standing::Authorized { entry, job }) => {
            let note = format!("protected as {}; job {} authorized", entry.name, job.id);
            pass(trace, 8, note);
            Some(job)
        }
        Err(Refusal::Protected(entry)) => {
            return Err(IgnoreReason::Protected {
                entry: entry.name.clone(),
            });
        }
        Err(Refusal::Conflict(note)) => return Err(IgnoreReason::IdentityConflict { note }),
        Err(Refusal::NotListed) => return Err(IgnoreReason::NotListed),
        // The DHCP path always has the MAC and the request's UUIDs; only payloads lack them.
        Err(Refusal::Unidentified | Refusal::Unsettled) => {
            return Err(IgnoreReason::IdentityConflict {
                note: "identity not settled".to_owned(),
            });
        }
        Err(Refusal::Unreadable) => return Err(IgnoreReason::ProtectedListUnreadable),
    };

    // 9
    if opt::is_our_loader(&request.options) {
        return Err(IgnoreReason::OurLoader);
    }
    pass(trace, 9, "not our loader");

    // 10
    let (stage, from) =
        first_stage(policy, mac, job, arch).ok_or(IgnoreReason::NoFirstStage { arch })?;
    let path = BootArch::from_code(arch)
        .and_then(|a| policy.stage_file(&stage, a))
        .ok_or(IgnoreReason::NoFirstStage { arch })?;
    pass(trace, 10, format!("{stage} from the {from}: {path}"));

    // 11
    let packet = reply(request, arrival, policy, class, reply_type, path);
    let bytes = encode(&packet);
    let limit = opt::reply_limit(&request.options);
    if bytes.len() > limit {
        return Err(IgnoreReason::ReplyTooLarge {
            size: bytes.len(),
            limit,
        });
    }
    pass(
        trace,
        11,
        format!("{} octets, client limit {limit}", bytes.len()),
    );

    // 12: from 67 the client has no address yet (RFC 2131 4.1).
    let destination = if arrival.port == PORT_DHCP {
        SocketAddrV4::new(Ipv4Addr::BROADCAST, PORT_CLIENT)
    } else {
        arrival.source
    };
    pass(
        trace,
        12,
        format!("to {destination} on {}", arrival.interface),
    );
    Ok((packet, bytes, destination))
}

const PORT_DHCP: u16 = 67;
const PORT_CLIENT: u16 = 68;
const PORT_PROXY: u16 = 4011;

/// The job's recipe chain, else the client's setting, else the architecture's default.
fn first_stage(
    policy: &PolicySnapshot,
    mac: Mac,
    job: Option<&ActiveJob>,
    arch: u16,
) -> Option<(FirstStage, &'static str)> {
    if let Some(chain) = job.and_then(|j| j.chain.clone()) {
        return Some((chain, "job"));
    }
    if let Some(setting) = policy.policy().clients.get(&mac) {
        return Some((setting.first_stage.clone(), "client setting"));
    }
    let row = BootArch::from_code(arch)?;
    policy
        .policy()
        .defaults
        .get(&row)
        .map(|s| (s.clone(), "architecture default"))
}

fn reply(
    request: &Packet,
    arrival: &Arrival,
    policy: &PolicySnapshot,
    class: ClientClass,
    reply_type: u8,
    path: &str,
) -> Packet {
    let boot_file = match class {
        ClientClass::Pxe => path.to_owned(),
        ClientClass::Http if policy.policy().http_port == 80 => {
            format!("http://{}/{path}", arrival.address)
        }
        ClientClass::Http => format!(
            "http://{}:{}/{path}",
            arrival.address,
            policy.policy().http_port
        ),
    };
    let mut packet = Packet::empty();
    packet.op = BOOTREPLY;
    packet.htype = request.htype;
    packet.hlen = request.hlen;
    packet.xid = request.xid;
    packet.flags = request.flags;
    packet.chaddr = request.chaddr;
    if reply_type == opt::ACK {
        packet.ciaddr = request.ciaddr;
    }
    packet.siaddr = arrival.address;
    // `file` holds the name when it fits with its NUL; option 67 always holds it.
    if let Some(slot) = packet
        .file
        .get_mut(..boot_file.len())
        .filter(|_| boot_file.len() < 128)
    {
        slot.copy_from_slice(boot_file.as_bytes());
    }
    let o = &mut packet.options;
    o.set(opt::MESSAGE_TYPE, [reply_type]);
    o.set(opt::SERVER_ID, arrival.address.octets());
    o.set(opt::VENDOR_CLASS, class.name());
    if class == ClientClass::Pxe {
        o.set(
            opt::VENDOR_SPECIFIC,
            [
                opt::PXE_DISCOVERY_CONTROL,
                1,
                opt::DISCOVERY_USE_BOOTFILE,
                255,
            ],
        );
    }
    o.set(opt::TFTP_SERVER_NAME, arrival.address.to_string());
    o.set(opt::BOOTFILE_NAME, boot_file);
    if let Some(id) = request.options.get(opt::CLIENT_MACHINE_ID) {
        o.set(opt::CLIENT_MACHINE_ID, id);
    }
    packet
}

fn describe(reason: &IgnoreReason) -> String {
    match reason {
        IgnoreReason::NotBootRequest => "not a BOOTREQUEST with htype 1 and hlen 6".to_owned(),
        IgnoreReason::WrongPort { port, message_type } => {
            format!("message type {message_type:?} is not taken on port {port}")
        }
        IgnoreReason::Relayed { giaddr } => format!("relayed through {giaddr}"),
        IgnoreReason::NotPxeClient => "option 60 is not PXEClient or HTTPClient".to_owned(),
        IgnoreReason::NoArchitecture => "no architecture in option 93 or option 60".to_owned(),
        IgnoreReason::Hold => "hold is on".to_owned(),
        IgnoreReason::ProtectedListUnreadable => {
            "the protected list is unreadable; nobody is answered".to_owned()
        }
        IgnoreReason::Protected { entry } => {
            format!("protected as {entry}, with no approved or override job for it and this MAC")
        }
        IgnoreReason::IdentityConflict { note } => format!("conflicting identity: {note}"),
        IgnoreReason::NotListed => "not on the answer-only list".to_owned(),
        IgnoreReason::OurLoader => "option 77 names our loader".to_owned(),
        IgnoreReason::NoFirstStage { arch } => {
            format!("no first stage for architecture {arch:#06x}")
        }
        IgnoreReason::ReplyTooLarge { size, limit } => {
            format!("reply of {size} octets exceeds the client's limit of {limit}")
        }
    }
}
