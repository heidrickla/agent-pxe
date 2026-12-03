//! The proxyDHCP decision, rule by rule, on hand-built requests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::net::{Ipv4Addr, SocketAddrV4};

use common::{
    MAC, Raw, SERVER, UUID_TEXT, UUID_WIRE, arrival, edk2_discover, edk2_request_4011,
    http_discover, plain_discover, policy, snapshot,
};
use pxe_dhcp::{ClientClass, Decision, IgnoreReason, Packet, Verdict, decide, opt, parse};
use pxe_model::{
    ActiveJob, BootArch, ClientSetting, FirstStage, JobAuthorization, Mac, Policy, ProtectedEntry,
    ProtectedList, Uuid,
};

fn run(raw: &Raw, port: u16, policy: &Policy) -> Decision {
    decide(
        &parse(&raw.bytes()).unwrap(),
        &arrival(port),
        &snapshot(policy),
    )
}

fn reply(d: &Decision) -> (&Packet, &[u8], SocketAddrV4) {
    match &d.verdict {
        Verdict::Reply {
            packet,
            bytes,
            destination,
        } => (&**packet, bytes, *destination),
        Verdict::Ignore(r) => panic!("ignored: {r:?}; trace {:?}", d.trace),
    }
}

fn ignored(d: &Decision) -> &IgnoreReason {
    match &d.verdict {
        Verdict::Ignore(r) => r,
        Verdict::Reply { .. } => panic!("answered; trace {:?}", d.trace),
    }
}

/// The trace passed every rule before the stopping one, and the last step failed there.
fn assert_trace_stops_at(d: &Decision, rule: u8) {
    let rules: Vec<u8> = d.trace.iter().map(|s| s.rule).collect();
    assert_eq!(rules, (1..=rule).collect::<Vec<_>>(), "{:?}", d.trace);
    let (last, before) = d.trace.split_last().unwrap();
    assert!(!last.passed, "{last:?}");
    assert!(!last.note.is_empty());
    assert!(before.iter().all(|s| s.passed), "{:?}", d.trace);
}

fn mac() -> Mac {
    Mac(MAC)
}

fn uuid() -> Uuid {
    UUID_TEXT.parse().unwrap()
}

fn protected(macs: Vec<Mac>, uuids: Vec<Uuid>) -> ProtectedList {
    ProtectedList::Readable(vec![ProtectedEntry {
        name: "nas".into(),
        macs,
        uuids,
        note: String::new(),
    }])
}

fn nas_approval() -> JobAuthorization {
    JobAuthorization::Approved {
        entry: "nas".into(),
    }
}

fn job(auth: JobAuthorization, chain: Option<FirstStage>) -> ActiveJob {
    ActiveJob {
        id: "job-1".into(),
        mac: mac(),
        uuid: None,
        chain,
        authorization: auth,
    }
}

#[test]
fn edk2_discover_gets_a_broadcast_pxe_offer() {
    let d = run(&edk2_discover(), 67, &policy());
    let (p, bytes, dest) = reply(&d);
    assert_eq!(dest, SocketAddrV4::new(Ipv4Addr::BROADCAST, 68));
    assert_eq!(
        (p.op, p.htype, p.hlen, p.xid, p.flags),
        (2, 1, 6, 0x1234_5678, 0x8000)
    );
    assert_eq!(&p.chaddr[..6], &MAC);
    assert_eq!(p.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(p.ciaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(p.siaddr, SERVER);
    assert_eq!(p.giaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(p.file_name(), b"fs/x64-uefi/pxe-loader.efi");
    let o = &p.options;
    assert_eq!(o.get(opt::MESSAGE_TYPE), Some(&[opt::OFFER][..]));
    assert_eq!(o.get(opt::SERVER_ID), Some(&SERVER.octets()[..]));
    assert_eq!(o.get(opt::VENDOR_CLASS), Some(&b"PXEClient"[..]));
    assert_eq!(o.get(opt::VENDOR_SPECIFIC), Some(&[6, 1, 8, 255][..]));
    assert_eq!(o.get(opt::TFTP_SERVER_NAME), Some(&b"192.0.2.1"[..]));
    assert_eq!(
        o.get(opt::BOOTFILE_NAME),
        Some(&b"fs/x64-uefi/pxe-loader.efi"[..])
    );
    let mut id = vec![0u8];
    id.extend_from_slice(&UUID_WIRE);
    assert_eq!(
        o.get(opt::CLIENT_MACHINE_ID),
        Some(&id[..]),
        "option 97 copied back"
    );
    let order: Vec<u8> = o.iter().map(|(c, _)| c).collect();
    assert_eq!(order, vec![53, 54, 60, 43, 66, 67, 97]);
    assert_eq!(parse(bytes).unwrap(), *p, "the bytes are the packet");
    assert!(bytes.len() >= 300);
    assert_eq!(d.trace.len(), 12);
    assert!(d.trace.iter().all(|s| s.passed), "{:?}", d.trace);
    assert!(d.is_logged());
    assert_eq!(d.facts.mac, Some(mac()));
    assert_eq!(d.facts.arch, Some(7));
    assert_eq!(d.facts.class, Some(ClientClass::Pxe));
    assert_eq!(d.facts.network_interface, Some((1, 3, 0)));
    assert_eq!(d.facts.parameter_requests, common::EDK2_PRL);
    assert!(d.facts.uuids.contains(&uuid()));
}

#[test]
fn http_client_gets_a_url_and_no_pxe_vendor_options() {
    let d = run(&http_discover(), 67, &policy());
    let (p, _, dest) = reply(&d);
    assert_eq!(dest, SocketAddrV4::new(Ipv4Addr::BROADCAST, 68));
    let url = b"http://192.0.2.1/fs/x64-uefi-http/pxe-loader.efi";
    assert_eq!(p.file_name(), url);
    assert_eq!(p.options.get(opt::BOOTFILE_NAME), Some(&url[..]));
    assert_eq!(p.options.get(opt::VENDOR_CLASS), Some(&b"HTTPClient"[..]));
    assert_eq!(p.options.get(opt::VENDOR_SPECIFIC), None);
    assert_eq!(d.facts.class, Some(ClientClass::Http));
}

#[test]
fn http_url_carries_a_non_default_port() {
    let mut pol = policy();
    pol.http_port = 8081;
    let d = run(&http_discover(), 67, &pol);
    assert_eq!(
        reply(&d).0.file_name(),
        b"http://192.0.2.1:8081/fs/x64-uefi-http/pxe-loader.efi"
    );
}

#[test]
fn bios_arch_0_has_no_first_stage() {
    let raw = Raw::request()
        .opt(53, &[1])
        .opt(93, &[0, 0])
        .opt(60, b"PXEClient:Arch:00000:UNDI:002001")
        .end();
    let d = run(&raw, 67, &policy());
    assert_eq!(ignored(&d), &IgnoreReason::NoFirstStage { arch: 0 });
    assert_trace_stops_at(&d, 10);
    assert!(d.is_logged());
}

#[test]
fn arch_9_is_served_as_arch_7() {
    let raw = Raw::request()
        .opt(53, &[1])
        .opt(93, &[0, 9])
        .opt(60, b"PXEClient:Arch:00009:UNDI:003000")
        .end();
    let d = run(&raw, 67, &policy());
    assert_eq!(reply(&d).0.file_name(), b"fs/x64-uefi/pxe-loader.efi");
    assert_eq!(d.facts.arch, Some(9));
}

#[test]
fn arch_falls_back_to_the_vendor_class_field() {
    let raw = Raw::request()
        .opt(53, &[1])
        .opt(60, b"PXEClient:Arch:00007:UNDI:003000")
        .end();
    let d = run(&raw, 67, &policy());
    assert_eq!(reply(&d).0.file_name(), b"fs/x64-uefi/pxe-loader.efi");
}

#[test]
fn unsupported_arches_have_no_first_stage() {
    for (code, class) in [
        (6u16, &b"PXEClient:Arch:00006"[..]),
        (0x0b, b"PXEClient:Arch:00011"),
    ] {
        let raw = Raw::request()
            .opt(53, &[1])
            .opt(93, &code.to_be_bytes())
            .opt(60, class)
            .end();
        let d = run(&raw, 67, &policy());
        assert_eq!(ignored(&d), &IgnoreReason::NoFirstStage { arch: code });
    }
}

#[test]
fn non_pxe_discover_is_ignored_and_only_counted() {
    let d = run(&plain_discover(), 67, &policy());
    assert_eq!(ignored(&d), &IgnoreReason::NotPxeClient);
    assert_trace_stops_at(&d, 4);
    assert!(!d.is_logged());
    for class in [
        &b"MSFT 5.0"[..],
        b"pxeclient",
        b"PXEClien",
        b"udhcp PXEClient",
    ] {
        let raw = Raw::request()
            .opt(53, &[1])
            .opt(93, &[0, 7])
            .opt(60, class)
            .end();
        let d = run(&raw, 67, &policy());
        assert_eq!(ignored(&d), &IgnoreReason::NotPxeClient, "{class:?}");
    }
}

#[test]
fn request_on_4011_gets_a_unicast_ack() {
    let d = run(&edk2_request_4011(), 4011, &policy());
    let (p, _, dest) = reply(&d);
    assert_eq!(dest, SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 100), 68));
    assert_eq!(p.options.get(opt::MESSAGE_TYPE), Some(&[opt::ACK][..]));
    assert_eq!(
        p.ciaddr,
        Ipv4Addr::new(192, 0, 2, 100),
        "ciaddr copied on ACK"
    );
    assert_eq!(p.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(p.file_name(), b"fs/x64-uefi/pxe-loader.efi");
}

#[test]
fn inform_on_4011_gets_an_ack() {
    let mut raw = edk2_request_4011();
    raw.opts[2] = opt::INFORM;
    let d = run(&raw, 4011, &policy());
    assert_eq!(
        reply(&d).0.options.get(opt::MESSAGE_TYPE),
        Some(&[opt::ACK][..])
    );
}

#[test]
fn ports_take_only_their_message_types() {
    let d = run(&edk2_request_4011(), 67, &policy());
    assert_eq!(
        ignored(&d),
        &IgnoreReason::WrongPort {
            port: 67,
            message_type: Some(opt::REQUEST)
        }
    );
    assert_trace_stops_at(&d, 2);
    assert!(
        d.is_logged(),
        "a PXE client's REQUEST on 67 is in its timeline"
    );
    let d = run(&edk2_discover(), 4011, &policy());
    assert_eq!(
        ignored(&d),
        &IgnoreReason::WrongPort {
            port: 4011,
            message_type: Some(opt::DISCOVER)
        }
    );
    let no_type = Raw::request().opt(93, &[0, 7]).opt(60, b"PXEClient").end();
    let d = run(&no_type, 67, &policy());
    assert_eq!(
        ignored(&d),
        &IgnoreReason::WrongPort {
            port: 67,
            message_type: None
        }
    );
    let d = run(&edk2_discover(), 69, &policy());
    assert_eq!(rule_of(&d), 2);
}

fn rule_of(d: &Decision) -> u8 {
    ignored(d).rule()
}

#[test]
fn not_a_boot_request_is_ignored() {
    for edit in [
        (|r: &mut Raw| r.op = 2) as fn(&mut Raw),
        |r: &mut Raw| r.htype = 6,
        |r: &mut Raw| r.hlen = 16,
    ] {
        let mut raw = edk2_discover();
        edit(&mut raw);
        let d = run(&raw, 67, &policy());
        assert_eq!(ignored(&d), &IgnoreReason::NotBootRequest);
        assert_trace_stops_at(&d, 1);
    }
}

#[test]
fn relayed_request_is_ignored() {
    let mut raw = edk2_discover();
    raw.giaddr = [10, 10, 51, 1];
    let d = run(&raw, 67, &policy());
    assert_eq!(
        ignored(&d),
        &IgnoreReason::Relayed {
            giaddr: Ipv4Addr::new(10, 10, 51, 1)
        }
    );
    assert_trace_stops_at(&d, 3);
}

#[test]
fn no_architecture_is_ignored() {
    let raw = Raw::request().opt(53, &[1]).opt(60, b"PXEClient").end();
    let d = run(&raw, 67, &policy());
    assert_eq!(ignored(&d), &IgnoreReason::NoArchitecture);
    assert_trace_stops_at(&d, 5);
}

#[test]
fn hold_silences_everyone() {
    let mut pol = policy();
    pol.hold = true;
    pol.jobs.push(job(nas_approval(), None));
    for (raw, port) in [
        (edk2_discover(), 67),
        (http_discover(), 67),
        (edk2_request_4011(), 4011),
    ] {
        let d = run(&raw, port, &pol);
        assert_eq!(ignored(&d), &IgnoreReason::Hold);
        assert_trace_stops_at(&d, 6);
    }
}

#[test]
fn unreadable_protected_list_silences_everyone() {
    let mut pol = policy();
    pol.protected = ProtectedList::Unreadable("log digest mismatch".into());
    pol.jobs.push(job(nas_approval(), None));
    for (raw, port) in [
        (edk2_discover(), 67),
        (http_discover(), 67),
        (edk2_request_4011(), 4011),
    ] {
        let d = run(&raw, port, &pol);
        assert_eq!(ignored(&d), &IgnoreReason::ProtectedListUnreadable);
        assert_trace_stops_at(&d, 7);
    }
    pol.protected = ProtectedList::default();
    assert_eq!(
        rule_of(&run(&edk2_discover(), 67, &pol)),
        7,
        "the default is unreadable"
    );
}

#[test]
fn protected_by_mac_is_silent_without_an_authorized_job() {
    let mut pol = policy();
    pol.protected = protected(vec![Mac([2, 0, 0, 0, 0, 9]), mac()], vec![]);
    let d = run(&edk2_discover(), 67, &pol);
    assert_eq!(
        ignored(&d),
        &IgnoreReason::Protected {
            entry: "nas".into()
        }
    );
    assert_trace_stops_at(&d, 8);
    pol.jobs.push(job(JobAuthorization::None, None));
    assert_eq!(
        rule_of(&run(&edk2_discover(), 67, &pol)),
        8,
        "an unapproved job is not enough"
    );
}

#[test]
fn protected_by_uuid_is_silent_whatever_the_mac() {
    let mut pol = policy();
    pol.protected = protected(vec![Mac([2, 0, 0, 0, 0, 9])], vec![uuid()]);
    let d = run(&edk2_discover(), 67, &pol);
    assert_eq!(
        ignored(&d),
        &IgnoreReason::Protected {
            entry: "nas".into()
        }
    );
    // Firmware that sends the UUID big-endian is matched too.
    let mut big_endian = vec![0u8];
    big_endian.extend_from_slice(&uuid().0);
    let raw = Raw::request()
        .opt(53, &[1])
        .opt(97, &big_endian)
        .opt(93, &[0, 7])
        .opt(60, b"PXEClient")
        .end();
    assert_eq!(rule_of(&run(&raw, 67, &pol)), 8);
}

#[test]
fn protected_machine_with_an_approved_or_override_job_is_answered() {
    for auth in [
        nas_approval(),
        JobAuthorization::Override {
            entry: "nas".into(),
        },
    ] {
        let mut pol = policy();
        pol.protected = protected(vec![mac()], vec![]);
        pol.jobs.push(job(auth, Some(FirstStage::ShimOurs)));
        let d = run(&edk2_discover(), 67, &pol);
        assert_eq!(reply(&d).0.file_name(), b"fs/x64-uefi/shimx64.efi");
    }
}

#[test]
fn our_loader_is_never_handed_a_first_stage_again() {
    let raw = Raw::request()
        .opt(53, &[1])
        .opt(77, b"agent-pxe")
        .opt(93, &[0, 7])
        .opt(60, b"PXEClient:Arch:00007")
        .end();
    let d = run(&raw, 67, &policy());
    assert_eq!(ignored(&d), &IgnoreReason::OurLoader);
    assert_trace_stops_at(&d, 9);
}

#[test]
fn first_stage_comes_from_job_then_client_then_default() {
    let mut pol = policy();
    pol.clients.insert(
        mac(),
        ClientSetting {
            mac: mac(),
            first_stage: FirstStage::ShimOurs,
            note: String::new(),
        },
    );
    assert_eq!(
        reply(&run(&edk2_discover(), 67, &pol)).0.file_name(),
        b"fs/x64-uefi/shimx64.efi"
    );
    pol.jobs.push(job(
        JobAuthorization::None,
        Some(FirstStage::Vendor("debian-13".into())),
    ));
    assert_eq!(
        reply(&run(&edk2_discover(), 67, &pol)).0.file_name(),
        b"p/debian-13/shimx64.efi"
    );
    pol.jobs[0].chain = None;
    assert_eq!(
        reply(&run(&edk2_discover(), 67, &pol)).0.file_name(),
        b"fs/x64-uefi/shimx64.efi",
        "a job without a chain falls to the client setting"
    );
    pol.clients.clear();
    pol.defaults.remove(&BootArch::X64Uefi);
    let d = run(&edk2_discover(), 67, &pol);
    assert_eq!(ignored(&d), &IgnoreReason::NoFirstStage { arch: 7 });
    pol.defaults
        .insert(BootArch::X64Uefi, FirstStage::SignedIpxe);
    assert_eq!(
        rule_of(&run(&edk2_discover(), 67, &pol)),
        10,
        "a stage with no file is none"
    );
}

#[test]
fn reply_too_large_for_the_client_is_not_sent() {
    let long = format!("p/{}/shimx64.efi", "d".repeat(240));
    let mut pol = policy();
    pol.stage_files[0].path = long.clone();
    let raw = Raw::request()
        .opt(53, &[1])
        .opt(57, &[0x02, 0x40])
        .opt(97, &{
            let mut v = vec![0u8];
            v.extend_from_slice(&UUID_WIRE);
            v
        })
        .opt(93, &[0, 7])
        .opt(60, b"PXEClient:Arch:00007:UNDI:003000")
        .end();
    let d = run(&raw, 67, &pol);
    let IgnoreReason::ReplyTooLarge { size, limit } = ignored(&d).clone() else {
        panic!("{:?}", d.verdict)
    };
    assert_eq!(limit, 576 - 28);
    assert!(size > limit);
    assert_trace_stops_at(&d, 11);
    // With room for it, the long name goes in option 67 and `file` stays empty.
    let mut roomy = raw.clone();
    roomy.opts[5] = 0x05;
    let d = run(&roomy, 67, &pol);
    let (p, bytes, _) = reply(&d);
    assert_eq!(p.file, [0; 128]);
    assert_eq!(p.options.get(opt::BOOTFILE_NAME), Some(long.as_bytes()));
    assert!(bytes.len() <= 0x05_40 - 28);
}

#[test]
fn siaddr_and_server_id_follow_the_arrival_interface() {
    let other = Ipv4Addr::new(198, 51, 100, 1);
    let mut arr = arrival(67);
    arr.interface = "br-b".into();
    arr.address = other;
    let d = decide(
        &parse(&edk2_discover().bytes()).unwrap(),
        &arr,
        &snapshot(&policy()),
    );
    let (p, _, _) = reply(&d);
    assert_eq!(p.siaddr, other);
    assert_eq!(p.options.get(opt::SERVER_ID), Some(&other.octets()[..]));
    assert_eq!(
        p.options.get(opt::TFTP_SERVER_NAME),
        Some(&b"198.51.100.1"[..])
    );
    let d = decide(
        &parse(&http_discover().bytes()).unwrap(),
        &arr,
        &snapshot(&policy()),
    );
    assert!(reply(&d).0.file_name().starts_with(b"http://198.51.100.1/"));
}

/// Another machine, B: its own MAC and UUID.
fn other_mac() -> Mac {
    Mac([2, 0, 0, 0, 0, 0x0b])
}

#[test]
fn a_protected_mac_is_not_answered_for_the_job_its_uuid_names() {
    // The request carries protected MAC A and the UUID of machine B, whose job is approved.
    let mut pol = policy();
    pol.protected = protected(vec![mac()], vec![]);
    let mut b = job(nas_approval(), Some(FirstStage::ShimOurs));
    b.mac = other_mac();
    b.uuid = Some(uuid());
    pol.jobs.push(b);
    let d = run(&edk2_discover(), 67, &pol);
    assert_eq!(rule_of(&d), 8, "{:?}", d.verdict);
}

#[test]
fn a_request_claiming_two_protected_entries_is_refused() {
    let mut pol = policy();
    pol.protected = ProtectedList::Readable(vec![
        ProtectedEntry {
            name: "nas".into(),
            macs: vec![mac()],
            uuids: vec![],
            note: String::new(),
        },
        ProtectedEntry {
            name: "db".into(),
            macs: vec![other_mac()],
            uuids: vec![uuid()],
            note: String::new(),
        },
    ]);
    pol.jobs.push(job(nas_approval(), None));
    let d = run(&edk2_discover(), 67, &pol);
    assert_eq!(rule_of(&d), 8, "{:?}", d.verdict);
}

#[test]
fn a_mac_and_a_uuid_naming_different_jobs_are_refused() {
    let mut pol = policy();
    pol.jobs.push(job(JobAuthorization::None, None));
    let mut b = job(JobAuthorization::None, Some(FirstStage::ShimOurs));
    b.id = "job-b".into();
    b.mac = other_mac();
    b.uuid = Some(uuid());
    pol.jobs.push(b);
    let d = run(&edk2_discover(), 67, &pol);
    assert_eq!(rule_of(&d), 8, "{:?}", d.verdict);
}

#[test]
fn an_approved_job_whose_uuid_differs_from_the_request_does_not_answer() {
    let mut pol = policy();
    pol.protected = protected(vec![mac()], vec![]);
    let mut j = job(nas_approval(), None);
    j.uuid = Some("ffeeddcc-bbaa-9988-7766-554433221100".parse().unwrap());
    pol.jobs.push(j);
    let d = run(&edk2_discover(), 67, &pol);
    assert_eq!(rule_of(&d), 8, "{:?}", d.verdict);
}

#[test]
fn an_approval_for_another_entry_does_not_answer() {
    let mut pol = policy();
    pol.protected = protected(vec![mac()], vec![]);
    pol.jobs
        .push(job(JobAuthorization::Approved { entry: "db".into() }, None));
    let d = run(&edk2_discover(), 67, &pol);
    assert_eq!(
        ignored(&d),
        &IgnoreReason::Protected {
            entry: "nas".into()
        }
    );
    assert_trace_stops_at(&d, 8);
}

/// A PXE DISCOVER from `chaddr` with no option 97.
fn discover_without_uuid(chaddr: Mac) -> Raw {
    let mut raw = Raw::request()
        .opt(53, &[1])
        .opt(93, &[0, 7])
        .opt(60, b"PXEClient")
        .end();
    raw.chaddr = chaddr.0;
    raw
}

fn entry(name: &str, macs: Vec<Mac>, uuids: Vec<Uuid>) -> ProtectedEntry {
    ProtectedEntry {
        name: name.into(),
        macs,
        uuids,
        note: String::new(),
    }
}

#[test]
fn a_protected_mac_without_option_97_is_not_answered_by_a_job_naming_another_entry() {
    let other: Uuid = "ffeeddcc-bbaa-9988-7766-554433221100".parse().unwrap();
    let mut pol = policy();
    pol.protected = ProtectedList::Readable(vec![
        entry("nas", vec![mac()], vec![]),
        entry("db", vec![other_mac()], vec![other]),
    ]);
    // The job's MAC is nas's and its UUID is db's: the job names two entries.
    let mut j = job(nas_approval(), None);
    j.uuid = Some(other);
    pol.jobs.push(j);
    let d = run(&discover_without_uuid(mac()), 67, &pol);
    assert!(matches!(d.verdict, Verdict::Ignore(_)), "{:?}", d.trace);
}

#[test]
fn entry_names_must_be_unique_for_an_approval_to_count() {
    let mut pol = policy();
    pol.protected = ProtectedList::Readable(vec![
        entry("nas", vec![mac()], vec![]),
        entry("nas", vec![other_mac()], vec![]),
    ]);
    let mut j = job(nas_approval(), None);
    j.mac = other_mac();
    pol.jobs.push(j);
    let d = run(&discover_without_uuid(other_mac()), 67, &pol);
    assert!(matches!(d.verdict, Verdict::Ignore(_)), "{:?}", d.trace);
}

#[test]
fn two_jobs_for_one_mac_answer_nobody() {
    let mut pol = policy();
    pol.jobs.push(job(JobAuthorization::None, None));
    let mut second = job(JobAuthorization::None, Some(FirstStage::ShimOurs));
    second.id = "job-2".into();
    pol.jobs.push(second);
    let d = run(&discover_without_uuid(mac()), 67, &pol);
    assert!(matches!(d.verdict, Verdict::Ignore(_)), "{:?}", d.trace);
}

/// What a request in the identity matrix gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Got {
    /// Answered with this boot file.
    File(&'static str),
    /// Ignored at this rule.
    Silent(u8),
}

const DEFAULT: Got = Got::File("fs/x64-uefi/pxe-loader.efi");
const J1: Got = Got::File("fs/x64-uefi/shimx64.efi");
const J2: Got = Got::File("p/debian-13/shimx64.efi");
const PROTECTED: Got = Got::Silent(8);
const INCONSISTENT: Got = Got::Silent(7);

/// A policy in the identity matrix and what each request gets under it.
type Case = (&'static str, Vec<ProtectedEntry>, Vec<ActiveJob>, [Got; 7]);

/// What a matrix request with this MAC, option 97 and option 61 gets under `pol`.
fn ask(m: Mac, u: Option<Uuid>, client_id: Option<&[u8]>, pol: &Policy) -> Got {
    let mut raw = Raw::request().opt(53, &[1]);
    if let Some(u) = u {
        let mut v = vec![0u8];
        v.extend_from_slice(&u.0);
        raw = raw.opt(97, &v);
    }
    if let Some(id) = client_id {
        raw = raw.opt(61, id);
    }
    let mut raw = raw.opt(93, &[0, 7]).opt(60, b"PXEClient").end();
    raw.chaddr = m.0;
    match &run(&raw, 67, pol).verdict {
        Verdict::Reply { packet, .. } => [DEFAULT, J1, J2]
            .into_iter()
            .find(|g| matches!(g, Got::File(f) if packet.file_name() == f.as_bytes()))
            .expect("a known boot file"),
        Verdict::Ignore(r) => Got::Silent(r.rule()),
    }
}

#[test]
fn identity_matrix_over_entries_jobs_and_request_forms() {
    let m1 = mac();
    let m2 = other_mac();
    let mx = Mac([2, 0, 0, 0, 0, 0x77]);
    let u1 = uuid();
    let u2: Uuid = "ffeeddcc-bbaa-9988-7766-554433221100".parse().unwrap();
    let e1 = || entry("e1", vec![m1], vec![u1]);
    let e2 = || entry("e2", vec![m2], vec![u2]);
    let approved = |e: &str| JobAuthorization::Approved { entry: e.into() };
    let mk =
        |id: &str, m: Mac, u: Option<Uuid>, auth: JobAuthorization, chain: FirstStage| ActiveJob {
            id: id.into(),
            mac: m,
            uuid: u,
            chain: Some(chain),
            authorization: auth,
        };
    let ours = || FirstStage::ShimOurs;
    let vendor = || FirstStage::Vendor("debian-13".into());
    // Requests: (MAC, option 97).
    let requests = [
        (m1, None),
        (m1, Some(u1)),
        (mx, Some(u1)),
        (m1, Some(u2)),
        (mx, None),
        (m2, None),
        (mx, Some(u2)),
    ];
    let policies: Vec<Case> = vec![
        ("nothing", vec![], vec![], [DEFAULT; 7]),
        (
            "e1, no job",
            vec![e1()],
            vec![],
            [
                PROTECTED, PROTECTED, PROTECTED, PROTECTED, DEFAULT, DEFAULT, DEFAULT,
            ],
        ),
        (
            "e1, job approved for e1 with its MAC and UUID",
            vec![e1()],
            vec![mk("j1", m1, Some(u1), approved("e1"), ours())],
            [J1, J1, PROTECTED, PROTECTED, DEFAULT, DEFAULT, DEFAULT],
        ),
        (
            "e1, job approved for e1 with its MAC only",
            vec![e1()],
            vec![mk("j1", m1, None, approved("e1"), ours())],
            // m1 sending u2 is not e1's UUID: a UUID only adds refusals.
            [J1, J1, PROTECTED, PROTECTED, DEFAULT, DEFAULT, DEFAULT],
        ),
        (
            "e1 and e2, e1's job approved for e2",
            vec![e1(), e2()],
            vec![mk("j1", m1, Some(u1), approved("e2"), ours())],
            [
                PROTECTED, PROTECTED, PROTECTED, PROTECTED, DEFAULT, PROTECTED, PROTECTED,
            ],
        ),
        (
            "unprotected jobs for m1 and for m2 with u2",
            vec![],
            vec![
                mk("j1", m1, None, JobAuthorization::None, ours()),
                mk("j2", m2, Some(u2), JobAuthorization::None, vendor()),
            ],
            [J1, J1, DEFAULT, PROTECTED, DEFAULT, J2, J2],
        ),
        (
            "e1, an unprotected job for m2 with u2",
            vec![e1()],
            vec![mk("j2", m2, Some(u2), JobAuthorization::None, vendor())],
            [PROTECTED, PROTECTED, PROTECTED, PROTECTED, DEFAULT, J2, J2],
        ),
        (
            "e1 and e2, a job naming both",
            vec![e1(), e2()],
            vec![mk("j1", m1, Some(u2), approved("e1"), ours())],
            [INCONSISTENT; 7],
        ),
    ];
    // Option 61 is not an identity: none of its forms may change an outcome.
    let mut hw = vec![1u8];
    hw.extend_from_slice(&m2.0);
    let mut by_uuid = vec![0u8];
    by_uuid.extend_from_slice(&u1.0);
    let duid = [255u8, 0, 0, 0, 1, 0, 4, 0xaa, 0xbb];
    let client_ids: [Option<&[u8]>; 4] = [None, Some(&hw), Some(&by_uuid), Some(&duid)];
    for (what, entries, jobs, want) in policies {
        let mut pol = policy();
        pol.protected = ProtectedList::Readable(entries);
        pol.jobs = jobs;
        for ((m, u), want) in requests.iter().zip(want) {
            for client_id in client_ids {
                let got = ask(*m, *u, client_id, &pol);
                assert_eq!(got, want, "{what}: {m:?} {u:?} option 61 {client_id:?}");
            }
        }
    }
}

#[test]
fn an_answer_only_list_silences_every_mac_it_does_not_hold() {
    let mut pol = policy();
    pol.answer_only = [Mac([2, 0, 0, 0, 0, 9])].into_iter().collect();
    for (raw, port) in [
        (edk2_discover(), 67),
        (http_discover(), 67),
        (edk2_request_4011(), 4011),
    ] {
        let d = run(&raw, port, &pol);
        assert_eq!(ignored(&d), &IgnoreReason::NotListed);
        assert_trace_stops_at(&d, 8);
    }
    pol.answer_only = std::collections::BTreeSet::new();
    let d = run(&edk2_discover(), 67, &pol);
    assert_eq!(
        ignored(&d),
        &IgnoreReason::NotListed,
        "an empty list answers nobody"
    );
    pol.answer_only = [mac()].into_iter().collect();
    for (raw, port) in [(edk2_discover(), 67), (edk2_request_4011(), 4011)] {
        let d = run(&raw, port, &pol);
        let _ = reply(&d);
    }
}

#[test]
fn a_listed_protected_machine_is_still_refused_as_protected() {
    let mut pol = policy();
    pol.protected = protected(vec![mac()], vec![]);
    pol.answer_only = [mac()].into_iter().collect();
    let d = run(&edk2_discover(), 67, &pol);
    assert_eq!(
        ignored(&d),
        &IgnoreReason::Protected {
            entry: "nas".into()
        }
    );
}
