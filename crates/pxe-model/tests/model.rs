//! Identity parsing and policy lookups.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};

use pxe_model::{
    ActiveJob, BootArch, FirstStage, JobAuthorization, Mac, Policy, PolicySnapshot, ProtectedEntry,
    ProtectedList, Refusal, StageFile, Standing, Uuid,
};

const MAC: &str = "52:54:00:e2:e0:01";

fn mac(s: &str) -> Mac {
    s.parse().unwrap()
}

#[test]
fn mac_parses_and_prints_lowercase() {
    assert_eq!(mac("52-54-00-E2-E0-01").to_string(), MAC);
    assert_eq!(mac(MAC).0, [0x52, 0x54, 0x00, 0xe2, 0xe0, 0x01]);
    for bad in [
        "",
        "52:54:00:e2:e0",
        "52:54:00:e2:e0:01:02",
        "52:54:00:e2:e0:0g",
        "525:4:00:e2:e0:01",
    ] {
        assert!(bad.parse::<Mac>().is_err(), "{bad}");
    }
}

#[test]
fn uuid_round_trips_and_converts_smbios_order() {
    let text = "00112233-4455-6677-8899-aabbccddeeff";
    let u: Uuid = text.parse().unwrap();
    assert_eq!(u.to_string(), text);
    let smbios = [
        0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    assert_eq!(Uuid::from_smbios_bytes(smbios), u);
    assert_eq!(Uuid::wire_candidates(u.0)[1], u);
    assert!(
        "00112233-4455-6677-8899-aabbccddeef"
            .parse::<Uuid>()
            .is_err()
    );
    assert!(
        "0011223344556677-8899-aabbccddeeff"
            .parse::<Uuid>()
            .is_err()
    );
}

#[test]
fn first_stage_and_arch_keys_round_trip() {
    for s in ["ours", "shim+ours", "signed-ipxe", "vendor:debian-13"] {
        assert_eq!(s.parse::<FirstStage>().unwrap().to_string(), s);
    }
    assert!("vendor:".parse::<FirstStage>().is_err());
    assert!("grub".parse::<FirstStage>().is_err());
    assert_eq!(
        "x64-uefi-http".parse::<BootArch>().unwrap(),
        BootArch::X64UefiHttp
    );
    assert_eq!(BootArch::from_code(9), Some(BootArch::X64Uefi));
    assert_eq!(BootArch::from_code(6), None);
    assert_eq!(BootArch::from_code(0x0b), None);
}

/// Every MAC these tests ask about, on the answer-only list so protection and jobs decide.
const LISTED: [&str; 7] = [
    MAC,
    "02:00:00:00:00:01",
    "02:00:00:00:00:02",
    "02:00:00:00:00:09",
    "02:00:00:00:00:0b",
    "02:00:00:00:00:0c",
    "02:00:00:00:00:77",
];

fn snapshot(protected: ProtectedList, jobs: Vec<ActiveJob>) -> PolicySnapshot {
    PolicySnapshot::new(Policy {
        hold: false,
        protected,
        clients: BTreeMap::new(),
        jobs,
        defaults: BTreeMap::new(),
        stage_files: vec![StageFile {
            stage: FirstStage::Ours,
            arch: BootArch::X64Uefi,
            path: "fs/x64-uefi/pxe-loader.efi".into(),
        }],
        http_port: 80,
        answer_only: LISTED.iter().map(|m| mac(m)).collect(),
    })
}

fn nas(u: Uuid) -> ProtectedList {
    ProtectedList::Readable(vec![ProtectedEntry {
        name: "nas".into(),
        macs: vec![mac("02:00:00:00:00:01"), mac("02:00:00:00:00:02")],
        uuids: vec![u],
        note: String::new(),
    }])
}

fn job(id: &str, m: &str, uuid: Option<Uuid>, authorization: JobAuthorization) -> ActiveJob {
    ActiveJob {
        id: id.into(),
        mac: mac(m),
        uuid,
        chain: None,
        authorization,
    }
}

fn approved(entry: &str) -> JobAuthorization {
    JobAuthorization::Approved {
        entry: entry.into(),
    }
}

#[test]
fn protected_list_matches_by_any_mac_or_uuid_and_defaults_unreadable() {
    let u: Uuid = "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
    let p = snapshot(nas(u), vec![]);
    for (m, uuids) in [("02:00:00:00:00:02", &[][..]), ("02:00:00:00:00:09", &[u])] {
        match p.standing(mac(m), uuids) {
            Err(Refusal::Protected(e)) => assert_eq!(e.name, "nas"),
            other => panic!("{m}: {other:?}"),
        }
    }
    assert_eq!(
        p.standing(mac("02:00:00:00:00:09"), &[]),
        Ok(Standing::Unprotected(None))
    );
    assert!(matches!(
        ProtectedList::default(),
        ProtectedList::Unreadable(_)
    ));
    let unread = snapshot(ProtectedList::default(), vec![]);
    assert_eq!(
        unread.standing(mac("02:00:00:00:00:09"), &[]),
        Err(Refusal::Unreadable)
    );
}

#[test]
fn a_protected_entry_is_answered_only_for_its_own_approval_and_mac() {
    let u: Uuid = "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
    let a = "02:00:00:00:00:01";
    for (j, answered) in [
        (job("own", a, Some(u), approved("nas")), true),
        (
            job(
                "override",
                a,
                None,
                JobAuthorization::Override {
                    entry: "nas".into(),
                },
            ),
            true,
        ),
        (job("unapproved", a, Some(u), JobAuthorization::None), false),
        (job("for-db", a, Some(u), approved("db")), false),
        // The approval covers the job's MAC, not every MAC of the entry.
        (
            job("other-nic", "02:00:00:00:00:02", Some(u), approved("nas")),
            false,
        ),
    ] {
        let id = j.id.clone();
        let p = snapshot(nas(u), vec![j]);
        let got = p.standing(mac(a), &[u]);
        assert_eq!(
            matches!(got, Ok(Standing::Authorized { job, .. }) if job.id == id),
            answered,
            "{id}: {got:?}"
        );
    }
}

#[test]
fn identifiers_naming_different_machines_are_a_conflict() {
    let u: Uuid = "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
    let w: Uuid = "ffeeddcc-bbaa-9988-7766-554433221100".parse().unwrap();
    let conflict = |p: &PolicySnapshot, m: &str, uuids: &[Uuid]| {
        matches!(p.standing(mac(m), uuids), Err(Refusal::Conflict(_)))
    };
    // Two protected entries: the MAC names one, the UUID the other.
    let two = ProtectedList::Readable(vec![
        ProtectedEntry {
            name: "nas".into(),
            macs: vec![mac(MAC)],
            uuids: vec![],
            note: String::new(),
        },
        ProtectedEntry {
            name: "db".into(),
            macs: vec![mac("02:00:00:00:00:0c")],
            uuids: vec![u],
            note: String::new(),
        },
    ]);
    assert!(conflict(&snapshot(two, vec![]), MAC, &[u]));
    // The MAC names one job and the UUID another machine's job.
    let jobs = vec![
        job("a", MAC, None, JobAuthorization::None),
        job("b", "02:00:00:00:00:0b", Some(u), JobAuthorization::None),
    ];
    assert!(conflict(
        &snapshot(ProtectedList::Readable(vec![]), jobs),
        MAC,
        &[u]
    ));
    // The MAC's job holds another UUID.
    let jobs = vec![job("a", MAC, Some(w), JobAuthorization::None)];
    let p = snapshot(ProtectedList::Readable(vec![]), jobs);
    assert!(conflict(&p, MAC, &[u]));
    assert!(
        matches!(p.standing(mac(MAC), &[]), Ok(Standing::Unprotected(Some(j))) if j.id == "a"),
        "a request without option 97 contradicts nothing"
    );
}

#[test]
fn policy_finds_jobs_and_stage_files() {
    let u: Uuid = "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
    let policy = snapshot(
        ProtectedList::Readable(vec![]),
        vec![job("plain", MAC, Some(u), JobAuthorization::None)],
    );
    let found = |m: &str, uuids: &[Uuid]| match policy.standing(mac(m), uuids) {
        Ok(Standing::Unprotected(j)) => j.map(|j| j.id.clone()),
        other => panic!("{other:?}"),
    };
    assert_eq!(found(MAC, &[]).as_deref(), Some("plain"));
    assert_eq!(
        found("02:00:00:00:00:09", &[u]).as_deref(),
        Some("plain"),
        "another NIC of the machine finds its job by UUID"
    );
    assert_eq!(found("02:00:00:00:00:09", &[]), None);
    assert_eq!(
        policy.stage_file(&FirstStage::Ours, BootArch::X64Uefi),
        Some("fs/x64-uefi/pxe-loader.efi")
    );
    assert_eq!(
        policy.stage_file(&FirstStage::Ours, BootArch::X64UefiHttp),
        None
    );
}

#[test]
fn an_inconsistent_policy_reads_as_unreadable() {
    let u: Uuid = "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
    let w: Uuid = "ffeeddcc-bbaa-9988-7766-554433221100".parse().unwrap();
    let entry = |name: &str, m: &str, id: Uuid| ProtectedEntry {
        name: name.into(),
        macs: vec![mac(m)],
        uuids: vec![id],
        note: String::new(),
    };
    let two = || {
        ProtectedList::Readable(vec![
            entry("nas", "02:00:00:00:00:01", u),
            entry("db", "02:00:00:00:00:02", w),
        ])
    };
    let cases = [
        (
            "duplicate entry name",
            ProtectedList::Readable(vec![
                entry("nas", "02:00:00:00:00:01", u),
                entry("nas", "02:00:00:00:00:02", w),
            ]),
            vec![],
        ),
        (
            "shared MAC",
            ProtectedList::Readable(vec![
                entry("nas", "02:00:00:00:00:01", u),
                entry("db", "02:00:00:00:00:01", w),
            ]),
            vec![],
        ),
        (
            "job naming two entries",
            two(),
            vec![job("j", "02:00:00:00:00:01", Some(w), approved("nas"))],
        ),
        (
            "two jobs, one MAC",
            ProtectedList::Readable(vec![]),
            vec![
                job("a", MAC, None, JobAuthorization::None),
                job("b", MAC, None, JobAuthorization::None),
            ],
        ),
        (
            "two jobs, one UUID",
            ProtectedList::Readable(vec![]),
            vec![
                job("a", MAC, Some(u), JobAuthorization::None),
                job("b", "02:00:00:00:00:0b", Some(u), JobAuthorization::None),
            ],
        ),
    ];
    for (what, list, jobs) in cases {
        let p = snapshot(list, jobs);
        assert!(
            matches!(p.policy().protected, ProtectedList::Unreadable(_)),
            "{what}"
        );
        assert_eq!(
            p.standing(mac("02:00:00:00:00:77"), &[]),
            Err(Refusal::Unreadable),
            "{what}: everyone is silenced"
        );
    }
}

fn listing(protected: ProtectedList, list: &[&str]) -> PolicySnapshot {
    let mut policy = snapshot(protected, vec![]).policy().clone();
    policy.answer_only = list.iter().map(|m| mac(m)).collect::<BTreeSet<Mac>>();
    PolicySnapshot::new(policy)
}

#[test]
fn an_answer_only_list_answers_its_macs_and_refuses_every_other() {
    let other = "52:54:00:e2:e0:02";
    let one = listing(ProtectedList::Readable(vec![]), &[MAC]);
    assert!(one.listed(Some(mac(MAC))).is_ok());
    assert!(matches!(
        one.standing(mac(MAC), &[]),
        Ok(Standing::Unprotected(None))
    ));
    assert!(matches!(
        one.listed(Some(mac(other))),
        Err(Refusal::NotListed)
    ));
    assert!(
        matches!(one.listed(None), Err(Refusal::NotListed)),
        "an unknown MAC is refused"
    );
    assert!(matches!(
        one.standing(mac(other), &[]),
        Err(Refusal::NotListed)
    ));

    let empty = listing(ProtectedList::Readable(vec![]), &[]);
    for m in [MAC, other] {
        assert!(matches!(
            empty.listed(Some(mac(m))),
            Err(Refusal::NotListed)
        ));
        assert!(matches!(
            empty.standing(mac(m), &[]),
            Err(Refusal::NotListed)
        ));
    }
}

#[test]
fn protection_wins_over_the_answer_only_list() {
    let u: Uuid = "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
    let p = listing(nas(u), &["02:00:00:00:00:01"]);
    assert!(
        matches!(p.standing(mac("02:00:00:00:00:01"), &[]), Err(Refusal::Protected(e)) if e.name == "nas"),
        "a listed protected machine without its job is still refused as protected"
    );
    let unread = listing(ProtectedList::default(), &[MAC]);
    assert!(matches!(
        unread.standing(mac(MAC), &[]),
        Err(Refusal::Unreadable)
    ));
}

#[test]
fn a_payload_request_is_refused_when_its_identifiers_cannot_settle_protection() {
    let u: Uuid = "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
    let plain = listing(ProtectedList::Readable(vec![]), &[MAC]);
    assert!(matches!(
        plain.payload_standing(None, None),
        Err(Refusal::Unidentified)
    ));
    // No UUID names any protected entry, so no record is needed.
    assert!(plain.payload_standing(Some(mac(MAC)), None).is_ok());
    let by_uuid = listing(nas(u), &[MAC]);
    assert!(matches!(
        by_uuid.payload_standing(Some(mac(MAC)), None),
        Err(Refusal::Unsettled)
    ));
    assert!(matches!(
        by_uuid.payload_standing(Some(mac(MAC)), Some(&[u])),
        Err(Refusal::Protected(_))
    ));
    assert!(by_uuid.payload_standing(Some(mac(MAC)), Some(&[])).is_ok());
    let unreadable = listing(ProtectedList::Unreadable("x".into()), &[]);
    assert!(matches!(
        unreadable.payload_standing(None, None),
        Err(Refusal::Unreadable)
    ));
}
