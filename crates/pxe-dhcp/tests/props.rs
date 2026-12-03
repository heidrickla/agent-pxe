//! Property tests: parsing never panics, and build then parse round-trips.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::net::Ipv4Addr;

use common::{Raw, arrival, edk2_discover, edk2_request_4011, http_discover, policy, snapshot};
use proptest::prelude::*;
use pxe_dhcp::{Options, Packet, build, decide, parse};

fn valid_samples() -> Vec<Vec<u8>> {
    let mut overloaded = Raw::request().opt(53, &[1]).opt(52, &[3]).end();
    overloaded.file[..5].copy_from_slice(&[93, 2, 0, 7, 255]);
    overloaded.sname[..4].copy_from_slice(&[60, 2, b'P', 255]);
    vec![
        edk2_discover().bytes(),
        edk2_request_4011().bytes(),
        http_discover().bytes(),
        overloaded.bytes(),
    ]
}

fn value_code() -> impl Strategy<Value = u8> {
    (1u8..=254).prop_filter("framing codes", |c| *c != 52)
}

prop_compose! {
    fn packet()(
        head in any::<(u8, u8, u8, u8, u32, u16, u16)>(),
        addrs in any::<[u32; 4]>(),
        chaddr in any::<[u8; 16]>(),
        sname in proptest::collection::vec(any::<u8>(), 64),
        file in proptest::collection::vec(any::<u8>(), 128),
        opts in proptest::collection::btree_map(value_code(), proptest::collection::vec(any::<u8>(), 0..600), 0..12),
    ) -> Packet {
        let (op, htype, hlen, hops, xid, secs, flags) = head;
        let mut options = Options::new();
        for (c, v) in opts {
            options.set(c, v);
        }
        Packet {
            op, htype, hlen, hops, xid, secs, flags,
            ciaddr: Ipv4Addr::from(addrs[0]),
            yiaddr: Ipv4Addr::from(addrs[1]),
            siaddr: Ipv4Addr::from(addrs[2]),
            giaddr: Ipv4Addr::from(addrs[3]),
            chaddr,
            sname: sname.try_into().unwrap(),
            file: file.try_into().unwrap(),
            options,
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, ..ProptestConfig::default() })]

    #[test]
    fn parse_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..1500)) {
        let _ = parse(&bytes);
    }

    #[test]
    fn parse_never_panics_on_bytes_behind_a_valid_header(tail in proptest::collection::vec(any::<u8>(), 0..800)) {
        let mut bytes = Raw::request().bytes();
        bytes.extend_from_slice(&tail);
        if let Ok(p) = parse(&bytes) {
            let _ = decide(&p, &arrival(67), &snapshot(&policy()));
        }
    }

    #[test]
    fn parse_and_decide_never_panic_on_mutated_valid_packets(
        which in 0usize..4,
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        cut in any::<prop::sample::Index>(),
        truncate in any::<bool>(),
    ) {
        let mut bytes = valid_samples().swap_remove(which);
        for (at, value) in edits {
            let i = at.index(bytes.len());
            bytes[i] = value;
        }
        if truncate {
            bytes.truncate(cut.index(bytes.len() + 1));
        }
        if let Ok(p) = parse(&bytes) {
            for port in [67, 4011] {
                let _ = decide(&p, &arrival(port), &snapshot(&policy()));
            }
        }
    }

    #[test]
    fn build_then_parse_round_trips(p in packet()) {
        let bytes = build(&p).unwrap();
        prop_assert!(bytes.len() >= 300);
        prop_assert_eq!(parse(&bytes).unwrap(), p);
    }
}
