//! Codec tests on hand-built messages.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::net::Ipv4Addr;

use common::{EDK2_PRL, MAC, Raw, UUID_WIRE, edk2_discover};
use pxe_dhcp::codec::{Field, MAGIC_COOKIE, MIN_MESSAGE_LEN};
use pxe_dhcp::{BuildError, Options, Packet, ParseError, build, opt, parse};

#[test]
fn parses_an_edk2_discover() {
    let p = parse(&edk2_discover().bytes()).unwrap();
    assert_eq!((p.op, p.htype, p.hlen), (1, 1, 6));
    assert_eq!(p.xid, 0x1234_5678);
    assert_eq!(p.flags, 0x8000);
    assert_eq!(p.secs, 4);
    assert_eq!(&p.chaddr[..6], &MAC);
    assert_eq!(opt::message_type(&p.options), Some(opt::DISCOVER));
    assert_eq!(opt::client_arch(&p.options), Some(7));
    assert_eq!(opt::machine_id(&p.options), Some(UUID_WIRE));
    assert_eq!(opt::network_interface(&p.options), Some((1, 3, 0)));
    assert_eq!(p.options.get(opt::PARAMETER_REQUEST_LIST), Some(EDK2_PRL));
    assert_eq!(opt::reply_limit(&p.options), 1472 - 28);
    assert_eq!(
        p.options.get(opt::VENDOR_CLASS),
        Some(&b"PXEClient:Arch:00007:UNDI:003000"[..])
    );
    assert_eq!(
        opt::vendor_class_arch(b"PXEClient:Arch:00007:UNDI:003000"),
        Some(7)
    );
    assert_eq!(opt::vendor_class_arch(b"HTTPClient:Arch:00016"), Some(16));
    assert_eq!(opt::vendor_class_arch(b"PXEClient"), None);
    assert_eq!(opt::vendor_class_arch(b"PXEClient:Arch:7x"), None);
}

#[test]
fn truncated_header_is_an_error() {
    let bytes = edk2_discover().bytes();
    for len in [0, 1, 100, 235, 236, 239] {
        assert_eq!(
            parse(&bytes[..len]),
            Err(ParseError::Truncated { len }),
            "{len}"
        );
    }
}

#[test]
fn wrong_cookie_is_an_error() {
    let mut bytes = edk2_discover().bytes();
    bytes[236] = 0;
    assert_eq!(parse(&bytes), Err(ParseError::BadCookie));
}

#[test]
fn option_length_past_the_end_is_an_error() {
    let mut bytes = Raw::request().opt(53, &[1]).bytes();
    bytes.extend_from_slice(&[60, 20, b'P', b'X', b'E']);
    assert_eq!(
        parse(&bytes),
        Err(ParseError::OptionOverrun {
            code: 60,
            field: Field::Options
        })
    );
    // A code with no length octet at all.
    let mut bytes = Raw::request().opt(53, &[1]).bytes();
    bytes.push(60);
    assert_eq!(
        parse(&bytes),
        Err(ParseError::OptionOverrun {
            code: 60,
            field: Field::Options
        })
    );
}

#[test]
fn missing_end_option_is_accepted_when_every_option_is_whole() {
    let p = parse(&Raw::request().opt(53, &[1]).opt(93, &[0, 7]).bytes()).unwrap();
    assert_eq!(opt::client_arch(&p.options), Some(7));
}

#[test]
fn pad_and_trailing_bytes_after_end_are_ignored() {
    let mut raw = Raw::request();
    raw.opts = vec![0, 0, 53, 1, 1, 0, 255, 60, 200, 1, 2];
    let p = parse(&raw.bytes()).unwrap();
    assert_eq!(p.options.len(), 1);
    assert_eq!(opt::message_type(&p.options), Some(1));
}

#[test]
fn option_overload_reads_file_then_sname() {
    let mut raw = Raw::request()
        .opt(53, &[1])
        .opt(52, &[3])
        .opt(60, b"PXE")
        .end();
    raw.file[..9].copy_from_slice(&[60, 6, b'C', b'l', b'i', b'e', b'n', b't', 255]);
    raw.sname[..5].copy_from_slice(&[93, 2, 0, 7, 255]);
    let p = parse(&raw.bytes()).unwrap();
    assert_eq!(p.options.get(opt::VENDOR_CLASS), Some(&b"PXEClient"[..]));
    assert_eq!(opt::client_arch(&p.options), Some(7));
    assert_eq!(p.options.get(52), None, "overload is framing, not kept");
    assert_eq!(p.file, [0; 128]);
    assert_eq!(p.sname, [0; 64]);

    let mut only_file = Raw::request().opt(53, &[1]).opt(52, &[1]).end();
    only_file.file[..4].copy_from_slice(&[93, 2, 0, 7]);
    only_file.sname[..4].copy_from_slice(b"host");
    let p = parse(&only_file.bytes()).unwrap();
    assert_eq!(opt::client_arch(&p.options), Some(7));
    assert_eq!(&p.sname[..4], b"host");

    let bad = Raw::request().opt(52, &[4]).end();
    assert_eq!(parse(&bad.bytes()), Err(ParseError::BadOverload));
    let mut overrun = Raw::request().opt(52, &[2]).end();
    overrun.sname[62..].copy_from_slice(&[60, 9]);
    assert_eq!(
        parse(&overrun.bytes()),
        Err(ParseError::OptionOverrun {
            code: 60,
            field: Field::Sname
        })
    );
}

#[test]
fn split_option_43_is_concatenated_before_sub_options() {
    // Sub-option 6 (value 8) then 71 (boot item), split across two instances of 43.
    let p = parse(
        &Raw::request()
            .opt(53, &[1])
            .opt(43, &[6, 1, 8, 71])
            .opt(60, b"PXEClient")
            .opt(43, &[4, 0x80, 0, 0, 0, 255])
            .end()
            .bytes(),
    )
    .unwrap();
    let v = p.options.get(opt::VENDOR_SPECIFIC).unwrap();
    assert_eq!(v, &[6, 1, 8, 71, 4, 0x80, 0, 0, 0, 255]);
    assert_eq!(
        opt::pxe_suboptions(v).unwrap(),
        vec![(6, vec![8]), (71, vec![0x80, 0, 0, 0])]
    );
    assert_eq!(opt::pxe_suboptions(&[6, 3, 8]), None);
}

#[test]
fn repeated_options_concatenate_in_order() {
    let p = parse(
        &Raw::request()
            .opt(55, &[1, 3])
            .opt(53, &[1])
            .opt(55, &[6])
            .end()
            .bytes(),
    )
    .unwrap();
    assert_eq!(p.options.get(55), Some(&[1, 3, 6][..]));
    assert_eq!(
        p.options.iter().map(|(c, _)| c).collect::<Vec<_>>(),
        vec![55, 53]
    );
}

#[test]
fn build_splits_long_values_and_pads_to_the_bootp_minimum() {
    let mut p = Packet::empty();
    p.op = 2;
    p.siaddr = Ipv4Addr::new(192, 0, 2, 1);
    p.options.set(opt::MESSAGE_TYPE, [opt::OFFER]);
    let short = build(&p).unwrap();
    assert_eq!(short.len(), MIN_MESSAGE_LEN);
    assert_eq!(&short[236..240], &MAGIC_COOKIE);
    assert_eq!(&short[240..244], &[53, 1, 2, 255]);
    assert_eq!(&short[20..24], &[192, 0, 2, 1]);

    let long: Vec<u8> = (0..600u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    p.options.set(opt::BOOTFILE_NAME, long.clone());
    let bytes = build(&p).unwrap();
    // 53, then 67 as 255 + 255 + 90 octets, then end.
    assert_eq!(bytes.len(), 240 + 3 + (2 + 255) * 2 + 2 + 90 + 1);
    assert_eq!(&bytes[243..245], &[67, 255]);
    assert_eq!(parse(&bytes).unwrap().options.get(67), Some(&long[..]));
}

#[test]
fn build_refuses_framing_codes() {
    for code in [0u8, 52, 255] {
        let mut p = Packet::empty();
        p.options = Options::new();
        p.options.set(code, [1]);
        assert_eq!(build(&p), Err(BuildError::ReservedOption(code)));
    }
}

#[test]
fn option_57_limits() {
    let limit = |v: &[u8]| {
        let p = parse(&Raw::request().opt(57, v).end().bytes()).unwrap();
        opt::reply_limit(&p.options)
    };
    assert_eq!(
        limit(&[0xff, 0xff]),
        65535 - 28,
        "oversized value is taken as stated"
    );
    assert_eq!(limit(&[0x01, 0x00]), 576 - 28, "below the legal minimum");
    assert_eq!(
        limit(&[0x05, 0xc0, 0x00]),
        576 - 28,
        "wrong length is ignored"
    );
    assert_eq!(limit(&[]), 576 - 28);
    let none = parse(&Raw::request().end().bytes()).unwrap();
    assert_eq!(opt::reply_limit(&none.options), 576 - 28);
}

#[test]
fn option_readers_reject_malformed_values() {
    let p = parse(
        &Raw::request()
            .opt(93, &[0])
            .opt(97, &[1, 2, 3])
            .opt(94, &[1, 3])
            .opt(53, &[1, 2])
            .end()
            .bytes(),
    )
    .unwrap();
    assert_eq!(opt::client_arch(&p.options), None);
    assert_eq!(opt::machine_id(&p.options), None);
    assert_eq!(opt::network_interface(&p.options), None);
    assert_eq!(opt::message_type(&p.options), None);
    let mut uuid = vec![1u8];
    uuid.extend_from_slice(&UUID_WIRE);
    let typed = parse(&Raw::request().opt(97, &uuid).end().bytes()).unwrap();
    assert_eq!(opt::machine_id(&typed.options), None, "type must be 0");
}

#[test]
fn user_class_identifies_our_loader_raw_or_rfc3004() {
    let check = |v: &[u8]| {
        let p = parse(&Raw::request().opt(77, v).end().bytes()).unwrap();
        opt::is_our_loader(&p.options)
    };
    assert!(check(b"agent-pxe"));
    assert!(check(b"\x04abcd\x09agent-pxe"));
    assert!(!check(b"iPXE"));
    assert!(!check(b"\x09agent-px"));
    assert!(!check(b"agent-pxe2"));
}
