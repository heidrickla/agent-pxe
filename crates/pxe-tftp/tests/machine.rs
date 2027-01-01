//! The codec and the transfer state machine on an injected clock: no sockets, no sleeps.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::{Duration, Instant};

use pxe_tftp::codec::{encode, parse};
use pxe_tftp::{Action, Config, Packet, ParseError, Request, Source, Transfer};

fn rrq(options: &[(&str, &str)]) -> Request {
    Request {
        filename: b"f".to_vec(),
        mode: "octet".into(),
        options: options
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    }
}

fn file(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

fn config() -> Config {
    Config {
        max_blksize: 1468,
        max_windowsize: 16,
        retransmit: Duration::from_millis(1000),
        retries: 2,
        ..Config::default()
    }
}

/// Everything the transfer has due at `now`, through its gate.
fn drain(t: &mut Transfer, now: Instant, src: &mut Vec<u8>) -> Vec<Action> {
    let mut actions = Vec::new();
    while let Some(a) = t.next(&|| now, src) {
        actions.push(a);
    }
    actions
}

fn begin(
    r: &Request,
    len: u64,
    cfg: &Config,
    now: Instant,
    src: &mut Vec<u8>,
) -> (Transfer, Vec<Action>) {
    let mut t = Transfer::start(r, len, cfg, now);
    let a = drain(&mut t, now, src);
    (t, a)
}

fn ack(t: &mut Transfer, p: &Packet, now: Instant, src: &mut Vec<u8>) -> Vec<Action> {
    t.on_packet(p, now);
    drain(t, now, src)
}

fn tick(t: &mut Transfer, now: Instant, src: &mut Vec<u8>) -> Vec<Action> {
    t.on_timeout(now);
    drain(t, now, src)
}

/// The packets among `actions`, parsed.
fn sent(actions: &[Action]) -> Vec<Packet> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(b) | Action::SendError(b) => Some(parse(b).unwrap()),
            _ => None,
        })
        .collect()
}

fn data_blocks(actions: &[Action]) -> Vec<u16> {
    sent(actions)
        .into_iter()
        .map(|p| match p {
            Packet::Data { block, .. } => block,
            other => panic!("not data: {other:?}"),
        })
        .collect()
}

#[test]
fn codec_round_trips_every_packet_kind() {
    let packets = [
        Packet::Rrq(rrq(&[("blksize", "1468"), ("tsize", "0")])),
        Packet::Wrq(rrq(&[])),
        Packet::Data {
            block: 7,
            data: vec![1, 2, 3],
        },
        Packet::Data {
            block: 0,
            data: vec![],
        },
        Packet::Ack(65535),
        Packet::Error {
            code: 1,
            message: "File not found".into(),
        },
        Packet::Oack(vec![("blksize".into(), "8".into())]),
    ];
    for p in packets {
        assert_eq!(parse(&encode(&p)).unwrap(), p);
    }
}

#[test]
fn codec_reads_requests_case_insensitively_and_rejects_malformed_ones() {
    let mut raw = vec![0, 1];
    raw.extend_from_slice(b"\\Boot\\BCD\0OCTET\0BLKSIZE\x001468\0");
    let Packet::Rrq(r) = parse(&raw).unwrap() else {
        panic!()
    };
    assert_eq!(r.filename, b"\\Boot\\BCD");
    assert_eq!(r.mode, "octet");
    assert_eq!(r.options, vec![("blksize".to_owned(), "1468".to_owned())]);
    assert_eq!(parse(&[0]), Err(ParseError::Truncated));
    assert_eq!(parse(&[0, 9]), Err(ParseError::UnknownOpcode(9)));
    assert_eq!(parse(b"\x00\x01f\0octet"), Err(ParseError::BadString));
    assert_eq!(
        parse(b"\x00\x01f\0octet\0blksize\0"),
        Err(ParseError::BadString)
    );
    assert_eq!(parse(b"\x00\x04\x01"), Err(ParseError::Truncated));
    assert_eq!(parse(b"\x00\x05\x00\x01oops"), Err(ParseError::BadString));
}

#[test]
fn codec_never_panics_on_short_or_odd_input() {
    for len in 0..64 {
        for seed in 0..64u8 {
            let bytes: Vec<u8> = (0..len)
                .map(|i| {
                    u8::try_from(i)
                        .unwrap()
                        .wrapping_mul(seed)
                        .wrapping_add(seed)
                })
                .collect();
            let _ = parse(&bytes);
            let mut rrq = vec![0, 1];
            rrq.extend_from_slice(&bytes);
            let _ = parse(&rrq);
        }
    }
}

#[test]
fn plain_request_sends_lockstep_blocks_ending_short() {
    let now = Instant::now();
    let mut src = file(1024);
    let (mut t, a) = begin(&rrq(&[]), 1024, &config(), now, &mut src);
    assert_eq!(
        sent(&a),
        vec![Packet::Data {
            block: 1,
            data: src[..512].to_vec()
        }]
    );
    let a = ack(&mut t, &Packet::Ack(1), now, &mut src);
    assert_eq!(data_blocks(&a), vec![2]);
    let a = ack(&mut t, &Packet::Ack(2), now, &mut src);
    assert_eq!(
        sent(&a),
        vec![Packet::Data {
            block: 3,
            data: vec![]
        }],
        "an empty final block"
    );
    let a = ack(&mut t, &Packet::Ack(3), now, &mut src);
    assert_eq!(a, vec![Action::Finished { bytes: 1024 }]);
    assert_eq!(t.deadline(), None);
}

#[test]
fn options_get_an_oack_and_data_waits_for_ack_0() {
    let now = Instant::now();
    let mut src = file(3000);
    let (mut t, a) = begin(
        &rrq(&[
            ("blksize", "9000"),
            ("tsize", "0"),
            ("windowsize", "64"),
            ("x-unknown", "1"),
        ]),
        3000,
        &config(),
        now,
        &mut src,
    );
    assert_eq!(
        sent(&a),
        vec![Packet::Oack(vec![
            ("blksize".into(), "1468".into()),
            ("tsize".into(), "3000".into()),
            ("windowsize".into(), "16".into()),
        ])],
        "capped, answered, unknown left out"
    );
    assert_eq!((t.blksize(), t.windowsize()), (1468, 16));
    let a = ack(&mut t, &Packet::Ack(0), now, &mut src);
    assert_eq!(data_blocks(&a), vec![1, 2, 3]);
}

#[test]
fn out_of_range_options_are_left_out() {
    let now = Instant::now();
    let mut src = file(10);
    for opts in [
        &[("blksize", "7")][..],
        &[("blksize", "65465")],
        &[("timeout", "0")],
        &[("timeout", "256")],
        &[("windowsize", "0")],
        &[("tsize", "x")],
    ] {
        let (_, a) = begin(&rrq(opts), 10, &config(), now, &mut src);
        assert_eq!(data_blocks(&a), vec![1], "{opts:?}: no OACK, data at once");
    }
}

#[test]
fn timeout_option_sets_the_retransmit_interval() {
    let now = Instant::now();
    let mut src = file(10);
    let (t, _) = begin(&rrq(&[("timeout", "3")]), 10, &config(), now, &mut src);
    assert_eq!(t.deadline(), Some(now + Duration::from_secs(3)));
}

#[test]
fn windowsize_sends_windows_and_a_mid_window_ack_restarts_after_it() {
    let now = Instant::now();
    let mut src = file(512 * 9 + 10);
    let (mut t, _) = begin(
        &rrq(&[("windowsize", "4")]),
        src.len() as u64,
        &config(),
        now,
        &mut src,
    );
    let a = ack(&mut t, &Packet::Ack(0), now, &mut src);
    assert_eq!(data_blocks(&a), vec![1, 2, 3, 4]);
    let a = ack(&mut t, &Packet::Ack(4), now, &mut src);
    assert_eq!(data_blocks(&a), vec![5, 6, 7, 8]);
    // The client saw 5 and 6 only (RFC 7440): the next window starts at 7.
    let a = ack(&mut t, &Packet::Ack(6), now, &mut src);
    assert_eq!(data_blocks(&a), vec![7, 8, 9, 10]);
    let a = ack(&mut t, &Packet::Ack(10), now, &mut src);
    assert_eq!(
        a,
        vec![Action::Finished {
            bytes: src.len() as u64
        }]
    );
}

#[test]
fn duplicate_ack_is_ignored() {
    let now = Instant::now();
    let mut src = file(2000);
    let (mut t, _) = begin(&rrq(&[]), 2000, &config(), now, &mut src);
    assert_eq!(
        data_blocks(&ack(&mut t, &Packet::Ack(1), now, &mut src)),
        vec![2]
    );
    assert_eq!(
        ack(&mut t, &Packet::Ack(1), now, &mut src),
        vec![],
        "no resend"
    );
    assert_eq!(
        ack(&mut t, &Packet::Ack(9), now, &mut src),
        vec![],
        "not in the window"
    );
    assert_eq!(
        data_blocks(&ack(&mut t, &Packet::Ack(2), now, &mut src)),
        vec![3]
    );
}

#[test]
fn timeout_resends_the_window_then_fails_with_error_0_after_the_retries() {
    let now = Instant::now();
    let step = Duration::from_millis(1000);
    let mut src = file(512 * 5);
    let (mut t, _) = begin(
        &rrq(&[("windowsize", "2")]),
        src.len() as u64,
        &config(),
        now,
        &mut src,
    );
    let a = ack(&mut t, &Packet::Ack(0), now, &mut src);
    assert_eq!(data_blocks(&a), vec![1, 2]);
    assert_eq!(t.deadline(), Some(now + step));
    let a = tick(&mut t, now + step, &mut src);
    assert_eq!(
        data_blocks(&a),
        vec![1, 2],
        "the unacknowledged window again"
    );
    assert_eq!(t.deadline(), Some(now + step * 2));
    let a = tick(&mut t, now + step * 2, &mut src);
    assert_eq!(data_blocks(&a), vec![1, 2]);
    let a = tick(&mut t, now + step * 3, &mut src);
    assert!(matches!(
        sent(&a).as_slice(),
        [Packet::Error { code: 0, .. }]
    ));
    assert!(matches!(
        a.last(),
        Some(Action::Failed {
            code: 0,
            told_client: true,
            ..
        })
    ));
    assert_eq!(t.deadline(), None);
}

#[test]
fn the_whole_transfer_bound_trumps_remaining_retries_after_a_delayed_wakeup() {
    let now = Instant::now();
    let cfg = Config {
        retransmit: Duration::from_millis(50),
        retries: 2,
        ..Config::default()
    };
    let mut src = file(100);
    let (mut t, first) = begin(&rrq(&[]), src.len() as u64, &cfg, now, &mut src);
    assert_eq!(data_blocks(&first), vec![1]);
    assert_eq!(t.deadline(), Some(now + Duration::from_millis(50)));
    // The first timeout was serviced late. One retry is still unused, but
    // the 150 ms retry budget plus 100 bytes at 16 KiB/s is less than 157 ms.
    let retry = tick(&mut t, now + Duration::from_millis(100), &mut src);
    assert_eq!(data_blocks(&retry), vec![1]);
    assert_eq!(t.deadline(), Some(now + Duration::from_millis(150)));
    let expired = tick(&mut t, now + Duration::from_millis(157), &mut src);
    let message = "transfer passed its time bound";
    assert_eq!(
        sent(&expired),
        vec![Packet::Error {
            code: 0,
            message: message.into()
        }]
    );
    assert_eq!(
        expired.last(),
        Some(&Action::Failed {
            code: 0,
            message: message.into(),
            told_client: true
        })
    );
    assert_eq!(t.deadline(), None);
}

#[test]
fn an_ack_resets_the_retries() {
    let now = Instant::now();
    let step = Duration::from_millis(1000);
    let mut src = file(512 * 3);
    let (mut t, _) = begin(&rrq(&[]), src.len() as u64, &config(), now, &mut src);
    let _ = tick(&mut t, now + step, &mut src);
    let _ = tick(&mut t, now + step * 2, &mut src);
    let a = ack(&mut t, &Packet::Ack(1), now + step * 2, &mut src);
    assert_eq!(data_blocks(&a), vec![2]);
    let a = tick(&mut t, now + step * 3, &mut src);
    assert_eq!(
        data_blocks(&a),
        vec![2],
        "a fresh window gets its own retries"
    );
}

#[test]
fn oack_is_resent_on_timeout() {
    let now = Instant::now();
    let mut src = file(10);
    let (mut t, a) = begin(&rrq(&[("tsize", "0")]), 10, &config(), now, &mut src);
    let oack = sent(&a);
    assert_eq!(
        sent(&tick(&mut t, now + Duration::from_secs(1), &mut src)),
        oack
    );
}

#[test]
fn client_error_ends_the_transfer_silently() {
    let now = Instant::now();
    let mut src = file(10);
    let (mut t, _) = begin(&rrq(&[("tsize", "0")]), 10, &config(), now, &mut src);
    let a = ack(
        &mut t,
        &Packet::Error {
            code: 8,
            message: "size probe".into(),
        },
        now,
        &mut src,
    );
    assert_eq!(
        a,
        vec![Action::Aborted {
            code: 8,
            message: "size probe".into()
        }]
    );
    assert_eq!(t.deadline(), None);
    assert_eq!(tick(&mut t, now + Duration::from_secs(9), &mut src), vec![]);
}

#[test]
fn block_numbers_roll_over_past_65535() {
    let now = Instant::now();
    let blocks = 65_540usize;
    let mut src = file(8 * (blocks - 1) + 3);
    let len = src.len() as u64;
    let (mut t, _) = begin(&rrq(&[("blksize", "8")]), len, &config(), now, &mut src);
    let mut a = ack(&mut t, &Packet::Ack(0), now, &mut src);
    let mut seen = Vec::new();
    while let Some(Packet::Data { block, data }) = sent(&a).into_iter().next() {
        seen.extend_from_slice(&data);
        a = ack(&mut t, &Packet::Ack(block), now, &mut src);
        if block == 0 {
            assert_eq!(seen.len(), 8 * 65_536, "block 0 follows 65535");
        }
    }
    assert_eq!(a, vec![Action::Finished { bytes: len }]);
    assert_eq!(seen, src);
}

#[test]
fn a_nonzero_tsize_is_not_a_size_probe_and_is_left_out() {
    let now = Instant::now();
    let mut src = file(10);
    let (_, a) = begin(&rrq(&[("tsize", "123")]), 10, &config(), now, &mut src);
    assert_eq!(data_blocks(&a), vec![1], "no OACK, data at once");
    let (_, a) = begin(
        &rrq(&[("tsize", "123"), ("blksize", "1024")]),
        10,
        &config(),
        now,
        &mut src,
    );
    assert_eq!(
        sent(&a),
        vec![Packet::Oack(vec![("blksize".into(), "1024".into())])]
    );
}

#[test]
fn a_client_acking_just_inside_each_retransmit_ends_at_the_transfer_bound() {
    // 1000 blocks of 8 octets, each acknowledged just before its retransmit: without a total
    // bound this transfer would take 900 s of injected time.
    let now = Instant::now();
    let mut src = file(8000);
    let (mut t, _) = begin(&rrq(&[("blksize", "8")]), 8000, &config(), now, &mut src);
    let _ = ack(&mut t, &Packet::Ack(0), now, &mut src);
    let step = Duration::from_millis(900);
    let mut at = now;
    let mut ended = None;
    for block in 1..=1000u16 {
        at += step;
        // The server loop calls on_timeout whenever the deadline it reports has passed.
        if t.deadline().is_some_and(|d| d <= at) {
            let a = tick(&mut t, at, &mut src);
            if t.deadline().is_none() {
                ended = Some((at, a));
                break;
            }
        }
        let a = ack(&mut t, &Packet::Ack(block), at, &mut src);
        if t.deadline().is_none() {
            ended = Some((at, a));
            break;
        }
    }
    let (at, a) = ended.expect("the transfer ends at its bound");
    assert!(
        at - now < Duration::from_secs(60),
        "ended after {:?}",
        at - now
    );
    assert!(
        matches!(
            a.last(),
            Some(Action::Failed {
                code: 0,
                told_client: true,
                ..
            })
        ),
        "{a:?}"
    );
    assert!(matches!(
        sent(&a).as_slice(),
        [Packet::Error { code: 0, .. }]
    ));
}

#[test]
fn only_the_first_occurrence_of_an_option_is_evaluated() {
    let now = Instant::now();
    let mut src = file(10);
    for opts in [
        &[("tsize", "123"), ("tsize", "0")][..],
        &[("blksize", "7"), ("blksize", "1024")],
        &[("timeout", "0"), ("timeout", "3")],
        &[("windowsize", "0"), ("windowsize", "4")],
        &[("TSIZE", "x"), ("tsize", "0")],
    ] {
        let request = parse(&encode(&Packet::Rrq(rrq(opts)))).unwrap();
        let Packet::Rrq(request) = request else {
            panic!("{request:?}")
        };
        let (_, a) = begin(&request, 10, &config(), now, &mut src);
        assert_eq!(data_blocks(&a), vec![1], "{opts:?}: no OACK, data at once");
    }
}

#[test]
fn a_file_shorter_than_its_advertised_length_fails_and_is_never_done() {
    // 3000 octets advertised, 1000 readable: the source was truncated after the open.
    let now = Instant::now();
    let mut src = file(1000);
    let (mut t, mut a) = begin(&rrq(&[]), 3000, &config(), now, &mut src);
    let mut finished = false;
    for block in 1..=6u16 {
        if t.deadline().is_none() {
            break;
        }
        a = ack(&mut t, &Packet::Ack(block), now, &mut src);
        finished |= a.iter().any(|x| matches!(x, Action::Finished { .. }));
    }
    assert!(!finished, "a short file is never done");
    assert!(
        matches!(
            a.last(),
            Some(Action::Failed {
                code: 0,
                told_client: true,
                ..
            })
        ),
        "{a:?}"
    );
}

#[test]
fn no_transfer_outlasts_max_transfer_whatever_its_client_asks() {
    // A 255 s client timeout and five retries would allow over 25 minutes; the transfer
    // still ends at max_transfer.
    let cfg = Config {
        retries: 5,
        max_transfer: Duration::from_secs(2),
        ..config()
    };
    let now = Instant::now();
    let mut src = file(10);
    let (mut t, a) = begin(&rrq(&[("timeout", "255")]), 10, &cfg, now, &mut src);
    assert!(matches!(sent(&a)[..], [Packet::Oack(_)]), "{a:?}");
    assert_eq!(t.deadline(), Some(now + Duration::from_secs(2)));
    let a = tick(&mut t, now + Duration::from_secs(2), &mut src);
    assert!(
        matches!(
            a.last(),
            Some(Action::Failed {
                told_client: true,
                ..
            })
        ),
        "{a:?}"
    );
    assert_eq!(t.deadline(), None);
    assert!(ack(&mut t, &Packet::Ack(0), now, &mut src).is_empty());
}

#[test]
fn config_outside_its_ranges_is_refused_not_clamped() {
    assert!(Config::default().validate().is_ok());
    let base = Config::default();
    let refused: [(&str, Config); 10] = [
        (
            "max_blksize",
            Config {
                max_blksize: 7,
                ..base
            },
        ),
        (
            "max_blksize",
            Config {
                max_blksize: 65465,
                ..base
            },
        ),
        (
            "max_windowsize",
            Config {
                max_windowsize: 0,
                ..base
            },
        ),
        (
            "retransmit",
            Config {
                retransmit: Duration::ZERO,
                ..base
            },
        ),
        (
            "retransmit",
            Config {
                retransmit: Duration::from_secs(256),
                ..base
            },
        ),
        (
            "retries",
            Config {
                retries: 101,
                ..base
            },
        ),
        (
            "min_rate",
            Config {
                min_rate: 0,
                ..base
            },
        ),
        (
            "min_rate",
            Config {
                min_rate: u64::MAX,
                ..base
            },
        ),
        (
            "max_transfer",
            Config {
                max_transfer: Duration::ZERO,
                ..base
            },
        ),
        (
            "max_transfer",
            Config {
                max_transfer: Duration::from_hours(25),
                ..base
            },
        ),
    ];
    for (name, config) in refused {
        let error = config.validate().expect_err(name);
        assert!(error.0.contains(name), "{name}: {error}");
    }
    let edges = Config {
        max_blksize: 8,
        max_windowsize: 1,
        retransmit: Duration::from_secs(255),
        retries: 100,
        min_rate: 1024,
        max_transfer: Duration::from_hours(24),
    };
    assert!(edges.validate().is_ok());
}

#[test]
fn a_window_is_handed_out_a_datagram_at_a_time_and_stops_at_the_end() {
    // Sixteen blocks are due at once; the clock passes the end after the first is sent.
    let cfg = Config {
        max_transfer: Duration::from_secs(2),
        ..config()
    };
    let now = Instant::now();
    let mut src = file(512 * 20);
    let mut t = Transfer::start(
        &rrq(&[("blksize", "512"), ("windowsize", "16")]),
        512 * 20,
        &cfg,
        now,
    );
    assert!(
        matches!(t.next(&|| now, &mut src), Some(Action::Send(_))),
        "the OACK"
    );
    t.on_packet(&Packet::Ack(0), now);
    let first = t.next(&|| now, &mut src);
    assert!(
        matches!(&first, Some(Action::Send(b)) if matches!(parse(b), Ok(Packet::Data { block: 1, .. }))),
        "{first:?}"
    );
    let late = now + Duration::from_secs(2);
    let rest: Vec<Action> = std::iter::from_fn(|| t.next(&|| late, &mut src)).collect();
    assert!(
        !rest
            .iter()
            .any(|a| matches!(a, Action::Send(b) if matches!(parse(b), Ok(Packet::Data { .. })))),
        "no data after the end: {rest:?}"
    );
    assert!(
        matches!(sent(&rest)[..], [Packet::Error { code: 0, .. }]),
        "{rest:?}"
    );
    assert!(
        matches!(
            rest.last(),
            Some(Action::Failed {
                told_client: true,
                ..
            })
        ),
        "{rest:?}"
    );
    assert_eq!(t.deadline(), None);
}

/// A source whose read of `slow_block` returns after the clock has passed `late`.
struct SlowSource {
    data: Vec<u8>,
    blksize: u64,
    slow_block: u64,
    clock: std::rc::Rc<std::cell::Cell<Instant>>,
    late: Instant,
}

impl Source for SlowSource {
    fn read_at(&mut self, offset: u64, buf: &mut [u8], left: Duration) -> std::io::Result<usize> {
        if offset / self.blksize + 1 == self.slow_block {
            self.clock.set(self.late);
        }
        self.data.read_at(offset, buf, left)
    }
}

#[test]
fn a_block_whose_read_crosses_the_end_is_never_sent() {
    let cfg = Config {
        max_transfer: Duration::from_secs(2),
        ..config()
    };
    let now = Instant::now();
    let clock = std::rc::Rc::new(std::cell::Cell::new(now));
    let mut src = SlowSource {
        data: file(512 * 20),
        blksize: 512,
        slow_block: 3,
        clock: clock.clone(),
        late: now + Duration::from_secs(2),
    };
    let mut t = Transfer::start(
        &rrq(&[("blksize", "512"), ("windowsize", "16")]),
        512 * 20,
        &cfg,
        now,
    );
    let tick = || clock.get();
    assert!(
        matches!(t.next(&tick, &mut src), Some(Action::Send(_))),
        "the OACK"
    );
    t.on_packet(&Packet::Ack(0), now);
    let out: Vec<Action> = std::iter::from_fn(|| t.next(&tick, &mut src)).collect();
    let data: Vec<u16> = sent(&out)
        .into_iter()
        .filter_map(|p| match p {
            Packet::Data { block, .. } => Some(block),
            _ => None,
        })
        .collect();
    assert_eq!(data, vec![1, 2], "block 3 was read past the end: {out:?}");
    assert!(
        matches!(
            out.last(),
            Some(Action::Failed {
                code: 0,
                told_client: true,
                ..
            })
        ),
        "{out:?}"
    );
    assert!(matches!(
        sent(&out).last(),
        Some(Packet::Error { code: 0, .. })
    ));
}
