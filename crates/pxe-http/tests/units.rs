//! The pure parts: dates, ranges, request heads, targets and the reporting routes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::{Duration, SystemTime};

use proptest::prelude::*;
use pxe_http::Config;
use pxe_http::date::http_date;
use pxe_http::range::{RangeAnswer, evaluate};
use pxe_http::report::{ReportKind, Response, RouteMatch, Subject, route};
use pxe_http::request::{HeadError, Version, parse_head, percent_decode, split_target};
use pxe_model::Mac;

#[test]
fn http_dates_are_imf_fixdate() {
    let t = SystemTime::UNIX_EPOCH + Duration::from_secs(784_111_777);
    assert_eq!(http_date(t), "Sun, 06 Nov 1994 08:49:37 GMT");
    assert_eq!(
        http_date(SystemTime::UNIX_EPOCH),
        "Thu, 01 Jan 1970 00:00:00 GMT"
    );
    let leap = SystemTime::UNIX_EPOCH + Duration::from_hours(474_780);
    assert_eq!(http_date(leap), "Thu, 29 Feb 2024 12:00:00 GMT");
    let before = SystemTime::UNIX_EPOCH - Duration::from_secs(10);
    assert_eq!(http_date(before), "Thu, 01 Jan 1970 00:00:00 GMT");
}

const ETAG: &str = "\"3e8-1\"";
const LM: &str = "Sun, 06 Nov 1994 08:49:37 GMT";

fn eval(range: &str, len: u64) -> RangeAnswer {
    evaluate(Some(range), None, len, Some(ETAG), Some(LM))
}

#[test]
fn single_ranges() {
    assert_eq!(
        eval("bytes=0-99", 1000),
        RangeAnswer::Partial { start: 0, end: 99 }
    );
    assert_eq!(
        eval("bytes=100-", 1000),
        RangeAnswer::Partial {
            start: 100,
            end: 999
        }
    );
    assert_eq!(
        eval("bytes=-10", 1000),
        RangeAnswer::Partial {
            start: 990,
            end: 999
        }
    );
    assert_eq!(
        eval("bytes=-5000", 1000),
        RangeAnswer::Partial { start: 0, end: 999 }
    );
    assert_eq!(
        eval("bytes=990-5000", 1000),
        RangeAnswer::Partial {
            start: 990,
            end: 999
        }
    );
    assert_eq!(
        eval(" bytes = 5 - 6 ", 1000),
        RangeAnswer::Partial { start: 5, end: 6 }
    );
}

#[test]
fn several_or_malformed_ranges_get_the_whole() {
    for r in [
        "bytes=0-1,5-6",
        "bytes=0-1, -3",
        "bytes=9-1",
        "items=0-1",
        "bytes=",
        "bytes=a-b",
        "bytes=1-2-3",
        "bytes=-",
    ] {
        assert_eq!(eval(r, 1000), RangeAnswer::Full, "{r}");
    }
    assert_eq!(
        evaluate(None, None, 1000, Some(ETAG), Some(LM)),
        RangeAnswer::Full
    );
}

#[test]
fn unsatisfiable_ranges() {
    assert_eq!(eval("bytes=1000-", 1000), RangeAnswer::Unsatisfiable);
    assert_eq!(eval("bytes=1000-1001", 1000), RangeAnswer::Unsatisfiable);
    assert_eq!(eval("bytes=-0", 1000), RangeAnswer::Unsatisfiable);
    assert_eq!(eval("bytes=0-", 0), RangeAnswer::Unsatisfiable);
    assert_eq!(eval("bytes=-1", 0), RangeAnswer::Unsatisfiable);
}

#[test]
fn if_range_needs_a_strong_matching_validator() {
    let r = Some("bytes=0-9");
    let partial = RangeAnswer::Partial { start: 0, end: 9 };
    assert_eq!(evaluate(r, Some(ETAG), 1000, Some(ETAG), Some(LM)), partial);
    assert_eq!(
        evaluate(r, Some("\"other\""), 1000, Some(ETAG), Some(LM)),
        RangeAnswer::Full
    );
    assert_eq!(
        evaluate(r, Some("W/\"3e8-1\""), 1000, Some(ETAG), Some(LM)),
        RangeAnswer::Full
    );
    assert_eq!(evaluate(r, Some(LM), 1000, Some(ETAG), Some(LM)), partial);
    assert_eq!(
        evaluate(
            r,
            Some("Mon, 07 Nov 1994 08:49:37 GMT"),
            1000,
            Some(ETAG),
            Some(LM)
        ),
        RangeAnswer::Full
    );
    assert_eq!(
        evaluate(r, Some(ETAG), 1000, None, None),
        RangeAnswer::Full,
        "no validators"
    );
    assert_eq!(
        evaluate(None, Some("\"other\""), 1000, Some(ETAG), Some(LM)),
        RangeAnswer::Full
    );
    assert_eq!(
        evaluate(
            Some("bytes=5000-"),
            Some("\"other\""),
            1000,
            Some(ETAG),
            Some(LM)
        ),
        RangeAnswer::Full,
        "a failed If-Range ignores even an unsatisfiable range"
    );
}

#[test]
fn heads_parse() {
    let h = parse_head(
        b"GET /p/a?x=1 HTTP/1.1\r\nHost: s\r\nRange:  bytes=0-1 \r\nX-Two: a\r\nx-two: b\r\n",
    )
    .unwrap();
    assert_eq!(h.method, "GET");
    assert_eq!(h.target, "/p/a?x=1");
    assert_eq!(h.version, Version::Http11);
    assert_eq!(h.header("range"), Some("bytes=0-1"));
    assert_eq!(h.all("x-two").collect::<Vec<_>>(), vec!["a", "b"]);
    let h = parse_head(b"HEAD / HTTP/1.0\n").unwrap();
    assert_eq!(h.version, Version::Http10);
    assert_eq!(
        parse_head(b"GET / HTTP/2.0\r\n"),
        Err(HeadError::UnsupportedVersion)
    );
    for bad in [
        &b""[..],
        b"GET /\r\n",
        b"GET  / HTTP/1.1\r\n",
        b"GET / HTTP/1.1 extra\r\n",
        b"G\xffT / HTTP/1.1\r\n",
        b"GET / HTTP/1.1\r\nNo-Colon\r\n",
        b"GET / HTTP/1.1\r\nBad Name: v\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n",
        b"GET / HTTP/1.1\r\n: empty\r\n",
    ] {
        assert!(
            matches!(parse_head(bad), Err(HeadError::Malformed(_))),
            "{bad:?}"
        );
    }
}

#[test]
fn targets_decode_once() {
    assert_eq!(split_target("/a%20b").unwrap(), (b"/a b".to_vec(), vec![]));
    assert_eq!(split_target("/%2e%2e/x").unwrap().0, b"/../x");
    assert_eq!(
        split_target("/%252e%252e/x").unwrap().0,
        b"/%2e%2e/x",
        "once only"
    );
    assert_eq!(
        split_target("/v1/boot/m/menu?uuid=00%2D11&serial=S%201&flag")
            .unwrap()
            .1,
        vec![
            ("uuid".to_owned(), "00-11".to_owned()),
            ("serial".to_owned(), "S 1".to_owned()),
            ("flag".to_owned(), String::new()),
        ]
    );
    assert!(split_target("/a%2").is_err());
    assert!(split_target("/a%zz").is_err());
    assert!(split_target("http://host/a").is_err(), "origin form only");
    assert!(split_target("*").is_err());
    assert_eq!(percent_decode("%41%42c"), Some(b"ABc".to_vec()));
    assert_eq!(percent_decode("%4"), None);
}

fn comps(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|c| !c.is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn reporting_routes() {
    let mac = Mac([0x52, 0x54, 0, 0xe2, 0xe0, 1]);
    assert_eq!(
        route("POST", &comps("/v1/boot/52-54-00-e2-e0-01/event")),
        RouteMatch::Report(ReportKind::BootEvent, Subject::Mac(mac))
    );
    assert_eq!(
        route("PUT", &comps("/v1/jobs/job-1/log")),
        RouteMatch::Report(ReportKind::Log, Subject::Job("job-1".into()))
    );
    for (path, kind) in [
        (
            "/v1/boot/52-54-00-e2-e0-01/console",
            ReportKind::BootConsole,
        ),
        (
            "/v1/boot/52-54-00-e2-e0-01/screenshot",
            ReportKind::BootScreenshot,
        ),
        ("/v1/jobs/j/phone-home", ReportKind::PhoneHome),
        ("/v1/jobs/j/report", ReportKind::InstallerReport),
        ("/v1/jobs/j/screenshot", ReportKind::JobScreenshot),
        ("/v1/jobs/j/disks", ReportKind::Disks),
        ("/v1/jobs/j/capture", ReportKind::Capture),
    ] {
        assert!(
            matches!(route("POST", &comps(path)), RouteMatch::Report(k, _) if k == kind),
            "{path}"
        );
    }
    assert_eq!(
        route("POST", &comps("/v1/jobs/j/log")),
        RouteMatch::WrongMethod { allow: "PUT" }
    );
    assert_eq!(
        route("PUT", &comps("/v1/jobs/j/disks")),
        RouteMatch::WrongMethod { allow: "POST" }
    );
    assert_eq!(
        route("POST", &comps("/v1/boot/zz-54-00-e2-e0-01/event")),
        RouteMatch::WrongMethod { allow: "GET, HEAD" }
    );
    assert_eq!(
        route("POST", &comps("/p/x")),
        RouteMatch::WrongMethod { allow: "GET, HEAD" }
    );
    assert_eq!(
        route("POST", &comps("/v1/boot/52-54-00-e2-e0-01/menu")),
        RouteMatch::WrongMethod { allow: "GET, HEAD" }
    );
    assert_eq!(
        route("POST", &comps("/v1/jobs/j/log/extra")),
        RouteMatch::WrongMethod { allow: "GET, HEAD" }
    );
    assert_eq!(
        route("DELETE", &comps("/v1/jobs/j/disks")),
        RouteMatch::WrongMethod { allow: "POST" }
    );
}

#[test]
fn every_method_goes_through_the_one_classifier() {
    // A reporting path is a reporting path whatever the method: GET and HEAD on it are
    // refused, not served as files.
    for method in ["GET", "HEAD"] {
        assert_eq!(
            route(method, &comps("/v1/jobs/j/log")),
            RouteMatch::WrongMethod { allow: "PUT" }
        );
        assert_eq!(
            route(method, &comps("/v1/boot/52-54-00-e2-e0-01/event")),
            RouteMatch::WrongMethod { allow: "POST" }
        );
        assert_eq!(route(method, &comps("/p/x")), RouteMatch::Fetch);
        assert_eq!(
            route(method, &comps("/v1/boot/zz-54-00-e2-e0-01/event")),
            RouteMatch::Fetch
        );
    }
}

#[test]
fn route_caps_follow_the_spec() {
    assert_eq!(ReportKind::BootEvent.cap(), Some(4096));
    assert_eq!(ReportKind::BootConsole.cap(), Some(65536));
    assert_eq!(ReportKind::BootScreenshot.cap(), Some(16 << 20));
    assert_eq!(ReportKind::Disks.cap(), Some(65536));
    assert!(ReportKind::Log.streamed());
    let r = Response::status(404);
    assert_eq!(
        (r.status, r.body.as_slice()),
        (404, &b"404 Not Found\n"[..])
    );
}

proptest! {
    #[test]
    fn head_parsing_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = parse_head(&bytes);
    }

    #[test]
    fn target_splitting_never_panics(target in "\\PC{0,80}") {
        let _ = split_target(&target);
    }

    #[test]
    fn range_evaluation_never_panics(range in "\\PC{0,40}", len in any::<u64>()) {
        let _ = evaluate(Some(&range), None, len, None, None);
    }
}

#[test]
fn config_outside_its_ranges_is_refused_not_clamped() {
    assert!(Config::default().validate().is_ok());
    let ms = Duration::from_millis;
    let refused: [(&str, Config); 10] = [
        (
            "min_rate",
            Config {
                min_rate: 0,
                ..Config::default()
            },
        ),
        (
            "min_rate",
            Config {
                min_rate: 16 * 1024 - 1,
                ..Config::default()
            },
        ),
        (
            "min_rate",
            Config {
                min_rate: u64::MAX,
                ..Config::default()
            },
        ),
        (
            "header_timeout",
            Config {
                header_timeout: ms(0),
                ..Config::default()
            },
        ),
        (
            "idle_timeout",
            Config {
                idle_timeout: Duration::from_secs(3601),
                ..Config::default()
            },
        ),
        (
            "write_timeout",
            Config {
                write_timeout: Duration::MAX,
                ..Config::default()
            },
        ),
        (
            "stream_idle_timeout",
            Config {
                stream_idle_timeout: ms(0),
                ..Config::default()
            },
        ),
        (
            "max_transfer",
            Config {
                max_transfer: ms(0),
                ..Config::default()
            },
        ),
        (
            "max_transfer",
            Config {
                max_transfer: Duration::from_hours(7 * 24 + 1),
                ..Config::default()
            },
        ),
        (
            "max_connections",
            Config {
                max_connections: 0,
                ..Config::default()
            },
        ),
    ];
    for (name, config) in refused {
        let error = config.validate().expect_err(name);
        assert!(error.0.contains(name), "{name}: {error}");
    }
    let edges = Config {
        header_timeout: ms(1),
        idle_timeout: Duration::from_hours(1),
        max_transfer: Duration::from_hours(7 * 24),
        min_rate: 1024 * 1024 * 1024,
        max_connections: 1,
        ..Config::default()
    };
    assert!(edges.validate().is_ok());
}
