//! The event log (SPEC Control surface, Events): append-only JSON lines with sequence, time,
//! interface, MAC, job, kind and detail, in `<log_dir>/events.jsonl` and on standard output.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pxe_model::Mac;
use serde_json::{Value, json};

/// Where events go. The log and its tests share this one entry point.
pub trait Events: Send + Sync {
    fn emit(&self, kind: &str, interface: Option<&str>, mac: Option<Mac>, detail: Value);
}

/// What the event writer writes to: one line per event, or why it could not.
pub trait Sink: Send + Sync {
    fn write(
        &self,
        time: SystemTime,
        kind: &str,
        interface: Option<&str>,
        mac: Option<Mac>,
        detail: Value,
    ) -> io::Result<()>;
}

/// The event log file, with the next sequence number. One lock covers numbering and writing,
/// so the file is in sequence order.
#[derive(Debug)]
pub struct EventLog {
    inner: Mutex<(File, u64)>,
    echo: bool,
}

impl EventLog {
    /// Opens `<dir>/events.jsonl` for appending; numbering continues after its last line.
    pub fn open(dir: &Path, echo: bool) -> io::Result<EventLog> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("events.jsonl");
        let existing = match File::open(&path) {
            Ok(f) => BufReader::new(f).lines().count() as u64,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(EventLog {
            inner: Mutex::new((file, existing)),
            echo,
        })
    }
}

impl Sink for EventLog {
    /// The line goes to the file and, with echo, to standard output; either failing is an
    /// error the writer counts.
    fn write(
        &self,
        time: SystemTime,
        kind: &str,
        interface: Option<&str>,
        mac: Option<Mac>,
        detail: Value,
    ) -> io::Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("event log lock poisoned"))?;
        inner.1 += 1;
        let line = json!({
            "seq": inner.1,
            "time": rfc3339(time),
            "interface": interface,
            "mac": mac.map(|m| m.to_string()),
            "job": Value::Null,
            "kind": kind,
            "detail": detail,
        })
        .to_string();
        writeln!(inner.0, "{line}")?;
        if self.echo {
            let mut out = io::stdout().lock();
            writeln!(out, "{line}")?;
            out.flush()?;
        }
        Ok(())
    }
}

impl Events for EventLog {
    fn emit(&self, kind: &str, interface: Option<&str>, mac: Option<Mac>, detail: Value) {
        let _ = self.write(SystemTime::now(), kind, interface, mac, detail);
    }
}

/// How many events wait for the writer before new ones are counted as lost.
pub const QUEUE: usize = 4096;
/// The longest an event may wait between being handed over and being written. The server's
/// supervisor checks the oldest unwritten event every 250 ms, so service is revoked within
/// 3.25 s of handing over an event the writer cannot write: the same bound as for a lost
/// ruleset (SPEC Events).
pub const STALLED_AFTER: Duration = Duration::from_secs(3);

/// One event as a listener handed it over.
struct Item {
    time: SystemTime,
    kind: String,
    interface: Option<String>,
    mac: Option<Mac>,
    detail: Value,
}

/// The writer's state, which the server watches: anything but `Writing` means events are no
/// longer recorded, and an unaudited boot server must not serve (SPEC Events).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Writing,
    /// A write failed and its event was lost; it stays failed.
    Failed,
    /// The writer thread ended without being closed.
    Dead,
    /// Closed and drained.
    Closed,
}

impl Health {
    fn code(self) -> u8 {
        match self {
            Health::Writing => 0,
            Health::Failed => 1,
            Health::Dead => 2,
            Health::Closed => 3,
        }
    }

    fn from_code(c: u8) -> Health {
        match c {
            0 => Health::Writing,
            1 => Health::Failed,
            3 => Health::Closed,
            _ => Health::Dead,
        }
    }
}

/// How closing the queue went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closed {
    /// The writer wrote everything it held and ended.
    Completed,
    /// The writer was still writing at the bound.
    TimedOut,
    /// The writer had already ended without draining.
    Disconnected,
}

/// Marks the writer dead if its thread ends any way but through a clean finish.
struct Watch(Arc<AtomicU8>);

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.0.compare_exchange(
            Health::Writing.code(),
            Health::Dead.code(),
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        let _ = self.0.compare_exchange(
            Health::Failed.code(),
            Health::Dead.code(),
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }
}

/// The hand-over time of every event handed over and not yet written, oldest first: those in
/// the channel and the one the writer holds. `emit` adds one under the sender's lock before
/// the event enters the channel, and the writer removes the oldest once that event's write has
/// returned, so the front is the oldest unwritten event wherever it is.
#[derive(Debug, Default)]
struct Unwritten(Mutex<VecDeque<Instant>>);

impl Unwritten {
    fn handed(&self, queued: Instant) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(queued);
    }

    /// Takes back the newest hand-over, of an event the channel refused.
    fn refused(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_back();
    }

    fn written(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
    }

    fn waited(&self) -> Option<Duration> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .front()
            .map(Instant::elapsed)
    }
}

/// The writer thread's state: the sink, the shared health and the lost count.
struct Writer {
    sink: Arc<dyn Sink>,
    state: Arc<AtomicU8>,
    lost: Arc<AtomicU64>,
}

impl Writer {
    /// Writes one event; whether the sink took it. A write that fails loses that event: it
    /// is counted, and the log is failed at once.
    fn put(
        &mut self,
        time: SystemTime,
        kind: &str,
        interface: Option<&str>,
        mac: Option<Mac>,
        detail: Value,
    ) -> bool {
        let written = self.sink.write(time, kind, interface, mac, detail).is_ok();
        if !written {
            self.lost.fetch_add(1, Ordering::SeqCst);
            let _ = self.state.compare_exchange(
                Health::Writing.code(),
                Health::Failed.code(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        written
    }

    /// Writes `events-lost` with the count of events lost since the last report. The count
    /// is taken off only once the report is written; a report that fails is itself lost, so
    /// it adds one.
    fn report(&mut self) {
        let n = self.lost.load(Ordering::SeqCst);
        if n > 0
            && self.put(
                SystemTime::now(),
                "events-lost",
                None,
                None,
                json!({ "count": n }),
            )
        {
            self.lost.fetch_sub(n, Ordering::SeqCst);
        }
    }
}

/// Events through a bounded queue to one writer thread (SPEC Events): `emit` never blocks, so
/// a slow or stalled sink cannot delay an answer. A full queue counts the events it loses, and
/// the writer writes `events-lost` with the count before the next event it writes. The
/// writer's [`Health`] is watched by the server; a failed or dead writer stops it.
pub struct Queued {
    tx: Mutex<Option<SyncSender<Item>>>,
    lost: Arc<AtomicU64>,
    health: Arc<AtomicU8>,
    unwritten: Arc<Unwritten>,
    done: Mutex<Receiver<()>>,
}

impl core::fmt::Debug for Queued {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Queued")
            .field("lost", &self.lost.load(Ordering::Relaxed))
            .field("health", &self.health())
            .finish_non_exhaustive()
    }
}

impl Queued {
    /// Starts the writer that drains into `sink`, with room for `cap` waiting events.
    pub fn new(sink: Arc<dyn Sink>, cap: usize) -> Queued {
        Queued::starting(sink, cap, || ())
    }

    /// As `new`; the writer thread runs `start` before it takes its first event.
    fn starting(sink: Arc<dyn Sink>, cap: usize, start: impl FnOnce() + Send + 'static) -> Queued {
        let (tx, rx) = sync_channel::<Item>(cap);
        let (done_tx, done) = sync_channel(1);
        let lost = Arc::new(AtomicU64::new(0));
        let health = Arc::new(AtomicU8::new(Health::Writing.code()));
        let unwritten = Arc::new(Unwritten::default());
        let counted = lost.clone();
        let state = health.clone();
        let taken = unwritten.clone();
        std::thread::spawn(move || {
            let watch = Watch(state.clone());
            let mut writer = Writer {
                sink,
                state: state.clone(),
                lost: counted,
            };
            start();
            for item in rx {
                writer.report();
                writer.put(
                    item.time,
                    &item.kind,
                    item.interface.as_deref(),
                    item.mac,
                    item.detail,
                );
                taken.written();
            }
            writer.report();
            let _ = state.compare_exchange(
                Health::Writing.code(),
                Health::Closed.code(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
            // A clean finish: the state stays as it is (closed, or failed).
            std::mem::forget(watch);
            let _ = done_tx.send(());
        });
        Queued {
            tx: Mutex::new(Some(tx)),
            lost,
            health,
            unwritten,
            done: Mutex::new(done),
        }
    }

    /// The writer's state now.
    pub fn health(&self) -> Health {
        Health::from_code(self.health.load(Ordering::SeqCst))
    }

    /// How long the oldest event handed over and not yet written has waited, whether it is
    /// still in the channel or the writer holds it; `None` when every event is written.
    pub fn waited(&self) -> Option<Duration> {
        self.unwritten.waited()
    }

    /// Why the log no longer audits the server, if it does not: the writer is not writing
    /// (failed, dead or closed), or the oldest unwritten event has waited past `stalled_after`.
    pub fn fault(&self, stalled_after: Duration) -> Option<String> {
        let health = self.health();
        let lost = self.lost();
        if health != Health::Writing {
            return Some(format!("event writer {health:?}, {lost} events lost"));
        }
        match self.waited() {
            Some(w) if w > stalled_after => Some(format!(
                "an event has waited {w:?} to be written (bound {stalled_after:?}), {lost} events lost"
            )),
            _ => None,
        }
    }

    /// Events counted lost and not yet written as `events-lost`.
    pub fn lost(&self) -> u64 {
        self.lost.load(Ordering::SeqCst)
    }

    /// Takes no more events and waits up to `bound` for the writer to write what it holds.
    pub fn close(&self, bound: Duration) -> Closed {
        if let Ok(mut tx) = self.tx.lock() {
            tx.take();
        }
        let Ok(done) = self.done.lock() else {
            return Closed::Disconnected;
        };
        match done.recv_timeout(bound) {
            Ok(()) => Closed::Completed,
            Err(RecvTimeoutError::Timeout) => Closed::TimedOut,
            Err(RecvTimeoutError::Disconnected) => Closed::Disconnected,
        }
    }
}

impl Events for Queued {
    fn emit(&self, kind: &str, interface: Option<&str>, mac: Option<Mac>, detail: Value) {
        let queued = Instant::now();
        let item = Item {
            time: SystemTime::now(),
            kind: kind.to_owned(),
            interface: interface.map(str::to_owned),
            mac,
            detail,
        };
        let Ok(tx) = self.tx.lock() else {
            return;
        };
        // Under the sender's lock, so hand-overs are in channel order.
        self.unwritten.handed(queued);
        let sent = tx.as_ref().is_some_and(|t| t.try_send(item).is_ok());
        if !sent {
            self.unwritten.refused();
            self.lost.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// UTC time as RFC 3339 with milliseconds.
pub fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (y, m, day) = civil(days);
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

/// Year, month and day of a day count from 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn times() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_794_514_245_123);
        assert_eq!(rfc3339(t), "2026-11-12T20:10:45.123Z");
        let leap = UNIX_EPOCH + Duration::from_hours(264_384);
        assert_eq!(rfc3339(leap), "2000-02-29T00:00:00.000Z");
    }

    /// A sink that blocks every write until the test opens its gate.
    struct Stalled {
        entered: Mutex<SyncSender<()>>,
        gate: Mutex<Receiver<()>>,
        written: Mutex<Vec<(String, Value)>>,
    }

    impl Sink for Stalled {
        fn write(
            &self,
            _: SystemTime,
            kind: &str,
            _: Option<&str>,
            _: Option<Mac>,
            detail: Value,
        ) -> io::Result<()> {
            let _ = self.entered.lock().unwrap().try_send(());
            let _ = self
                .gate
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
            self.written.lock().unwrap().push((kind.to_owned(), detail));
            Ok(())
        }
    }

    /// A sink whose writes fail, or whose first write panics.
    struct Broken {
        panics: bool,
    }

    impl Sink for Broken {
        fn write(
            &self,
            _: SystemTime,
            _: &str,
            _: Option<&str>,
            _: Option<Mac>,
            _: Value,
        ) -> io::Result<()> {
            assert!(!self.panics, "the sink broke");
            Err(io::Error::other("disk full"))
        }
    }

    #[test]
    fn one_failed_write_is_counted_lost_and_fails_the_log() {
        let q = Queued::new(Arc::new(Broken { panics: false }), QUEUE);
        assert_eq!(q.health(), Health::Writing);
        q.emit("e", None, None, json!(0));
        assert_eq!(q.close(Duration::from_secs(5)), Closed::Completed);
        assert_eq!(
            q.health(),
            Health::Failed,
            "failed stays failed after close"
        );
        // The event was counted; the events-lost report of it failed too, so the count keeps
        // the event and adds the report.
        assert_eq!(q.lost(), 2);
        assert!(q.fault(STALLED_AFTER).unwrap().contains("Failed"));
    }

    #[test]
    fn a_blocked_write_shows_how_long_its_event_has_waited() {
        let (open, gate) = sync_channel(64);
        let (entered_tx, entered) = sync_channel(64);
        let sink = Arc::new(Stalled {
            entered: Mutex::new(entered_tx),
            gate: Mutex::new(gate),
            written: Mutex::new(Vec::new()),
        });
        let q = Queued::new(sink, QUEUE);
        assert_eq!(q.waited(), None, "nothing handed over");
        q.emit("e", None, None, json!(0));
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        let first = q.waited().unwrap();
        // A blocked sink stays Writing; only the wait grows.
        let later = Duration::from_millis(200);
        std::thread::sleep(later);
        assert_eq!(q.health(), Health::Writing);
        assert!(q.waited().unwrap() >= first + later, "{:?}", q.waited());
        let fault = q.fault(later).unwrap();
        assert!(fault.contains("has waited"), "{fault}");
        assert_eq!(q.fault(STALLED_AFTER), None, "not yet past the bound");
        open.send(()).unwrap();
        assert_eq!(q.close(Duration::from_secs(5)), Closed::Completed);
        assert_eq!(q.waited(), None);
    }

    /// A sink that takes every event but `events-lost`, or every event.
    struct Refuses {
        reports: bool,
        written: Mutex<Vec<Value>>,
    }

    impl Sink for Refuses {
        fn write(
            &self,
            _: SystemTime,
            kind: &str,
            _: Option<&str>,
            _: Option<Mac>,
            detail: Value,
        ) -> io::Result<()> {
            if self.reports && kind == "events-lost" {
                return Err(io::Error::other("disk full"));
            }
            self.written.lock().unwrap().push(detail);
            Ok(())
        }
    }

    #[test]
    fn a_loss_count_stays_until_its_report_is_written() {
        let failing = Arc::new(Refuses {
            reports: true,
            written: Mutex::new(Vec::new()),
        });
        let mut w = Writer {
            sink: failing,
            state: Arc::new(AtomicU8::new(Health::Writing.code())),
            lost: Arc::new(AtomicU64::new(7)),
        };
        w.report();
        assert_eq!(
            w.lost.load(Ordering::SeqCst),
            8,
            "the seven stay and the failed report is the eighth"
        );
        let taking = Arc::new(Refuses {
            reports: false,
            written: Mutex::new(Vec::new()),
        });
        w.sink = taking.clone();
        w.report();
        assert_eq!(w.lost.load(Ordering::SeqCst), 0);
        assert_eq!(*taking.written.lock().unwrap(), [json!({ "count": 8 })]);
    }

    #[test]
    fn an_event_still_in_the_channel_counts_toward_the_stall() {
        let (open, gate) = sync_channel::<()>(1);
        let log = Arc::new(Refuses {
            reports: false,
            written: Mutex::new(Vec::new()),
        });
        // The writer has taken nothing: it waits at its start until the gate opens.
        let q = Queued::starting(log, QUEUE, move || {
            let _ = gate.recv_timeout(Duration::from_secs(5));
        });
        assert_eq!(q.waited(), None);
        q.emit("e", None, None, json!(0));
        let behind = Duration::from_millis(100);
        std::thread::sleep(behind);
        assert!(q.waited().unwrap() >= behind, "{:?}", q.waited());
        assert!(q.fault(behind / 2).unwrap().contains("has waited"));
        open.send(()).unwrap();
        assert_eq!(q.close(Duration::from_secs(5)), Closed::Completed);
        assert_eq!(q.waited(), None, "written, so nothing waits");
    }

    #[test]
    fn a_writer_that_dies_is_dead_and_close_says_disconnected() {
        let q = Queued::new(Arc::new(Broken { panics: true }), QUEUE);
        q.emit("e", None, None, json!(0));
        // The writer's end is seen through close: the completion channel disconnects.
        assert_eq!(q.close(Duration::from_secs(5)), Closed::Disconnected);
        assert_eq!(q.health(), Health::Dead);
        q.emit("after", None, None, json!(1));
        assert_eq!(q.lost(), 1, "an event with no writer is counted");
    }

    #[test]
    fn a_loss_report_written_first_counts_against_the_event_behind_it() {
        let (open, gate) = sync_channel(64);
        let (entered_tx, entered) = sync_channel(64);
        let sink = Arc::new(Stalled {
            entered: Mutex::new(entered_tx),
            gate: Mutex::new(gate),
            written: Mutex::new(Vec::new()),
        });
        let q = Queued::new(sink.clone(), 1);
        q.emit("e", None, None, json!(0));
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        q.emit("e", None, None, json!(1));
        q.emit("e", None, None, json!(2));
        assert_eq!(q.lost(), 1, "the queue held one; the third is lost");
        let behind = Duration::from_millis(200);
        std::thread::sleep(behind);
        open.send(()).unwrap();
        // The writer now writes the loss report before event 1, which has waited since emit.
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(q.waited().unwrap() >= behind, "{:?}", q.waited());
        for _ in 0..4 {
            open.send(()).unwrap();
        }
        assert_eq!(q.close(Duration::from_secs(5)), Closed::Completed);
        let kinds: Vec<String> = sink
            .written
            .lock()
            .unwrap()
            .iter()
            .map(|w| w.0.clone())
            .collect();
        assert_eq!(kinds, ["e", "events-lost", "e"]);
    }

    #[test]
    fn a_stalled_sink_neither_blocks_emit_nor_loses_count() {
        let (open, gate) = sync_channel(64);
        let (entered_tx, entered) = sync_channel(64);
        let sink = Arc::new(Stalled {
            entered: Mutex::new(entered_tx),
            gate: Mutex::new(gate),
            written: Mutex::new(Vec::new()),
        });
        let q = Queued::new(sink.clone(), 2);
        let started = std::time::Instant::now();
        q.emit("e", None, None, json!(0));
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        for i in 1..10 {
            q.emit("e", None, None, json!(i));
        }
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "emit returned while the sink was stalled"
        );
        // The writer holds one, the queue two; the other seven are counted.
        for _ in 0..16 {
            open.send(()).unwrap();
        }
        assert_eq!(q.close(Duration::from_secs(5)), Closed::Completed);
        assert_eq!(q.health(), Health::Closed);
        let written = sink.written.lock().unwrap();
        let kinds: Vec<&str> = written.iter().map(|w| w.0.as_str()).collect();
        assert_eq!(kinds.iter().filter(|k| **k == "e").count(), 3, "{kinds:?}");
        let lost = written.iter().find(|w| w.0 == "events-lost").unwrap();
        assert_eq!(lost.1["count"], 7);
    }

    #[test]
    fn queued_events_keep_their_time_and_order() {
        let dir = tempfile::tempdir().unwrap();
        let log: Arc<dyn Sink> = Arc::new(EventLog::open(dir.path(), false).unwrap());
        let q = Queued::new(log, QUEUE);
        q.emit("a", None, None, json!(1));
        q.emit("b", None, None, json!(2));
        assert_eq!(q.close(Duration::from_secs(5)), Closed::Completed);
        let text = std::fs::read_to_string(dir.path().join("events.jsonl")).unwrap();
        let kinds: Vec<String> = text
            .lines()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["kind"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(kinds, ["a", "b"]);
    }

    #[test]
    fn numbering_continues_across_opens() {
        let dir = tempfile::tempdir().unwrap();
        let log = EventLog::open(dir.path(), false).unwrap();
        log.emit("a", Some("br-a"), None, json!({}));
        log.emit("b", None, "52:54:00:e2:e0:01".parse().ok(), json!({"x": 1}));
        drop(log);
        let log = EventLog::open(dir.path(), false).unwrap();
        log.emit("c", None, None, json!(null));
        let text = std::fs::read_to_string(dir.path().join("events.jsonl")).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let seqs: Vec<u64> = lines.iter().map(|v| v["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, [1, 2, 3]);
        assert_eq!(lines[1]["mac"], "52:54:00:e2:e0:01");
        assert_eq!(lines[0]["interface"], "br-a");
        assert_eq!(lines[2]["kind"], "c");
    }
}
