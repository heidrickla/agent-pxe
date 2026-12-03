//! The MAC behind a peer address, from the kernel's IPv4 neighbour table (`/proc/net/arp`).
//! TFTP and HTTP see only the peer's address; the neighbour entry on the arrival interface
//! names the machine for events and per-MAC content.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use pxe_model::Mac;

/// One line of `/proc/net/arp` as address, MAC and device, when the entry is complete.
fn entry(line: &str) -> Option<(Ipv4Addr, Mac, &str)> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let [addr, _hw_type, flags, hw, _mask, dev] = fields.as_slice() else {
        return None;
    };
    // ATF_COM (0x2): the entry is resolved; an incomplete one reads all zeros.
    let complete =
        u32::from_str_radix(flags.trim_start_matches("0x"), 16).is_ok_and(|f| f & 0x2 != 0);
    if !complete {
        return None;
    }
    Some((addr.parse().ok()?, hw.parse().ok()?, dev))
}

/// The complete entry for `ip` on `device` in the text of `/proc/net/arp`.
pub fn parse_arp(text: &str, ip: Ipv4Addr, device: &str) -> Option<Mac> {
    text.lines()
        .skip(1)
        .filter_map(entry)
        .find(|(a, _, d)| *a == ip && *d == device)
        .map(|(_, m, _)| m)
}

/// Every complete entry on `device` in the text of `/proc/net/arp`.
pub fn parse_device(text: &str, device: &str) -> HashMap<Ipv4Addr, Mac> {
    text.lines()
        .skip(1)
        .filter_map(entry)
        .filter(|(_, _, d)| *d == device)
        .map(|(a, m, _)| (a, m))
        .collect()
}

/// How often a cache reads the table again (SPEC Answer-only list). A MAC change reaches
/// admission within this plus one read: well inside the ruleset recheck, at five small reads
/// a second per interface.
pub const REFRESH: Duration = Duration::from_millis(200);
/// A snapshot older than this is not used: a reader that stopped returning makes every
/// lookup a miss, and a miss that the next read does not settle by its deadline is refused.
pub const STALE: Duration = Duration::from_millis(500);

/// Reads the whole neighbour table text.
pub type TableReader = dyn Fn() -> std::io::Result<String> + Send + Sync;

#[derive(Default)]
struct Snapshot {
    table: HashMap<Ipv4Addr, Mac>,
    read_at: Option<Instant>,
    generation: u64,
    wanted: bool,
}

/// One interface's neighbour table, read by its own thread every [`REFRESH`] and at once on
/// a miss, so admission on a send path reads memory and never the file. A lookup waits for
/// a read only on a miss or a stale snapshot, and never past the deadline it is given; what
/// is not found by then is `None`, which admission refuses.
pub struct NeighbourCache {
    device: String,
    state: Mutex<Snapshot>,
    changed: Condvar,
}

impl core::fmt::Debug for NeighbourCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NeighbourCache")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl NeighbourCache {
    /// Starts the reader thread for `device`, reading with `read`.
    pub fn start(device: &str, read: Box<TableReader>) -> Arc<NeighbourCache> {
        let cache = Arc::new(NeighbourCache {
            device: device.to_owned(),
            state: Mutex::new(Snapshot::default()),
            changed: Condvar::new(),
        });
        let weak = Arc::downgrade(&cache);
        std::thread::spawn(move || {
            while let Some(cache) = weak.upgrade() {
                // A snapshot is dated by when its read began: nothing later is in it.
                let begun = Instant::now();
                let table = read().map(|t| parse_device(&t, &cache.device));
                let Ok(mut state) = cache.state.lock() else {
                    return;
                };
                if let Ok(table) = table {
                    state.table = table;
                    state.read_at = Some(begun);
                }
                state.generation = state.generation.wrapping_add(1);
                state.wanted = false;
                cache.changed.notify_all();
                let Ok((state, _)) = cache
                    .changed
                    .wait_timeout_while(state, REFRESH, |s| !s.wanted)
                else {
                    return;
                };
                drop(state);
            }
        });
        cache
    }

    /// The cache over the running kernel's `/proc/net/arp`.
    pub fn kernel(device: &str) -> Arc<NeighbourCache> {
        NeighbourCache::start(
            device,
            Box::new(|| std::fs::read_to_string("/proc/net/arp")),
        )
    }

    /// The MAC of `ip`, waiting until `by` at most for a read when the snapshot misses it or
    /// is stale.
    pub fn lookup(&self, ip: Ipv4Addr, by: Instant) -> Option<Mac> {
        let mut state = self.state.lock().ok()?;
        let fresh = |s: &Snapshot| s.read_at.is_some_and(|t| t.elapsed() < STALE);
        if fresh(&state)
            && let Some(mac) = state.table.get(&ip)
        {
            return Some(*mac);
        }
        let seen = state.generation;
        state.wanted = true;
        self.changed.notify_all();
        let wait = by.saturating_duration_since(Instant::now());
        let (state, _) = self
            .changed
            .wait_timeout_while(state, wait, |s| s.generation == seen)
            .ok()?;
        if state.generation == seen || !fresh(&state) {
            return None;
        }
        state.table.get(&ip).copied()
    }

    /// The MAC of `ip` from a read begun after this call, waiting until `by` at most; `None`
    /// when no such read has succeeded by then. For a caller about to refuse on what
    /// [`lookup`](Self::lookup) gave, so a change within the refresh interval does not refuse
    /// a client the table now holds.
    pub fn confirm(&self, ip: Ipv4Addr, by: Instant) -> Option<Mac> {
        let asked = Instant::now();
        let mut state = self.state.lock().ok()?;
        loop {
            if state.read_at.is_some_and(|t| t >= asked) {
                return state.table.get(&ip).copied();
            }
            let wait = by.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return None;
            }
            let seen = state.generation;
            state.wanted = true;
            self.changed.notify_all();
            state = self
                .changed
                .wait_timeout_while(state, wait, |s| s.generation == seen)
                .ok()?
                .0;
        }
    }
}

/// The MAC of `ip` on `device` from the running kernel's table, if it has a complete entry.
pub fn neighbour_mac(ip: Ipv4Addr, device: &str) -> Option<Mac> {
    let text = std::fs::read_to_string("/proc/net/arp").ok()?;
    parse_arp(&text, ip, device)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const TABLE: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
192.0.2.100      0x1         0x2         52:54:00:e2:e0:01     *        br-a
192.0.2.101      0x1         0x0         00:00:00:00:00:00     *        br-a
198.51.100.100   0x1         0x2         52:54:00:e2:e0:02     *        br-b
";

    #[test]
    fn complete_entry_on_its_device() {
        assert_eq!(
            parse_arp(TABLE, Ipv4Addr::new(192, 0, 2, 100), "br-a"),
            "52:54:00:e2:e0:01".parse().ok()
        );
    }

    #[test]
    fn other_device_or_incomplete_is_none() {
        assert_eq!(
            parse_arp(TABLE, Ipv4Addr::new(192, 0, 2, 100), "br-b"),
            None
        );
        assert_eq!(
            parse_arp(TABLE, Ipv4Addr::new(192, 0, 2, 101), "br-a"),
            None
        );
        assert_eq!(parse_arp("", Ipv4Addr::new(192, 0, 2, 100), "br-a"), None);
    }

    const ROW: &str =
        "192.0.2.100      0x1         0x2         52:54:00:e2:e0:01     *        br-a\n";

    fn table(rows: &str) -> String {
        format!(
            "IP address       HW type     Flags       HW address            Mask     Device\n{rows}"
        )
    }

    #[test]
    fn a_device_table_holds_its_complete_entries_only() {
        let t = parse_device(TABLE, "br-a");
        assert_eq!(t.len(), 1);
        assert_eq!(
            t.get(&Ipv4Addr::new(192, 0, 2, 100)),
            "52:54:00:e2:e0:01".parse().ok().as_ref()
        );
    }

    #[test]
    fn a_miss_is_read_again_and_a_change_is_seen_within_the_refresh() {
        let text = Arc::new(Mutex::new(table("")));
        let source = text.clone();
        let cache =
            NeighbourCache::start("br-a", Box::new(move || Ok(source.lock().unwrap().clone())));
        let ip = Ipv4Addr::new(192, 0, 2, 100);
        let soon = || Instant::now() + Duration::from_millis(100);
        assert_eq!(cache.lookup(ip, soon()), None, "absent from the table");
        *text.lock().unwrap() = table(ROW);
        assert_eq!(
            cache.lookup(ip, soon()),
            "52:54:00:e2:e0:01".parse().ok(),
            "a miss reads at once"
        );
        *text.lock().unwrap() = table(&ROW.replace("e0:01", "e0:09"));
        std::thread::sleep(REFRESH + Duration::from_millis(100));
        assert_eq!(cache.lookup(ip, soon()), "52:54:00:e2:e0:09".parse().ok());
    }

    #[test]
    fn a_confirmation_reads_the_table_again_inside_the_refresh() {
        let text = Arc::new(Mutex::new(table(ROW)));
        let source = text.clone();
        let cache =
            NeighbourCache::start("br-a", Box::new(move || Ok(source.lock().unwrap().clone())));
        let ip = Ipv4Addr::new(192, 0, 2, 100);
        let soon = || Instant::now() + Duration::from_millis(100);
        assert_eq!(cache.lookup(ip, soon()), "52:54:00:e2:e0:01".parse().ok());
        *text.lock().unwrap() = table(&ROW.replace("e0:01", "e0:09"));
        let asked = Instant::now();
        assert_eq!(
            cache.lookup(ip, soon()),
            "52:54:00:e2:e0:01".parse().ok(),
            "inside the refresh the snapshot answers"
        );
        assert_eq!(cache.confirm(ip, soon()), "52:54:00:e2:e0:09".parse().ok());
        assert!(asked.elapsed() < REFRESH, "{:?}", asked.elapsed());
    }

    #[test]
    fn a_reader_that_stops_returning_makes_lookups_refuse_by_their_deadline() {
        let hang = Arc::new(Mutex::new(false));
        let flag = hang.clone();
        let cache = NeighbourCache::start(
            "br-a",
            Box::new(move || {
                if *flag.lock().unwrap() {
                    std::thread::sleep(Duration::from_secs(3));
                }
                Ok(table(ROW))
            }),
        );
        let ip = Ipv4Addr::new(192, 0, 2, 100);
        assert!(
            cache
                .lookup(ip, Instant::now() + Duration::from_millis(500))
                .is_some()
        );
        *hang.lock().unwrap() = true;
        std::thread::sleep(STALE + REFRESH);
        let asked = Instant::now();
        assert_eq!(
            cache.lookup(ip, asked + Duration::from_millis(100)),
            None,
            "a stale snapshot is not used"
        );
        assert!(
            asked.elapsed() < Duration::from_millis(400),
            "{:?}",
            asked.elapsed()
        );
    }
}
