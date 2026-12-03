//! The loader event loop (SPEC Waits and bounds, Loader event loop), without firmware: the
//! order of one step, so it is tested on the host with an injected waiter.
//!
//! A machine names the events it waits for, each with the end of the operation or phase it
//! belongs to; those ends are saved before the wait. The waiter waits, reads the clock and
//! judges its health. An event whose reading is at or past its saved end is discarded and the
//! machine's timed transition runs instead; otherwise the machine's transition for that event
//! runs with the reading. Machines are given `now`; they never read the clock or wait.
//!
//! Nesting is the loop's: `drive` takes the end of the operation that owns the machine and
//! clamps every saved end and the wait's own end to it, and `admit` refuses a start at or past
//! the end that owns it.

use alloc::vec::Vec;

#[cfg(test)]
use crate::clock::Fault;
use crate::clock::NoClock;

/// What ended a wait, and the clock read immediately after it returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wake {
    /// The index of the event that fired, or `None` when the wait's own end came.
    pub fired: Option<usize>,
    pub now: u64,
}

/// Why the loader stops what it is doing and returns to its entry point (SPEC Waits and
/// bounds): the clock is lost, or an exchange could not be settled. Both are sticky.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    NoClock(NoClock),
    Unsettled,
}

impl From<NoClock> for Stop {
    fn from(why: NoClock) -> Stop {
        Stop::NoClock(why)
    }
}

/// Whether a start may go ahead (`rt::gate`): `Err` once the loader is stopping, `Ok(false)`
/// at or past the end that owns the start, `Ok(true)` before it.
pub fn admit(stopped: Option<Stop>, now: u64, end: u64) -> Result<bool, Stop> {
    match stopped {
        Some(why) => Err(why),
        None => Ok(now < end),
    }
}

/// Waits for the first of `events` or `end`. The outer `Err` is the loader stopping; the inner
/// one a firmware status for a wait the firmware refused.
pub trait Waiter<E> {
    fn wait(&mut self, events: &[E], end: u64) -> Result<Result<Wake, usize>, Stop>;
}

/// What a transition leaves: keep driving, or the drive's result.
#[derive(Debug, PartialEq, Eq)]
pub enum Flow<T> {
    Continue,
    Done(T),
}

/// A state machine the loop drives. Every method is a non-blocking computation.
pub trait Machine {
    type Event: Copy;
    type Out;
    /// The events waited for, each with the end of its operation or phase.
    fn waiting(&self, list: &mut Vec<(Self::Event, u64)>);
    /// When the wait ends by itself: the nearest end, or earlier.
    fn wake_at(&self) -> u64;
    /// Event `index` fired, and `now`, read after the wait, is before its saved end.
    fn fired(&mut self, index: usize, now: u64) -> Flow<Self::Out>;
    /// The wait's own end came, or an event was discarded as late.
    fn timed(&mut self, now: u64) -> Flow<Self::Out>;
    /// The firmware refused the wait.
    fn refused(&mut self, status: usize) -> Self::Out;
}

/// The one loop: wait, read the clock, judge the clock, check the saved end, then transition.
/// `enclosing` is the end of the operation that owns the machine: no saved end and no wait
/// goes past it.
pub fn drive<M: Machine, W: Waiter<M::Event>>(
    m: &mut M,
    w: &mut W,
    enclosing: u64,
) -> Result<M::Out, Stop> {
    let mut list = Vec::new();
    let mut events = Vec::new();
    loop {
        list.clear();
        m.waiting(&mut list);
        for e in &mut list {
            e.1 = e.1.min(enclosing);
        }
        events.clear();
        events.extend(list.iter().map(|e| e.0));
        let wake_at = m.wake_at().min(enclosing);
        let wake = match w.wait(&events, wake_at)? {
            Ok(wake) => wake,
            Err(status) => return Ok(m.refused(status)),
        };
        let saved = wake.fired.and_then(|i| list.get(i).map(|e| (i, e.1)));
        let flow = match saved {
            Some((i, end)) if wake.now < end => m.fired(i, wake.now),
            _ => m.timed(wake.now),
        };
        if let Flow::Done(out) = flow {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::menu::{Decision, Key, Menu};
    use alloc::vec;
    use pxe_wire::doc::Document;

    /// Replays wakes; `Err` once they run out.
    struct Script(Vec<Wake>);

    impl Waiter<u8> for Script {
        fn wait(&mut self, _: &[u8], _: u64) -> Result<Result<Wake, usize>, Stop> {
            if self.0.is_empty() {
                return Err(Stop::NoClock(NoClock(Fault::Stopped)));
            }
            Ok(Ok(self.0.remove(0)))
        }
    }

    /// The menu with one key queued per wake, as the loader's menu machine drives it.
    struct Keys<'d> {
        menu: Menu<'d>,
        key: Key,
        calls: Vec<&'static str>,
    }

    impl Machine for Keys<'_> {
        type Event = u8;
        type Out = Decision;
        fn waiting(&self, list: &mut Vec<(u8, u64)>) {
            list.push((0, self.menu.deadline()));
        }
        fn wake_at(&self) -> u64 {
            self.menu.deadline()
        }
        fn fired(&mut self, _: usize, now: u64) -> Flow<Decision> {
            self.calls.push("fired");
            self.menu
                .key(self.key, now)
                .map_or(Flow::Continue, Flow::Done)
        }
        fn timed(&mut self, now: u64) -> Flow<Decision> {
            self.calls.push("timed");
            self.menu.tick(now).map_or(Flow::Continue, Flow::Done)
        }
        fn refused(&mut self, _: usize) -> Decision {
            unreachable!()
        }
    }

    const DOC: &str =
        "pxe-wire 1\ntimeout 10\ndefault local\nentry local\nlabel Local\nkind local-disk\n";

    /// A key whose reading is at the idle deadline changes nothing: the deadline is not
    /// renewed and the default boots.
    #[test]
    fn a_late_key_is_discarded_before_it_changes_the_menu() {
        let d = Document::parse(DOC.as_bytes()).unwrap();
        let mut m = Keys {
            menu: Menu::new(&d, 0),
            key: Key::Down,
            calls: Vec::new(),
        };
        let mut w = Script(vec![Wake {
            fired: Some(0),
            now: 10_000,
        }]);
        let out = drive(&mut m, &mut w, u64::MAX).unwrap();
        assert_eq!(m.calls, ["timed"]);
        assert!(matches!(out, Decision::Boot { .. }), "{out:?}");
    }

    /// A key read before the deadline renews it; the next late reading is judged against the
    /// end saved before that wait.
    #[test]
    fn a_timely_key_runs_with_the_reading_after_the_wait() {
        let d = Document::parse(DOC.as_bytes()).unwrap();
        let mut m = Keys {
            menu: Menu::new(&d, 0),
            key: Key::Down,
            calls: Vec::new(),
        };
        let mut w = Script(vec![
            Wake {
                fired: Some(0),
                now: 9_999,
            },
            Wake {
                fired: Some(0),
                now: 19_998,
            },
            Wake {
                fired: Some(0),
                now: 29_997,
            },
        ]);
        let out = drive(&mut m, &mut w, u64::MAX);
        // Three timely keys, each renewing the deadline from its own reading; then the
        // script ends.
        assert_eq!(out.err(), Some(Stop::NoClock(NoClock(Fault::Stopped))));
        assert_eq!(m.calls, ["fired", "fired", "fired"]);
        assert_eq!(m.menu.deadline(), 39_997);
    }

    /// An event is judged against its own operation's saved end, not the wait's wake time.
    #[test]
    fn each_event_has_its_own_end() {
        struct Two(Vec<(usize, u64)>);
        impl Machine for Two {
            type Event = u8;
            type Out = ();
            fn waiting(&self, list: &mut Vec<(u8, u64)>) {
                list.push((0, 100));
                list.push((1, 50));
            }
            fn wake_at(&self) -> u64 {
                10
            }
            fn fired(&mut self, i: usize, now: u64) -> Flow<()> {
                self.0.push((i, now));
                Flow::Continue
            }
            fn timed(&mut self, now: u64) -> Flow<()> {
                self.0.push((9, now));
                Flow::Continue
            }
            fn refused(&mut self, _: usize) {}
        }
        let mut m = Two(Vec::new());
        let mut w = Script(vec![
            Wake {
                fired: Some(0),
                now: 60,
            },
            Wake {
                fired: Some(1),
                now: 60,
            },
            Wake {
                fired: None,
                now: 70,
            },
        ]);
        assert!(drive(&mut m, &mut w, u64::MAX).is_err());
        assert_eq!(m.0, [(0, 60), (9, 60), (9, 70)]);
    }

    #[test]
    fn a_refused_wait_is_the_machines_outcome_and_a_lost_clock_is_returned() {
        struct Refuse;
        impl Waiter<u8> for Refuse {
            fn wait(&mut self, _: &[u8], _: u64) -> Result<Result<Wake, usize>, Stop> {
                Ok(Err(7))
            }
        }
        struct M;
        impl Machine for M {
            type Event = u8;
            type Out = usize;
            fn waiting(&self, _: &mut Vec<(u8, u64)>) {}
            fn wake_at(&self) -> u64 {
                0
            }
            fn fired(&mut self, _: usize, _: u64) -> Flow<usize> {
                Flow::Continue
            }
            fn timed(&mut self, _: u64) -> Flow<usize> {
                Flow::Continue
            }
            fn refused(&mut self, s: usize) -> usize {
                s
            }
        }
        assert_eq!(drive(&mut M, &mut Refuse, u64::MAX), Ok(7));
        assert_eq!(
            drive(&mut M, &mut Script(Vec::new()), u64::MAX),
            Err(Stop::NoClock(NoClock(Fault::Stopped)))
        );
    }

    /// An event saved with its own end past the enclosing end is judged against the enclosing
    /// end: a poll answer after the menu's deadline is discarded, and the wait ends there too.
    #[test]
    fn the_enclosing_end_clamps_every_event() {
        struct Poll(Vec<(usize, u64)>);
        impl Machine for Poll {
            type Event = u8;
            type Out = ();
            fn waiting(&self, list: &mut Vec<(u8, u64)>) {
                // A key for the menu, a poll with its own grace past the menu.
                list.push((0, 1000));
                list.push((1, 6000));
            }
            fn wake_at(&self) -> u64 {
                6000
            }
            fn fired(&mut self, i: usize, now: u64) -> Flow<()> {
                self.0.push((i, now));
                Flow::Continue
            }
            fn timed(&mut self, now: u64) -> Flow<()> {
                self.0.push((9, now));
                Flow::Continue
            }
            fn refused(&mut self, _: usize) {}
        }
        struct Record(Vec<Wake>, Vec<u64>);
        impl Waiter<u8> for Record {
            fn wait(&mut self, _: &[u8], end: u64) -> Result<Result<Wake, usize>, Stop> {
                self.1.push(end);
                if self.0.is_empty() {
                    return Err(Stop::Unsettled);
                }
                Ok(Ok(self.0.remove(0)))
            }
        }
        let mut m = Poll(Vec::new());
        let mut w = Record(
            vec![
                Wake {
                    fired: Some(1),
                    now: 999,
                },
                Wake {
                    fired: Some(1),
                    now: 1000,
                },
            ],
            Vec::new(),
        );
        assert_eq!(drive(&mut m, &mut w, 1000), Err(Stop::Unsettled));
        assert_eq!(m.0, [(1, 999), (9, 1000)]);
        assert_eq!(w.1, [1000, 1000, 1000]);
    }

    /// A start is refused at or past the end that owns it, and once the loader is stopping.
    #[test]
    fn a_start_is_admitted_only_before_its_end() {
        assert_eq!(admit(None, 999, 1000), Ok(true));
        assert_eq!(admit(None, 1000, 1000), Ok(false));
        // A menu whose timeout is 0 ends at the reading it was shown at: no poll starts.
        assert_eq!(admit(None, 5000, 5000), Ok(false));
        assert_eq!(admit(Some(Stop::Unsettled), 0, 1000), Err(Stop::Unsettled));
        assert_eq!(
            admit(Some(Stop::NoClock(NoClock(Fault::Stopped))), 0, 1000),
            Err(Stop::NoClock(NoClock(Fault::Stopped)))
        );
    }
}
