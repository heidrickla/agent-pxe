//! The loader's clock (SPEC Loader bounds): milliseconds that never go backwards, from a source
//! that has been validated and keeps being checked.
//!
//! No time is published that an independent source has not bounded, and every sample is
//! checked. The reference is the firmware timer's tick count, counted by the loader's own
//! notify function every `TICK_MS`: ticks can be lost, never gained.
//!
//! The time-stamp counter is used only when CPUID reports it invariant, its calibrated rate lies
//! between 100 MHz and 10 GHz, and it advanced during calibration. Each reading gives a
//! candidate that is published only inside `tick_bound` of the tick time; a counter that goes
//! backwards, stands still for `STALL_TICKS` ticks, or leaves that bound is dropped for good at
//! that sample, and the candidate is never published. The fallback is the timer itself, raised
//! to the real-time clock's whole seconds where ticks were lost, up to `TICK_SHARE` times the
//! tick time; the real-time clock's anchor is taken at the start, so it holds across a switch.
//! Time is continuous across the switch and never goes backwards.
//!
//! There is no clock when the firmware timer will not arm or does not run during calibration
//! (`Clock::start`), or when, later, the periodic health timer fires twice in a row with the
//! clock moved under half its period (`Clock::health`, SPEC Waits and bounds). Either way the
//! loader returns to its top and boots local disk.
//!
//! Readings come in as plain numbers, so the logic is tested with injected sources.

/// The firmware timer's period.
pub const TICK_MS: u64 = 10;
pub const TSC_MIN_PER_MS: u64 = 100_000;
pub const TSC_MAX_PER_MS: u64 = 10_000_000;
/// Timer ticks the counter may stand still before it is dropped: 100 ms.
pub const STALL_TICKS: u64 = 10;
/// The calibration's error as a share of the tick time: an eighth, for a 200 ms span read to
/// the 10 ms tick (a tick at each end is a tenth).
pub const RATE_ERROR_DIV: u64 = 8;
/// Calibration takes the timer only when it counts at least one `TICK_SHARE`th of real time, so
/// real time is at most this many times the tick time.
pub const TICK_SHARE: u64 = 4;

/// The bound a counter candidate must lie in, from the tick time `ticked`: `ticked` minus `E`
/// to `ticked` plus a tick plus `E`, where `E` is a tick plus `ticked / RATE_ERROR_DIV` (the
/// tick period and the calibration's error). Ticks only undercount, so the tick period is on
/// the upper side.
pub fn tick_bound(ticked: u64) -> (u64, u64) {
    let e = TICK_MS.saturating_add(ticked / RATE_ERROR_DIV);
    (
        ticked.saturating_sub(e),
        ticked.saturating_add(TICK_MS).saturating_add(e),
    )
}

/// The most the real-time clock may raise the time to, from the tick time `ticked`: real time
/// is at most `TICK_SHARE` times the tick time, plus a second for its whole seconds.
pub fn rtc_bound(ticked: u64) -> u64 {
    ticked.saturating_mul(TICK_SHARE).saturating_add(1000)
}
/// The health timer's period. Each firing, the clock must have moved at least half of it.
pub const HEALTH_MS: u64 = 1000;
/// Failed health firings in a row that mean the clock is lost: found within 2.5 s of a stop.
pub const HEALTH_MISSES: u8 = 2;

/// A result of a blocking call whose reading was at or after its operation's end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Late;

/// The rule after a blocking firmware call (SPEC Waits and bounds): its result is taken only
/// when the clock, read after the call returned, is still before the operation's end.
pub fn accept<T>(now: u64, end: u64, value: T) -> Result<T, Late> {
    if now < end { Ok(value) } else { Err(Late) }
}

/// Why there is no clock: what the clock or the firmware reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    TimerWillNotArm,
    TimerDoesNotRun,
    Stopped,
    WatchdogRefused,
}

impl Fault {
    pub fn as_str(self) -> &'static str {
        match self {
            Fault::TimerWillNotArm => "the firmware timer will not arm",
            Fault::TimerDoesNotRun => "the firmware timer does not run",
            Fault::Stopped => "the clock stood still while the health timer fired",
            Fault::WatchdogRefused => "the firmware refused the watchdog",
        }
    }
}

/// A lost clock. Outside this crate it is made only by `lose` and `recorded`, which take the
/// sticky state they record into or read from, so a loss returned and a loss recorded cannot
/// differ. It is never dropped: every caller returns it (`#[must_use]`).
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoClock(pub(crate) Fault);

impl NoClock {
    /// Records `why` in `slot` unless a loss is already there (the first stays), and returns the
    /// recorded loss.
    pub fn lose(slot: &mut Option<Fault>, why: Fault) -> NoClock {
        NoClock(*slot.get_or_insert(why))
    }

    /// The loss recorded in `slot`, if there is one.
    pub fn recorded(slot: &Option<Fault>) -> Option<NoClock> {
        slot.map(NoClock)
    }

    pub fn fault(self) -> Fault {
        self.0
    }

    pub fn as_str(self) -> &'static str {
        self.0.as_str()
    }
}

/// What calibration measured, over a span timed by the firmware's `Stall` (which needs no
/// event, so calibration's own bound does not depend on the clock it calibrates).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Calibration {
    /// CPUID's invariant TSC bit.
    pub invariant: bool,
    /// Whether the firmware armed the tick event, the wait timer and the health timer.
    pub armed: bool,
    pub span_ms: u64,
    /// The counter at the start and end of the span.
    pub tsc: (u64, u64),
    /// Timer ticks counted across the span.
    pub ticks: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Tsc { per_ms: u64 },
    Timer,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Tsc { .. } => "tsc",
            Source::Timer => "timer",
        }
    }
}

/// Why the counter was not used or was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
    NotInvariant,
    NoCalibration,
    RateOutOfRange,
    Backwards,
    Stalled,
    OutOfBound,
}

impl Fallback {
    pub fn as_str(self) -> &'static str {
        match self {
            Fallback::NotInvariant => "time-stamp counter not invariant",
            Fallback::NoCalibration => "time-stamp counter not calibrated",
            Fallback::RateOutOfRange => "time-stamp counter rate out of range",
            Fallback::Backwards => "time-stamp counter went backwards",
            Fallback::Stalled => "time-stamp counter stood still",
            Fallback::OutOfBound => "time-stamp counter left the firmware timer's bound",
        }
    }
}

/// One reading of every source. `rtc_s` is seconds on the real-time clock, when readable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    pub tsc: u64,
    pub ticks: u64,
    pub rtc_s: Option<u64>,
}

#[derive(Debug)]
pub struct Clock {
    source: Source,
    fallback: Option<Fallback>,
    /// The last time returned.
    ms: u64,
    /// The source's origin: time `ms_at` was at these readings.
    ms_at: u64,
    tsc_at: u64,
    ticks_at: u64,
    /// Ticks when the clock was made.
    ticks_origin: u64,
    /// The real-time clock's anchor: its seconds at `rtc_ms`. Kept across a switch of source.
    rtc_at: Option<u64>,
    rtc_ms: u64,
    last_tsc: u64,
    /// Ticks when the counter last advanced.
    advanced_ticks: u64,
    /// The time at the health timer's last firing, and failed firings in a row since.
    health_at: u64,
    health_misses: u8,
}

impl Clock {
    /// A clock from calibration, or why there is none.
    pub fn start(c: Calibration, r: Reading) -> Result<Clock, Fault> {
        if !c.armed {
            return Err(Fault::TimerWillNotArm);
        }
        // At least a `TICK_SHARE`th of the ticks the span should have counted.
        if c.ticks.saturating_mul(TICK_MS).saturating_mul(TICK_SHARE) < c.span_ms {
            return Err(Fault::TimerDoesNotRun);
        }
        Ok(Clock::new(
            c.invariant,
            Some((c.tsc.0, c.tsc.1, c.span_ms)),
            r,
        ))
    }

    /// A clock from calibration: `invariant` from CPUID, `calibration` the counter's readings
    /// at the start and end of `span_ms` timed by the firmware timer, and `r` a first reading.
    pub fn new(invariant: bool, calibration: Option<(u64, u64, u64)>, r: Reading) -> Clock {
        let tsc = match (invariant, calibration) {
            (false, _) => Err(Fallback::NotInvariant),
            (true, None) => Err(Fallback::NoCalibration),
            (true, Some((a, b, span))) => match b.checked_sub(a).zip((span > 0).then_some(span)) {
                Some((d, span)) if d > 0 => {
                    let per_ms = d / span;
                    if (TSC_MIN_PER_MS..=TSC_MAX_PER_MS).contains(&per_ms) {
                        Ok(per_ms)
                    } else {
                        Err(Fallback::RateOutOfRange)
                    }
                }
                _ => Err(Fallback::NoCalibration),
            },
        };
        let (source, fallback) = match tsc {
            Ok(per_ms) => (Source::Tsc { per_ms }, None),
            Err(f) => (Source::Timer, Some(f)),
        };
        Clock {
            source,
            fallback,
            ms: 0,
            ms_at: 0,
            tsc_at: r.tsc,
            ticks_at: r.ticks,
            ticks_origin: r.ticks,
            rtc_at: r.rtc_s,
            rtc_ms: 0,
            last_tsc: r.tsc,
            advanced_ticks: r.ticks,
            health_at: 0,
            health_misses: 0,
        }
    }

    /// The health timer fired and the clock reads `now`. `Err` once `HEALTH_MISSES` firings in
    /// a row found the clock moved under half of `HEALTH_MS` since the firing before. There is
    /// no upper bound: firings while the loader was not waiting coalesce into one.
    pub fn health(&mut self, now: u64) -> Result<(), Fault> {
        let moved = now.saturating_sub(self.health_at);
        self.health_at = now;
        if moved.saturating_mul(2) < HEALTH_MS {
            self.health_misses = self.health_misses.saturating_add(1);
            if self.health_misses >= HEALTH_MISSES {
                return Err(Fault::Stopped);
            }
        } else {
            self.health_misses = 0;
        }
        Ok(())
    }

    pub fn source(&self) -> Source {
        self.source
    }

    /// Why the counter is not the source, if it is not.
    pub fn fallback(&self) -> Option<Fallback> {
        self.fallback
    }

    /// Whether `now` needs the real-time clock (the timer source corrects lost ticks with it).
    pub fn wants_rtc(&self) -> bool {
        self.source == Source::Timer
    }

    fn drop_tsc(&mut self, why: Fallback, r: Reading) {
        self.source = Source::Timer;
        self.fallback = Some(why);
        // The timer only ever undercounts, so its count since the start is a floor too.
        let by_ticks = r
            .ticks
            .saturating_sub(self.ticks_origin)
            .saturating_mul(TICK_MS);
        self.ms_at = self.ms.max(by_ticks);
        self.ticks_at = r.ticks;
        // The real-time anchor stays as it was taken at the start.
    }

    /// The time now, in milliseconds since the clock was made. Never less than the last, and
    /// never a value the tick count has not bounded: every sample is checked before it is
    /// published or kept as the maximum.
    pub fn now(&mut self, r: Reading) -> u64 {
        // The independent reference: tick time since the clock was made.
        let ticked = r
            .ticks
            .saturating_sub(self.ticks_origin)
            .saturating_mul(TICK_MS);
        let mut t = None;
        if let Source::Tsc { per_ms } = self.source {
            let candidate = self
                .ms_at
                .saturating_add(r.tsc.saturating_sub(self.tsc_at) / per_ms);
            let (low, high) = tick_bound(ticked);
            if r.tsc < self.last_tsc {
                self.drop_tsc(Fallback::Backwards, r);
            } else if r.tsc == self.last_tsc
                && r.ticks.saturating_sub(self.advanced_ticks) >= STALL_TICKS
            {
                self.drop_tsc(Fallback::Stalled, r);
            } else if candidate < low || candidate > high {
                // Never published: the timer takes over at this sample.
                self.drop_tsc(Fallback::OutOfBound, r);
            } else {
                if r.tsc > self.last_tsc {
                    self.last_tsc = r.tsc;
                    self.advanced_ticks = r.ticks;
                }
                t = Some(candidate);
            }
        }
        let t = t.unwrap_or_else(|| self.timer_time(r, ticked));
        self.ms = self.ms.max(t);
        self.ms
    }

    /// The timer's time, raised to the real-time clock within `rtc_bound`.
    fn timer_time(&mut self, r: Reading, ticked: u64) -> u64 {
        let by_ticks = self.ms_at.saturating_add(
            r.ticks
                .saturating_sub(self.ticks_at)
                .saturating_mul(TICK_MS),
        );
        // The real-time clock's whole seconds raise the time where ticks were lost, but
        // only within `rtc_bound`; one that goes backwards or past it is not used again.
        match (self.rtc_at, r.rtc_s) {
            (Some(at), Some(now)) if now >= at => {
                let by_rtc = self.rtc_ms.saturating_add(
                    now.saturating_sub(at)
                        .saturating_sub(1)
                        .saturating_mul(1000),
                );
                if by_rtc <= rtc_bound(ticked) {
                    by_ticks.max(by_rtc)
                } else {
                    self.rtc_at = None;
                    by_ticks
                }
            }
            (Some(_), Some(_)) => {
                self.rtc_at = None;
                by_ticks
            }
            _ => by_ticks,
        }
    }
}

/// Seconds since 1970-01-01 for a civil date and time, for the real-time clock reading.
pub fn civil_seconds(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<u64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    // Days from civil (H. Hinnant's algorithm), for years from 1970.
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let s = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    u64::try_from(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GHZ: u64 = 1_000_000; // per ms

    fn r(tsc: u64, ticks: u64) -> Reading {
        Reading {
            tsc,
            ticks,
            rtc_s: None,
        }
    }

    fn tsc_clock() -> Clock {
        Clock::new(true, Some((0, 200 * GHZ, 200)), r(0, 0))
    }

    #[test]
    fn a_good_counter_is_the_source() {
        let mut c = tsc_clock();
        assert_eq!(c.source(), Source::Tsc { per_ms: GHZ });
        for i in 1..=500u64 {
            assert_eq!(c.now(r(i * 10 * GHZ, i)), i * 10);
        }
        assert_eq!(c.fallback(), None);
    }

    /// Readings at the end of their range give the largest time, never a wrapped one or an
    /// overflow, on every path that publishes: the timer, the switch from the counter, and the
    /// real-time clock.
    #[test]
    fn readings_at_the_end_of_their_range_saturate() {
        let edge = u64::MAX / TICK_MS;
        let reading = |ticks, rtc_s| Reading {
            tsc: 0,
            ticks,
            rtc_s,
        };
        // The timer: exact up to the last whole product, then the largest time.
        let mut c = Clock::new(false, None, r(0, 0));
        assert_eq!(c.now(r(0, edge)), edge * TICK_MS);
        assert_eq!(c.now(r(0, edge + 1)), u64::MAX);
        assert_eq!(c.now(r(0, u64::MAX)), u64::MAX);
        // The switch from the counter at a tick count past the edge.
        let mut c = tsc_clock();
        assert_eq!(c.now(r(10 * GHZ, u64::MAX)), u64::MAX);
        assert_eq!(c.source(), Source::Timer);
        assert_eq!(c.fallback(), Some(Fallback::OutOfBound));
        // The real-time clock at the end of its range, with ticks there too.
        let mut c = Clock::new(false, None, reading(0, Some(0)));
        assert_eq!(c.now(reading(edge + 1, Some(u64::MAX))), u64::MAX);
        // Its seconds past the last whole product in milliseconds: the largest time, inside the
        // saturated bound four times the tick time gives.
        let mut c = Clock::new(false, None, reading(0, Some(0)));
        assert_eq!(c.now(reading(edge, Some(u64::MAX / 1000 + 2))), u64::MAX);
    }

    #[test]
    fn calibration_must_be_sane() {
        for (inv, cal, why) in [
            (false, Some((0, 200 * GHZ, 200)), Fallback::NotInvariant),
            (true, None, Fallback::NoCalibration),
            (true, Some((5, 5, 200)), Fallback::NoCalibration),
            (true, Some((9, 5, 200)), Fallback::NoCalibration),
            (true, Some((0, 200 * GHZ, 0)), Fallback::NoCalibration),
            (true, Some((0, 200 * 99_999, 200)), Fallback::RateOutOfRange),
            (
                true,
                Some((0, 200 * 10_000_001, 200)),
                Fallback::RateOutOfRange,
            ),
        ] {
            let c = Clock::new(inv, cal, r(0, 0));
            assert_eq!(c.source(), Source::Timer, "{why:?}");
            assert_eq!(c.fallback(), Some(why));
        }
    }

    #[test]
    fn a_stationary_counter_is_dropped() {
        // Late enough that the bound's slack is over 100 ms, so standing still is what drops it.
        let mut c = tsc_clock();
        assert_eq!(c.now(r(1000 * GHZ, 100)), 1000);
        for t in 101..110 {
            assert_eq!(c.now(r(1000 * GHZ, t)), 1000);
            assert!(matches!(c.source(), Source::Tsc { .. }));
        }
        assert_eq!(c.now(r(1000 * GHZ, 110)), 1100);
        assert_eq!(c.fallback(), Some(Fallback::Stalled));
        // The timer carries on from its own count.
        assert_eq!(c.now(r(1000 * GHZ, 120)), 1200);
    }

    #[test]
    fn a_counter_going_backwards_is_dropped_and_time_does_not() {
        let mut c = tsc_clock();
        assert_eq!(c.now(r(1000 * GHZ, 100)), 1000);
        assert_eq!(c.now(r(10, 101)), 1010);
        assert_eq!(c.fallback(), Some(Fallback::Backwards));
        assert_eq!(c.now(r(20 * GHZ, 111)), 1110);
    }

    /// Every published value lies inside the tick bound at its own sample, and the maximum
    /// kept never holds a value outside it: checked after every reading.
    fn published_within_bound(c: &mut Clock, reading: Reading) -> u64 {
        let ticked = reading.ticks * TICK_MS;
        let before = c.ms;
        let t = c.now(reading);
        let (_, high) = tick_bound(ticked);
        let ceiling = if c.wants_rtc() {
            high.max(rtc_bound(ticked))
        } else {
            high
        };
        assert!(
            t <= ceiling.max(before),
            "{t} past {ceiling} at {ticked} ms"
        );
        assert!(t >= before, "time went back: {before} to {t}");
        assert_eq!(c.ms, t);
        t
    }

    /// A counter that jumps, forward or backward, at any tick from the first to past the old
    /// one-second check is never published: the sample that jumps is answered from the ticks.
    #[test]
    fn a_counter_jump_at_any_tick_is_never_published() {
        for k in 0..=250u64 {
            for jump in [
                600_000 * GHZ,
                10_000 * GHZ,
                (2 * TICK_MS + k * TICK_MS / RATE_ERROR_DIV + TICK_MS) * GHZ,
            ] {
                let mut c = tsc_clock();
                for i in 0..k {
                    published_within_bound(&mut c, r(i * 10 * GHZ, i));
                }
                let t = published_within_bound(&mut c, r(k * 10 * GHZ + jump, k));
                assert_eq!(c.fallback(), Some(Fallback::OutOfBound), "tick {k}");
                assert!(t <= k * TICK_MS + TICK_MS, "tick {k}: {t}");
                for i in k + 1..k + 30 {
                    published_within_bound(&mut c, r(i * 10 * GHZ + jump, i));
                }
                assert!(
                    c.ms <= (k + 29) * TICK_MS + TICK_MS,
                    "tick {k}: spike {}",
                    c.ms
                );
            }
            // Backward: behind the last reading, and a slow counter falling below the bound.
            if k > 1 {
                let mut c = tsc_clock();
                for i in 0..k {
                    published_within_bound(&mut c, r(i * 10 * GHZ, i));
                }
                published_within_bound(&mut c, r(0, k));
                assert_eq!(c.fallback(), Some(Fallback::Backwards), "tick {k}");
            }
            let mut c = tsc_clock();
            let mut slow = None;
            for i in 0..=k + 120 {
                // A counter at half rate from tick k.
                let tsc = if i <= k {
                    i * 10 * GHZ
                } else {
                    (k * 10 + (i - k) * 5) * GHZ
                };
                published_within_bound(&mut c, r(tsc, i));
                if slow.is_none() && c.fallback().is_some() {
                    slow = c.fallback();
                }
            }
            assert!(
                slow.is_some(),
                "tick {k}: a half-rate counter stayed the source"
            );
        }
    }

    /// A counter inside the bound is published as it reads; one tick past its edge is not.
    #[test]
    fn the_bound_is_the_tick_period_and_the_calibration_error() {
        assert_eq!(tick_bound(0), (0, 20));
        assert_eq!(tick_bound(800), (690, 920));
        let mut c = tsc_clock();
        assert_eq!(c.now(r(920 * GHZ, 80)), 920);
        assert_eq!(c.fallback(), None);
        let mut c = tsc_clock();
        assert_eq!(c.now(r(921 * GHZ, 80)), 800);
        assert_eq!(c.fallback(), Some(Fallback::OutOfBound));
        let mut c = tsc_clock();
        assert_eq!(c.now(r(690 * GHZ, 80)), 690);
        assert_eq!(c.fallback(), None);
        let mut c = tsc_clock();
        assert_eq!(c.now(r(689 * GHZ, 80)), 800);
        assert_eq!(c.fallback(), Some(Fallback::OutOfBound));
    }

    /// The real-time clock raises the timer only up to `rtc_bound`: a forward jump at any tick
    /// is not used, then or later, and leaves no spike.
    #[test]
    fn a_real_time_jump_is_never_published() {
        let at = |ticks, rtc| Reading {
            tsc: 0,
            ticks,
            rtc_s: Some(rtc),
        };
        for k in 0..=250u64 {
            let mut c = Clock::new(false, None, at(0, 1000));
            for i in 0..k {
                published_within_bound(&mut c, at(i, 1000 + i / 100));
            }
            published_within_bound(&mut c, at(k, 1000 + 600));
            for i in k + 1..k + 30 {
                published_within_bound(&mut c, at(i, 1000 + 600 + i / 100));
            }
            assert!(c.ms <= rtc_bound((k + 29) * TICK_MS), "tick {k}: {}", c.ms);
        }
    }

    #[test]
    fn the_timer_is_raised_to_the_real_time_clock() {
        let mut c = Clock::new(
            false,
            None,
            Reading {
                tsc: 0,
                ticks: 0,
                rtc_s: Some(1000),
            },
        );
        let at = |ticks, rtc| Reading {
            tsc: 0,
            ticks,
            rtc_s: Some(rtc),
        };
        assert_eq!(c.now(at(100, 1001)), 1000);
        // Ticks lost: 3 s on the real-time clock, 1 s counted.
        assert_eq!(c.now(at(100, 1004)), 3000);
        // A real-time clock that goes back is not used again; time holds.
        assert_eq!(c.now(at(110, 900)), 3000);
        assert_eq!(c.now(at(400, 2000)), 4000);
    }

    fn calibration(armed: bool, ticks: u64) -> Calibration {
        Calibration {
            invariant: true,
            armed,
            span_ms: 200,
            tsc: (0, 200 * GHZ),
            ticks,
        }
    }

    #[test]
    fn a_timer_that_will_not_arm_or_run_is_no_clock() {
        assert_eq!(
            Clock::start(calibration(false, 20), r(0, 0)).err(),
            Some(Fault::TimerWillNotArm)
        );
        assert_eq!(
            Clock::start(calibration(true, 0), r(0, 0)).err(),
            Some(Fault::TimerDoesNotRun)
        );
        // Under a quarter of the ticks the span should have counted.
        assert_eq!(
            Clock::start(calibration(true, 4), r(0, 0)).err(),
            Some(Fault::TimerDoesNotRun)
        );
        let c = Clock::start(calibration(true, 5), r(0, 0)).unwrap();
        assert_eq!(c.source(), Source::Tsc { per_ms: GHZ });
    }

    /// A loss exists only as recorded: making one records it, the first recorded stays, and
    /// reading the state gives the same loss.
    #[test]
    fn a_loss_is_made_only_with_its_record() {
        let mut slot = None;
        assert_eq!(NoClock::recorded(&slot), None);
        let first = NoClock::lose(&mut slot, Fault::TimerWillNotArm);
        assert_eq!(slot, Some(Fault::TimerWillNotArm));
        assert_eq!(NoClock::recorded(&slot), Some(first));
        let later = NoClock::lose(&mut slot, Fault::WatchdogRefused);
        assert_eq!(later.fault(), Fault::TimerWillNotArm);
        assert_eq!(NoClock::recorded(&slot), Some(later));
        assert_eq!(
            Fault::WatchdogRefused.as_str(),
            "the firmware refused the watchdog"
        );
    }

    #[test]
    fn a_switch_keeps_the_real_time_anchor() {
        let at = |tsc, ticks, rtc| Reading {
            tsc,
            ticks,
            rtc_s: rtc,
        };
        let mut c = Clock::new(true, Some((0, 200 * GHZ, 200)), at(0, 0, Some(1000)));
        assert!(!c.wants_rtc());
        // The counter runs a second, then goes backwards: the timer takes over.
        assert_eq!(c.now(at(1000 * GHZ, 100, None)), 1000);
        assert_eq!(c.now(at(5, 100, None)), 1000);
        assert_eq!(c.fallback(), Some(Fallback::Backwards));
        assert!(c.wants_rtc());
        // Then ticks are lost: the real-time clock, anchored at the start, still moves time,
        // up to four times the tick time and a second.
        assert_eq!(c.now(at(5, 100, Some(1006))), 5000);
        // Past that it is not used again, and time holds.
        assert_eq!(c.now(at(5, 100, Some(1010))), 5000);
        assert_eq!(c.now(at(5, 200, Some(1011))), 5000);
    }

    /// The firmware timer fires on, but the clock stands still (timer source, ticks stopped,
    /// no real-time clock): two failed firings in a row are no clock.
    #[test]
    fn a_stopped_clock_is_lost_at_the_second_failed_firing() {
        let mut c = Clock::new(false, None, r(0, 0));
        assert_eq!(c.now(r(0, 50)), 500);
        assert_eq!(c.health(1000), Ok(()));
        assert_eq!(c.now(r(0, 100)), 1000);
        // Stopped at 1000.
        assert_eq!(c.health(1000), Ok(()), "one miss is not yet a loss");
        assert_eq!(c.health(1000), Err(Fault::Stopped));
    }

    /// The worst case: the clock stops 499 ms after a firing, after which the next firing
    /// misses and so does the one after: lost at the third firing after the stop at most.
    #[test]
    fn a_stop_is_found_within_three_firings() {
        for stop in [1u64, 499, 500, 999] {
            let mut c = Clock::new(false, None, r(0, 0));
            let mut lost_at = None;
            for k in 1..=6u64 {
                let real = k * HEALTH_MS;
                let now = real.min(HEALTH_MS + stop);
                if c.health(now).is_err() {
                    lost_at = Some(real);
                    break;
                }
            }
            let lost_at = lost_at.expect("lost");
            assert!(
                lost_at - (HEALTH_MS + stop) <= 2500,
                "stop {stop}: {lost_at}"
            );
        }
    }

    /// A clock that keeps up is never lost; one firing that coalesced several periods passes;
    /// a single short firing between good ones is forgiven.
    #[test]
    fn a_moving_clock_is_never_lost() {
        let mut c = Clock::new(false, None, r(0, 0));
        let mut now = 0;
        for i in 0..1000u64 {
            now += match i % 50 {
                7 => 10_000,
                13 => 100,
                _ => HEALTH_MS,
            };
            assert_eq!(c.health(now), Ok(()), "{i}");
        }
        // Moved only by whole real-time seconds, one per firing.
        let mut c = Clock::new(false, None, r(0, 0));
        for k in 1..100u64 {
            assert_eq!(c.health(k * 1000), Ok(()));
        }
    }

    #[test]
    fn a_result_at_or_after_its_end_is_discarded() {
        assert_eq!(accept(99, 100, "head"), Ok("head"));
        assert_eq!(accept(100, 100, "head"), Err(Late));
        assert_eq!(accept(5000, 100, 7), Err(Late));
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil_seconds(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(civil_seconds(2000, 3, 1, 0, 0, 1), Some(951_868_801));
        assert_eq!(civil_seconds(2026, 12, 31, 23, 59, 59), Some(1_798_761_599));
        assert_eq!(civil_seconds(2026, 13, 1, 0, 0, 0), None);
        assert_eq!(civil_seconds(1969, 12, 31, 23, 59, 59), None);
    }
}
