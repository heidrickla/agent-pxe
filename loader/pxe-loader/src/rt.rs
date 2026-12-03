//! The firmware runtime the rest of the loader stands on: the system table, the pool allocator,
//! events and timers, variables, protocols and device paths.
//!
//! Boot services run on one processor here. The loader's two notify functions (`count_tick`,
//! `relay`) touch only an atomic and `SignalEvent`, so the globals below are only ever touched
//! from one flow of control.
//!
//! The loader event loop (SPEC Waits and bounds) lives here: `drive` runs a state machine
//! through `wait`, the only `WaitForEvent`; `blocking` takes an `Mtftp` call's result;
//! `gate` admits every new firmware operation while the clock is alive.

use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

use pxe_loader::clock::{self, Clock, Fault, Late, NoClock, Reading, Source};
use pxe_loader::drive::{self, Machine, Stop, Waiter, Wake};
use pxe_loader::fw::{self, DevicePath};

use crate::efi::{self, BootServices, Event, Guid, Handle, Status, SystemTable};

static SYSTEM_TABLE: AtomicPtr<SystemTable> = AtomicPtr::new(null_mut());
static IMAGE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

/// A value only the loader's single flow of control touches.
pub struct Global<T>(UnsafeCell<T>);

// SAFETY: one flow of control; the notify functions (`count_tick`, `relay`) touch no `Global`.
unsafe impl<T> Sync for Global<T> {}

impl<T> Global<T> {
    pub const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }

    /// Runs `f` with the value. `f` must not re-enter `with` on the same global.
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: single flow of control, and callers never nest `with` on one global.
        f(unsafe { &mut *self.0.get() })
    }
}

/// Takes the image and system table, registers the handler every departure diverts to once an
/// exchange is unsettled (`depart`), and arms the watchdog for the loader's start.
pub fn init(image: Handle, st: *mut SystemTable, on_unsettled: fn() -> !) {
    IMAGE.store(image, Ordering::Relaxed);
    SYSTEM_TABLE.store(st, Ordering::Relaxed);
    DIVERT.with(|d| *d = Some(on_unsettled));
    // A refusal is recorded as a lost clock, which `start_clock` returns before anything else.
    let _ = watchdog(WATCHDOG_S);
}

pub fn image() -> Handle {
    IMAGE.load(Ordering::Relaxed)
}

pub fn st() -> &'static SystemTable {
    // SAFETY: set once by `init` from the firmware's pointer before anything else runs.
    unsafe { &*SYSTEM_TABLE.load(Ordering::Relaxed) }
}

pub fn bs() -> &'static BootServices {
    // SAFETY: the system table's boot services stay valid until ExitBootServices, which the
    // loader never calls.
    unsafe { &*st().boot_services }
}

struct PoolAllocator;

#[global_allocator]
static ALLOCATOR: PoolAllocator = PoolAllocator;

// The aligned block's pointer slot is written and read unaligned.
#[allow(clippy::cast_ptr_alignment)]
/// Pool memory is 8-byte aligned; a larger alignment over-allocates and keeps the pool pointer
/// just below the aligned block.
unsafe impl GlobalAlloc for PoolAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if SYSTEM_TABLE.load(Ordering::Relaxed).is_null() {
            return null_mut();
        }
        let align = layout.align();
        let size = if align <= 8 {
            layout.size()
        } else {
            match layout.size().checked_add(align) {
                Some(s) => s,
                None => return null_mut(),
            }
        };
        let mut p: *mut c_void = null_mut();
        // SAFETY: AllocatePool with a valid out pointer.
        let s = unsafe { (bs().allocate_pool)(efi::LOADER_DATA, size, &raw mut p) };
        if efi::is_error(s) || p.is_null() {
            return null_mut();
        }
        let p = p.cast::<u8>();
        if align <= 8 {
            return p;
        }
        let offset = align - (p as usize % align);
        // SAFETY: `offset` is at least 8 and at most `align`, inside the allocation.
        unsafe {
            let aligned = p.add(offset);
            aligned.cast::<*mut u8>().sub(1).write_unaligned(p);
            aligned
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let pool = if layout.align() <= 8 {
            ptr
        } else {
            // SAFETY: written by `alloc` just below the aligned block.
            unsafe { ptr.cast::<*mut u8>().sub(1).read_unaligned() }
        };
        // SAFETY: `pool` came from AllocatePool.
        unsafe {
            (bs().free_pool)(pool.cast());
        }
    }
}

/// Frees memory the firmware allocated for the loader.
pub fn free_pool(p: *mut c_void) {
    if !p.is_null() {
        // SAFETY: the firmware documents these buffers as the caller's to free.
        unsafe {
            (bs().free_pool)(p);
        }
    }
}

/// A completion token's event (SPEC Waits and bounds, token events): the event handed to the
/// firmware is `EVT_NOTIFY_SIGNAL` at `TPL_CALLBACK`, as UEFI 2.10 section 28.1.8 requires of
/// `EFI_TCP4_COMPLETION_TOKEN.Event`; its notify function only signals a type-0 partner, which
/// is what the loop waits on, since `WaitForEvent` refuses an `EVT_NOTIFY_SIGNAL` event
/// (section 7.1.5). The two are made together and closed together, the notify event first.
#[derive(Debug)]
pub struct TokenEvent {
    notify: Event,
    waitable: Event,
}

/// The token event's notify function: `SignalEvent` on the partner and nothing else
/// (`SignalEvent` may be called at any TPL up to `TPL_HIGH_LEVEL`, section 7.1.4).
unsafe extern "efiapi" fn relay(_: Event, partner: *mut c_void) {
    // SAFETY: `partner` is the waitable event made with this one; it is closed after it.
    unsafe {
        (bs().signal_event)(partner);
    }
}

impl TokenEvent {
    pub fn new() -> Option<TokenEvent> {
        let mut waitable: Event = null_mut();
        // SAFETY: a type-0 event: no notify function, signaled only by `relay`.
        let s = unsafe {
            (bs().create_event)(0, efi::TPL_CALLBACK, None, null_mut(), &raw mut waitable)
        };
        if efi::is_error(s) || waitable.is_null() {
            return None;
        }
        let mut notify: Event = null_mut();
        // SAFETY: the notify event whose function signals `waitable`, which outlives it.
        let s = unsafe {
            (bs().create_event)(
                efi::EVT_NOTIFY_SIGNAL,
                efi::TPL_CALLBACK,
                Some(relay),
                waitable,
                &raw mut notify,
            )
        };
        if efi::is_error(s) || notify.is_null() {
            // SAFETY: the partner just made; nothing refers to it.
            unsafe {
                (bs().close_event)(waitable);
            }
            return None;
        }
        Some(TokenEvent { notify, waitable })
    }

    /// The event for the token's `Event` field.
    pub fn notify(&self) -> Event {
        self.notify
    }

    /// The event the loop waits on.
    pub fn waitable(&self) -> Event {
        self.waitable
    }
}

impl Drop for TokenEvent {
    fn drop(&mut self) {
        // SAFETY: both ours; the notify event first, so `relay` never signals a closed partner.
        unsafe {
            (bs().close_event)(self.notify);
            (bs().close_event)(self.waitable);
        }
    }
}

/// The most events one wait takes besides the health timer and its own timer.
const MAX_WAIT_EVENTS: usize = 6;

/// Set once the clock is lost; from then on every wait fails at once with it and `gate`
/// refuses.
static LOST: Global<Option<Fault>> = Global::new(None);

/// Whether the clock has been lost, and why.
pub fn clock_lost() -> Option<NoClock> {
    LOST.with(|l| NoClock::recorded(l))
}

/// The one way a loss is made: recorded in the sticky state, then returned.
fn lose(why: Fault) -> Stop {
    Stop::NoClock(LOST.with(|l| NoClock::lose(l, why)))
}

/// Set once an exchange's TCP4 child could not be reset (SPEC Waits and bounds, unsettled
/// exchanges): its token, whose event names `relay`, stays with the firmware. Never cleared.
static UNSETTLED: Global<bool> = Global::new(false);

/// Records an exchange whose child and token stay with the firmware.
pub fn unsettle() {
    UNSETTLED.with(|u| *u = true);
}

/// Whether an exchange has been left unsettled.
pub fn unsettled() -> bool {
    UNSETTLED.with(|u| *u)
}

/// The handler `init` registered for an unsettled exchange (`main::unsettled`).
static DIVERT: Global<Option<fn() -> !>> = Global::new(None);
/// Set as `depart` enters that handler, so the handler's own local boot can depart.
static DIVERTED: AtomicBool = AtomicBool::new(false);

/// The boundary every departure passes first (SPEC Waits and bounds, unsettled exchanges):
/// `StartImage` (`start_image`) and the entry point's return. Once an exchange is unsettled it
/// diverts to the registered handler, which never returns; inside the handler it passes.
pub fn depart() {
    if unsettled()
        && !DIVERTED.swap(true, Ordering::Relaxed)
        && let Some(handler) = DIVERT.with(|d| *d)
    {
        handler();
    }
}

/// Why the loader is stopping, if it is: an unsettled exchange first, then a lost clock.
pub fn stopped() -> Option<Stop> {
    if unsettled() {
        return Some(Stop::Unsettled);
    }
    clock_lost().map(Stop::NoClock)
}

/// Leave to start one firmware operation (SPEC Waits and bounds, clock loss and enclosing
/// ends): an HTTP exchange or long-poll (`CreateChild`, `Configure`, `Connect`) or an `Mtftp`
/// call. Only `gate` makes one. It carries the clock reading the operation's end is fixed
/// from.
#[must_use]
#[derive(Debug)]
pub struct Gate(u64);

impl Gate {
    /// The reading taken as the operation starts.
    pub fn now(&self) -> u64 {
        self.0
    }
}

/// A gate for a start owned by an operation that ends at `end` (`u64::MAX` for none): `Err`
/// once the loader is stopping, `Ok(None)` at or past `end`, so no work starts after the
/// lifetime that owns it.
pub fn gate(end: u64) -> Result<Option<Gate>, Stop> {
    let now = now_ms();
    Ok(drive::admit(stopped(), now, end)?.then_some(Gate(now)))
}

/// The loader's only `WaitForEvent` (SPEC Waits and bounds). It waits for the first of the
/// health timer, `events` and its own timer armed for the time left to `end`, and reads the
/// clock on return. A health firing is judged and the wait goes on; a timer that will not arm
/// or a failed health judgement loses the clock. The outer `Err` is the lost clock; the inner
/// one a status for a wait the firmware refused.
fn wait(events: &[Event], end: u64) -> Result<Result<Wake, Status>, Stop> {
    let timer = WAIT_TIMER.load(Ordering::Relaxed);
    let health = HEALTH_TIMER.load(Ordering::Relaxed);
    loop {
        if let Some(why) = stopped() {
            return Err(why);
        }
        let now = now_ms();
        if now >= end {
            return Ok(Ok(Wake { fired: None, now }));
        }
        if timer.is_null() || health.is_null() || events.len() > MAX_WAIT_EVENTS {
            return Err(lose(Fault::TimerWillNotArm));
        }
        // SAFETY: the wait timer made by `start_clock`.
        let s = unsafe {
            (bs().set_timer)(
                timer,
                efi::TIMER_RELATIVE,
                (end - now).saturating_mul(10_000),
            )
        };
        if efi::is_error(s) {
            return Err(lose(Fault::TimerWillNotArm));
        }
        // The health timer first, so a stream of other events cannot hide it.
        let mut list = [null_mut(); MAX_WAIT_EVENTS + 2];
        let all = core::iter::once(&health)
            .chain(events.iter())
            .chain(core::iter::once(&timer));
        for (slot, e) in list.iter_mut().zip(all) {
            *slot = *e;
        }
        let count = events.len() + 2;
        let mut index = 0usize;
        // SAFETY: live waitable events: the health timer, the caller's, the armed wait timer.
        let s = unsafe { (bs().wait_for_event)(count, list.as_ptr(), &raw mut index) };
        // SAFETY: as above; a cancelled timer cannot fire into a later wait.
        unsafe {
            (bs().set_timer)(timer, efi::TIMER_CANCEL, 0);
        }
        let after = now_ms();
        if efi::is_error(s) {
            return Ok(Err(s));
        }
        if index == 0 {
            let judged = CLOCK.with(|c| c.as_mut().map_or(Ok(()), |c| c.health(after)));
            if let Err(why) = judged {
                return Err(lose(why));
            }
            // The one renewal on clock progress: the health timer fired and the clock moved.
            PROVED.fetch_add(1, Ordering::Relaxed);
            watchdog(WATCHDOG_S)?;
            continue;
        }
        let fired = (index <= events.len()).then(|| index - 1);
        return Ok(Ok(Wake { fired, now: after }));
    }
}

struct Firmware;

impl Waiter<Event> for Firmware {
    fn wait(&mut self, events: &[Event], end: u64) -> Result<Result<Wake, usize>, Stop> {
        wait(events, end)
    }
}

/// Runs a state machine to its outcome through the loader event loop (`drive::drive`): wait,
/// read the clock, judge the clock, check the fired event's saved end, then transition.
/// `enclosing` is the end of the operation that owns the machine (`u64::MAX` for none).
pub fn drive<M: Machine<Event = Event>>(m: &mut M, enclosing: u64) -> Result<M::Out, Stop> {
    drive::drive(m, &mut Firmware, enclosing)
}

/// A blocking firmware call inside a bounded operation (SPEC Waits and bounds: `Mtftp`): `call`
/// runs under the watchdog `span` arms for it, the clock is read after it returns, and a result
/// at or past `end` (saved before the call) is discarded. The outer `Err` is the loader stopping.
pub fn blocking<T>(end: u64, call: impl FnOnce() -> T) -> Result<Result<T, Late>, Stop> {
    let value = span(BLOCKING_S, call)?;
    Ok(clock::accept(now_ms(), end, value))
}

/// `StartImage`, the loader handing the machine on: it departs first (`depart`), then runs
/// under the watchdog the firmware's boot manager arms for a boot option. The outer `Err` is
/// the loader stopping before the image started.
pub fn start_image(handle: Handle, size: &mut usize, data: &mut *mut u16) -> Result<Status, Stop> {
    depart();
    // SAFETY: an image the caller loaded and owns.
    span(START_IMAGE_S, || unsafe {
        (bs().start_image)(handle, size, data)
    })
}

/// The loader's watchdog period (SPEC Waits and bounds, the watchdog).
pub const WATCHDOG_S: usize = 600;
/// `StartImage`'s watchdog: 5 minutes, as the firmware's boot manager arms it for a boot option.
const START_IMAGE_S: usize = 300;
/// An `Mtftp` call's watchdog: the transfer's 20 minute bound and a minute more.
const BLOCKING_S: usize = 1260;
/// How long `prove` waits for a health firing, in waits of a quarter period.
const PROOF_WAITS: u32 = 12;

/// Health firings that judged the clock moving.
static PROVED: AtomicU64 = AtomicU64::new(0);

/// The only `SetWatchdogTimer`, and the one place its refusal is decided: the loader does not
/// run without its bound of last resort, so a refusal is a lost clock. Reached from `init`, from
/// the wait when the health timer judged the clock moving, and from `span`: never from a
/// machine or a transition.
fn watchdog(seconds: usize) -> Result<(), Stop> {
    // SAFETY: SetWatchdogTimer with no data.
    let s = unsafe { (bs().set_watchdog_timer)(seconds, 0x1_0000, 0, null()) };
    if efi::is_error(s) {
        return Err(lose(Fault::WatchdogRefused));
    }
    Ok(())
}

/// Waits until a health firing judges the clock moving: proof that it runs now. With the
/// firmware timer stopped this wait never ends and the watchdog, not renewed, resets.
fn prove() -> Result<(), Stop> {
    let before = PROVED.load(Ordering::Relaxed);
    for _ in 0..PROOF_WAITS {
        let end = now_ms().saturating_add(clock::HEALTH_MS / 4);
        let _ = wait(&[], end)?;
        if PROVED.load(Ordering::Relaxed) != before {
            return Ok(());
        }
    }
    Err(lose(Fault::Stopped))
}

/// A firmware call that blocks without a wait, under a watchdog of `seconds` armed only after
/// `prove`, and the loader's period re-armed when it returns (an image that returned may have
/// disabled it). Once the loader is stopping no proof can come; only the terminal local boots
/// run then, and the watchdog is armed without one.
fn span<T>(seconds: usize, call: impl FnOnce() -> T) -> Result<T, Stop> {
    let running = stopped().is_none();
    if running {
        prove()?;
    }
    // A stopping loader starts its one local image whether or not the watchdog arms.
    let armed = watchdog(seconds);
    if running {
        armed?;
    }
    let value = call();
    let rearmed = watchdog(WATCHDOG_S);
    if running {
        rearmed?;
    }
    Ok(value)
}

/// Firmware timer ticks, counted by `count_tick` every `clock::TICK_MS`.
static TICKS: AtomicU64 = AtomicU64::new(0);
/// The periodic event that counts them; closed by `stop_clock` before the loader returns.
static TICK_EVENT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
/// The one-shot timer `wait` arms; closed by `stop_clock`.
static WAIT_TIMER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
/// The periodic health timer (`clock::HEALTH_MS`), first in every wait; closed by `stop_clock`.
static HEALTH_TIMER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
/// Calibration's span, timed by `Stall`.
const CALIBRATION_MS: u64 = 200;
static CLOCK: Global<Option<Clock>> = Global::new(None);

/// The only notify function: it touches nothing but an atomic counter.
unsafe extern "efiapi" fn count_tick(_: Event, _: *mut c_void) {
    TICKS.fetch_add(1, Ordering::Relaxed);
}

fn tsc() -> u64 {
    // SAFETY: RDTSC has no preconditions on x86_64.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Whether CPUID reports an invariant time-stamp counter (leaf `0x8000_0007`, EDX bit 8).
fn tsc_invariant() -> bool {
    #[allow(unused_unsafe)]
    // SAFETY: CPUID is available on every x86_64 processor.
    let (max, power) = unsafe {
        let max = core::arch::x86_64::__cpuid(0x8000_0000).eax;
        (max, core::arch::x86_64::__cpuid(0x8000_0007).edx)
    };
    max >= 0x8000_0007 && power & (1 << 8) != 0
}

/// Seconds on the real-time clock, when it reads.
fn rtc_seconds() -> Option<u64> {
    let mut t = efi::Time::default();
    // SAFETY: GetTime into a local, with no capabilities buffer.
    let s = unsafe { ((*st().runtime_services).get_time)(&raw mut t, null_mut()) };
    if efi::is_error(s) {
        return None;
    }
    clock::civil_seconds(t.year, t.month, t.day, t.hour, t.minute, t.second)
}

fn reading(rtc: bool) -> Reading {
    Reading {
        tsc: tsc(),
        ticks: TICKS.load(Ordering::Relaxed),
        rtc_s: if rtc { rtc_seconds() } else { None },
    }
}

/// Starts the clock: the tick-counting event, the wait timer and the health timer, each armed
/// with its status checked, then the time-stamp counter and the tick count measured across a 200 ms `Stall`,
/// which needs no event, so calibration ends whether or not the timer runs. `Err` is the
/// no-clock outcome.
pub fn start_clock() -> Result<Source, Stop> {
    // A watchdog `init` could not arm is a loss already recorded: no clock is started.
    if let Some(why) = stopped() {
        return Err(why);
    }
    let mut tick: Event = null_mut();
    // SAFETY: a periodic timer whose notify function only increments an atomic.
    let made = unsafe {
        (bs().create_event)(
            efi::EVT_TIMER | efi::EVT_NOTIFY_SIGNAL,
            efi::TPL_CALLBACK,
            Some(count_tick),
            null_mut(),
            &raw mut tick,
        )
    };
    if efi::is_error(made) || tick.is_null() {
        return Err(lose(Fault::TimerWillNotArm));
    }
    TICK_EVENT.store(tick, Ordering::Relaxed);
    // SAFETY: the event just made.
    let periodic = unsafe {
        (bs().set_timer)(
            tick,
            efi::TIMER_PERIODIC,
            clock::TICK_MS.saturating_mul(10_000),
        )
    };
    let mut waiter: Event = null_mut();
    // SAFETY: a plain timer event for `wait`.
    let made =
        unsafe { (bs().create_event)(efi::EVT_TIMER, 0x4, None, null_mut(), &raw mut waiter) };
    let mut armed = !efi::is_error(periodic) && !efi::is_error(made) && !waiter.is_null();
    if !waiter.is_null() {
        WAIT_TIMER.store(waiter, Ordering::Relaxed);
        // SAFETY: the timer just made, armed once to prove it arms, then cancelled.
        unsafe {
            armed &= !efi::is_error((bs().set_timer)(waiter, efi::TIMER_RELATIVE, 10_000_000));
            (bs().set_timer)(waiter, efi::TIMER_CANCEL, 0);
        }
    }
    let mut health: Event = null_mut();
    // SAFETY: a plain periodic timer event, waited on by `wait`.
    let made =
        unsafe { (bs().create_event)(efi::EVT_TIMER, 0x4, None, null_mut(), &raw mut health) };
    armed &= !efi::is_error(made) && !health.is_null();
    if !health.is_null() {
        HEALTH_TIMER.store(health, Ordering::Relaxed);
        // SAFETY: the timer just made, armed for good.
        armed &= !efi::is_error(unsafe {
            (bs().set_timer)(
                health,
                efi::TIMER_PERIODIC,
                clock::HEALTH_MS.saturating_mul(10_000),
            )
        });
    }
    let (ticks0, tsc0) = (TICKS.load(Ordering::Relaxed), tsc());
    // SAFETY: Stall busy-waits for the given microseconds; it takes no event.
    unsafe {
        (bs().stall)(usize::try_from(CALIBRATION_MS * 1000).unwrap_or(usize::MAX));
    }
    let (ticks1, tsc1) = (TICKS.load(Ordering::Relaxed), tsc());
    let cal = clock::Calibration {
        invariant: tsc_invariant(),
        armed,
        span_ms: CALIBRATION_MS,
        tsc: (tsc0, tsc1),
        ticks: ticks1.saturating_sub(ticks0),
    };
    match Clock::start(cal, reading(true)) {
        Ok(clock) => {
            let source = clock.source();
            CLOCK.with(|slot| *slot = Some(clock));
            Ok(source)
        }
        Err(why) => {
            stop_clock();
            Err(lose(why))
        }
    }
}

/// Why the time-stamp counter is not the clock's source, if it is not.
pub fn clock_fallback() -> Option<clock::Fallback> {
    CLOCK.with(|c| c.as_ref().and_then(Clock::fallback))
}

/// Closes the tick event and both timers, so no notify function outlives the loader's image.
pub fn stop_clock() {
    for slot in [&TICK_EVENT, &WAIT_TIMER, &HEALTH_TIMER] {
        let e = slot.swap(null_mut(), Ordering::Relaxed);
        if !e.is_null() {
            // SAFETY: an event this module made.
            unsafe {
                (bs().set_timer)(e, efi::TIMER_CANCEL, 0);
                (bs().close_event)(e);
            }
        }
    }
}

/// Milliseconds on the loader's clock (`clock::Clock`): monotonic, from a validated source that
/// runs while firmware calls block. Every menu and network deadline is a point on it.
pub fn now_ms() -> u64 {
    CLOCK.with(|c| match c {
        Some(c) => {
            let r = reading(c.wants_rtc());
            c.now(r)
        }
        // Before the clock starts, and only then, the tick count is the time.
        None => TICKS.load(Ordering::Relaxed) * clock::TICK_MS,
    })
}

/// The largest variable the loader reads.
const MAX_VARIABLE: usize = 64 * 1024;

/// A firmware variable: `Ok(None)` only when the firmware says it does not exist; any other
/// failure, or a value over `MAX_VARIABLE`, is `Err` and never read as absent.
pub fn variable(name: &str, guid: &Guid) -> Result<Option<Vec<u8>>, Status> {
    let name = fw::ucs2(name);
    // SAFETY: the runtime services table is valid while boot services run.
    let rt = unsafe { &*st().runtime_services };
    let mut size = 0usize;
    // SAFETY: a size query with no buffer.
    let s =
        unsafe { (rt.get_variable)(name.as_ptr(), guid, null_mut(), &raw mut size, null_mut()) };
    match s {
        efi::NOT_FOUND => return Ok(None),
        efi::SUCCESS => return Ok(Some(Vec::new())),
        efi::BUFFER_TOO_SMALL if size <= MAX_VARIABLE => {}
        efi::BUFFER_TOO_SMALL => return Err(efi::OUT_OF_RESOURCES),
        other => return Err(other),
    }
    let mut buf = alloc::vec![0u8; size];
    // SAFETY: `buf` holds `size` bytes.
    let s = unsafe {
        (rt.get_variable)(
            name.as_ptr(),
            guid,
            null_mut(),
            &raw mut size,
            buf.as_mut_ptr().cast(),
        )
    };
    if efi::is_error(s) {
        return Err(s);
    }
    buf.truncate(size);
    Ok(Some(buf))
}

pub fn handle_protocol<T>(handle: Handle, guid: &Guid) -> Option<*mut T> {
    let mut p: *mut c_void = null_mut();
    // SAFETY: HandleProtocol with a valid out pointer.
    let s = unsafe { (bs().handle_protocol)(handle, guid, &raw mut p) };
    (!efi::is_error(s) && !p.is_null()).then_some(p.cast())
}

pub fn locate_protocol<T>(guid: &Guid) -> Option<*mut T> {
    let mut p: *mut c_void = null_mut();
    // SAFETY: LocateProtocol with a valid out pointer.
    let s = unsafe { (bs().locate_protocol)(guid, null(), &raw mut p) };
    (!efi::is_error(s) && !p.is_null()).then_some(p.cast())
}

/// The handles carrying a protocol: empty only when the firmware says none does; a failed
/// query is `Err`, never an empty list.
pub fn handles(guid: &Guid) -> Result<Vec<Handle>, Status> {
    let mut count = 0usize;
    let mut buf: *mut Handle = null_mut();
    // SAFETY: LocateHandleBuffer by protocol; the firmware allocates `buf`.
    let s = unsafe {
        (bs().locate_handle_buffer)(efi::BY_PROTOCOL, guid, null(), &raw mut count, &raw mut buf)
    };
    if s == efi::NOT_FOUND {
        return Ok(Vec::new());
    }
    if efi::is_error(s) {
        return Err(s);
    }
    if buf.is_null() {
        return Err(efi::INVALID_PARAMETER);
    }
    // SAFETY: the firmware returned `count` handles at `buf`.
    let v = unsafe { core::slice::from_raw_parts(buf, count) }.to_vec();
    free_pool(buf.cast());
    Ok(v)
}

/// The handle nearest to `path` that carries a protocol (`LocateDevicePath`).
pub fn locate_device_path(guid: &Guid, path: &DevicePath) -> Option<Handle> {
    let mut p = path.as_bytes().as_ptr();
    let mut h: Handle = null_mut();
    // SAFETY: `path` is a complete device path the loader holds.
    let s = unsafe { (bs().locate_device_path)(guid, &raw mut p, &raw mut h) };
    (!efi::is_error(s) && !h.is_null()).then_some(h)
}

/// A copy of the device path the firmware keeps at `p`, checked node by node.
///
/// # Safety
/// `p` is null or points at a device path in firmware memory.
pub unsafe fn device_path_at(p: *const u8) -> Option<DevicePath> {
    if p.is_null() {
        return None;
    }
    let mut at = 0usize;
    loop {
        if at + 4 > fw::MAX_DEVICE_PATH {
            return None;
        }
        // SAFETY: each header is read only after the previous node's length kept the walk
        // inside one device path, and the walk is bounded by MAX_DEVICE_PATH.
        let (typ, sub, len) = unsafe {
            let h = p.add(at);
            (
                h.read(),
                h.add(1).read(),
                usize::from(u16::from_le_bytes([h.add(2).read(), h.add(3).read()])),
            )
        };
        if len < 4 || at + len > fw::MAX_DEVICE_PATH {
            return None;
        }
        at += len;
        if typ == fw::DP_END && sub == fw::DP_END_ENTIRE {
            break;
        }
    }
    // SAFETY: the walk above found `at` bytes of device path.
    DevicePath::parse(unsafe { core::slice::from_raw_parts(p, at) })
}

pub fn handle_device_path(handle: Handle) -> Option<DevicePath> {
    let p: *mut u8 = handle_protocol(handle, &efi::DEVICE_PATH)?;
    // SAFETY: the protocol interface is the device path itself.
    unsafe { device_path_at(p) }
}

/// A configuration table by GUID.
pub fn config_table(guid: &Guid) -> Option<*const c_void> {
    let st = st();
    if st.configuration_table.is_null() {
        return None;
    }
    // SAFETY: the firmware's array of `number_of_table_entries` entries.
    let tables =
        unsafe { core::slice::from_raw_parts(st.configuration_table, st.number_of_table_entries) };
    tables.iter().find(|t| t.guid == *guid).map(|t| t.table)
}

/// A NUL-terminated UCS-2 string the firmware owns, at most `max` units.
///
/// # Safety
/// `p` is null or points at a NUL-terminated UCS-2 string.
pub unsafe fn ucs2_at(p: *const u16, max: usize) -> String {
    let mut units = Vec::new();
    if p.is_null() {
        return String::new();
    }
    for i in 0..max {
        // SAFETY: read up to the NUL, bounded by `max`.
        let u = unsafe { p.add(i).read_unaligned() };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

/// The SMBIOS structure table an entry point in the configuration table names, read one byte
/// at a time and only inside each structure's validated extent (`fw::smbios_entry`, then
/// `fw::smbios_walk`), never a guessed length in one copy.
pub fn smbios_table(guid: &Guid, which: fw::SmbiosEntry) -> Option<Vec<u8>> {
    let ep = config_table(guid)?.cast::<u8>();
    if ep.is_null() {
        return None;
    }
    // SAFETY: the entry point the firmware publishes; `smbios_entry` reads its anchor, then its
    // length byte, then only the bytes that length declares.
    let table = fw::smbios_entry(which, |i| unsafe { ep.add(i).read_volatile() })?;
    let at = usize::try_from(table.address).ok()? as *const u8;
    // SAFETY: the structure table the validated entry point names; `smbios_walk` reads it
    // structure by structure, never past its bound or the end-of-table structure.
    fw::smbios_walk(table.bound, |i| unsafe { at.add(i).read_volatile() })
}

pub fn status_text(s: Status) -> String {
    alloc::format!(
        "{}({:#x})",
        efi::status_name(s),
        s & !(1usize << (usize::BITS - 1))
    )
}
