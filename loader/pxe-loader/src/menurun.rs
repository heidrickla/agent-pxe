//! The menu as a state machine the loader event loop drives (SPEC Waits and bounds): the
//! keyboard and the long-poll are its events, each with the end of its own operation, and the
//! menu's deadline, the poll's bound and the countdown redraw end its waits. Transitions are
//! given `now`; nothing here reads the clock or waits. Work that waits (a report, a screenshot,
//! the next poll) is handed back to the caller as a `MenuOut`.

use alloc::format;

use pxe_loader::drive::{Flow, Machine};
use pxe_loader::menu::{Decision, Key, Menu};
use pxe_wire::doc::Document;
use pxe_wire::route;

use crate::efi::{self, Event, Status};
use crate::http::{Exchange, Step};
use crate::{rt, screen};

/// How often the countdown is redrawn while nothing happens.
const REDRAW_MS: u64 = 100;
/// Keys handled per wake, all with that wake's reading.
const MAX_KEYS_PER_WAKE: usize = 16;

/// The menu's long-poll: one `GET /poll` in flight, held by the server until a capture is
/// wanted or its `wait` passes.
pub struct Poll {
    pub ex: Exchange,
    pub started: u64,
    /// The poll's own bound: its `wait` plus the grace.
    pub until: u64,
}

impl Poll {
    /// The end of the poll's current operation: its own bound or the exchange's phase end.
    fn end(&self) -> u64 {
        self.until.min(self.ex.until())
    }
}

/// What the menu leaves for its caller.
pub enum MenuOut {
    Decided(Decision),
    /// The server asked for a screenshot; the next poll follows it.
    Capture,
    /// The poll answered empty after a second or more: the next one is wanted.
    PollAgain,
    /// Console text is due for posting.
    Console,
    /// A key moved the menu's deadline, the end that encloses this drive: drive again with
    /// the new one.
    Moved,
    /// The firmware refused the wait.
    Refused(Status),
}

pub struct MenuRun<'r, 'd> {
    doc: &'d Document,
    pub menu: &'r mut Menu<'d>,
    header: &'r str,
    pub poll: Option<Poll>,
    key_event: Event,
    shown: Option<u32>,
    /// The reading the last transition was given.
    now: u64,
}

/// After a transition: console text due goes to the caller to post.
fn after() -> Flow<MenuOut> {
    if screen::console_due() {
        Flow::Done(MenuOut::Console)
    } else {
        Flow::Continue
    }
}

pub fn seconds_left(menu: &Menu<'_>, now: u64) -> u32 {
    u32::try_from(menu.deadline().saturating_sub(now).div_ceil(1000))
        .unwrap_or(u32::MAX)
        .max(1)
}

fn read_key() -> Option<Key> {
    let con_in = rt::st().con_in;
    let mut k = efi::InputKey::default();
    // SAFETY: ConIn is valid while boot services run; `ReadKeyStroke` does not wait.
    let s = unsafe { ((*con_in).read_key_stroke)(con_in, &raw mut k) };
    if efi::is_error(s) {
        return None;
    }
    Some(match (k.scan_code, k.unicode_char) {
        (efi::SCAN_UP, _) => Key::Up,
        (efi::SCAN_DOWN, _) => Key::Down,
        (efi::SCAN_ESC, _) => Key::Escape,
        (_, 0x0d) => Key::Enter,
        (_, 0x08) => Key::Backspace,
        (_, c) => char::from_u32(u32::from(c)).map_or(Key::Escape, Key::Char),
    })
}

impl<'r, 'd> MenuRun<'r, 'd> {
    /// `now` is the reading the menu was shown at.
    pub fn new(doc: &'d Document, menu: &'r mut Menu<'d>, header: &'r str, now: u64) -> Self {
        let con_in = rt::st().con_in;
        // SAFETY: ConIn's WaitForKey event, made by the firmware for `WaitForEvent`.
        let key_event = unsafe { (*con_in).wait_for_key };
        MenuRun {
            doc,
            menu,
            header,
            poll: None,
            key_event,
            shown: None,
            now,
        }
    }

    /// The reading of the last transition, for drawing after it.
    pub fn now(&self) -> u64 {
        self.now
    }

    fn keys(&mut self, now: u64) -> Flow<MenuOut> {
        let before = self.menu.deadline();
        for _ in 0..MAX_KEYS_PER_WAKE {
            let Some(k) = read_key() else { break };
            if let Some(d) = self.menu.key(k, now) {
                return Flow::Done(MenuOut::Decided(d));
            }
        }
        screen::draw_menu(self.doc, &self.menu.view(now), self.header);
        if self.menu.deadline() != before {
            return Flow::Done(MenuOut::Moved);
        }
        after()
    }

    fn poll_event(&mut self, now: u64) -> Flow<MenuOut> {
        let Some(p) = self.poll.as_mut() else {
            return after();
        };
        match p.ex.step(now) {
            Ok(Step::Pending) => after(),
            Ok(Step::Done(reply)) => {
                let started = p.started;
                self.poll = None;
                if reply.body == route::POLL_CAPTURE.as_bytes() {
                    screen::log("capture requested");
                    Flow::Done(MenuOut::Capture)
                } else if now.saturating_sub(started) < 1000 {
                    // An empty answer before a second passed would become a busy loop.
                    screen::log("poll answered at once; polling stops for this menu");
                    after()
                } else {
                    Flow::Done(MenuOut::PollAgain)
                }
            }
            Err(e) => {
                self.poll = None;
                screen::log(&format!("poll ended: {}", e.text()));
                after()
            }
        }
    }
}

impl Machine for MenuRun<'_, '_> {
    type Event = Event;
    type Out = MenuOut;

    fn waiting(&self, list: &mut alloc::vec::Vec<(Event, u64)>) {
        list.push((self.key_event, self.menu.deadline()));
        if let Some(p) = &self.poll {
            list.push((p.ex.event(), p.end()));
        }
    }

    fn wake_at(&self) -> u64 {
        let end = self
            .poll
            .as_ref()
            .map_or(self.menu.deadline(), |p| p.end().min(self.menu.deadline()));
        end.min(self.now.saturating_add(REDRAW_MS))
    }

    fn fired(&mut self, index: usize, now: u64) -> Flow<MenuOut> {
        self.now = now;
        if index == 0 {
            self.keys(now)
        } else {
            self.poll_event(now)
        }
    }

    fn timed(&mut self, now: u64) -> Flow<MenuOut> {
        self.now = now;
        if let Some(d) = self.menu.tick(now) {
            return Flow::Done(MenuOut::Decided(d));
        }
        if self.poll.as_ref().is_some_and(|p| now >= p.end()) {
            self.poll = None;
            screen::log("poll ended: no answer within its bound");
        }
        let left = seconds_left(self.menu, now);
        if self.shown != Some(left) {
            self.shown = Some(left);
            screen::draw_status_line(self.doc, &self.menu.view(now));
        }
        after()
    }

    fn refused(&mut self, status: Status) -> MenuOut {
        MenuOut::Refused(status)
    }
}
