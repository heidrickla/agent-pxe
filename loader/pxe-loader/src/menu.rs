//! The menu's behavior without firmware (SPEC Menu safety, Waits and bounds): what a key or the
//! passing of time does, and when the loader boots which entry. Time is milliseconds from any
//! origin, given by the caller.
//!
//! Two bounds hold. Every state has its own deadline: the list's restarts at each key (a person
//! at the menu is expected) and boots the default (local disk) when reached; an `auto`
//! countdown boots the job's entry; a typed confirmation returns to the list after `CONFIRM_MS`
//! whatever is typed. Over them all, the menu's lifetime is fixed when it is first shown and
//! kept when it is shown again: no input extends it, and reaching it boots the default, so a
//! held or stuck key on an unattended machine still reaches local disk.

use alloc::string::String;

use pxe_wire::doc::Document;

/// How long a typed confirmation waits for its word.
pub const CONFIRM_MS: u64 = 120_000;
/// The menu's whole life from when it is first shown, across every reopening: twice the
/// longest timeout a document may set plus a confirmation, 10 minutes.
pub const LIFETIME_MS: u64 = 600_000;
/// The most characters a confirmation keeps; more are ignored.
pub const MAX_TYPED: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    Enter,
    Escape,
    Backspace,
    Char(char),
}

/// Why an entry boots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chosen {
    /// The list's timeout ran out: the default entry.
    Timeout,
    /// The `auto` countdown ran out: the job's entry.
    Auto,
    /// The operator chose it.
    Operator,
    /// The menu's lifetime ran out: the default entry.
    Lifetime,
}

impl Chosen {
    pub fn as_str(self) -> &'static str {
        match self {
            Chosen::Timeout => "timeout",
            Chosen::Auto => "auto",
            Chosen::Operator => "operator",
            Chosen::Lifetime => "lifetime",
        }
    }
}

/// Why an erasing entry did not boot. Each is reported as an `error` event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    WrongWord,
    ConfirmTimeout,
    /// An erasing entry with no confirm word can boot only from `auto`.
    NoConfirmWord,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::WrongWord => "confirm-refused",
            Refusal::ConfirmTimeout => "confirm-timeout",
            Refusal::NoConfirmWord => "confirm-missing",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Boot { entry: usize, chosen: Chosen },
    Refused { entry: usize, refusal: Refusal },
}

/// What to draw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum View<'a> {
    Countdown {
        entry: usize,
        seconds_left: u64,
    },
    List {
        selected: usize,
        seconds_left: u64,
    },
    Confirm {
        entry: usize,
        word: &'a str,
        typed: &'a str,
        seconds_left: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Countdown {
        entry: usize,
        deadline: u64,
    },
    List {
        selected: usize,
        deadline: u64,
    },
    Confirm {
        entry: usize,
        typed: String,
        deadline: u64,
    },
}

#[derive(Debug)]
pub struct Menu<'d> {
    doc: &'d Document,
    state: State,
    /// When the menu ends whatever happens.
    lifetime: u64,
}

fn secs_ms(s: u32) -> u64 {
    u64::from(s) * 1000
}

impl<'d> Menu<'d> {
    /// The menu as first shown: the `auto` countdown if the document has one, else the list.
    pub fn new(doc: &'d Document, now: u64) -> Menu<'d> {
        let state = match doc.auto() {
            Some((entry, secs)) => State::Countdown {
                entry,
                deadline: now.saturating_add(secs_ms(secs)),
            },
            None => list(doc, now),
        };
        Menu {
            doc,
            state,
            lifetime: now.saturating_add(LIFETIME_MS),
        }
    }

    /// The list again after a boot that failed, without the countdown, so the default follows.
    /// `lifetime` is the first menu's: showing the menu again does not extend it.
    pub fn reopen(doc: &'d Document, now: u64, lifetime: u64) -> Menu<'d> {
        Menu {
            doc,
            state: list(doc, now),
            lifetime,
        }
    }

    /// When the menu ends whatever happens.
    pub fn lifetime(&self) -> u64 {
        self.lifetime
    }

    fn state_deadline(&self) -> u64 {
        match self.state {
            State::Countdown { deadline, .. }
            | State::List { deadline, .. }
            | State::Confirm { deadline, .. } => deadline,
        }
    }

    /// When the current state ends by itself: its own deadline, or the lifetime if sooner.
    pub fn deadline(&self) -> u64 {
        self.state_deadline().min(self.lifetime)
    }

    pub fn view(&self, now: u64) -> View<'_> {
        let left = self.deadline().saturating_sub(now).div_ceil(1000);
        match &self.state {
            State::Countdown { entry, .. } => View::Countdown {
                entry: *entry,
                seconds_left: left,
            },
            State::List { selected, .. } => View::List {
                selected: *selected,
                seconds_left: left,
            },
            State::Confirm { entry, typed, .. } => View::Confirm {
                entry: *entry,
                word: self
                    .doc
                    .entry(*entry)
                    .and_then(|e| e.confirm.as_deref())
                    .unwrap_or(""),
                typed,
                seconds_left: left,
            },
        }
    }

    /// The passing of time: reaching a deadline decides or refuses.
    pub fn tick(&mut self, now: u64) -> Option<Decision> {
        if now >= self.lifetime {
            return Some(Decision::Boot {
                entry: self.doc.default_index(),
                chosen: Chosen::Lifetime,
            });
        }
        if now < self.state_deadline() {
            return None;
        }
        match self.state {
            State::Countdown { entry, .. } => Some(Decision::Boot {
                entry,
                chosen: Chosen::Auto,
            }),
            State::List { .. } => Some(Decision::Boot {
                entry: self.doc.default_index(),
                chosen: Chosen::Timeout,
            }),
            State::Confirm { entry, .. } => {
                self.state = list_at(self.doc, entry, now);
                Some(Decision::Refused {
                    entry,
                    refusal: Refusal::ConfirmTimeout,
                })
            }
        }
    }

    pub fn key(&mut self, key: Key, now: u64) -> Option<Decision> {
        if let Some(d) = self.tick(now) {
            return Some(d);
        }
        let count = self.doc.entries().len();
        match &mut self.state {
            State::Countdown { .. } => {
                self.state = list(self.doc, now);
                None
            }
            State::List { selected, deadline } => {
                *deadline = now.saturating_add(secs_ms(self.doc.timeout()));
                let chosen = match key {
                    Key::Up => {
                        *selected = selected.saturating_sub(1);
                        None
                    }
                    Key::Down => {
                        *selected = (*selected + 1).min(count.saturating_sub(1));
                        None
                    }
                    Key::Enter => Some(*selected),
                    Key::Char(c) => {
                        let n = c.to_digit(10).and_then(|d| usize::try_from(d).ok());
                        let n = n.filter(|n| (1..=count).contains(n)).map(|n| n - 1);
                        if let Some(n) = n {
                            *selected = n;
                        }
                        n
                    }
                    Key::Escape | Key::Backspace => None,
                };
                chosen.and_then(|entry| self.activate(entry, now))
            }
            State::Confirm { entry, typed, .. } => {
                let entry = *entry;
                match key {
                    Key::Char(c) if typed.chars().count() < MAX_TYPED && !c.is_control() => {
                        typed.push(c);
                    }
                    Key::Backspace => {
                        typed.pop();
                    }
                    Key::Escape => self.state = list_at(self.doc, entry, now),
                    Key::Enter => {
                        let word = self.doc.entry(entry).and_then(|e| e.confirm.as_deref());
                        if word.is_some_and(|w| w == typed.as_str()) {
                            return Some(Decision::Boot {
                                entry,
                                chosen: Chosen::Operator,
                            });
                        }
                        self.state = list_at(self.doc, entry, now);
                        return Some(Decision::Refused {
                            entry,
                            refusal: Refusal::WrongWord,
                        });
                    }
                    _ => {}
                }
                None
            }
        }
    }

    /// The operator picked an entry: an erasing entry outside the job's `auto` needs its word.
    fn activate(&mut self, entry: usize, now: u64) -> Option<Decision> {
        let e = self.doc.entry(entry)?;
        let is_auto = self.doc.auto().is_some_and(|(a, _)| a == entry);
        if !e.erases_disk || is_auto {
            return Some(Decision::Boot {
                entry,
                chosen: Chosen::Operator,
            });
        }
        if e.confirm.is_none() {
            return Some(Decision::Refused {
                entry,
                refusal: Refusal::NoConfirmWord,
            });
        }
        self.state = State::Confirm {
            entry,
            typed: String::new(),
            deadline: now.saturating_add(CONFIRM_MS),
        };
        None
    }
}

fn list(doc: &Document, now: u64) -> State {
    list_at(doc, doc.default_index(), now)
}

fn list_at(doc: &Document, selected: usize, now: u64) -> State {
    State::List {
        selected,
        deadline: now.saturating_add(secs_ms(doc.timeout())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn doc(extra_header: &str) -> Document {
        let text = std::format!(
            "pxe-wire 1\ntimeout 10\ndefault local\n{extra_header}\n\
             entry local\nkind local-disk\n\
             entry app\nkind efi\nefi /app.efi sha256={HASH}\n\
             entry wipe\nkind efi\nerases-disk yes\nconfirm erase\nefi /wipe.efi sha256={HASH}\n\
             entry nowords\nkind efi\nerases-disk yes\nefi /n.efi sha256={HASH}\n"
        );
        Document::parse(text.as_bytes()).unwrap()
    }

    fn typed(m: &mut Menu<'_>, s: &str, now: u64) -> Option<Decision> {
        for c in s.chars() {
            if let Some(d) = m.key(Key::Char(c), now) {
                return Some(d);
            }
        }
        m.key(Key::Enter, now)
    }

    #[test]
    fn list_boots_the_default_at_its_timeout() {
        let d = doc("");
        let mut m = Menu::new(&d, 0);
        assert_eq!(m.tick(9_999), None);
        assert_eq!(
            m.tick(10_000),
            Some(Decision::Boot {
                entry: 0,
                chosen: Chosen::Timeout
            })
        );
    }

    #[test]
    fn a_key_restarts_the_list_deadline() {
        let d = doc("");
        let mut m = Menu::new(&d, 0);
        assert_eq!(m.key(Key::Down, 9_000), None);
        assert_eq!(m.tick(18_999), None);
        assert_eq!(
            m.tick(19_000),
            Some(Decision::Boot {
                entry: 0,
                chosen: Chosen::Timeout
            })
        );
    }

    #[test]
    fn auto_boots_its_entry_and_a_key_drops_to_the_list() {
        let d = doc("auto app 5");
        let mut m = Menu::new(&d, 0);
        assert_eq!(
            m.tick(5_000),
            Some(Decision::Boot {
                entry: 1,
                chosen: Chosen::Auto
            })
        );
        let mut m = Menu::new(&d, 0);
        assert_eq!(m.key(Key::Char('x'), 1_000), None);
        assert!(matches!(m.view(1_000), View::List { selected: 0, .. }));
        assert_eq!(m.tick(5_000), None);
        assert_eq!(
            m.tick(11_000),
            Some(Decision::Boot {
                entry: 0,
                chosen: Chosen::Timeout
            })
        );
    }

    #[test]
    fn erasing_entry_boots_only_with_its_word() {
        let d = doc("");
        let mut m = Menu::new(&d, 0);
        assert_eq!(m.key(Key::Char('3'), 0), None);
        assert!(matches!(m.view(0), View::Confirm { word: "erase", .. }));
        assert_eq!(
            typed(&mut m, "nope", 1),
            Some(Decision::Refused {
                entry: 2,
                refusal: Refusal::WrongWord
            })
        );
        assert!(matches!(m.view(1), View::List { selected: 2, .. }));
        assert_eq!(m.key(Key::Enter, 2), None);
        assert_eq!(
            typed(&mut m, "erase", 3),
            Some(Decision::Boot {
                entry: 2,
                chosen: Chosen::Operator
            })
        );
    }

    #[test]
    fn enter_alone_and_prefixes_do_not_boot() {
        let d = doc("");
        for attempt in ["", "eras", "erasee", "ERASE"] {
            let mut m = Menu::new(&d, 0);
            m.key(Key::Char('3'), 0);
            assert!(
                matches!(typed(&mut m, attempt, 1), Some(Decision::Refused { .. })),
                "{attempt:?}"
            );
        }
    }

    #[test]
    fn confirmation_returns_to_the_list_at_its_bound() {
        let d = doc("");
        let mut m = Menu::new(&d, 0);
        m.key(Key::Char('3'), 0);
        for t in [1_000u64, 60_000, 119_999] {
            assert_eq!(m.key(Key::Char('e'), t), None);
        }
        assert_eq!(
            m.tick(CONFIRM_MS),
            Some(Decision::Refused {
                entry: 2,
                refusal: Refusal::ConfirmTimeout
            })
        );
        assert!(matches!(m.view(CONFIRM_MS), View::List { .. }));
        assert_eq!(
            m.tick(CONFIRM_MS + 10_000),
            Some(Decision::Boot {
                entry: 0,
                chosen: Chosen::Timeout
            })
        );
    }

    #[test]
    fn a_late_key_cannot_beat_the_deadline() {
        let d = doc("");
        let mut m = Menu::new(&d, 0);
        m.key(Key::Char('3'), 0);
        for c in "erase".chars() {
            m.key(Key::Char(c), 1);
        }
        assert_eq!(
            m.key(Key::Enter, CONFIRM_MS),
            Some(Decision::Refused {
                entry: 2,
                refusal: Refusal::ConfirmTimeout
            })
        );
    }

    #[test]
    fn erasing_entry_without_a_word_is_refused_unless_auto() {
        let d = doc("");
        let mut m = Menu::new(&d, 0);
        assert_eq!(
            m.key(Key::Char('4'), 0),
            Some(Decision::Refused {
                entry: 3,
                refusal: Refusal::NoConfirmWord
            })
        );
        let d = doc("auto nowords 5");
        let mut m = Menu::new(&d, 0);
        assert_eq!(
            m.tick(5_000),
            Some(Decision::Boot {
                entry: 3,
                chosen: Chosen::Auto
            })
        );
    }

    #[test]
    fn plain_entry_boots_on_enter_and_selection_is_bounded() {
        let d = doc("");
        let mut m = Menu::new(&d, 0);
        for _ in 0..10 {
            m.key(Key::Down, 1);
        }
        assert!(matches!(m.view(1), View::List { selected: 3, .. }));
        for _ in 0..10 {
            m.key(Key::Up, 1);
        }
        m.key(Key::Down, 1);
        assert_eq!(
            m.key(Key::Enter, 1),
            Some(Decision::Boot {
                entry: 1,
                chosen: Chosen::Operator
            })
        );
        let mut m = Menu::new(&d, 0);
        assert_eq!(m.key(Key::Char('9'), 1), None);
        assert_eq!(m.key(Key::Char('0'), 1), None);
    }

    #[test]
    fn timeout_zero_boots_local_disk_at_once() {
        let d = Document::parse(b"pxe-wire 1\ntimeout 0\ndefault l\nentry l\nkind local-disk\n")
            .unwrap();
        let mut m = Menu::new(&d, 42);
        assert_eq!(
            m.tick(42),
            Some(Decision::Boot {
                entry: 0,
                chosen: Chosen::Timeout
            })
        );
    }

    #[test]
    fn reopen_shows_the_list_and_ends_at_the_default() {
        let d = doc("auto app 5");
        let mut m = Menu::reopen(&d, 100, LIFETIME_MS);
        assert!(matches!(
            m.view(100),
            View::List {
                selected: 0,
                seconds_left: 10
            }
        ));
        assert_eq!(
            m.tick(10_100),
            Some(Decision::Boot {
                entry: 0,
                chosen: Chosen::Timeout
            })
        );
    }

    /// A key held forever keeps restarting the list, but not the lifetime.
    #[test]
    fn a_held_key_cannot_outlive_the_lifetime() {
        let d = doc("");
        let mut m = Menu::new(&d, 0);
        let mut now = 0;
        let decision = loop {
            now += 50;
            if let Some(dec) = m.key(Key::Down, now) {
                break dec;
            }
            assert!(now <= LIFETIME_MS, "still in the menu at {now}");
        };
        assert_eq!(
            decision,
            Decision::Boot {
                entry: d.default_index(),
                chosen: Chosen::Lifetime
            }
        );
        assert_eq!(now, LIFETIME_MS);
        assert_eq!(m.deadline(), LIFETIME_MS);
    }

    /// Reopening keeps the first lifetime; one already passed boots the default at once.
    #[test]
    fn reopening_keeps_the_lifetime() {
        let d = doc("");
        let first = Menu::new(&d, 1000);
        let mut m = Menu::reopen(&d, LIFETIME_MS - 500, first.lifetime());
        assert_eq!(m.deadline(), LIFETIME_MS + 1000);
        assert_eq!(m.key(Key::Up, LIFETIME_MS + 999), None);
        assert_eq!(
            m.tick(LIFETIME_MS + 1000),
            Some(Decision::Boot {
                entry: d.default_index(),
                chosen: Chosen::Lifetime
            })
        );
        let mut late = Menu::reopen(&d, LIFETIME_MS + 5000, first.lifetime());
        assert_eq!(
            late.tick(LIFETIME_MS + 5000),
            Some(Decision::Boot {
                entry: d.default_index(),
                chosen: Chosen::Lifetime
            })
        );
    }
}
