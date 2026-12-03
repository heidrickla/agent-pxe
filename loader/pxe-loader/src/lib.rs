//! The loader's firmware-independent parts, tested on the host: the menu's behavior and the
//! parsing of firmware structures.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod clock;
pub mod drive;
pub mod fw;
pub mod http1;
pub mod image;
pub mod mem;
pub mod menu;

/// No path below `efi_main` leaves the loader without returning through it (SPEC Loader
/// bounds): no function diverges but the panic handler, and nothing calls `Exit` or resets,
/// so every in-flight exchange is dropped (cancelled, closed, its child destroyed) before the
/// loader takes an outcome at its top.
#[cfg(test)]
mod no_divergence {
    const SOURCES: [(&str, &str); 8] = [
        ("main.rs", include_str!("main.rs")),
        ("menurun.rs", include_str!("menurun.rs")),
        ("rt.rs", include_str!("rt.rs")),
        ("http.rs", include_str!("http.rs")),
        ("net.rs", include_str!("net.rs")),
        ("boot.rs", include_str!("boot.rs")),
        ("screen.rs", include_str!("screen.rs")),
        ("efi.rs", include_str!("efi.rs")),
    ];

    fn code(src: &str) -> impl Iterator<Item = &str> {
        src.lines()
            .map(str::trim_start)
            .filter(|l| !l.starts_with("//"))
    }

    #[test]
    fn only_the_panic_handler_diverges() {
        for (name, src) in SOURCES {
            // `fn() -> !` is the unsettled handler's type in `rt`, not a diverging function.
            let diverging: alloc::vec::Vec<&str> = code(src)
                .filter(|l| l.contains("-> !") && !l.contains("fn() -> !"))
                .collect();
            // The panic handler, and the unsettled outcome that must not unload the image.
            let allowed = 2 * usize::from(name == "main.rs");
            assert_eq!(diverging.len(), allowed, "{name}: {diverging:?}");
            if name == "main.rs" {
                assert!(
                    diverging
                        .iter()
                        .all(|l| l.starts_with("fn panic(") || l.starts_with("fn unsettled()")),
                    "{diverging:?}"
                );
            }
        }
    }

    #[test]
    fn nothing_exits_or_resets_below_the_top() {
        for (name, src) in SOURCES {
            let calls = code(src)
                .filter(|l| l.contains(".exit)") || l.contains("reset_system)("))
                .count();
            // The panic handler's reset and the unsettled outcome's are the ones allowed.
            assert_eq!(calls, 2 * usize::from(name == "main.rs"), "{name}");
        }
    }
}

/// The loader event loop's structure, read from the binary's sources (SPEC Waits and bounds).
#[cfg(test)]
mod event_loop {
    use alloc::vec::Vec;

    const MAIN: &str = include_str!("main.rs");
    const RT: &str = include_str!("rt.rs");
    const HTTP: &str = include_str!("http.rs");
    const NET: &str = include_str!("net.rs");
    const MENURUN: &str = include_str!("menurun.rs");
    const BOOT: &str = include_str!("boot.rs");
    const SCREEN: &str = include_str!("screen.rs");

    fn code(src: &str) -> impl Iterator<Item = &str> {
        src.lines()
            .map(str::trim_start)
            .filter(|l| !l.starts_with("//"))
    }

    fn count(src: &str, what: &str) -> usize {
        code(src).filter(|l| l.contains(what)).count()
    }

    /// Machines are given `now`: the HTTP exchange, the menu and TFTP never read the clock,
    /// wait, stall or re-time a result after a transition.
    #[test]
    fn machines_do_not_read_the_clock_or_wait() {
        for (name, src) in [("http.rs", HTTP), ("menurun.rs", MENURUN), ("net.rs", NET)] {
            for call in [
                "now_ms(",
                "wait_for_event",
                "stall)(",
                "rt::accept(",
                "fn wait(",
                "check_event",
                "watchdog",
            ] {
                assert_eq!(count(src, call), 0, "{name} calls {call}");
            }
        }
    }

    /// `WaitForEvent` is called in one place, the loop's wait; `Stall` only in calibration;
    /// the result of a blocking call is taken only through `rt::blocking`.
    #[test]
    fn one_wait_and_one_rule_after_blocking_calls() {
        for (name, src) in [
            ("main.rs", MAIN),
            ("http.rs", HTTP),
            ("net.rs", NET),
            ("menurun.rs", MENURUN),
            ("boot.rs", BOOT),
            ("screen.rs", SCREEN),
        ] {
            assert_eq!(count(src, "wait_for_event)("), 0, "{name}");
            assert_eq!(count(src, "stall)("), 0, "{name}");
            assert_eq!(count(src, "rt::accept("), 0, "{name}");
        }
        assert_eq!(count(RT, "wait_for_event)("), 1);
        assert_eq!(count(RT, "stall)("), 1);
        assert_eq!(count(RT, "pub fn accept"), 0);
        assert_eq!(count(NET, "rt::blocking(end"), 2);
        // The health timer is first in every wait's list, and its firing is judged.
        assert_eq!(count(RT, "let all = core::iter::once(&health)"), 1);
        assert_eq!(count(RT, "c.health(after)"), 1);
        // The loop judges the fired event against the end saved before the wait, then runs
        // the transition with the reading after it.
        let drive = include_str!("drive.rs");
        let at = drive.find("pub fn drive<").unwrap();
        let body = &drive[at..];
        let saved = body.find("Some((i, end)) if wake.now < end => m.fired(i, wake.now)");
        let waited = body.find("w.wait(&events, wake_at)?");
        let listed = body.find("m.waiting(&mut list)");
        assert!(
            listed < waited && waited < saved && saved.is_some(),
            "{body}"
        );
    }

    /// The signature of each function that calls `what`, its lines joined.
    fn signatures(src: &str, what: &str) -> Vec<alloc::string::String> {
        let mut sig = alloc::string::String::new();
        let mut open = false;
        let mut out = Vec::new();
        for l in code(src) {
            if l.starts_with("fn ") || l.starts_with("pub fn ") {
                sig.clear();
                open = true;
            }
            if open {
                sig.push_str(l);
                open = !l.ends_with('{');
            }
            if l.contains(what) {
                out.push(sig.clone());
            }
        }
        out
    }

    /// Every start of a firmware operation is behind the gate: `CreateChild`, `Connect` and
    /// `Mtftp` are called only in functions that take an `rt::Gate`, which only `rt::gate`
    /// makes, and which it refuses once the clock is lost.
    #[test]
    fn firmware_operations_start_only_behind_the_gate() {
        for (name, src, call, n) in [
            ("http.rs", HTTP, "create_child)(", 1),
            ("http.rs", HTTP, ".connect)(", 1),
            ("net.rs", NET, "mtftp)(", 2),
        ] {
            let sigs = signatures(src, call);
            assert_eq!(sigs.len(), n, "{name} {call}");
            for sig in sigs {
                assert!(sig.contains("Gate"), "{name}: {call} in {sig}");
            }
        }
        for (name, src) in [
            ("main.rs", MAIN),
            ("menurun.rs", MENURUN),
            ("boot.rs", BOOT),
        ] {
            for call in ["create_child)(", ".connect)(", "mtftp)("] {
                assert_eq!(count(src, call), 0, "{name} {call}");
            }
        }
        // `Exchange::start` passes its gate on; every exchange and TFTP fetch gets one fresh.
        assert!(HTTP.contains("Conn::open(gate, id, to.host, to.port)"));
        for (name, src) in [("main.rs", MAIN), ("http.rs", HTTP)] {
            assert_eq!(count(src, "Gate("), 0, "{name} makes a gate");
        }
        let gate = RT.find("pub fn gate(end: u64)").unwrap();
        let body = &RT[gate..gate + RT[gate..].find("\n}").unwrap()];
        assert!(
            body.contains("drive::admit(stopped(), now, end)?"),
            "{body}"
        );
        let stopped = RT.find("pub fn stopped()").unwrap();
        let body = &RT[stopped..stopped + RT[stopped..].find("\n}").unwrap()];
        assert!(
            body.contains("unsettled()") && body.contains("clock_lost()"),
            "{body}"
        );
        // Clock loss is no fetch error: it is only the outer `NoClock`.
        assert_eq!(count(NET, "NoClock"), 0);
        // And it is never dropped: every exchange, drive and gate in the top-level flow
        // returns it with `?`, and every report returns `Result<(), NoClock>`.
        let sites: Vec<&str> = code(MAIN)
            .filter(|l| {
                l.contains("http::exchange(") || l.contains("rt::drive(") || l.contains("rt::gate(")
            })
            .collect();
        assert_eq!(sites.len(), 7, "{sites:?}");
        for l in sites {
            assert!(l.contains(")?"), "{l}");
        }
        for f in [
            "fn post(",
            "fn console(",
            "fn event(",
            "fn screenshot(",
            "fn error(",
        ] {
            let sig = code(MAIN).find(|l| l.starts_with(f)).unwrap();
            assert!(sig.ends_with("-> Result<(), Stop> {"), "{sig}");
        }
        // An unused `Result` is denied by the lint gate; nothing discards one by hand.
        for l in code(MAIN) {
            assert!(
                !l.contains("let _ = srv.") && !l.contains("let _ = self."),
                "{l}"
            );
            assert!(!l.contains("Stop") || !l.contains(".ok()"), "{l}");
        }
    }

    /// TCP4 tokens get their event only from `rt::TokenEvent`: an `EVT_NOTIFY_SIGNAL` event at
    /// `TPL_CALLBACK` whose notify function only signals a waitable partner; the loop waits on
    /// the partner.
    #[test]
    fn token_events_meet_the_tcp4_contract() {
        assert_eq!(count(HTTP, "create_event"), 0);
        assert_eq!(count(HTTP, "OwnedEvent"), 0);
        let assigned: Vec<&str> = code(HTTP)
            .filter(|l| l.contains("completion.event ="))
            .collect();
        assert_eq!(assigned, ["io.token.completion.event = io.done.notify();"]);
        assert_eq!(count(HTTP, "done: TokenEvent"), 1);
        assert_eq!(count(HTTP, "self.io.done.waitable()"), 1);
        let at = RT.find("impl TokenEvent").unwrap();
        let new = &RT[at..at + RT[at..].find("pub fn notify").unwrap()];
        assert!(
            new.contains("efi::EVT_NOTIFY_SIGNAL,\n                efi::TPL_CALLBACK,\n                Some(relay),\n                waitable,"),
            "{new}"
        );
        let relay = RT.find("unsafe extern \"efiapi\" fn relay").unwrap();
        let body = &RT[relay..relay + RT[relay..].find("\n}").unwrap()];
        let calls: Vec<&str> = code(body).filter(|l| l.contains(")(")).collect();
        assert_eq!(calls, ["(bs().signal_event)(partner);"], "{body}");
        // Closed together, the notify event first.
        let drop = RT.find("impl Drop for TokenEvent").unwrap();
        let body = &RT[drop..drop + RT[drop..].find("\n}").unwrap()];
        let n = body.find("close_event)(self.notify)").unwrap();
        let w = body.find("close_event)(self.waitable)").unwrap();
        assert!(n < w);
        // No waited event is notify-signal: every `create_event` with EVT_NOTIFY_SIGNAL is the
        // tick counter or the token's.
        let notify: Vec<&str> = code(RT)
            .filter(|l| l.contains("Some(count_tick)") || l.contains("Some(relay)"))
            .collect();
        assert_eq!(notify.len(), 2);
    }

    /// Every gate names the end of the operation that owns its start, and every drive the end
    /// that encloses its machine: the menu's deadline for the long-poll and the menu.
    #[test]
    fn every_gate_and_drive_names_its_enclosing_end() {
        for (name, src) in [("main.rs", MAIN), ("http.rs", HTTP), ("net.rs", NET)] {
            assert_eq!(count(src, "rt::gate()"), 0, "{name}");
        }
        assert_eq!(count(MAIN, "rt::gate(menu.deadline())?"), 1);
        assert_eq!(count(MAIN, "rt::gate(u64::MAX)?"), 2);
        assert_eq!(count(HTTP, "rt::gate(end)?"), 1);
        assert_eq!(count(MAIN, "rt::drive(&mut run, deadline)?"), 1);
        assert_eq!(count(MAIN, "let deadline = run.menu.deadline();"), 1);
        assert_eq!(count(HTTP, "rt::drive(&mut bounded, end)"), 1);
        assert_eq!(count(HTTP, "let end = until.unwrap_or(u64::MAX);"), 1);
        // A key that moves the menu's deadline ends the drive.
        assert_eq!(count(MENURUN, "return Flow::Done(MenuOut::Moved);"), 1);
        let keys = MENURUN.find("fn keys(&mut self, now: u64)").unwrap();
        let body = &MENURUN[keys..keys + MENURUN[keys..].find("\n    }\n").unwrap()];
        assert!(body.starts_with("fn keys(&mut self, now: u64) -> Flow<MenuOut> {\n        let before = self.menu.deadline();"), "{body}");
        assert!(body.contains("if self.menu.deadline() != before {\n            return Flow::Done(MenuOut::Moved);"), "{body}");
        // The loop clamps every saved end and its own wait to the enclosing end.
        let drive = include_str!("drive.rs");
        assert!(drive.contains("e.1 = e.1.min(enclosing);"));
        assert!(drive.contains("let wake_at = m.wake_at().min(enclosing);"));
    }

    /// Once an exchange is unsettled, the only way out of `efi_main` is `unsettled`, which
    /// never returns: it boots local disk with the image loaded, then resets warm.
    #[test]
    fn an_unsettled_exchange_never_returns_from_the_entry_point() {
        let at = MAIN
            .find("pub unsafe extern \"efiapi\" fn efi_main")
            .unwrap();
        let body = &MAIN[at..at + MAIN[at..].find("\n}").unwrap()];
        assert!(
            body.contains("rt::init(image, system_table, unsettled);"),
            "{body}"
        );
        // Departs before the result of `run` is taken, so an unsettled exchange outranks a
        // lost clock, and again before the only return.
        let ran = body.find("let result = run();").unwrap();
        let first = body.find("rt::depart();").unwrap();
        let taken = body.find("match result {").unwrap();
        let second = body.rfind("rt::depart();").unwrap();
        let stop = body.find("rt::stop_clock();").unwrap();
        let out = body.rfind("\n    status").unwrap();
        assert!(ran < first && first < taken && taken < second, "{body}");
        assert!(second < stop && stop < out, "{body}");
        assert_eq!(count(body, "rt::depart();"), 2, "{body}");
        assert_eq!(count(body, "run()"), 1, "{body}");
        assert_eq!(count(body, "return"), 0, "{body}");
        assert!(body.contains("Err(Stop::Unsettled) => unsettled(),"));
        // `depart` diverts to the registered handler once the outcome is set.
        let at = RT.find("pub fn depart() {").unwrap();
        let depart = &RT[at..at + RT[at..].find("\n}").unwrap()];
        assert!(depart.contains("if unsettled()"), "{depart}");
        assert!(depart.contains("handler();"), "{depart}");
        assert_eq!(count(RT, "DIVERT.with(|d| *d = Some(on_unsettled));"), 1);
        let at = MAIN.find("fn unsettled() -> ! {").unwrap();
        let body = &MAIN[at..at + MAIN[at..].find("\n}").unwrap()];
        assert_eq!(count(body, "return"), 0, "{body}");
        let boot = body.find("boot_local(&mut srv)").unwrap();
        let reset = body.find("efi::RESET_WARM").unwrap();
        assert!(boot < reset, "{body}");
        assert!(!body.contains("close_event"), "{body}");
        // A failed reset of a TCP4 child is what sets it, and every wait and gate sees it.
        assert_eq!(count(HTTP, "rt::unsettle();"), 1);
        let keep = HTTP.find("self.child.keep();").unwrap();
        assert!(HTTP[keep..].find("rt::unsettle();") < HTTP[keep..].find("false"));
        // The wait, and the start of the clock, which returns a loss `init` recorded.
        assert_eq!(count(RT, "if let Some(why) = stopped() {"), 2);
        // After every exchange is released, a stop it caused is returned.
        assert_eq!(count(HTTP, "rt::stopped().map_or(Ok(()), Err)?;"), 2);
    }

    /// The departures are the boundary: `StartImage` is called in one place, `rt::start_image`,
    /// which departs first, so every image the loader starts (fetched, local, the no-clock and
    /// unsettled local boots) passes the unsettled check.
    #[test]
    fn every_image_start_departs_first() {
        for (name, src) in [
            ("main.rs", MAIN),
            ("http.rs", HTTP),
            ("net.rs", NET),
            ("menurun.rs", MENURUN),
            ("boot.rs", BOOT),
            ("screen.rs", SCREEN),
        ] {
            assert_eq!(count(src, "start_image)("), 0, "{name}");
        }
        assert_eq!(count(RT, "start_image)("), 1);
        let at = RT.find("pub fn start_image(").unwrap();
        let body = &RT[at..at + RT[at..].find("\n}").unwrap()];
        let depart = body.find("depart();").unwrap();
        let call = body.find("start_image)(").unwrap();
        assert!(depart < call, "{body}");
        assert!(body.contains("span(START_IMAGE_S,"), "{body}");
        assert_eq!(count(BOOT, "rt::start_image("), 1);
        assert_eq!(count(MAIN, "loaded.start()"), 2);
    }

    /// The watchdog is renewed only on proved clock progress: one `SetWatchdogTimer`, reached
    /// from `init`, from the wait right after the health timer judged the clock moving, and from
    /// `span`, which proves the clock first. No other module touches it.
    #[test]
    fn the_watchdog_is_renewed_only_on_proved_progress() {
        for (name, src) in [
            ("main.rs", MAIN),
            ("http.rs", HTTP),
            ("net.rs", NET),
            ("menurun.rs", MENURUN),
            ("boot.rs", BOOT),
            ("screen.rs", SCREEN),
        ] {
            assert_eq!(count(src, "watchdog"), 0, "{name}");
            assert_eq!(count(src, "span("), 0, "{name}");
        }
        assert_eq!(count(RT, "set_watchdog_timer)("), 1);
        assert_eq!(count(RT, "pub fn watchdog"), 0);
        // Its status is decided in the one function that calls it: a refusal is a lost clock.
        let at = RT
            .find("fn watchdog(seconds: usize) -> Result<(), Stop> {")
            .unwrap();
        let arm = &RT[at..at + RT[at..].find("\n}").unwrap()];
        let called = arm
            .find("let s = unsafe { (bs().set_watchdog_timer)(")
            .unwrap();
        let refused = arm
            .find("if efi::is_error(s) {\n        return Err(lose(Fault::WatchdogRefused));")
            .unwrap();
        assert!(called < refused, "{arm}");
        // The definition and four calls: init, the health firing, and span's two.
        assert_eq!(count(RT, "watchdog("), 5);
        let at = RT.find("pub fn init(").unwrap();
        let init = &RT[at..at + RT[at..].find("\n}").unwrap()];
        assert_eq!(count(init, "let _ = watchdog(WATCHDOG_S);"), 1, "{init}");
        let health = RT
            .find(
                "if let Err(why) = judged {\n                return Err(lose(why));\n            }",
            )
            .unwrap();
        let renew = RT.find("PROVED.fetch_add(1, Ordering::Relaxed);\n            watchdog(WATCHDOG_S)?;\n            continue;").unwrap();
        assert!(health < renew);
        let at = RT.find("fn span<T>(").unwrap();
        let span = &RT[at..at + RT[at..].find("\n}").unwrap()];
        let proved = span
            .find("let running = stopped().is_none();\n    if running {\n        prove()?;\n    }")
            .unwrap();
        let armed = span
            .find("let armed = watchdog(seconds);\n    if running {\n        armed?;\n    }")
            .unwrap();
        let call = span.find("let value = call();").unwrap();
        let rearmed = span
            .find("let rearmed = watchdog(WATCHDOG_S);\n    if running {\n        rearmed?;\n    }")
            .unwrap();
        assert!(proved < armed && armed < call && call < rearmed, "{span}");
        // Proof is a later health firing judged moving, within a bounded number of waits.
        let at = RT.find("fn prove()").unwrap();
        let prove = &RT[at..at + RT[at..].find("\n}").unwrap()];
        assert!(prove.contains("for _ in 0..PROOF_WAITS {"), "{prove}");
        assert!(
            prove.contains("if PROVED.load(Ordering::Relaxed) != before {"),
            "{prove}"
        );
        assert!(prove.contains("Err(lose(Fault::Stopped))"), "{prove}");
        assert_eq!(count(RT, "PROVED.fetch_add("), 1);
        // The blocking calls go through it.
        assert_eq!(count(RT, "let value = span(BLOCKING_S, call)?;"), 1);
    }

    /// A lost clock is made only with its record: `NoClock` has no public constructor but
    /// `lose` and `recorded`, which take the sticky state, and `rt` calls each once, so every
    /// loss returned, the start's included, is the loss recorded.
    #[test]
    fn a_lost_clock_is_made_only_with_its_record() {
        let clock = include_str!("clock.rs");
        assert!(clock.contains("pub struct NoClock(pub(crate) Fault);"));
        let tests = clock.find("mod tests").unwrap();
        let made: alloc::vec::Vec<&str> = code(&clock[..tests])
            .filter(|l| l.contains("NoClock(") || l.contains("map(NoClock)"))
            .collect();
        assert_eq!(
            made,
            [
                "pub struct NoClock(pub(crate) Fault);",
                "NoClock(*slot.get_or_insert(why))",
                "slot.map(NoClock)"
            ]
        );
        for (name, src) in [
            ("main.rs", MAIN),
            ("http.rs", HTTP),
            ("net.rs", NET),
            ("menurun.rs", MENURUN),
            ("boot.rs", BOOT),
            ("screen.rs", SCREEN),
        ] {
            assert_eq!(count(src, "NoClock::lose("), 0, "{name}");
            assert_eq!(count(src, "NoClock::recorded("), 0, "{name}");
            assert_eq!(count(src, "Fault::"), 0, "{name}");
        }
        assert_eq!(count(RT, "NoClock::lose("), 1);
        assert_eq!(count(RT, "NoClock::recorded("), 1);
        assert_eq!(
            count(RT, "Stop::NoClock(LOST.with(|l| NoClock::lose(l, why)))"),
            1
        );
        // The start of the clock returns only recorded losses.
        let at = RT.find("pub fn start_clock()").unwrap();
        let start = &RT[at..at + RT[at..].find("\n}").unwrap()];
        assert!(start.starts_with("pub fn start_clock() -> Result<Source, Stop> {\n    // A watchdog `init` could not arm is a loss already recorded: no clock is started.\n    if let Some(why) = stopped() {\n        return Err(why);"), "{start}");
        let errs: Vec<&str> = code(start).filter(|l| l.contains("Err(")).collect();
        assert_eq!(
            errs,
            [
                "return Err(why);",
                "return Err(lose(Fault::TimerWillNotArm));",
                "Err(why) => {",
                "Err(lose(why))"
            ],
            "{start}"
        );
    }

    /// Every raw read of firmware memory is one of a known few, each bounded by an extent the
    /// firmware states or the loader validates first (SPEC Start): no bulk copy of a guessed
    /// length. SMBIOS is read only through `fw::smbios_entry` and `fw::smbios_walk`.
    #[test]
    fn firmware_reads_stay_inside_validated_extents() {
        let raw = [
            "read_volatile",
            "read_unaligned",
            ".read()",
            "from_raw_parts",
            "copy_nonoverlapping",
            "bytes_at",
        ];
        for (name, src) in [
            ("main.rs", MAIN),
            ("http.rs", HTTP),
            ("net.rs", NET),
            ("menurun.rs", MENURUN),
            ("boot.rs", BOOT),
            ("screen.rs", SCREEN),
        ] {
            for r in raw {
                assert_eq!(count(src, r), 0, "{name} reads with {r}");
            }
        }
        // rt: the allocator's own header and a firmware string to its NUL (`read_unaligned`),
        // device path node headers inside `MAX_DEVICE_PATH` (`.read()`), the handle buffer and
        // configuration table by the firmware's counts and the walked device path
        // (`from_raw_parts`), and SMBIOS byte by byte (`read_volatile`).
        let found: alloc::vec::Vec<(&str, usize)> =
            raw.iter().map(|r| (*r, count(RT, r))).collect();
        assert_eq!(
            found,
            [
                ("read_volatile", 2),
                ("read_unaligned", 2),
                (".read()", 3),
                ("from_raw_parts", 3),
                ("copy_nonoverlapping", 0),
                ("bytes_at", 0)
            ]
        );
        assert_eq!(
            count(
                RT,
                "fw::smbios_entry(which, |i| unsafe { ep.add(i).read_volatile() })?;"
            ),
            1
        );
        assert_eq!(
            count(
                RT,
                "fw::smbios_walk(table.bound, |i| unsafe { at.add(i).read_volatile() })"
            ),
            1
        );
        // A GOP mode's information is read only as far as the firmware sized it.
        assert_eq!(count(SCREEN, "MODE_INFO_READ"), 3);
        // Both HTTP consumers stay on the one head parser.
        assert_eq!(count(HTTP, "http1::parse_head("), 1);
        assert_eq!(count(HTTP, "split_once(':')"), 0);
    }

    /// A report the menu's end refuses logs a line, which is console text: posting the console
    /// takes it once, so that line waits for the next post instead of looping, and the unsent
    /// text goes back to the buffer.
    #[test]
    fn a_refused_report_cannot_feed_the_console_post() {
        let at = MAIN.find("fn console(&mut self)").unwrap();
        let body = &MAIN[at..at + MAIN[at..].find("\n    }\n").unwrap()];
        assert_eq!(count(MAIN, "screen::take_console()"), 1);
        assert_eq!(count(body, "screen::take_console()"), 1);
        // No second take: not a loop over the buffer, not a call back into itself.
        assert!(!body.contains("while let Some("), "{body}");
        assert!(!body.contains("loop {"), "{body}");
        assert_eq!(count(body, "self.console("), 0, "{body}");
        assert_eq!(count(body, "while "), 2, "{body}");
        let post = body.find("self.post(").unwrap();
        let keep = body.find("if self.not_started != refused {\n                screen::keep_console(rest);\n                return Ok(());").unwrap();
        assert!(post < keep, "{body}");
        let at = MAIN
            .find("Err(e) if matches!(e.error, FetchError::Ended) => {")
            .unwrap();
        assert!(MAIN[at..].starts_with("Err(e) if matches!(e.error, FetchError::Ended) => {\n                self.not_started += 1;"));
        assert!(body.contains("let refused = self.not_started;\n            self.post("));
    }
}
