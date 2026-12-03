//! The agent-pxe UEFI boot loader (SPEC Server and loader protocol).
//!
//! It finds its server and MAC, reports `loader-started`, fetches its menu document over HTTP or
//! TFTP, shows the menu, and boots the local disk by default when the menu times out. An EFI
//! entry is fetched, its sha256 checked against the document, and only then loaded and started.
//! Each step is an event; the console text and framebuffer captures go to the server too.
#![no_std]
#![no_main]

extern crate alloc;

mod boot;
mod efi;
mod http;
mod menurun;
mod net;
mod rt;
mod screen;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write;

use pxe_loader::clock::NoClock;
use pxe_loader::drive::Stop;
use pxe_loader::fw;
use pxe_loader::menu::{Chosen, Decision, Menu};
use pxe_wire::doc::{Document, Entry, Kind};
use pxe_wire::event::{self, EventKind, MAX_CONSOLE_POST};
use pxe_wire::location::{Location, write_ipv4};
use pxe_wire::route::{self, Report};
use pxe_wire::sha256;

use crate::efi::{Handle, Status, SystemTable};
use crate::http::{Exchange, Target};
use crate::menurun::{MenuOut, MenuRun, Poll, seconds_left};
use crate::net::{FetchError, Identity};

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The largest image the loader fetches.
const MAX_IMAGE: u64 = 1 << 30;
/// The largest `/poll` answer.
const MAX_POLL: u64 = 64;
/// Consecutive failed posts after which reporting stops for this boot.
const MAX_POST_FAILURES: u32 = 3;

/// Reports to the server and fetches from it, over HTTP when the server answers HTTP, else TFTP.
/// Reporting and the transport are separate states: reports that fail stop reporting, and only
/// a server that cannot be reached over HTTP moves the transport to TFTP.
struct Server<'a> {
    id: &'a Identity,
    /// The transport: HTTP, else TFTP.
    http: bool,
    /// Whether reports are still posted; three failed in a row end them for this boot.
    reporting: bool,
    failures: u32,
    /// Whether the last failed report's connect was refused, unreachable or timed out: the only
    /// fact about the server that moves the transport (`http::Failed::transport_failed`).
    unreachable: bool,
    /// While the menu runs, its deadline: no report outlives it.
    until: Option<u64>,
    /// Posts not started because `until` had passed.
    not_started: u32,
}

impl<'a> Server<'a> {
    fn new(id: &'a Identity, http: bool) -> Server<'a> {
        Server {
            id,
            http,
            reporting: http,
            failures: 0,
            unreachable: false,
            until: None,
            not_started: 0,
        }
    }

    fn transport(&self) -> &'static str {
        if self.http { "http" } else { "tftp" }
    }

    /// Posts a report. A failed post is counted and logged; the outer `Err` is a lost clock,
    /// which every caller returns.
    fn post(&mut self, report: Report, body: Vec<u8>, ctype: &str) -> Result<(), Stop> {
        if !self.http || !self.reporting {
            return Ok(());
        }
        let target = route::report(&self.id.mac, report);
        let to = Target {
            method: "POST",
            host: self.id.server,
            port: 80,
            path: &target,
            body: Some((body, ctype)),
        };
        match http::exchange(self.id, to, MAX_POLL, self.until)? {
            Ok(_) => {
                self.failures = 0;
                self.unreachable = false;
            }
            // Not started because the menu that owns it ended: not a failed post.
            Err(e) if matches!(e.error, FetchError::Ended) => {
                self.not_started += 1;
                screen::log(&format!("report not posted: {}", e.text()));
            }
            Err(e) => {
                self.failures += 1;
                self.unreachable = e.transport_failed();
                screen::log(&format!("report not delivered: {}", e.text()));
                if self.failures >= MAX_POST_FAILURES {
                    screen::log("reporting stops for this boot; the transport stays");
                    self.reporting = false;
                }
            }
        }
        Ok(())
    }

    /// Posts the console text logged so far, once: lines logged while posting (a refusal's own
    /// among them) wait for the next post, so this always ends. Text a post was not started for
    /// goes back to the buffer.
    fn console(&mut self) -> Result<(), Stop> {
        let Some(text) = screen::take_console() else {
            return Ok(());
        };
        let mut rest = text.as_str();
        while !rest.is_empty() {
            let mut cut = rest.len().min(MAX_CONSOLE_POST);
            while !rest.is_char_boundary(cut) {
                cut -= 1;
            }
            let (part, tail) = rest.split_at(cut);
            let refused = self.not_started;
            self.post(
                Report::Console,
                Vec::from(part.as_bytes()),
                "text/plain; charset=utf-8",
            )?;
            if self.not_started != refused {
                screen::keep_console(rest);
                return Ok(());
            }
            rest = tail;
        }
        Ok(())
    }

    /// One step: logged, the console posted, then the event posted.
    fn event(&mut self, kind: EventKind, detail: &str) -> Result<(), Stop> {
        screen::log(&format!("{kind} {detail}"));
        self.console()?;
        let body = event::render(kind, detail);
        self.post(
            Report::Event,
            body.into_bytes(),
            "text/plain; charset=utf-8",
        )
    }

    fn screenshot(&mut self) -> Result<(), Stop> {
        if !self.http || !self.reporting {
            return Ok(());
        }
        match screen::capture() {
            Ok(body) => self.post(Report::Screenshot, body, "application/octet-stream"),
            Err(e) => {
                screen::log(&format!("no screenshot: {e}"));
                Ok(())
            }
        }
    }

    /// An error step with its screenshot.
    fn error(&mut self, detail: &str) -> Result<(), Stop> {
        self.event(EventKind::Error, detail)?;
        self.screenshot()
    }

    /// A fetch's own result, inside the outer `Err` of a lost clock.
    fn fetch(&mut self, loc: &Location, cap: u64) -> Result<Result<Vec<u8>, FetchError>, Stop> {
        let id = self.id;
        let http = |host, port, path: &str| -> Result<Result<Vec<u8>, FetchError>, Stop> {
            let r = http::exchange(id, Target::get(host, port, path), cap, None)?;
            Ok(r.map(|r| r.body).map_err(|f| f.error))
        };
        let tftp = |pxe, host, path: &str| -> Result<Result<Vec<u8>, FetchError>, Stop> {
            // A fetch has no enclosing end.
            let Some(gate) = rt::gate(u64::MAX)? else {
                return Ok(Err(FetchError::Ended));
            };
            net::tftp_fetch(&gate, pxe, host, path, cap)
        };
        let r = match loc {
            Location::Path(p) => match (self.http, id.pxe) {
                (true, _) => http(id.server, 80, p)?,
                (false, Some(pxe)) => tftp(pxe, id.server, p)?,
                (false, None) => Err(FetchError::Firmware("no transport", efi::UNSUPPORTED)),
            },
            Location::Http { host, port, path } if self.http => http(*host, *port, path)?,
            Location::Http { .. } => {
                Err(FetchError::Firmware("no HTTP transport", efi::UNSUPPORTED))
            }
            Location::Tftp { host, path } => match id.pxe {
                Some(pxe) => tftp(pxe, *host, path)?,
                None => Err(FetchError::Firmware("no TFTP transport", efi::UNSUPPORTED)),
            },
        };
        if let Ok(b) = &r {
            screen::log(&format!("fetched {} bytes", b.len()));
        }
        Ok(r)
    }
}

fn ip_text(ip: [u8; 4]) -> String {
    let mut s = String::new();
    let _ = write_ipv4(&mut s, ip);
    s
}

fn secure_boot() -> String {
    match rt::variable("SecureBoot", &efi::GLOBAL_VARIABLE) {
        Ok(Some(v)) if v == [1] => String::from("on"),
        Ok(Some(v)) if v == [0] => String::from("off"),
        Ok(Some(_)) => String::from("unknown"),
        Ok(None) => String::from("absent"),
        Err(s) => format!("unreadable({})", rt::status_text(s)),
    }
}

/// The SMBIOS 3 table when present and valid, else the 2.1 one (SPEC Start).
fn smbios_identity() -> fw::SystemIdentity {
    rt::smbios_table(&efi::SMBIOS3_TABLE, fw::SmbiosEntry::V3)
        .and_then(|t| fw::system_identity(&t))
        .or_else(|| {
            rt::smbios_table(&efi::SMBIOS_TABLE, fw::SmbiosEntry::V2)
                .and_then(|t| fw::system_identity(&t))
        })
        .unwrap_or_default()
}

fn started_detail(
    id: &Identity,
    transport: &str,
    clock: &str,
    ident: &fw::SystemIdentity,
) -> String {
    let st = rt::st();
    // SAFETY: the firmware vendor string of the system table.
    let vendor = unsafe { rt::ucs2_at(st.firmware_vendor, 128) };
    let rev = st.hdr.revision;
    let mut s = format!(
        "version={VERSION} mac={} server={} transport={transport} clock={clock} vendor=\"{}\" firmware-revision={:#x} uefi={}.{} secure-boot={}",
        route::mac_segment(&id.mac),
        ip_text(id.server),
        vendor.replace('"', "'"),
        st.firmware_revision,
        rev >> 16,
        rev & 0xffff,
        secure_boot(),
    );
    if let Some(u) = &ident.uuid {
        s.push_str(" uuid=");
        s.push_str(u);
    }
    if let Some(serial) = &ident.serial {
        s.push_str(" serial=");
        route::percent_encode(&mut s, serial);
    }
    match screen::modes() {
        Some(m) => {
            if let Some((w, h)) = m.current {
                let _ = write!(s, " gop-mode={w}x{h}");
            }
            let list: Vec<String> = m.list.iter().map(|(_, w, h)| format!("{w}x{h}")).collect();
            s.push_str(" gop-modes=");
            s.push_str(&list.join(","));
        }
        None => s.push_str(" gop=absent"),
    }
    s
}

/// How long past its `wait` the loader keeps a poll open.
const POLL_GRACE_MS: u64 = 5000;

/// Starts the menu's long-poll through a gate for the menu's deadline, so none starts once the
/// menu has ended (a menu whose timeout is 0 starts none); its bound is fixed from the gate's
/// reading.
fn start_poll(srv: &Server<'_>, menu: &Menu<'_>) -> Result<Option<Poll>, Stop> {
    if !srv.http || !srv.reporting {
        return Ok(None);
    }
    let Some(gate) = rt::gate(menu.deadline())? else {
        return Ok(None);
    };
    let now = gate.now();
    let wait = seconds_left(menu, now);
    let path = route::poll(&srv.id.mac, wait);
    Ok(
        match Exchange::start(
            gate,
            srv.id,
            Target::get(srv.id.server, 80, &path),
            MAX_POLL,
        ) {
            Ok(ex) => Some(Poll {
                ex,
                started: now,
                until: now.saturating_add(u64::from(wait) * 1000 + POLL_GRACE_MS),
            }),
            Err(e) => {
                screen::log(&format!("poll not started: {}", e.text()));
                None
            }
        },
    )
}

/// Shows the menu until it decides to boot an entry. Refusals are reported and the menu goes on.
/// The menu is a machine the loader event loop drives (`menurun`); every report made while it
/// runs is bounded by the menu's deadline, so neither a slow server nor a held key moves it.
fn run_menu<'d>(
    doc: &'d Document,
    menu: &mut Menu<'d>,
    srv: &mut Server<'_>,
    header: &str,
    now: u64,
) -> Result<(usize, Chosen), Stop> {
    screen::draw_menu(doc, &menu.view(now), header);
    let auto = doc
        .auto()
        .and_then(|(i, s)| doc.entry(i).map(|e| format!(" auto={} {s}", e.id)))
        .unwrap_or_default();
    srv.until = Some(menu.deadline());
    srv.event(
        EventKind::MenuShown,
        &format!(
            "entries={} timeout={}{auto}",
            doc.entries().len(),
            doc.timeout()
        ),
    )?;
    srv.until = Some(menu.deadline());
    srv.screenshot()?;
    let chosen = menu_loop(doc, menu, srv, header, now);
    srv.until = None;
    chosen
}

fn menu_loop<'d>(
    doc: &'d Document,
    menu: &mut Menu<'d>,
    srv: &mut Server<'_>,
    header: &str,
    now: u64,
) -> Result<(usize, Chosen), Stop> {
    let mut run = MenuRun::new(doc, menu, header, now);
    run.poll = start_poll(srv, run.menu)?;
    loop {
        if screen::console_due() {
            srv.until = Some(run.menu.deadline());
            srv.console()?;
        }
        // The menu's deadline encloses its keyboard and its poll; a key that moves it ends the
        // drive, which starts again here with the new one.
        let deadline = run.menu.deadline();
        match rt::drive(&mut run, deadline)? {
            MenuOut::Decided(Decision::Boot { entry, chosen }) => return Ok((entry, chosen)),
            MenuOut::Decided(Decision::Refused { entry, refusal }) => {
                let id = doc.entry(entry).map_or("", |e| e.id.as_str());
                screen::draw_menu(doc, &run.menu.view(run.now()), header);
                srv.until = Some(run.menu.deadline());
                srv.error(&format!("{} {id}", refusal.as_str()))?;
            }
            MenuOut::Capture => {
                srv.until = Some(run.menu.deadline());
                srv.screenshot()?;
                run.poll = start_poll(srv, run.menu)?;
            }
            MenuOut::PollAgain => run.poll = start_poll(srv, run.menu)?,
            MenuOut::Console | MenuOut::Moved => {}
            MenuOut::Refused(s) => {
                screen::log(&format!("menu wait refused: {}", rt::status_text(s)));
                return Ok((doc.default_index(), Chosen::Timeout));
            }
        }
    }
}

/// Boots the first local option the firmware lists. Returns only when none started, or when
/// the started image returned.
fn boot_local(srv: &mut Server<'_>) -> Result<Status, Stop> {
    let options = match boot::local_options() {
        Ok((options, unread)) => {
            for u in unread {
                screen::log(&format!("local-disk: {u}"));
            }
            options
        }
        Err(e) => {
            srv.error(&format!(
                "local-disk: {e}; returning to the firmware boot manager"
            ))?;
            return Ok(efi::NOT_FOUND);
        }
    };
    for opt in options {
        match boot::load_local(&opt) {
            Ok(loaded) => {
                srv.event(
                    EventKind::Chainload,
                    &format!("local-disk Boot{:04X} {}", opt.number, opt.description),
                )?;
                screen::release();
                let result = loaded.start();
                screen::init();
                let result = result?;
                screen::log(&format!("local-disk {result}"));
                return Ok(efi::NOT_FOUND);
            }
            Err(e) => screen::log(&format!("Boot{:04X} {}: {e}", opt.number, opt.description)),
        }
    }
    srv.error("local-disk: no option started; returning to the firmware boot manager")?;
    Ok(efi::NOT_FOUND)
}

/// Fetches, verifies and starts an EFI entry. Returns why it did not start, or that the image
/// returned.
fn boot_efi(srv: &mut Server<'_>, entry: &Entry) -> Result<String, Stop> {
    let Some(img) = &entry.efi else {
        return Ok(format!("{} has no efi image", entry.id));
    };
    let url = match &img.location {
        Location::Path(p) if srv.http => format!("http://{}{p}", ip_text(srv.id.server)),
        Location::Path(p) => format!("tftp://{}{p}", ip_text(srv.id.server)),
        other => format!("{other}"),
    };
    srv.event(
        EventKind::Fetch,
        &format!("{} {url} sha256={}", entry.id, sha256::to_hex(&img.sha256)),
    )?;
    let data = match srv.fetch(&img.location, MAX_IMAGE)? {
        Ok(d) => d,
        Err(e) => return Ok(format!("fetch {} {}", entry.id, e.text())),
    };
    // The image is started only when its digest is the document's.
    let actual = sha256::digest(&data);
    if actual != img.sha256 {
        srv.event(
            EventKind::HashMismatch,
            &format!(
                "{} {url} expected={} actual={} bytes={}",
                entry.id,
                sha256::to_hex(&img.sha256),
                sha256::to_hex(&actual),
                data.len()
            ),
        )?;
        return Ok(format!("{} refused: sha256 mismatch", entry.id));
    }
    let source = srv.id.device_path.as_ref();
    let Some(source) = source.and_then(|d| boot::source_path(d, &url)) else {
        return Ok(format!(
            "{} boot device path has more than one instance",
            entry.id
        ));
    };
    let loaded = match boot::load_buffer(&source, &data, &entry.cmdline) {
        Ok(l) => l,
        Err(e) => return Ok(format!("{} {e}", entry.id)),
    };
    // A clock lost while reporting means local disk, not this image: `?` releases `loaded`.
    srv.event(EventKind::Chainload, &format!("{} {url}", entry.id))?;
    screen::release();
    let result = loaded.start();
    screen::init();
    let result = result?;
    Ok(format!("{} {result}", entry.id))
}

fn fetch_menu(
    srv: &mut Server<'_>,
    ident: &fw::SystemIdentity,
) -> Result<Result<Vec<u8>, String>, Stop> {
    let mac = srv.id.mac;
    let cap = pxe_wire::doc::MAX_DOCUMENT as u64;
    if srv.http {
        let target = route::menu(&mac, ident.uuid.as_deref(), ident.serial.as_deref());
        let to = Target::get(srv.id.server, 80, &target);
        match http::exchange(srv.id, to, cap, None)? {
            Ok(r) => return Ok(Ok(r.body)),
            Err(e) if e.transport_failed() && srv.id.pxe.is_some() => {
                screen::log(&format!("menu over HTTP: {}; trying TFTP", e.text()));
                srv.http = false;
            }
            Err(e) => return Ok(Err(e.text())),
        }
    }
    let Some(pxe) = srv.id.pxe else {
        return Ok(Err(String::from("no transport for the menu")));
    };
    let Some(gate) = rt::gate(u64::MAX)? else {
        return Ok(Err(FetchError::Ended.text()));
    };
    Ok(net::tftp_fetch(
        &gate,
        pxe,
        srv.id.server,
        &route::menu(&mac, None, None),
        cap,
    )?
    .map_err(|e| e.text()))
}

/// No clock can be had, so no wait can be bounded: the loader says so on the screen and the
/// serial console (a network report would need a bound) and boots local disk at once.
fn no_clock(why: NoClock) -> Status {
    screen::log(&format!(
        "error no clock ({}); booting the local disk without reporting",
        why.as_str()
    ));
    let none = Identity {
        mac: [0; 6],
        server: [0; 4],
        station: None,
        device_path: None,
        pxe: None,
        tcp: None,
    };
    // Reporting is off, so nothing here waits and no second loss can come back.
    let mut srv = Server::new(&none, false);
    boot_local(&mut srv).unwrap_or(efi::NOT_FOUND)
}

/// The loader's work. `Err` is the loader stopping on the way (a lost clock, an unsettled
/// exchange): every wait returned it, every exchange in flight has been dropped by the time it
/// arrives here, and `efi_main` takes the outcome.
fn run() -> Result<Status, Stop> {
    screen::init();
    screen::log(&format!("agent-pxe loader {VERSION}"));
    let clock = rt::start_clock()?;
    match rt::clock_fallback() {
        Some(why) => screen::log(&format!("clock: firmware timer ({})", why.as_str())),
        None => screen::log(&format!("clock: {}", clock.name())),
    }
    let id = match net::identify() {
        Ok(id) => id,
        Err(e) => {
            screen::log(&format!("cannot find the server: {e}"));
            let none = Identity {
                mac: [0; 6],
                server: [0; 4],
                station: None,
                device_path: None,
                pxe: None,
                tcp: None,
            };
            let mut srv = Server::new(&none, false);
            return boot_local(&mut srv);
        }
    };
    let ident = smbios_identity();
    let mut srv = Server::new(&id, id.tcp.is_some());
    let detail = started_detail(&id, srv.transport(), clock.name(), &ident);
    srv.event(EventKind::LoaderStarted, &detail)?;
    // A server that cannot be reached over HTTP at all is reached over TFTP.
    if srv.unreachable && id.pxe.is_some() {
        screen::log("server does not answer HTTP; transport tftp");
        srv.http = false;
    }
    let doc = match fetch_menu(&mut srv, &ident)?
        .and_then(|b| Document::parse(&b).map_err(|e| format!("invalid: {e}")))
    {
        Ok(d) => d,
        Err(e) => {
            srv.error(&format!("menu {e}; booting the local disk"))?;
            return boot_local(&mut srv);
        }
    };
    match screen::set_video_mode(doc.video_mode()) {
        Ok(Some((w, h))) => screen::log(&format!("video mode {w}x{h}")),
        Ok(None) => {}
        Err(e) => srv.event(EventKind::Error, &format!("video-mode {e}; mode unchanged"))?,
    }
    let header = format!(
        "agent-pxe loader {VERSION}   {}   server {} ({})",
        route::mac_segment(&id.mac),
        ip_text(id.server),
        srv.transport()
    );
    // The menu's start: the one reading its deadlines are fixed from.
    let mut now = rt::now_ms();
    let mut menu = Menu::new(&doc, now);
    loop {
        let (index, chosen) = run_menu(&doc, &mut menu, &mut srv, &header, now)?;
        let Some(entry) = doc.entry(index) else {
            return boot_local(&mut srv);
        };
        srv.event(
            EventKind::EntryChosen,
            &format!("{} {} {}", entry.id, entry.kind.as_str(), chosen.as_str()),
        )?;
        let failure = match entry.kind {
            Kind::LocalDisk => return boot_local(&mut srv),
            Kind::Exit => {
                srv.event(EventKind::Chainload, "exit to the firmware boot manager")?;
                screen::release();
                return Ok(efi::SUCCESS);
            }
            Kind::Efi => boot_efi(&mut srv, entry)?,
            Kind::Linux => format!(
                "{} linux entries are not booted by this loader version",
                entry.id
            ),
        };
        srv.error(&failure)?;
        // The menu shown again: a reading after the reports and any image that returned.
        now = rt::now_ms();
        menu = Menu::reopen(&doc, now, menu.lifetime());
    }
}

/// UEFI image entry point.
///
/// # Safety
/// Called by the firmware with this image's handle and the system table.
#[unsafe(no_mangle)]
pub unsafe extern "efiapi" fn efi_main(image: Handle, system_table: *mut SystemTable) -> Status {
    rt::init(image, system_table, unsettled);
    let result = run();
    // An unsettled exchange outranks every outcome: the departure check comes before the result
    // is taken, and diverts to `unsettled`, which never returns.
    rt::depart();
    // The one place an outcome is taken for a stop, after `run` has dropped everything.
    let status = match result {
        Ok(status) => status,
        Err(Stop::NoClock(why)) => no_clock(why),
        Err(Stop::Unsettled) => unsettled(),
    };
    rt::depart();
    rt::stop_clock();
    status
}

/// An exchange's TCP4 child kept its tokens, whose event names `relay` in this image (SPEC
/// Waits and bounds, unsettled exchanges). The image must stay loaded, so this never returns:
/// it starts the first local option while the loader stays loaded, and resets warm if that
/// returns or there is none. The token events stay open; only the loader's own timers close.
fn unsettled() -> ! {
    screen::log(
        "error unsettled: a TCP4 child kept its tokens; the loader stays loaded and boots the local disk without reporting",
    );
    rt::stop_clock();
    let none = Identity {
        mac: [0; 6],
        server: [0; 4],
        station: None,
        device_path: None,
        pxe: None,
        tcp: None,
    };
    let mut srv = Server::new(&none, false);
    let _started = boot_local(&mut srv);
    screen::log("error unsettled: no local option kept the machine; resetting warm");
    // SAFETY: ResetSystem from the runtime services table; `EfiResetWarm` is 1 in
    // `EFI_RESET_TYPE` (section 8.5.1.1).
    unsafe {
        let rt_services = rt::st().runtime_services;
        ((*rt_services).reset_system)(
            efi::RESET_WARM,
            efi::ABORTED,
            0,
            core::ptr::null::<c_void>(),
        );
    }
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    screen::log(&format!("loader panic: {info}"));
    // A reset ends the boot visibly instead of hanging; the watchdog would do the same later.
    // SAFETY: ResetSystem from the runtime services table.
    unsafe {
        let rt_services = rt::st().runtime_services;
        ((*rt_services).reset_system)(0, efi::ABORTED, 0, core::ptr::null::<c_void>());
    }
    loop {
        core::hint::spin_loop();
    }
}
