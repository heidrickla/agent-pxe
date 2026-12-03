//! What the operator sees and what the loader logs: the menu screen, the log lines under it, the
//! console buffer posted to the server, framebuffer captures and the video mode.
//!
//! The screen is a grid of character cells. On the firmware's text console a cell is a `ConOut`
//! position. After a `video-mode` change the firmware's graphics console no longer matches the
//! framebuffer, so the loader detaches it and draws the same grid itself with the firmware's
//! system font (HII), and `ConOut` then reaches the serial port only.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::null_mut;

use pxe_loader::fw;
use pxe_loader::menu::View;
use pxe_wire::doc::{Document, VideoMode};
use pxe_wire::event::CONSOLE_FLUSH;
use pxe_wire::frame;

use crate::efi::{self, BltPixel, GraphicsOutput, HiiFont, TextOutput};
use crate::rt::{self, Global};

const LOG_LINES: usize = 6;
const NORMAL: usize = 0x07;
const HIGHLIGHT: usize = 0x70;
const FG: BltPixel = BltPixel {
    blue: 0xc0,
    green: 0xc0,
    red: 0xc0,
    reserved: 0,
};
const BG: BltPixel = BltPixel {
    blue: 0,
    green: 0,
    red: 0,
    reserved: 0,
};

enum Surface {
    Text,
    Pixels { font: *const HiiFont },
}

struct State {
    surface: Surface,
    cols: usize,
    rows: usize,
    log: VecDeque<String>,
    /// Console text not yet posted to the server.
    pending: String,
}

static STATE: Global<State> = Global::new(State {
    surface: Surface::Text,
    cols: 80,
    rows: 25,
    log: VecDeque::new(),
    pending: String::new(),
});

fn con_out() -> *mut TextOutput {
    rt::st().con_out
}

/// Starts on the firmware's text console, cleared.
pub fn init() {
    let out = con_out();
    let (mut cols, mut rows) = (80usize, 25usize);
    // SAFETY: ConOut is valid while boot services run.
    unsafe {
        let mode = (*out).mode;
        if !mode.is_null() {
            let m = usize::try_from((*mode).mode).unwrap_or(0);
            ((*out).query_mode)(out, m, &raw mut cols, &raw mut rows);
        }
        ((*out).enable_cursor)(out, false);
        ((*out).set_attribute)(out, NORMAL);
        ((*out).clear_screen)(out);
    }
    STATE.with(|s| {
        s.cols = cols.max(20);
        s.rows = rows.max(10);
    });
}

/// Logs a line: on screen under the menu, on `ConOut`, and into the console buffer.
pub fn log(line: &str) {
    STATE.with(|s| {
        s.pending.push_str(line);
        s.pending.push('\n');
        if s.log.len() == LOG_LINES {
            s.log.pop_front();
        }
        s.log.push_back(String::from(line));
        if matches!(s.surface, Surface::Pixels { .. }) {
            serial_line(line);
        }
        draw_log(s);
    });
}

/// Console text since the last post, when there is any.
pub fn take_console() -> Option<String> {
    STATE.with(|s| (!s.pending.is_empty()).then(|| core::mem::take(&mut s.pending)))
}

/// Puts unsent console text back in front of what was logged since it was taken.
pub fn keep_console(text: &str) {
    STATE.with(|s| s.pending.insert_str(0, text));
}

/// Whether the console buffer reached the size that triggers a post.
pub fn console_due() -> bool {
    STATE.with(|s| s.pending.len() >= CONSOLE_FLUSH)
}

fn serial_line(line: &str) {
    let mut units = fw::ucs2(line);
    units.pop();
    units.extend([u16::from(b'\r'), u16::from(b'\n'), 0]);
    let out = con_out();
    // SAFETY: ConOut with a NUL-terminated string.
    unsafe {
        ((*out).output_string)(out, units.as_ptr());
    }
}

fn put(s: &State, row: usize, col: usize, text: &str, highlight: bool) {
    if row >= s.rows || col >= s.cols {
        return;
    }
    let width = s.cols - col;
    let mut line: String = text.chars().take(width).collect();
    while line.chars().count() < width {
        line.push(' ');
    }
    // The last cell of the last row would scroll a text console.
    if row + 1 == s.rows {
        line.pop();
    }
    let units = fw::ucs2(&line);
    match s.surface {
        Surface::Text => {
            let out = con_out();
            // SAFETY: ConOut is valid; the position is inside its mode.
            unsafe {
                ((*out).set_cursor_position)(out, col, row);
                ((*out).set_attribute)(out, if highlight { HIGHLIGHT } else { NORMAL });
                ((*out).output_string)(out, units.as_ptr());
                ((*out).set_attribute)(out, NORMAL);
            }
        }
        Surface::Pixels { font } => {
            let Some(gop) = gop() else { return };
            let (fg, bg) = if highlight { (BG, FG) } else { (FG, BG) };
            let info = efi::FontDisplayInfo {
                foreground: fg,
                background: bg,
                font_info_mask: efi::FONT_INFO_SYS_FONT
                    | efi::FONT_INFO_SYS_SIZE
                    | efi::FONT_INFO_SYS_STYLE,
                font_style: 0,
                font_size: 0,
                font_name: [0],
            };
            let (w, h) = mode_size(gop);
            let mut image = efi::ImageOutput {
                width: u16::try_from(w).unwrap_or(u16::MAX),
                height: u16::try_from(h).unwrap_or(u16::MAX),
                screen: gop,
            };
            let mut image_ptr: *mut efi::ImageOutput = &raw mut image;
            // SAFETY: HII StringToImage drawing straight to the GOP screen.
            unsafe {
                ((*font).string_to_image)(
                    font,
                    efi::HII_OUT_FLAG_CLIP | efi::HII_DIRECT_TO_SCREEN,
                    units.as_ptr(),
                    &raw const info,
                    &raw mut image_ptr,
                    col * efi::GLYPH_WIDTH,
                    row * efi::GLYPH_HEIGHT,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                );
            }
        }
    }
}

fn draw_log(s: &State) {
    let first = s.rows.saturating_sub(LOG_LINES + 1);
    for i in 0..LOG_LINES {
        let text = s.log.get(i).map_or("", String::as_str);
        put(s, first + i, 0, text, false);
    }
}

fn clear(s: &State) {
    match s.surface {
        Surface::Text => {
            let out = con_out();
            // SAFETY: ConOut is valid.
            unsafe {
                ((*out).set_attribute)(out, NORMAL);
                ((*out).clear_screen)(out);
            }
        }
        Surface::Pixels { .. } => {
            if let Some(gop) = gop() {
                let (w, h) = mode_size(gop);
                let mut px = BG;
                // SAFETY: a video fill of the whole current mode.
                unsafe {
                    ((*gop).blt)(gop, &raw mut px, efi::BLT_VIDEO_FILL, 0, 0, 0, 0, w, h, 0);
                }
            }
        }
    }
}

/// Draws the whole menu: title, entries, the countdown or prompt, and the log.
pub fn draw_menu(doc: &Document, view: &View<'_>, header: &str) {
    STATE.with(|s| {
        clear(s);
        put(s, 0, 0, header, false);
        let selected = match view {
            View::List { selected, .. } => Some(*selected),
            View::Countdown { entry, .. } | View::Confirm { entry, .. } => Some(*entry),
        };
        for (i, e) in doc.entries().iter().enumerate() {
            let mark = if e.erases_disk { "  (erases disk)" } else { "" };
            let text = format!(" {}. {}{}", i + 1, e.label, mark);
            put(s, 2 + i, 2, &text, Some(i) == selected);
        }
        draw_status(s, doc, view);
        draw_log(s);
    });
}

/// Redraws only the countdown or prompt line.
pub fn draw_status_line(doc: &Document, view: &View<'_>) {
    STATE.with(|s| draw_status(s, doc, view));
}

fn draw_status(s: &State, doc: &Document, view: &View<'_>) {
    let row = 3 + doc.entries().len();
    let label = |i: usize| doc.entry(i).map_or("", |e| e.label.as_str());
    let text = match view {
        View::Countdown {
            entry,
            seconds_left,
        } => {
            format!(
                "Booting {} in {seconds_left} s. Press any key for the menu.",
                label(*entry)
            )
        }
        View::List { seconds_left, .. } => format!(
            "Up, Down and Enter, or a number. {} in {seconds_left} s.",
            label(doc.default_index())
        ),
        View::Confirm {
            entry,
            word,
            typed,
            seconds_left,
        } => format!(
            "{} erases the disk. Type {word} and Enter ({seconds_left} s): {typed}",
            label(*entry)
        ),
    };
    put(s, row, 2, &text, false);
}

/// Hands the screen back clean before another image runs.
pub fn release() {
    STATE.with(|s| {
        if matches!(s.surface, Surface::Text) {
            clear(s);
            let out = con_out();
            // SAFETY: ConOut is valid.
            unsafe {
                ((*out).enable_cursor)(out, true);
            }
        }
    });
}

/// The physical GOP: the instance on a handle with a device path, else whatever is located.
fn gop() -> Option<*mut GraphicsOutput> {
    gop_handle()
        .and_then(|h| rt::handle_protocol(h, &efi::GRAPHICS_OUTPUT))
        .or_else(|| rt::locate_protocol(&efi::GRAPHICS_OUTPUT))
}

fn gop_handle() -> Option<efi::Handle> {
    // A failed query leaves the located instance, the defined fallback in `gop`.
    rt::handles(&efi::GRAPHICS_OUTPUT)
        .ok()?
        .into_iter()
        .find(|&h| rt::handle_device_path(h).is_some())
}

/// The bytes of a mode information structure the loader reads: up to and including
/// `VerticalResolution`. An info the firmware sizes smaller is not read.
const MODE_INFO_READ: usize = core::mem::offset_of!(efi::ModeInfo, vertical_resolution) + 4;

fn mode_size(gop: *mut GraphicsOutput) -> (usize, usize) {
    // SAFETY: the GOP's mode and info stay valid until its next SetMode; the info is read only
    // when the firmware's `SizeOfInfo` covers the fields read.
    unsafe {
        let mode = (*gop).mode;
        if mode.is_null() || (*mode).info.is_null() || (*mode).size_of_info < MODE_INFO_READ {
            return (0, 0);
        }
        // Field reads through the pointer, not a reference to the whole structure.
        let info = (*mode).info;
        (
            usize::try_from((*info).horizontal_resolution).unwrap_or(0),
            usize::try_from((*info).vertical_resolution).unwrap_or(0),
        )
    }
}

/// The GOP modes as `<w>x<h>`, the current one, and their mode numbers.
pub struct Modes {
    pub list: Vec<(u32, u32, u32)>,
    pub current: Option<(u32, u32)>,
}

pub fn modes() -> Option<Modes> {
    let gop = gop()?;
    let mut list = Vec::new();
    // SAFETY: QueryMode for each mode number below MaxMode; the firmware allocates `info`.
    unsafe {
        let mode = (*gop).mode;
        if mode.is_null() {
            return None;
        }
        for n in 0..(*mode).max_mode.min(256) {
            let mut size = 0usize;
            let mut info: *mut efi::ModeInfo = null_mut();
            let st = ((*gop).query_mode)(gop, n, &raw mut size, &raw mut info);
            if !efi::is_error(st) && !info.is_null() {
                if size >= MODE_INFO_READ {
                    list.push((
                        n,
                        (*info).horizontal_resolution,
                        (*info).vertical_resolution,
                    ));
                }
                rt::free_pool(info.cast());
            }
        }
    }
    let (w, h) = mode_size(gop);
    let current = Some((u32::try_from(w).ok()?, u32::try_from(h).ok()?));
    Some(Modes { list, current })
}

/// Sets the document's `video-mode`. `Ok(None)` means the mode was already right.
pub fn set_video_mode(want: VideoMode) -> Result<Option<(u32, u32)>, String> {
    let target = match want {
        VideoMode::Unchanged => return Ok(None),
        VideoMode::Max => {
            let m = modes().ok_or("no graphics output")?;
            m.list
                .iter()
                .max_by_key(|(_, w, h)| u64::from(*w) * u64::from(*h))
                .copied()
                .ok_or("no graphics modes")?
        }
        VideoMode::Size { width, height } => {
            let m = modes().ok_or("no graphics output")?;
            m.list
                .iter()
                .find(|(_, w, h)| *w == width && *h == height)
                .copied()
                .ok_or_else(|| format!("{width}x{height} is not a listed mode"))?
        }
    };
    let (number, w, h) = target;
    let gop = gop().ok_or("no graphics output")?;
    if modes().and_then(|m| m.current) == Some((w, h)) {
        return Ok(None);
    }
    let font: *const HiiFont =
        rt::locate_protocol(&efi::HII_FONT).ok_or("no HII font to draw with")?;
    // The graphics console would keep drawing for the old mode, so it is detached first.
    if let Some(h) = gop_handle() {
        // SAFETY: disconnects the console drivers from the GOP handle; GOP itself stays.
        unsafe {
            (rt::bs().disconnect_controller)(h, null_mut(), null_mut());
        }
    }
    // SAFETY: SetMode with a number QueryMode listed.
    let st = unsafe { ((*gop).set_mode)(gop, number) };
    if efi::is_error(st) {
        return Err(format!("SetMode {}", rt::status_text(st)));
    }
    let (pw, ph) = mode_size(gop);
    STATE.with(|s| {
        s.surface = Surface::Pixels { font };
        s.cols = (pw / efi::GLYPH_WIDTH).max(20);
        s.rows = (ph / efi::GLYPH_HEIGHT).max(10);
    });
    Ok(Some((w, h)))
}

/// The framebuffer as a `frame` body: header, then BGRX pixels from `Blt`.
pub fn capture() -> Result<Vec<u8>, String> {
    let gop = gop().ok_or("no graphics output")?;
    let (w, h) = mode_size(gop);
    let (w32, h32) = (
        u32::try_from(w).map_err(|_| "width")?,
        u32::try_from(h).map_err(|_| "height")?,
    );
    let header = frame::header(w32, h32).ok_or_else(|| format!("{w}x{h} is over the frame cap"))?;
    let len = frame::body_len(w32, h32).ok_or("frame size")?;
    let mut body =
        pxe_loader::mem::buffer(len).ok_or_else(|| format!("no memory for a {w}x{h} frame"))?;
    body.get_mut(..frame::HEADER)
        .ok_or("frame")?
        .copy_from_slice(&header);
    let pixels = body.get_mut(frame::HEADER..).ok_or("frame")?;
    // SAFETY: `pixels` holds w * h BltPixels of four bytes, alignment 1.
    let st = unsafe {
        ((*gop).blt)(
            gop,
            pixels.as_mut_ptr().cast(),
            efi::BLT_VIDEO_TO_BLT_BUFFER,
            0,
            0,
            0,
            0,
            w,
            h,
            0,
        )
    };
    if efi::is_error(st) {
        return Err(format!("Blt {}", rt::status_text(st)));
    }
    Ok(body)
}
