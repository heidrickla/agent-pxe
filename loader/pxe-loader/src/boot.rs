//! Starting the next image (SPEC Server and loader protocol, EFI chainload and Local disk).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::null_mut;

use pxe_loader::fw::{self, DevicePath};

use pxe_loader::drive::Stop;
use pxe_loader::image::{self, Released, Residency};

use crate::efi::{self, Handle, Status};
use crate::rt;

/// An image handle from `LoadImage`, owned by the loader until the firmware has released it
/// or the loader has unloaded it. Dropping it unloads an image the firmware still holds, and
/// the `LoadOptions` buffer is freed only when no loaded image can still read it.
pub struct Loaded {
    handle: Handle,
    options: Vec<u16>,
    /// What `StartImage` returned, once it has.
    returned: Option<Status>,
}

/// Words for what became of an image, in the `error` after it returned.
fn released_text(r: Released) -> String {
    match r {
        Released::ByFirmware => String::from("unloaded by the firmware"),
        Released::ByLoader => String::from("unloaded by the loader"),
        Released::Resident => String::from("left resident as a driver"),
        Released::Refused(s) => format!("unload refused ({}); left loaded", rt::status_text(s)),
        Released::Unknown(s) => format!(
            "residency unknown ({}); handle and options kept",
            rt::status_text(s)
        ),
    }
}

impl Loaded {
    fn new(handle: Handle, options: Vec<u16>) -> Loaded {
        Loaded {
            handle,
            options,
            returned: None,
        }
    }

    /// Whether the firmware still holds the image, asked of its handle database so a handle
    /// it freed is never dereferenced. A failed query is `Unknown`, never `Absent`.
    fn residency(&self) -> (Residency, Option<*mut efi::LoadedImage>) {
        match rt::handles(&efi::LOADED_IMAGE) {
            Err(s) => (Residency::Unknown(s), None),
            Ok(hs) if !hs.contains(&self.handle) => (Residency::Absent, None),
            Ok(_) => match rt::handle_protocol::<efi::LoadedImage>(self.handle, &efi::LOADED_IMAGE)
            {
                None => (Residency::Unknown(efi::UNSUPPORTED), None),
                Some(li) => {
                    // SAFETY: the loaded image protocol of an image the firmware holds.
                    let code = unsafe { (*li).image_code_type };
                    let driver =
                        matches!(code, efi::BOOT_SERVICES_CODE | efi::RUNTIME_SERVICES_CODE);
                    (Residency::Loaded { driver }, Some(li))
                }
            },
        }
    }

    /// `StartImage` through `rt::start_image`. Returns when the image exits, with what became
    /// of it; the outer `Err` is the loader stopping before it started, and drops the image.
    pub fn start(mut self) -> Result<String, Stop> {
        let mut size = 0usize;
        let mut data: *mut u16 = null_mut();
        let s = rt::start_image(self.handle, &mut size, &mut data)?;
        rt::free_pool(data.cast());
        self.returned = Some(s);
        let released = self.release();
        Ok(format!(
            "image returned {}; {}",
            rt::status_text(s),
            released_text(released)
        ))
    }

    /// Ends the loader's ownership. Runs once: `handle` is null afterwards.
    fn release(&mut self) -> Released {
        if self.handle.is_null() {
            return Released::ByFirmware;
        }
        let (before, _) = self.residency();
        let released =
            image::before_unload(before, self.returned, efi::is_error).unwrap_or_else(|| {
                // SAFETY: unloading an image this loader loaded, which is not running.
                let s = unsafe { (rt::bs().unload_image)(self.handle) };
                image::after_unload(s, self.residency().0, efi::is_error)
            });
        if released.keeps_options() {
            // The image may still read its LoadOptions, so the buffer outlives it.
            core::mem::forget(core::mem::take(&mut self.options));
        }
        self.handle = null_mut();
        released
    }
}

impl Drop for Loaded {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// `LoadImage`, taking ownership of any handle it returns: a handle that comes back with
/// `EFI_SECURITY_VIOLATION` (loaded, but platform policy forbids starting it) is unloaded.
fn load(boot_policy: bool, path: &DevicePath, image: Option<&[u8]>) -> Result<Loaded, String> {
    let mut handle: Handle = null_mut();
    let (buf, len) = image.map_or((core::ptr::null(), 0), |i| (i.as_ptr(), i.len()));
    // SAFETY: LoadImage with a complete device path and, when given, a buffer the loader owns.
    let s = unsafe {
        (rt::bs().load_image)(
            boot_policy,
            rt::image(),
            path.as_bytes().as_ptr(),
            buf.cast(),
            len,
            &raw mut handle,
        )
    };
    let owned = (!handle.is_null()).then(|| Loaded::new(handle, Vec::new()));
    if efi::is_error(s) {
        // Dropping `owned` unloads an image that was loaded but refused.
        drop(owned);
        return Err(format!("LoadImage {}", rt::status_text(s)));
    }
    owned.ok_or_else(|| String::from("LoadImage gave no handle"))
}

/// `LoadImage` from a verified buffer, with `source` as its device path and `cmdline` as its
/// `LoadOptions`. The caller has already checked the buffer's sha256.
pub fn load_buffer(source: &DevicePath, image: &[u8], cmdline: &str) -> Result<Loaded, String> {
    let mut loaded = load(false, source, Some(image))?;
    if !cmdline.is_empty() {
        let li = match loaded.residency() {
            (Residency::Loaded { .. }, Some(li)) => li,
            (r, _) => return Err(format!("new image not readable as loaded: {r:?}")),
        };
        loaded.options = fw::ucs2(cmdline);
        // SAFETY: the new image's loaded image protocol; `Loaded` keeps `options` alive for as
        // long as the image can read it.
        unsafe {
            (*li).load_options = loaded.options.as_ptr().cast_mut().cast();
            (*li).load_options_size = u32::try_from(loaded.options.len() * 2).unwrap_or(0);
        }
    }
    Ok(loaded)
}

/// The device path naming a fetched image: the boot device with a URI node for the source.
pub fn source_path(device_path: &DevicePath, url: &str) -> Option<DevicePath> {
    let uri = fw::node(fw::DP_MESSAGING, fw::MSG_URI, url.as_bytes())?;
    fw::append(device_path, &uri)
}

/// A boot option the local-disk walk may start.
pub struct LocalOption {
    pub number: u16,
    pub description: String,
    pub path: DevicePath,
}

/// `BootOrder` without inactive, hidden and non-local options, in order, and a line for each
/// option the firmware could not read or the loader refused as not local. An unreadable `BootOrder` is `Err`, not an empty list.
pub fn local_options() -> Result<(Vec<LocalOption>, Vec<String>), String> {
    let order = match rt::variable("BootOrder", &efi::GLOBAL_VARIABLE) {
        Ok(o) => o.unwrap_or_default(),
        Err(s) => return Err(format!("BootOrder unreadable ({})", rt::status_text(s))),
    };
    let mut out = Vec::new();
    let mut unread = Vec::new();
    for number in fw::boot_order(&order) {
        let bytes = match rt::variable(&format!("Boot{number:04X}"), &efi::GLOBAL_VARIABLE) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(s) => {
                unread.push(format!(
                    "Boot{number:04X} unreadable ({})",
                    rt::status_text(s)
                ));
                continue;
            }
        };
        let Some(opt) = fw::load_option(&bytes) else {
            unread.push(format!("Boot{number:04X} skipped: not a valid load option"));
            continue;
        };
        if !opt.bootable() {
            continue;
        }
        // Only a valid path whose every node is local (SPEC Local disk); a refused option is
        // logged with the node that refused it. The rest are tried by their first instance.
        let path = match fw::local_instance(&opt.paths) {
            Ok(path) => path,
            Err(why) => {
                unread.push(format!(
                    "Boot{number:04X} {} skipped: {why}",
                    opt.description
                ));
                continue;
            }
        };
        out.push(LocalOption {
            number,
            description: opt.description.clone(),
            path,
        });
    }
    Ok((out, unread))
}

/// Loads a local option. A path to a whole device or partition gets the removable-media file
/// on each file system under it, as the firmware's boot manager does.
pub fn load_local(opt: &LocalOption) -> Result<Loaded, String> {
    let mut candidates = alloc::vec![opt.path.clone()];
    if !fw::has_file_node(&opt.path) {
        let file = fw::file_node(fw::REMOVABLE_PATH).unwrap_or_default();
        let file_systems = rt::handles(&efi::SIMPLE_FILE_SYSTEM)
            .map_err(|s| format!("file systems unreadable ({})", rt::status_text(s)))?;
        for h in file_systems {
            if let Some(fs) = rt::handle_device_path(h)
                && fw::starts_with(&fs, &opt.path)
                && let Some(path) = fw::append(&fs, &file)
                && fw::local(&path).is_ok()
            {
                candidates.push(path);
            }
        }
    }
    let mut last = String::from("no file system under the option");
    for path in candidates {
        match load(true, &path, None) {
            Ok(l) => return Ok(l),
            Err(e) => last = e,
        }
    }
    Err(last)
}
