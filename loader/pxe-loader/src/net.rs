//! Who the loader is and how it reaches its server (SPEC Server and loader protocol, Start and
//! Transport): its MAC from the Simple Network Protocol, the server from the PXE mode or the HTTP
//! boot URI, the errors a fetch ends in, and TFTP through the PXE Base Code (HTTP is in
//! `http`).
//!
//! TFTP waits are the firmware's own retransmit bounds, under the loader's watchdog.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null, null_mut};

use pxe_loader::drive::Stop;
use pxe_loader::fw::DevicePath;
use pxe_loader::{fw, http1, mem};

use crate::efi::{self, Handle, PxeBaseCode};
use crate::rt::{self, Gate};

pub struct Identity {
    pub mac: [u8; 6],
    pub server: [u8; 4],
    /// The loader's address and mask when PXE configured them; HTTP boot leaves them to the
    /// firmware's default address.
    pub station: Option<([u8; 4], [u8; 4])>,
    /// The boot device's path; none only for the identities of the terminal local boots.
    pub device_path: Option<DevicePath>,
    pub pxe: Option<*mut PxeBaseCode>,
    /// The NIC's TCP4 service binding, for HTTP.
    pub tcp: Option<Handle>,
}

pub fn identify() -> Result<Identity, String> {
    let li: *mut efi::LoadedImage =
        rt::handle_protocol(rt::image(), &efi::LOADED_IMAGE).ok_or("no loaded image protocol")?;
    // SAFETY: the loaded image protocol of this image.
    let device = unsafe { (*li).device_handle };
    let device_path = rt::handle_device_path(device).ok_or("boot device has no device path")?;
    let snp_handle = rt::locate_device_path(&efi::SIMPLE_NETWORK, &device_path)
        .ok_or("no network interface under the boot device")?;
    let snp: *mut efi::SimpleNetwork = rt::handle_protocol(snp_handle, &efi::SIMPLE_NETWORK)
        .ok_or("no simple network protocol")?;
    // SAFETY: the SNP mode is valid while the protocol is installed.
    let mac = unsafe {
        let mode = (*snp).mode;
        if mode.is_null() {
            return Err(String::from("simple network protocol has no mode"));
        }
        let a = (*mode).current_address;
        [a[0], a[1], a[2], a[3], a[4], a[5]]
    };
    let tcp = rt::locate_device_path(&efi::TCP4_SERVICE_BINDING, &device_path);
    let pxe: Option<*mut PxeBaseCode> =
        rt::handle_protocol(device, &efi::PXE_BASE_CODE).or_else(|| {
            rt::locate_device_path(&efi::PXE_BASE_CODE, &device_path)
                .and_then(|h| rt::handle_protocol(h, &efi::PXE_BASE_CODE))
        });
    if let Some(p) = pxe {
        // SAFETY: the PXE mode is valid while the protocol is installed.
        let mode = unsafe { &*(*p).mode };
        let proxy = mode.flags.get(efi::PXE_PROXY_OFFER_RECEIVED) == Some(&1);
        let server = proxy
            .then(|| fw::siaddr(&mode.proxy_offer))
            .flatten()
            .or_else(|| fw::siaddr(&mode.dhcp_ack))
            .ok_or("no server address in the PXE offers")?;
        let ip: [u8; 4] = mode
            .station_ip
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .ok_or("station address")?;
        let mask: [u8; 4] = mode
            .subnet_mask
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .ok_or("subnet mask")?;
        return Ok(Identity {
            mac,
            server,
            station: Some((ip, mask)),
            device_path: Some(device_path),
            pxe,
            tcp,
        });
    }
    let uri = fw::uri(&device_path).ok_or("neither PXE nor an HTTP boot URI on the boot device")?;
    let server = pxe_wire::location::Location::parse(uri)
        .ok()
        .and_then(|l| match l {
            pxe_wire::location::Location::Http { host, .. } => Some(host),
            _ => None,
        })
        .ok_or("HTTP boot URI does not name an IPv4 server")?;
    Ok(Identity {
        mac,
        server,
        station: None,
        device_path: Some(device_path),
        pxe: None,
        tcp,
    })
}

#[derive(Debug)]
pub enum FetchError {
    /// The firmware refused an operation or the connection.
    Firmware(&'static str, efi::Status),
    /// A bound passed: what was being waited for.
    Timeout(&'static str),
    /// The connect token completed with this error status (`http1::connect_completion` says
    /// what it means for the transport).
    Connect(efi::Status),
    /// The 30 s connect phase ended with no connection.
    ConnectTimeout,
    /// The operation that owns this one ended before it could start (`rt::gate`).
    Ended,
    /// The server closed the connection before the whole response.
    Closed,
    /// A response head the loader does not accept.
    Response(http1::ParseError),
    Status(u16),
    TooLarge(u64),
    /// The firmware had no memory for a buffer of this many bytes.
    NoMemory(u64),
    /// A buffer of this many bytes would leave too little memory for its `LoadImage` copy and
    /// the loader's own work.
    NoHeadroom(u64),
}

impl FetchError {
    pub fn text(&self) -> String {
        match self {
            FetchError::Firmware(what, s) => format!("{what} {}", rt::status_text(*s)),
            FetchError::Timeout(what) => format!("timeout waiting for {what}"),
            FetchError::Connect(s) => format!("TCP4 connect {}", rt::status_text(*s)),
            FetchError::ConnectTimeout => String::from("timeout waiting for connection"),
            FetchError::Ended => String::from("not started: its enclosing operation ended"),
            FetchError::Closed => String::from("connection closed before the whole response"),
            FetchError::Response(e) => format!("bad response: {}", e.as_str()),
            FetchError::Status(code) => format!("HTTP status {code}"),
            FetchError::TooLarge(n) => format!("response of {n} bytes is over its cap"),
            FetchError::NoMemory(n) => format!("no memory for {n} bytes"),
            FetchError::NoHeadroom(n) => {
                format!("{n} bytes would leave too little memory to load and run them")
            }
        }
    }
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = Vec::from(s.as_bytes());
    v.push(0);
    v
}

/// TFTP through the PXE Base Code (`Mtftp`), at most `cap` bytes, admitted by `gate`. `Mtftp`
/// blocks with the firmware's own retransmit bounds and takes no timeout or event, so the
/// transfer's end is fixed from the gate's reading (`http1::TRANSFER_MAX_MS`) and each call goes
/// through `rt::blocking`, which keeps the watchdog over it and discards a result read at or
/// past it. The outer `Err` is the loader stopping.
pub fn tftp_fetch(
    gate: &Gate,
    pxe: *mut PxeBaseCode,
    server: [u8; 4],
    path: &str,
    cap: u64,
) -> Result<Result<Vec<u8>, FetchError>, Stop> {
    let name = cstr(path.trim_start_matches('/'));
    let mut ip = [0u8; 16];
    if let Some(d) = ip.get_mut(..4) {
        d.copy_from_slice(&server);
    }
    let end = gate.now().saturating_add(http1::TRANSFER_MAX_MS);
    let mut size = 0u64;
    // SAFETY: Mtftp size query with no buffer.
    let s = rt::blocking(end, || unsafe {
        ((*pxe).mtftp)(
            pxe,
            efi::TFTP_GET_FILE_SIZE,
            null_mut(),
            false,
            &raw mut size,
            null(),
            &raw const ip,
            name.as_ptr(),
            null::<c_void>(),
            false,
        )
    })?;
    let Ok(s) = s else {
        return Ok(Err(FetchError::Timeout("TFTP size")));
    };
    if efi::is_error(s) {
        return Ok(Err(FetchError::Firmware("TFTP size", s)));
    }
    if size > cap {
        return Ok(Err(FetchError::TooLarge(size)));
    }
    let Ok(total) = usize::try_from(size) else {
        return Ok(Err(FetchError::TooLarge(size)));
    };
    let mut buf = match mem::image_buffer(total.max(1)) {
        Ok(b) => b,
        Err(true) => return Ok(Err(FetchError::NoMemory(size))),
        Err(false) => return Ok(Err(FetchError::NoHeadroom(size))),
    };
    let mut got = size;
    let at = buf.as_mut_ptr();
    // SAFETY: Mtftp read into `buf` of `size` bytes.
    let s = rt::blocking(end, || unsafe {
        ((*pxe).mtftp)(
            pxe,
            efi::TFTP_READ_FILE,
            at.cast(),
            false,
            &raw mut got,
            null(),
            &raw const ip,
            name.as_ptr(),
            null::<c_void>(),
            false,
        )
    })?;
    let Ok(s) = s else {
        return Ok(Err(FetchError::Timeout("TFTP transfer")));
    };
    if efi::is_error(s) {
        return Ok(Err(FetchError::Firmware("TFTP read", s)));
    }
    buf.truncate(usize::try_from(got).unwrap_or(0).min(total));
    Ok(Ok(buf))
}
