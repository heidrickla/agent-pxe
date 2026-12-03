//! A tiny EFI application for the end-to-end tests: it writes one marker line with its load
//! options to the first serial port, then powers the machine off, or returns to its caller
//! when its options begin with `return`.
#![no_std]
#![no_main]

#[path = "../../pxe-loader/src/efi.rs"]
mod efi;

use core::ffi::c_void;
use core::ptr::null_mut;

use efi::{Handle, Status, SystemTable};

const COM1: u16 = 0x3f8;

fn outb(port: u16, value: u8) {
    // SAFETY: port I/O to the 16550 at COM1, which OVMF has initialized.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: port I/O to the 16550 at COM1.
    unsafe {
        core::arch::asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack, preserves_flags));
    }
    value
}

fn serial(bytes: &[u8]) {
    for &b in bytes {
        // Wait for the transmit holding register, a bounded number of reads.
        for _ in 0..100_000 {
            if inb(COM1 + 5) & 0x20 != 0 {
                break;
            }
        }
        outb(COM1, b);
    }
}

/// UEFI image entry point.
///
/// # Safety
/// Called by the firmware with this image's handle and the system table.
#[unsafe(no_mangle)]
pub unsafe extern "efiapi" fn efi_main(image: Handle, st: *mut SystemTable) -> Status {
    serial(b"\r\nAGENT-PXE-TESTAPP options=");
    let mut first = [0u8; 6];
    // SAFETY: the system table and this image's loaded image protocol, from the firmware.
    unsafe {
        let bs = &*(*st).boot_services;
        let mut li: *mut c_void = null_mut();
        let s = (bs.handle_protocol)(image, &efi::LOADED_IMAGE, &raw mut li);
        if !efi::is_error(s) && !li.is_null() {
            let li = &*li.cast::<efi::LoadedImage>();
            let units = usize::try_from(li.load_options_size / 2)
                .unwrap_or(0)
                .min(256);
            let p = li.load_options.cast::<u16>();
            for i in 0..units {
                let u = p.add(i).read_unaligned();
                if u == 0 {
                    break;
                }
                let b = u8::try_from(u)
                    .ok()
                    .filter(|b| *b == b' ' || b.is_ascii_graphic())
                    .unwrap_or(b'?');
                if let Some(f) = first.get_mut(i) {
                    *f = b;
                }
                serial(&[b]);
            }
        }
        serial(b"\r\nAGENT-PXE-TESTAPP end\r\n");
        if &first == b"return" {
            return efi::SUCCESS;
        }
        let rt = &*(*st).runtime_services;
        (rt.reset_system)(efi::RESET_SHUTDOWN, efi::SUCCESS, 0, core::ptr::null());
    }
    efi::SUCCESS
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
