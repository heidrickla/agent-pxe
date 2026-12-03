//! End-to-end tests of the loader (PLAN milestone 14): OVMF in QEMU boots `pxe-loader.efi` over
//! PXE, and a test server here answers it.
//!
//! Each scenario runs in its own network namespace (`unshare -rn`) that holds only a loopback
//! interface. QEMU's user network gives the guest DHCP and TFTP and reaches this server at
//! 10.0.2.2:80 through the namespace's loopback, so no boot traffic reaches a real interface.
//! Serial output and the QMP monitor arrive on Unix sockets this program listens on; every wait
//! is an event with a deadline.
//!
//! ```sh
//! loader-e2e --loader pxe-loader.efi --testapp testapp.efi --work <dir> all
//! ```

#[cfg(target_os = "linux")]
mod run;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    run::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("loader-e2e runs on Linux (QEMU, OVMF and network namespaces)");
    std::process::ExitCode::FAILURE
}
