//! Buffers whose size comes from outside the loader (a server's `Content-Length`, a TFTP size,
//! a graphics mode): allocated fallibly, so running out of firmware memory is an error the
//! loader reports, never an abort.

use alloc::vec::Vec;

/// A zeroed buffer of `len` bytes, or `None` when the allocator cannot provide it.
pub fn buffer(len: usize) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).ok()?;
    v.resize(len, 0);
    Some(v)
}

/// Memory kept free beside a large network buffer, for everything else the loader does.
pub const HEADROOM: usize = 32 << 20;
/// Buffers at most this large need no headroom check.
pub const SMALL: usize = 64 << 10;

/// A buffer for a network response of `len` bytes that is also an image the firmware will
/// copy: refused unless, with it held, another `len` bytes (`LoadImage`'s copy) and `HEADROOM`
/// can still be had. `Err(true)` when the buffer itself could not be had, `Err(false)` when
/// it could but would leave too little behind.
pub fn image_buffer(len: usize) -> Result<Vec<u8>, bool> {
    let buf = buffer(len).ok_or(true)?;
    if len > SMALL {
        let mut probe: Vec<u8> = Vec::new();
        probe
            .try_reserve_exact(len.saturating_add(HEADROOM))
            .map_err(|_| false)?;
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_the_allocator_cannot_give_are_refused() {
        assert_eq!(buffer(16).map(|b| b.len()), Some(16));
        assert_eq!(buffer(0).map(|b| b.len()), Some(0));
        assert!(buffer(usize::MAX).is_none());
        assert!(buffer(isize::MAX as usize).is_none());
        assert_eq!(image_buffer(16).map(|b| b.len()), Ok(16));
        assert_eq!(image_buffer(usize::MAX).map(|b| b.len()), Err(true));
    }
}
