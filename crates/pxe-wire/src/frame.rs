//! The loader's framebuffer post (SPEC HTTP routes, `POST /v1/boot/<mac>/screenshot`): width and
//! height as little-endian `u32`, then `width * height` pixels of four bytes in GOP order, blue,
//! green, red, reserved.

/// The largest post, matching the server's route cap.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;
/// Bytes before the pixels.
pub const HEADER: usize = 8;

/// The body length for a frame of this size, or `None` when it is empty or over `MAX_FRAME`.
pub fn body_len(width: u32, height: u32) -> Option<usize> {
    if width == 0 || height == 0 {
        return None;
    }
    let pixels = usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)?;
    let total = pixels.checked_add(HEADER)?;
    (total <= MAX_FRAME).then_some(total)
}

/// The header for a frame of this size, when `body_len` accepts it.
pub fn header(width: u32, height: u32) -> Option<[u8; HEADER]> {
    body_len(width, height)?;
    let mut h = [0u8; HEADER];
    let (w, rest) = h.split_at_mut(4);
    w.copy_from_slice(&width.to_le_bytes());
    rest.copy_from_slice(&height.to_le_bytes());
    Some(h)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub width: u32,
    pub height: u32,
    /// `width * height * 4` bytes, row by row from the top left.
    pub pixels: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Shorter than the header.
    Short,
    /// Zero size or over `MAX_FRAME`.
    Size,
    /// The pixel bytes do not match the stated size.
    Length,
}

pub fn parse(body: &[u8]) -> Result<Frame<'_>, FrameError> {
    let (head, pixels) = body.split_at_checked(HEADER).ok_or(FrameError::Short)?;
    let (w, h) = head.split_at(4);
    let width = u32::from_le_bytes(w.try_into().map_err(|_| FrameError::Short)?);
    let height = u32::from_le_bytes(h.try_into().map_err(|_| FrameError::Short)?);
    let len = body_len(width, height).ok_or(FrameError::Size)?;
    if len != body.len() {
        return Err(FrameError::Length);
    }
    Ok(Frame {
        width,
        height,
        pixels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn round_trip() {
        let mut body = Vec::from(header(3, 2).unwrap());
        body.extend((0u8..24).collect::<Vec<_>>());
        let f = parse(&body).unwrap();
        assert_eq!((f.width, f.height, f.pixels.len()), (3, 2, 24));
        assert_eq!(f.pixels.first(), Some(&0));
    }

    #[test]
    fn refusals() {
        assert_eq!(parse(&[1, 0, 0]), Err(FrameError::Short));
        let mut body = Vec::from(header(3, 2).unwrap());
        body.extend([0u8; 23]);
        assert_eq!(parse(&body), Err(FrameError::Length));
        let mut zero = Vec::from([0u8; 8]);
        zero.extend([0u8; 4]);
        assert_eq!(parse(&zero), Err(FrameError::Size));
        let mut huge = Vec::from(u32::MAX.to_le_bytes());
        huge.extend(u32::MAX.to_le_bytes());
        assert_eq!(parse(&huge), Err(FrameError::Size));
        assert_eq!(header(4096, 2160), None);
        assert!(header(2560, 1600).is_some());
    }
}
