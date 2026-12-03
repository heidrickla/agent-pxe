//! What the loader does with an image it loaded once the image has returned or was never started
//! (SPEC EFI chainload): the decision only, so it is tested without firmware.
//!
//! Residency is a three-state answer. Only a firmware answer that the image's handle is gone
//! counts as unloaded; a query that failed is `Unknown`, and then the handle and the image's
//! `LoadOptions` are kept, never freed.

/// An `EFI_STATUS`.
pub type Status = usize;

/// Whether the firmware still holds an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Residency {
    /// Its handle carries the loaded image protocol; `driver` when its code is boot-services
    /// or runtime code.
    Loaded { driver: bool },
    /// The firmware's handle database no longer has it.
    Absent,
    /// The firmware could not say: the status of the query that failed.
    Unknown(Status),
}

/// What became of an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Released {
    /// The firmware unloaded it (an application that returned, UEFI 2.10 section 7.4 `Exit`).
    ByFirmware,
    /// The loader unloaded it with `UnloadImage`.
    ByLoader,
    /// A boot-services or runtime driver that started successfully stays resident.
    Resident,
    /// `UnloadImage` refused, or the image was still there after it.
    Refused(Status),
    /// The firmware could not say whether the image is still loaded.
    Unknown(Status),
}

impl Released {
    /// Whether a loaded image may still read its `LoadOptions`, so the buffer must be kept.
    pub fn keeps_options(self) -> bool {
        !matches!(self, Released::ByFirmware | Released::ByLoader)
    }
}

/// The first step: `None` means unload the image and ask again (`after_unload`).
/// `returned` is what `StartImage` returned, or `None` when it never ran.
pub fn before_unload(
    r: Residency,
    returned: Option<Status>,
    is_error: fn(Status) -> bool,
) -> Option<Released> {
    match r {
        Residency::Absent => Some(Released::ByFirmware),
        Residency::Unknown(s) => Some(Released::Unknown(s)),
        Residency::Loaded { driver: true } if returned.is_some_and(|s| !is_error(s)) => {
            Some(Released::Resident)
        }
        Residency::Loaded { .. } => None,
    }
}

/// After `UnloadImage` returned `unload`, with the residency asked again.
pub fn after_unload(unload: Status, r: Residency, is_error: fn(Status) -> bool) -> Released {
    match r {
        Residency::Unknown(s) => Released::Unknown(s),
        Residency::Loaded { .. } => Released::Refused(unload),
        Residency::Absent if is_error(unload) => Released::Refused(unload),
        Residency::Absent => Released::ByLoader,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ERR: Status = 1 << (usize::BITS - 1);

    fn is_error(s: Status) -> bool {
        s & ERR != 0
    }

    #[test]
    fn only_a_firmware_answer_releases() {
        assert_eq!(
            before_unload(Residency::Absent, Some(0), is_error),
            Some(Released::ByFirmware)
        );
        let unknown = before_unload(Residency::Unknown(ERR | 9), Some(0), is_error);
        assert_eq!(unknown, Some(Released::Unknown(ERR | 9)));
        assert!(unknown.unwrap().keeps_options());
        assert_eq!(
            before_unload(Residency::Loaded { driver: true }, Some(0), is_error),
            Some(Released::Resident)
        );
        assert!(Released::Resident.keeps_options());
        for (r, ret) in [
            (Residency::Loaded { driver: true }, Some(ERR | 1)),
            (Residency::Loaded { driver: true }, None),
            (Residency::Loaded { driver: false }, Some(0)),
            (Residency::Loaded { driver: false }, None),
        ] {
            assert_eq!(before_unload(r, ret, is_error), None, "{r:?} {ret:?}");
        }
    }

    #[test]
    fn unloading_is_confirmed_by_asking_again() {
        assert_eq!(
            after_unload(0, Residency::Absent, is_error),
            Released::ByLoader
        );
        assert!(!Released::ByLoader.keeps_options());
        assert_eq!(
            after_unload(ERR | 3, Residency::Absent, is_error),
            Released::Refused(ERR | 3)
        );
        assert_eq!(
            after_unload(0, Residency::Loaded { driver: false }, is_error),
            Released::Refused(0)
        );
        assert_eq!(
            after_unload(0, Residency::Unknown(ERR | 9), is_error),
            Released::Unknown(ERR | 9)
        );
        for r in [Released::Refused(0), Released::Unknown(0)] {
            assert!(r.keeps_options());
        }
    }
}
