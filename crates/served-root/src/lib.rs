//! Path confinement and content lookup shared by TFTP and HTTP.
//!
//! A request path is normalized by the SPEC path rules, offered to the dynamic [`Content`]
//! first, then looked up under the mounted roots, so both protocols serve the same files and
//! documents and neither can leave its root.
//!
//! Confinement holds during the open itself, not on a path checked beforehand: each root is
//! a directory handle taken at start, and files are opened relative to it (Linux: `openat2`
//! with `RESOLVE_BENEATH`; Windows: a walk that holds every directory it passes and follows
//! no reparse point).
//!
//! Serving is Linux only. The Windows walk is for tests on a developer's machine, never for
//! serving a network: it resolves each child by the root's saved path, so it does not hold
//! if a directory above the root is replaced while an open is under way, and a root on
//! Windows is refused unless [`RootOptions::allow_unconfined_dev_host`] is set.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

/// Why a path was not served. Refusals are TFTP error 2 and HTTP 403; the rest are not found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathError {
    /// Not UTF-8.
    NotUtf8,
    /// Holds a NUL byte.
    Nul,
    /// Holds a `..` component.
    Traversal,
    /// A component holds `:` (drive letters, alternate data streams).
    Colon,
    /// Resolves outside the root through a symbolic link (Windows: any reparse point).
    Escapes,
    /// Refused by the dynamic content.
    Refused,
    /// No such file, or several case-insensitive matches.
    NotFound,
    /// Exists but is not a regular file.
    NotRegular,
}

impl PathError {
    /// Whether this is a refusal (TFTP error 2, HTTP 403) rather than not found.
    pub fn is_refusal(&self) -> bool {
        !matches!(self, PathError::NotFound | PathError::NotRegular)
    }
}

impl core::fmt::Display for PathError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            PathError::NotUtf8 => "path is not UTF-8",
            PathError::Nul => "path holds a NUL",
            PathError::Traversal => "path holds a .. component",
            PathError::Colon => "path component holds a colon",
            PathError::Escapes => "path resolves outside the served root",
            PathError::Refused => "refused",
            PathError::NotFound => "not found",
            PathError::NotRegular => "not a regular file",
        })
    }
}

impl std::error::Error for PathError {}

/// Splits a request path into components by the SPEC path rules: UTF-8 without NUL, `/` and
/// `\` both separators, empty and `.` components dropped, `..` and `:` refused.
pub fn normalize(request: &[u8]) -> Result<Vec<String>, PathError> {
    let text = core::str::from_utf8(request).map_err(|_| PathError::NotUtf8)?;
    if text.contains('\0') {
        return Err(PathError::Nul);
    }
    let mut out = Vec::new();
    for component in text.split(['/', '\\']) {
        match component {
            "" | "." => {}
            ".." => return Err(PathError::Traversal),
            c if c.contains(':') => return Err(PathError::Colon),
            c => out.push(c.to_owned()),
        }
    }
    Ok(out)
}

/// A directory whose regular files may be served, held open from the start, so later
/// changes to the path that named it do not move it.
#[derive(Clone, Debug)]
pub struct ServedRoot {
    root: PathBuf,
    dir: Arc<File>,
}

/// An open regular file under a root.
#[derive(Debug)]
pub struct OpenFile {
    pub file: File,
    pub len: u64,
    pub modified: SystemTime,
    /// The root's path joined with the names opened, for messages.
    pub path: PathBuf,
}

/// How a root may be opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RootOptions {
    /// Allows a root on a host whose kernel cannot confine opens (Windows), for tests on a
    /// developer's machine only. Off, such a root is refused; on Linux it changes nothing.
    pub allow_unconfined_dev_host: bool,
}

impl ServedRoot {
    /// Opens the directory at `path` and holds it; refused on a host that cannot confine
    /// opens (see [`RootOptions`]).
    pub fn new(path: impl AsRef<Path>) -> io::Result<ServedRoot> {
        ServedRoot::with_options(path, RootOptions::default())
    }

    /// Opens the directory at `path` and holds it, under `options`.
    pub fn with_options(path: impl AsRef<Path>, options: RootOptions) -> io::Result<ServedRoot> {
        if !sys::CONFINED && !options.allow_unconfined_dev_host {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "serving files needs Linux; on a development host set allow_unconfined_dev_host",
            ));
        }
        let root = path.as_ref().canonicalize()?;
        let dir = sys::open_root(&root)?;
        if !dir.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "served root is not a directory",
            ));
        }
        Ok(ServedRoot {
            root,
            dir: Arc::new(dir),
        })
    }

    /// The canonical path the root had when it was opened.
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// Opens the regular file named by normalized components: exact match per component, then
    /// a single case-insensitive match. Names are chosen from directory listings; the open
    /// that follows is confined to the held root whatever changed in between, and the handle
    /// it returns is the one checked to be a regular file.
    pub fn open(&self, components: &[String]) -> Result<OpenFile, PathError> {
        let Some((last, dirs)) = components.split_last() else {
            return Err(PathError::NotRegular);
        };
        let mut walk = sys::Walk::new(&self.dir, &self.root);
        for component in dirs {
            let name = pick(walk.entries()?, component)?;
            walk.enter(name)?;
        }
        let name = pick(walk.entries()?, last)?;
        let (file, path) = walk.open(name)?;
        let meta = file.metadata().map_err(|_| PathError::NotFound)?;
        if !meta.is_file() {
            return Err(PathError::NotRegular);
        }
        Ok(OpenFile {
            len: meta.len(),
            modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            file,
            path,
        })
    }
}

/// What a request resolved to.
#[derive(Debug)]
pub enum Resource {
    File(OpenFile),
    Document {
        bytes: Vec<u8>,
        content_type: &'static str,
    },
}

/// A request as the dynamic content sees it.
#[derive(Clone, Debug)]
pub struct ContentRequest<'a> {
    pub components: &'a [String],
    /// Query pairs, decoded (HTTP only).
    pub query: &'a [(String, String)],
    pub peer: IpAddr,
}

/// The dynamic content's answer for one path.
#[derive(Debug)]
pub enum Lookup {
    /// A generated document.
    Document {
        bytes: Vec<u8>,
        content_type: &'static str,
    },
    /// Not dynamic: look in the mounted roots.
    Pass,
    NotFound,
    Refused,
}

/// Dynamic documents (per-MAC loader documents, generated configs, answer files), one
/// resolver for TFTP and HTTP. A lookup runs before a response's or transfer's end is
/// fixed, so no bound covers it: it must not block (no network waits).
pub trait Content: Send + Sync {
    fn lookup(&self, request: &ContentRequest<'_>) -> Lookup;
}

/// Content with no dynamic documents.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoContent;

impl Content for NoContent {
    fn lookup(&self, _request: &ContentRequest<'_>) -> Lookup {
        Lookup::Pass
    }
}

/// The served namespace: dynamic content first, then roots mounted at path prefixes.
#[derive(Clone)]
pub struct Site {
    mounts: Vec<(Vec<String>, ServedRoot)>,
    content: Arc<dyn Content>,
}

impl core::fmt::Debug for Site {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Site")
            .field("mounts", &self.mounts)
            .finish_non_exhaustive()
    }
}

impl Site {
    pub fn new(content: Arc<dyn Content>) -> Site {
        Site {
            mounts: Vec::new(),
            content,
        }
    }

    /// Mounts `root` at `prefix` (normalized like a request; empty for the top).
    pub fn mount(mut self, prefix: &str, root: ServedRoot) -> Result<Site, PathError> {
        let prefix = normalize(prefix.as_bytes())?;
        self.mounts.push((prefix, root));
        Ok(self)
    }

    /// Resolves one request path.
    pub fn open(
        &self,
        path: &[u8],
        query: &[(String, String)],
        peer: IpAddr,
    ) -> Result<Resource, PathError> {
        let components = normalize(path)?;
        let request = ContentRequest {
            components: &components,
            query,
            peer,
        };
        match self.content.lookup(&request) {
            Lookup::Document {
                bytes,
                content_type,
            } => {
                return Ok(Resource::Document {
                    bytes,
                    content_type,
                });
            }
            Lookup::NotFound => return Err(PathError::NotFound),
            Lookup::Refused => return Err(PathError::Refused),
            Lookup::Pass => {}
        }
        let (prefix, root) = self
            .mounts
            .iter()
            .filter(|(prefix, _)| components.starts_with(prefix))
            .max_by_key(|(prefix, _)| prefix.len())
            .ok_or(PathError::NotFound)?;
        let rest = components.get(prefix.len()..).unwrap_or_default();
        root.open(rest).map(Resource::File)
    }
}

/// The entry named `name` among `entries`: an exact match, else the one case-insensitive
/// match.
fn pick(entries: Vec<OsString>, name: &str) -> Result<OsString, PathError> {
    let lower = name.to_lowercase();
    let mut folded = Vec::new();
    for entry in entries {
        if entry.as_os_str() == name {
            return Ok(entry);
        }
        if entry.to_str().is_some_and(|n| n.to_lowercase() == lower) {
            folded.push(entry);
        }
    }
    match <[_; 1]>::try_from(folded) {
        Ok([only]) => Ok(only),
        Err(_) => Err(PathError::NotFound),
    }
}

#[cfg(target_os = "linux")]
mod sys {
    //! Every open is `openat2` from the held root with `RESOLVE_BENEATH`: the kernel refuses
    //! any resolution, through `..` or a symbolic link, that would leave the root, and an
    //! absolute link is refused outright.

    use std::ffi::OsString;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use rustix::fs::{Dir, Mode, OFlags, ResolveFlags, openat2};
    use rustix::io::Errno;

    use crate::PathError;

    /// Opens are confined by the kernel.
    pub(crate) const CONFINED: bool = true;

    pub(crate) fn open_root(root: &Path) -> io::Result<File> {
        let dir = File::from(rustix::fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        // Every open is confined by openat2; a root it cannot open is refused, with the
        // kernel's own answer.
        opened_beneath(&dir, Path::new("."), OFlags::DIRECTORY).map_err(|e| unconfined(root, e))?;
        Ok(dir)
    }

    /// Why a root cannot be served: the errno openat2 gave for it. ENOSYS is a kernel before
    /// 5.6, or a seccomp filter that refuses openat2 (systemd's `RestrictSUIDSGID=yes`, which
    /// `DynamicUser=yes` implies, answers every openat2 so, since it cannot read the mode).
    pub(crate) fn unconfined(root: &Path, e: Errno) -> io::Error {
        let errno = io::Error::from(e);
        let why = if e == Errno::NOSYS {
            "; ENOSYS is a kernel before 5.6 or a seccomp filter that refuses openat2, such as \
             systemd's RestrictSUIDSGID=yes (implied by DynamicUser=yes)"
        } else {
            ""
        };
        io::Error::new(
            errno.kind(),
            format!(
                "openat2 with RESOLVE_BENEATH on {}: {errno}{why}",
                root.display()
            ),
        )
    }

    fn beneath(root: &File, path: &Path, flags: OFlags) -> Result<OwnedFd, PathError> {
        opened_beneath(root, path, flags).map_err(|e| {
            if e == Errno::XDEV {
                PathError::Escapes
            } else {
                PathError::NotFound
            }
        })
    }

    /// One confined open, retried while the kernel answers EAGAIN; the errno otherwise.
    fn opened_beneath(root: &File, path: &Path, flags: OFlags) -> Result<OwnedFd, Errno> {
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        // A walk through `..` fails with EAGAIN when any rename or mount anywhere on the system
        // races it (openat2(2)); it is retried, a bounded number of times.
        let mut result = Err(Errno::AGAIN);
        for _ in 0..AGAIN_RETRIES {
            result = openat2(
                root,
                path,
                flags | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
            );
            if result.as_ref().err() != Some(&Errno::AGAIN) {
                break;
            }
        }
        result
    }

    /// Attempts at one open while the kernel answers EAGAIN.
    const AGAIN_RETRIES: usize = 64;

    /// The names chosen so far, relative to the root, and the directory they reach.
    pub(crate) struct Walk<'a> {
        root: &'a File,
        base: &'a Path,
        names: PathBuf,
        dir: Option<OwnedFd>,
    }

    impl<'a> Walk<'a> {
        pub(crate) fn new(root: &'a File, base: &'a Path) -> Walk<'a> {
            Walk {
                root,
                base,
                names: PathBuf::new(),
                dir: None,
            }
        }

        /// The names in the directory reached so far.
        pub(crate) fn entries(&self) -> Result<Vec<OsString>, PathError> {
            let dir = match &self.dir {
                Some(dir) => dir.as_fd(),
                None => self.root.as_fd(),
            };
            let entries = Dir::read_from(dir).map_err(|_| PathError::NotFound)?;
            Ok(entries
                .filter_map(Result::ok)
                .map(|e| std::ffi::OsStr::from_bytes(e.file_name().to_bytes()).to_owned())
                .filter(|n| n != "." && n != "..")
                .collect())
        }

        /// Opens the directory `name` beneath the root.
        pub(crate) fn enter(&mut self, name: OsString) -> Result<(), PathError> {
            self.names.push(name);
            self.dir = Some(beneath(self.root, &self.names, OFlags::DIRECTORY)?);
            Ok(())
        }

        /// Opens `name` in the directory reached. Non-blocking, so a FIFO put in a file's
        /// place is opened, found not regular and closed rather than waited on.
        pub(crate) fn open(mut self, name: OsString) -> Result<(File, PathBuf), PathError> {
            self.names.push(name);
            let fd = beneath(self.root, &self.names, OFlags::NONBLOCK)?;
            Ok((File::from(fd), self.base.join(&self.names)))
        }
    }
}

#[cfg(windows)]
mod sys {
    //! Windows has no `openat2` without unsafe code, so the walk opens each component by path
    //! without following reparse points, refuses any it meets, and holds every directory it
    //! passes without delete sharing, so none of them can be renamed or replaced until the
    //! file is open. The root is held the same way for the server's life, and refused if its
    //! own handle is a reparse point.
    //!
    //! Not guaranteed: each child is opened by the root's saved path, so a directory above
    //! the root replaced while an open is under way can redirect it. This is a development
    //! host's walk, for tests, never for serving a network (`CONFINED` is false).

    use std::ffi::OsString;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    use crate::PathError;

    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_SHARE_DELETE: u32 = 0x4;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    fn open_held(path: &Path, share: u32) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .share_mode(share)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    /// The walk does not confine opens against a swap above the root.
    pub(crate) const CONFINED: bool = false;

    /// Opens one component as itself; a reparse point of any tag (symbolic link, junction,
    /// app execution alias, cloud placeholder, anything else) is refused, read from the
    /// opened handle's own attributes.
    fn open_component(path: &Path, share: u32) -> Result<File, PathError> {
        let file = open_held(path, share).map_err(|_| PathError::NotFound)?;
        let meta = file.metadata().map_err(|_| PathError::NotFound)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(PathError::Escapes);
        }
        Ok(file)
    }

    /// Opens the root as itself; one whose handle is a reparse point (a junction swapped in
    /// after the path was resolved) is refused, as any component is.
    pub(crate) fn open_root(root: &Path) -> io::Result<File> {
        let dir = open_held(root, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
        if dir.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "served root is a reparse point",
            ));
        }
        Ok(dir)
    }

    /// The path reached and the directories held on the way.
    pub(crate) struct Walk {
        path: PathBuf,
        held: Vec<File>,
    }

    impl Walk {
        pub(crate) fn new(_root: &File, base: &Path) -> Walk {
            Walk {
                path: base.to_path_buf(),
                held: Vec::new(),
            }
        }

        pub(crate) fn entries(&self) -> Result<Vec<OsString>, PathError> {
            let entries = std::fs::read_dir(&self.path).map_err(|_| PathError::NotFound)?;
            Ok(entries.flatten().map(|e| e.file_name()).collect())
        }

        pub(crate) fn enter(&mut self, name: OsString) -> Result<(), PathError> {
            self.path.push(name);
            let dir = open_component(&self.path, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
            self.held.push(dir);
            Ok(())
        }

        /// Opens `name` in the directory reached; the file itself may be replaced later
        /// without disturbing the open handle.
        pub(crate) fn open(mut self, name: OsString) -> Result<(File, PathBuf), PathError> {
            self.path.push(name);
            let file = open_component(
                &self.path,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            )?;
            drop(self.held);
            Ok((file, self.path))
        }
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// A junction swapped in where the root's resolved path was is refused at the open.
    #[test]
    fn a_root_whose_handle_is_a_reparse_point_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let junction = dir.path().join("junction");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(made, "mklink /J");
        assert!(sys::open_root(&target).is_ok());
        let refused = sys::open_root(&junction).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used)]
mod linux_tests {
    use std::path::Path;

    use rustix::io::Errno;

    use super::sys;

    #[test]
    fn a_root_that_cannot_be_confined_reports_the_kernels_errno() {
        let root = Path::new("/srv/agent-pxe");
        let nosys = sys::unconfined(root, Errno::NOSYS).to_string();
        assert!(nosys.contains("/srv/agent-pxe"), "{nosys}");
        assert!(nosys.contains("os error 38"), "{nosys}");
        assert!(nosys.contains("seccomp"), "{nosys}");
        assert!(nosys.contains("RestrictSUIDSGID"), "{nosys}");
        let denied = sys::unconfined(root, Errno::ACCESS);
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        let denied = denied.to_string();
        assert!(denied.contains("os error 13"), "{denied}");
        assert!(!denied.contains("seccomp"), "{denied}");
    }
}
