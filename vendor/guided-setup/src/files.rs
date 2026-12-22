//! Writing files, directories and their owners so that a reader sees the old file or the new
//! one, never part of either, and no link planted in a service's own directory is followed.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};

use crate::system::euid;
use crate::{Error, Result};

/// Who owns a path, by name: looked up when it is written, so a package may make the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub user: String,
    pub group: String,
}

impl Owner {
    pub fn new(user: &str, group: &str) -> Self {
        Self {
            user: user.into(),
            group: group.into(),
        }
    }

    pub fn root() -> Self {
        Self::new("root", "root")
    }

    /// The ids in `<root>/etc/passwd` and `group`; `None` when this process may not give a
    /// file away (a test, not an installer).
    pub(crate) fn ids(&self, root: &Path) -> Result<Option<(u32, u32)>> {
        if euid() != Some(0) {
            return Ok(None);
        }
        let find = |file: &str, name: &str| -> Result<u32> {
            let path = root.join(file);
            let text = fs::read_to_string(&path).map_err(|e| Error::io(&path, e))?;
            text.lines()
                .map(|l| l.split(':').collect::<Vec<_>>())
                .find(|f| f.first() == Some(&name))
                .and_then(|f| f.get(2)?.parse().ok())
                .ok_or_else(|| Error::new(format!("{name} is not in {}", path.display())))
        };
        Ok(Some((
            find("etc/passwd", &self.user)?,
            find("etc/group", &self.group)?,
        )))
    }
}

/// `path` under `root`.
pub(crate) fn under(root: &Path, path: &Path) -> PathBuf {
    root.join(path.strip_prefix("/").unwrap_or(path))
}

/// The metadata of `p` itself; `None` only when nothing is there.
pub(crate) fn metadata(p: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(p) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(p, e)),
    }
}

/// Whether `p` has this mode and, where they are known, these owners.
pub(crate) fn has_access(m: &fs::Metadata, mode: u32, ids: Option<(u32, u32)>) -> bool {
    m.mode() & 0o7777 == mode && ids.is_none_or(|i| i == (m.uid(), m.gid()))
}

/// Eight random hex digits for a name nobody else uses.
pub(crate) fn random() -> Result<String> {
    let mut b = [0u8; 4];
    let source = Path::new("/dev/urandom");
    File::open(source)
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| Error::io(source, e))?;
    Ok(format!("{:08x}", u32::from_ne_bytes(b)))
}

fn parent(p: &Path) -> Result<&Path> {
    p.parent()
        .ok_or_else(|| Error::new(format!("{} has no directory", p.display())))
}

fn sync(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| Error::io(dir, e))
}

/// Writes `bytes` to `path` through a private temporary file beside it that already has the
/// owner and mode when it takes the name.
pub(crate) fn write(path: &Path, bytes: &[u8], mode: u32, ids: Option<(u32, u32)>) -> Result<()> {
    let dir = parent(path)?;
    let tmp = dir.join(format!(".setup-{}.tmp", random()?));
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        if let Some((uid, gid)) = ids {
            fchown(&f, Some(uid), Some(gid))?;
        }
        f.set_permissions(Permissions::from_mode(mode))?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(Error::io(path, e));
    }
    sync(dir)
}

/// Sets the owner and mode of `p` itself, refusing a symbolic link.
pub(crate) fn set_access(p: &Path, mode: u32, ids: Option<(u32, u32)>) -> Result<()> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => Error::new(format!("{} is a symbolic link", p.display())),
            _ => Error::io(p, e),
        })?;
    if let Some((uid, gid)) = ids {
        fchown(&f, Some(uid), Some(gid)).map_err(|e| Error::io(p, e))?;
    }
    f.set_permissions(Permissions::from_mode(mode))
        .map_err(|e| Error::io(p, e))
}

/// Removes a file, a link or a whole directory; nothing there is fine.
pub(crate) fn remove(p: &Path) -> Result<()> {
    let Some(m) = metadata(p)? else {
        return Ok(());
    };
    let gone = if m.is_dir() {
        fs::remove_dir_all(p)
    } else {
        fs::remove_file(p)
    };
    gone.map_err(|e| Error::io(p, e))
}

/// Puts `aside` back at `path`. Nothing at `aside` means an earlier undo already did.
pub(crate) fn put_back(aside: &Path, path: &Path) -> Result<()> {
    let Some(kept) = metadata(aside)? else {
        return Ok(());
    };
    if kept.is_dir() {
        remove(path)?;
    }
    fs::rename(aside, path).map_err(|e| Error::io(path, e))?;
    // Renaming one hard link over another of the same file leaves both.
    remove(aside)?;
    sync(parent(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_file_has_its_mode_and_leaves_no_temporary_one() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x");
        write(&p, b"one", 0o640, None).unwrap();
        write(&p, b"two", 0o600, None).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        assert!(has_access(&metadata(&p).unwrap().unwrap(), 0o600, None));
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
        assert!(write(&d.path().join("no/x"), b"", 0o600, None).is_err());
    }

    #[test]
    fn access_is_never_set_through_a_link() {
        let d = tempfile::tempdir().unwrap();
        let (target, link) = (d.path().join("t"), d.path().join("l"));
        write(&target, b"", 0o600, None).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let e = set_access(&link, 0o666, None).unwrap_err().to_string();
        assert!(e.contains("symbolic link"), "{e}");
        assert!(has_access(
            &metadata(&target).unwrap().unwrap(),
            0o600,
            None
        ));
    }

    #[test]
    fn putting_back_works_from_a_link_a_rename_or_twice() {
        let d = tempfile::tempdir().unwrap();
        let (p, aside) = (d.path().join("p"), d.path().join(".p.aside"));
        write(&p, b"old", 0o600, None).unwrap();
        fs::hard_link(&p, &aside).unwrap();
        // The run stopped before it wrote the new file: both names are one file.
        put_back(&aside, &p).unwrap();
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
        fs::hard_link(&p, &aside).unwrap();
        write(&p, b"new", 0o644, None).unwrap();
        put_back(&aside, &p).unwrap();
        put_back(&aside, &p).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"old");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }
}
