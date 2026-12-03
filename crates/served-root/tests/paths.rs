//! Path rules and confinement.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use served_root::{
    Content, ContentRequest, Lookup, NoContent, PathError, Resource, RootOptions, ServedRoot, Site,
    normalize,
};

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

struct Tree {
    _dir: tempfile::TempDir,
    root: std::path::PathBuf,
}

/// A served root `srv/` beside a secret outside it.
/// A root on this host, allowed on a development host: these tests run on Windows too.
fn dev_root(path: impl AsRef<std::path::Path>) -> std::io::Result<ServedRoot> {
    ServedRoot::with_options(
        path,
        RootOptions {
            allow_unconfined_dev_host: true,
        },
    )
}

fn tree() -> Tree {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("srv");
    fs::create_dir_all(root.join("boot")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("dup")).unwrap();
    fs::write(root.join("boot/bcd"), b"bcd").unwrap();
    fs::write(root.join("etc/passwd"), b"inside").unwrap();
    fs::write(root.join("a.txt"), b"a").unwrap();
    fs::write(dir.path().join("x"), b"SECRET").unwrap();
    fs::write(dir.path().join("secret"), b"SECRET").unwrap();
    Tree { _dir: dir, root }
}

fn read(site: &Site, path: &[u8]) -> Result<Vec<u8>, PathError> {
    match site.open(path, &[], PEER)? {
        Resource::File(mut f) => {
            let mut v = Vec::new();
            f.file.read_to_end(&mut v).unwrap();
            assert_eq!(v.len() as u64, f.len);
            Ok(v)
        }
        Resource::Document { bytes, .. } => Ok(bytes),
    }
}

fn site(t: &Tree) -> Site {
    Site::new(Arc::new(NoContent))
        .mount("", dev_root(&t.root).unwrap())
        .unwrap()
}

#[test]
fn normalize_applies_the_rules() {
    assert_eq!(normalize(b"/a//./b\\c").unwrap(), vec!["a", "b", "c"]);
    assert_eq!(normalize(b"\\Boot\\BCD").unwrap(), vec!["Boot", "BCD"]);
    assert_eq!(normalize(b"").unwrap(), Vec::<String>::new());
    assert_eq!(normalize(b"../x"), Err(PathError::Traversal));
    assert_eq!(normalize(b"..\\x"), Err(PathError::Traversal));
    assert_eq!(normalize(b"a/../../x"), Err(PathError::Traversal));
    assert_eq!(normalize(b"a/.."), Err(PathError::Traversal));
    assert_eq!(normalize(b"C:x"), Err(PathError::Colon));
    assert_eq!(normalize(b"a/b:stream"), Err(PathError::Colon));
    assert_eq!(normalize(b"a\0b"), Err(PathError::Nul));
    assert_eq!(normalize(b"a\xffb"), Err(PathError::NotUtf8));
    assert_eq!(
        normalize(b"...").unwrap(),
        vec!["..."],
        "only exactly .. is traversal"
    );
}

#[test]
fn serves_regular_files_with_case_insensitive_fallback() {
    let t = tree();
    let s = site(&t);
    assert_eq!(read(&s, b"a.txt").unwrap(), b"a");
    assert_eq!(read(&s, b"\\Boot\\BCD").unwrap(), b"bcd");
    assert_eq!(
        read(&s, b"/etc/passwd").unwrap(),
        b"inside",
        "a leading separator stays inside the root"
    );
    assert_eq!(read(&s, b"boot").unwrap_err(), PathError::NotRegular);
    assert_eq!(read(&s, b"nope").unwrap_err(), PathError::NotFound);
    assert_eq!(read(&s, b"a.txt/x").unwrap_err(), PathError::NotFound);
    assert_eq!(read(&s, b"").unwrap_err(), PathError::NotRegular);
}

#[test]
fn two_case_insensitive_matches_are_not_found() {
    let t = tree();
    fs::write(t.root.join("dup/File"), b"1").unwrap();
    fs::write(t.root.join("dup/FILE"), b"2").unwrap();
    if fs::read_dir(t.root.join("dup")).unwrap().count() < 2 {
        return; // A case-insensitive filesystem holds only one of them.
    }
    let s = site(&t);
    assert_eq!(read(&s, b"dup/File").unwrap(), b"1", "exact match wins");
    assert_eq!(read(&s, b"dup/file").unwrap_err(), PathError::NotFound);
}

#[test]
fn traversal_never_reads_outside_the_root() {
    let t = tree();
    let s = site(&t);
    for (path, want) in [
        (&b"../x"[..], PathError::Traversal),
        (b"..\\x", PathError::Traversal),
        (b"a/../../x", PathError::Traversal),
        (b"boot/../../secret", PathError::Traversal),
        (b"C:x", PathError::Colon),
        (b"x\0", PathError::Nul),
    ] {
        let got = read(&s, path).unwrap_err();
        assert_eq!(got, want, "{path:?}");
        assert!(got.is_refusal());
    }
    assert_eq!(read(&s, b"x").unwrap_err(), PathError::NotFound);
    assert_eq!(read(&s, b"secret").unwrap_err(), PathError::NotFound);
}

#[cfg(target_os = "linux")]
#[test]
fn links_are_followed_only_beneath_the_root() {
    use std::os::unix::fs::symlink;
    let t = tree();
    let outside = t.root.parent().unwrap();
    symlink(outside.join("secret"), t.root.join("link")).unwrap();
    symlink(outside, t.root.join("up")).unwrap();
    symlink("../secret", t.root.join("dotdot")).unwrap();
    symlink("../a.txt", t.root.join("boot/inner")).unwrap();
    symlink(t.root.join("a.txt"), t.root.join("absolute")).unwrap();
    let s = site(&t);
    for path in [&b"link"[..], b"up/secret", b"dotdot", b"absolute"] {
        assert_eq!(read(&s, path).unwrap_err(), PathError::Escapes, "{path:?}");
    }
    assert_eq!(
        read(&s, b"boot/inner").unwrap(),
        b"a",
        "a relative link that stays inside the root is served"
    );
}

#[cfg(windows)]
#[test]
fn reparse_points_are_never_followed() {
    let t = tree();
    // Creating a symbolic link needs a privilege the test may not hold; a junction does not.
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(t.root.join("up"))
        .arg(t.root.parent().unwrap())
        .stdin(std::process::Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(made, "mklink /J");
    let s = site(&t);
    assert_eq!(read(&s, b"up/secret").unwrap_err(), PathError::Escapes);
}

/// A reparse point that is not a name surrogate (not a link or junction) is refused too.
/// Windows keeps app execution aliases (tag 0x8000001B) in the user's `WindowsApps` folder;
/// the test reads one where the host has any.
#[cfg(windows)]
#[test]
fn reparse_points_of_any_tag_are_refused() {
    let Some(apps) = std::env::var_os("LOCALAPPDATA")
        .map(|l| {
            std::path::PathBuf::from(l)
                .join("Microsoft")
                .join("WindowsApps")
        })
        .filter(|p| p.is_dir())
    else {
        eprintln!("SKIPPED: no WindowsApps folder on this host");
        return;
    };
    let Some(alias) = fs::read_dir(&apps)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.to_ascii_lowercase().ends_with(".exe"))
    else {
        eprintln!("SKIPPED: no app execution alias in {}", apps.display());
        return;
    };
    let s = Site::new(Arc::new(NoContent))
        .mount("", dev_root(&apps).unwrap())
        .unwrap();
    assert_eq!(
        read(&s, alias.as_bytes()).unwrap_err(),
        PathError::Escapes,
        "{alias}"
    );
}

struct Menu;

impl Content for Menu {
    fn lookup(&self, request: &ContentRequest<'_>) -> Lookup {
        match request.components {
            [v1, boot, _mac, menu] if v1 == "v1" && boot == "boot" && menu == "menu" => {
                Lookup::Document {
                    bytes: b"pxe-wire 1\n".to_vec(),
                    content_type: "text/plain",
                }
            }
            [v1, ..] if v1 == "v1" => Lookup::Refused,
            _ => Lookup::Pass,
        }
    }
}

#[test]
fn content_comes_first_then_mounts_by_prefix() {
    let t = tree();
    let s = Site::new(Arc::new(Menu))
        .mount("", dev_root(&t.root).unwrap())
        .unwrap()
        .mount("fs", dev_root(t.root.join("boot")).unwrap())
        .unwrap();
    assert_eq!(
        read(&s, b"/v1/boot/52:54:00:e2:e0:01/menu").unwrap_err(),
        PathError::Colon,
        "route MACs are hyphenated"
    );
    assert_eq!(
        read(&s, b"/v1/boot/52-54-00-e2-e0-01/menu").unwrap(),
        b"pxe-wire 1\n"
    );
    assert_eq!(read(&s, b"/v1/other").unwrap_err(), PathError::Refused);
    assert_eq!(
        read(&s, b"/fs/bcd").unwrap(),
        b"bcd",
        "the longest prefix wins"
    );
    assert_eq!(read(&s, b"/a.txt").unwrap(), b"a");
}

#[test]
fn a_root_must_be_a_directory() {
    let t = tree();
    assert!(dev_root(t.root.join("a.txt")).is_err());
    assert!(dev_root(t.root.join("missing")).is_err());
}

#[test]
fn files_come_from_the_root_held_at_start_not_from_its_path() {
    let t = tree();
    let s = site(&t);
    let moved = t.root.with_file_name("srv-moved");
    // Windows refuses to move a directory the server holds; elsewhere the move succeeds and
    // a different directory takes the root's path.
    if fs::rename(&t.root, &moved).is_ok() {
        fs::create_dir(&t.root).unwrap();
        fs::write(t.root.join("a.txt"), b"IMPOSTOR").unwrap();
        assert_ne!(read(&s, b"a.txt").ok().as_deref(), Some(&b"IMPOSTOR"[..]));
    }
}

/// A directory on the served path is exchanged with a link out of the root while files are
/// opened through it: no open may reach the outside file.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_swapped_for_an_outside_link_never_serves_outside() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let t = tree();
    let outside = t.root.parent().unwrap().join("out");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("bcd"), b"SECRET").unwrap();
    std::os::unix::fs::symlink(&outside, t.root.join("swap")).unwrap();
    let s = site(&t);
    let stop = Arc::new(AtomicBool::new(false));
    let swapper = {
        let stop = stop.clone();
        let root = t.root.clone();
        std::thread::spawn(move || {
            let mut swaps = 0u64;
            while !stop.load(Ordering::SeqCst) {
                rustix::fs::renameat_with(
                    rustix::fs::CWD,
                    root.join("boot"),
                    rustix::fs::CWD,
                    root.join("swap"),
                    rustix::fs::RenameFlags::EXCHANGE,
                )
                .unwrap();
                swaps += 1;
            }
            swaps
        })
    };
    let mut outside_reads = 0;
    let mut inside_reads = 0;
    for _ in 0..20_000 {
        match read(&s, b"boot/bcd") {
            Ok(v) if v == b"SECRET" => outside_reads += 1,
            Ok(_) => inside_reads += 1,
            Err(_) => {}
        }
    }
    stop.store(true, Ordering::SeqCst);
    let swaps = swapper.join().unwrap();
    assert!(swaps > 0);
    assert_eq!(
        outside_reads, 0,
        "{inside_reads} inside reads, {swaps} swaps"
    );
}

#[test]
fn a_root_off_linux_needs_the_development_switch() {
    let t = tree();
    let plain = ServedRoot::new(&t.root);
    if cfg!(target_os = "linux") {
        assert!(plain.is_ok());
    } else {
        assert_eq!(plain.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
    }
    assert!(dev_root(&t.root).is_ok());
}
