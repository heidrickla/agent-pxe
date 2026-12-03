//! The Debian archive the end-to-end install reads from our HTTP at `/debian`.
//!
//! The indexes are Debian's own: `InRelease`, `Release` and `Release.gpg` from deb.debian.org,
//! verified with `sqv` against the trixie archive keys, and the `Packages` files checked
//! against the verified `Release`, so the guest verifies the archive as it would a mirror.
//! The pool is the netinst's files that match `Packages` (hard links, real files), plus the
//! udebs the netinst leaves out because its own initrd carries them (the storage drivers a
//! netboot installer needs), fetched from deb.debian.org and checked against `Packages`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::debian::sha256;
use crate::lab;

const ARCHIVE: &str = "https://deb.debian.org/debian";
const KEYRINGS: [&str; 2] = [
    "/usr/share/keyrings/debian-archive-trixie-stable.pgp",
    "/usr/share/keyrings/debian-archive-trixie-automatic.pgp",
];
/// Every component's indexes are served, though the pool holds only main: the installer
/// enables non-free-firmware on its own and reads each component's `Release`, `Packages` and
/// `Translation-en`, and a missing index stops it at a dialog.
const COMPONENTS: [&str; 4] = ["main", "contrib", "non-free", "non-free-firmware"];
const INDEX_FILES: [&str; 8] = [
    "binary-amd64/Packages.xz",
    "binary-amd64/Packages.gz",
    "binary-amd64/Release",
    "debian-installer/binary-amd64/Packages.xz",
    "debian-installer/binary-amd64/Packages.gz",
    "debian-installer/binary-amd64/Release",
    "i18n/Translation-en.xz",
    "i18n/Translation-en.bz2",
];
/// The two indexes read for the pool.
const POOL_INDEXES: [&str; 2] = [
    "main/binary-amd64/Packages.xz",
    "main/debian-installer/binary-amd64/Packages.xz",
];

/// The index paths served: each component's files that `Release` lists.
fn indexes(hashes: &BTreeMap<String, String>) -> Vec<String> {
    COMPONENTS
        .iter()
        .flat_map(|c| INDEX_FILES.iter().map(move |f| format!("{c}/{f}")))
        .filter(|p| hashes.contains_key(p))
        .collect()
}

fn fetch(path: &str, dest: &Path, bound: Duration) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    lab::run_bounded(
        "curl",
        &[
            "--proto",
            "=https",
            "--tlsv1.2",
            "-sSf",
            "-o",
            &dest.to_string_lossy(),
            &format!("{ARCHIVE}/{path}"),
        ],
        bound,
    )
    .map(|_| ())
}

fn link(src: &Path, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::hard_link(src, dest).map_err(|e| format!("{}: {e}", dest.display()))
}

/// The `SHA256` section of a verified `Release`: path to hash.
fn release_hashes(release: &str) -> BTreeMap<String, String> {
    let mut hashes = BTreeMap::new();
    let mut in_sha = false;
    for line in release.lines() {
        if line.starts_with("SHA256:") {
            in_sha = true;
        } else if !line.starts_with(' ') {
            in_sha = false;
        } else if in_sha {
            let mut f = line.split_whitespace();
            if let (Some(hash), Some(_size), Some(path)) = (f.next(), f.next(), f.next()) {
                hashes.insert(path.to_owned(), hash.to_owned());
            }
        }
    }
    hashes
}

/// Each stanza's `Filename` and `SHA256` in a `Packages` file.
fn packages(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for stanza in text.split("\n\n") {
        let mut file = None;
        let mut sha = None;
        for line in stanza.lines() {
            if let Some(v) = line.strip_prefix("Filename: ") {
                file = Some(v);
            } else if let Some(v) = line.strip_prefix("SHA256: ") {
                sha = Some(v);
            }
        }
        if let (Some(f), Some(s)) = (file, sha) {
            out.push((f.to_owned(), s.to_owned()));
        }
    }
    out
}

/// The archive under `dir`, built when absent.
pub(crate) fn mirror(netinst: &Path, dir: &Path) -> Result<PathBuf, String> {
    let root = dir.join("mirror");
    let complete = dir.join("mirror.complete");
    // The marker names the indexes the archive was built with; a changed list rebuilds it.
    let built_with = format!("{COMPONENTS:?} {INDEX_FILES:?}");
    if std::fs::read_to_string(&complete).is_ok_and(|t| t == built_with) && root.is_dir() {
        return Ok(root);
    }
    let staging = dir.join("mirror.staging");
    let _ = std::fs::remove_dir_all(&staging);
    let dists = staging.join("dists/trixie");
    for name in ["InRelease", "Release", "Release.gpg"] {
        fetch(
            &format!("dists/trixie/{name}"),
            &dists.join(name),
            Duration::from_mins(2),
        )?;
    }
    let verified = dir.join("mirror.Release.verified");
    let _ = std::fs::remove_file(&verified);
    let keys: Vec<&str> = KEYRINGS.iter().flat_map(|k| ["--keyring", *k]).collect();
    let inrelease = dists.join("InRelease").to_string_lossy().into_owned();
    let out = verified.to_string_lossy().into_owned();
    let mut args = vec!["--cleartext"];
    args.extend(&keys);
    args.extend(["--output", &out, &inrelease]);
    lab::run("sqv", &args)?;
    let release = dists.join("Release").to_string_lossy().into_owned();
    let signature = dists.join("Release.gpg").to_string_lossy().into_owned();
    let mut args = keys.clone();
    args.extend(["--signature-file", &signature, &release]);
    lab::run("sqv", &args)?;
    // Both signed forms are served (d-i reads Release and Release.gpg, apt InRelease); the
    // hashes come from Release, whose detached signature was just checked.
    let text = std::fs::read_to_string(&release).map_err(|e| e.to_string())?;
    let hashes = release_hashes(&text);
    for index in indexes(&hashes) {
        let index = index.as_str();
        let dest = dists.join(index);
        fetch(
            &format!("dists/trixie/{index}"),
            &dest,
            Duration::from_mins(5),
        )?;
        let want = hashes
            .get(index)
            .ok_or_else(|| format!("Release lists no {index}"))?;
        let got = sha256(&dest)?;
        if got != *want {
            return Err(format!("{index} sha256 {got}, Release says {want}"));
        }
        if index.ends_with("/Release") {
            continue;
        }
        // apt asks by hash when Release says Acquire-By-Hash.
        let by_hash = dest
            .parent()
            .ok_or("index without a directory")?
            .join("by-hash/SHA256")
            .join(want);
        link(&dest, &by_hash)?;
    }
    let (mut linked, mut fetched) = (0usize, 0usize);
    for index in POOL_INDEXES {
        let text = lab::run_bounded(
            "xz",
            &["-dc", &dists.join(index).to_string_lossy()],
            Duration::from_mins(2),
        )?;
        let udebs = index.contains("debian-installer");
        for (file, sha) in packages(&text) {
            let src = netinst.join(&file);
            let dest = staging.join(&file);
            if src.is_file() && sha256(&src)? == sha {
                link(&src, &dest)?;
                linked += 1;
            } else if udebs {
                fetch(&file, &dest, Duration::from_mins(5))?;
                let got = sha256(&dest)?;
                if got != sha {
                    return Err(format!("{file} sha256 {got}, Packages says {sha}"));
                }
                fetched += 1;
            }
        }
    }
    eprintln!("xtask: archive: {linked} files from the netinst, {fetched} udebs from {ARCHIVE}");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::rename(&staging, &root).map_err(|e| e.to_string())?;
    std::fs::write(&complete, &built_with).map_err(|e| e.to_string())?;
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::{packages, release_hashes};

    #[test]
    fn release_and_packages_are_read() {
        let release = "Codename: trixie\nMD5Sum:\n 00 1 main/x\nSHA256:\n aa 10 main/binary-amd64/Packages.xz\n bb 20 main/i18n/Translation-en\nNext: 1\n";
        let h = release_hashes(release);
        assert_eq!(
            h.get("main/binary-amd64/Packages.xz").map(String::as_str),
            Some("aa")
        );
        assert_eq!(h.len(), 2);
        let p = "Package: a\nFilename: pool/main/a/a.deb\nSHA256: 11\n\nPackage: b\nFilename: pool/main/b/b.udeb\nSHA256: 22\n";
        assert_eq!(
            packages(p),
            vec![
                ("pool/main/a/a.deb".to_owned(), "11".to_owned()),
                ("pool/main/b/b.udeb".to_owned(), "22".to_owned())
            ]
        );
    }
}
