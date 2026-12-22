//! Debian's installer as it is now. A point release of Debian deletes the files of the one
//! before, so nothing is pinned here: what is current is read from the archive's index, whose
//! signature is checked with the Debian keys this system's package brings.

use std::path::Path;

use guided_setup::{Error, Run, Step, System};
use pxe_wire::sha256::{digest, from_hex, to_hex};

const RELEASE: &str = "https://deb.debian.org/debian/dists/trixie";
const IMAGES: &str = "main/installer-amd64/current/images";
const KEYS: &str = "/usr/share/keyrings/debian-archive-keyring.gpg";
/// The directory every served file is under, and the tree of the installer in it.
pub(super) const SERVED: &str = "/srv/agent-pxe";
pub(super) const TREE: &str = "/srv/agent-pxe/debian-installer";
/// The hash of the archive the tree was unpacked from.
const MARK: &str = "/srv/agent-pxe/debian-installer.sha256";
const DOWNLOAD: &str = "/srv/agent-pxe/netboot.tar.gz";
const STAGING: &str = "/srv/agent-pxe/netboot";

/// The installer's boot files: one archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BootFiles {
    /// Debian's version, such as 13.8.
    pub(super) version: String,
    sha256: String,
    bytes: u64,
}

fn curl(sys: &mut dyn System, extra: &[&str], url: &str) -> guided_setup::Result<String> {
    let mut argv = vec![
        "curl",
        "--proto",
        "=https",
        "--tlsv1.2",
        "-fsSL",
        "--retry",
        "2",
        "--connect-timeout",
        "15",
        // A download that stands still for a minute has failed.
        "--speed-limit",
        "1000",
        "--speed-time",
        "60",
    ];
    argv.extend(extra);
    argv.push(url);
    sys.run(&argv)
        .map_err(|e| Error::new(format!("cannot fetch from deb.debian.org: {e}")))
}

fn hash(path: &Path) -> guided_setup::Result<String> {
    let bytes = std::fs::read(path).map_err(|e| Error::io(path, e))?;
    Ok(to_hex(&digest(&bytes)))
}

impl BootFiles {
    /// Whether an earlier run fetched some.
    pub(super) fn present(root: &Path) -> bool {
        under(root, MARK).is_file() && under(root, TREE).is_dir()
    }

    /// What Debian offers now, from its signed index.
    pub(super) fn current(sys: &mut dyn System) -> guided_setup::Result<BootFiles> {
        let dir = tempfile::tempdir().map_err(|e| Error::new(e.to_string()))?;
        let at = |name: &str| dir.path().join(name);
        let (signed, release, sums) = (at("InRelease"), at("Release"), at("SHA256SUMS"));
        let text = |p: &Path| std::fs::read_to_string(p).map_err(|e| Error::io(p, e));

        let signed = signed.to_string_lossy();
        curl(sys, &["-o", &signed], &format!("{RELEASE}/InRelease"))?;
        // gpgv fails when it lacks any one of the keys that signed; the older of the systems
        // this runs on lack the newest, so its status lines decide.
        let status = sys.run(&[
            "sh",
            "-c",
            r#"gpgv --status-fd 1 --keyring "$1" --output "$2" "$3" || true"#,
            "gpgv",
            KEYS,
            &release.to_string_lossy(),
            &signed,
        ])?;
        if !verified(&status) {
            return Err("the signature on Debian's index is not right; try again later, and do not go on if it stays so".into());
        }
        let release = text(&release)?;
        let version = field(&release, "Version").unwrap_or("13").to_owned();

        let url = format!("{RELEASE}/{IMAGES}/SHA256SUMS");
        curl(sys, &["-o", &sums.to_string_lossy()], &url)?;
        if listed(&release, &format!("{IMAGES}/SHA256SUMS")) != Some(&hash(&sums)?) {
            return Err(
                "Debian's servers are in the middle of an update; try again in an hour".into(),
            );
        }
        let sums = text(&sums)?;
        let sha256 = listed(&sums, "./netboot/netboot.tar.gz")
            .ok_or("Debian's index no longer lists its network installer")?
            .to_owned();
        let head = curl(sys, &["-I"], &archive())?;
        let bytes = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .find_map(|(_, v)| v.trim().parse().ok())
            .ok_or("deb.debian.org does not say how large its network installer is")?;
        Ok(BootFiles {
            version,
            sha256,
            bytes,
        })
    }
}

fn archive() -> String {
    format!("{RELEASE}/{IMAGES}/netboot/netboot.tar.gz")
}

fn under(root: &Path, path: &str) -> std::path::PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// Whether gpgv's status lines hold a good signature and no bad one.
fn verified(status: &str) -> bool {
    let has = |word: &str| {
        status
            .lines()
            .any(|l| l.split_whitespace().nth(1) == Some(word))
    };
    has("VALIDSIG") && !has("BADSIG")
}

fn field<'a>(release: &'a str, name: &str) -> Option<&'a str> {
    release
        .lines()
        .filter_map(|l| l.split_once(": "))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim())
}

/// The sha256 a `Release` or `SHA256SUMS` file lists for `path`.
fn listed<'a>(sums: &'a str, path: &str) -> Option<&'a str> {
    sums.lines()
        .filter_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            Some((*words.first()?, *words.last()?))
        })
        .find(|(hash, name)| *name == path && from_hex(hash).is_some())
        .map(|(hash, _)| hash)
}

impl Step for BootFiles {
    fn about(&self) -> String {
        format!(
            "fetch Debian {}'s network installer into {TREE} ({} MB from deb.debian.org, sha256 {})",
            self.version,
            self.bytes.div_ceil(1_000_000),
            self.sha256
        )
    }

    fn done(&self, root: &Path) -> bool {
        under(root, TREE).is_dir()
            && std::fs::read_to_string(under(root, MARK)).is_ok_and(|h| h.trim() == self.sha256)
    }

    fn run(&self, run: &mut Run<'_>) -> guided_setup::Result<()> {
        let [tree, mark, download, staging] = [TREE, MARK, DOWNLOAD, STAGING].map(Path::new);
        let at = |run: &Run<'_>, p: &Path| run.path(p).to_string_lossy().into_owned();
        run.take(download)?;
        run.take(staging)?;
        let file = at(run, download);
        curl(run.sys(), &["-o", &file], &archive())?;
        if hash(&run.path(download))? != self.sha256 {
            return Err(
                "the installer that arrived is not the one Debian signed; try again".into(),
            );
        }
        let into = run.path(staging);
        std::fs::create_dir(&into).map_err(|e| Error::io(&into, e))?;
        // The server's account reads these files, whatever root's umask is.
        run.sys().run(&[
            "tar",
            "-xzf",
            &file,
            "--no-same-owner",
            "--same-permissions",
            "-C",
            &into.to_string_lossy(),
            "./debian-installer",
        ])?;
        run.take(tree)?;
        let to = run.path(tree);
        std::fs::rename(into.join("debian-installer"), &to).map_err(|e| Error::io(&to, e))?;
        run.take(mark)?;
        let mark = run.path(mark);
        std::fs::write(&mark, format!("{}\n", self.sha256)).map_err(|e| Error::io(&mark, e))?;
        std::fs::remove_dir(&into).map_err(|e| Error::io(&into, e))?;
        std::fs::remove_file(&file).map_err(|e| Error::io(&file, e))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn one_good_signature_is_needed_and_a_bad_one_refuses() {
        let good = "[GNUPG:] GOODSIG 6E Debian\n[GNUPG:] VALIDSIG 4C 2026\n";
        // Ubuntu 24.04's keys know one of the three that sign Debian 13.
        assert!(verified(&format!("{good}[GNUPG:] NO_PUBKEY 78\n")));
        assert!(!verified("[GNUPG:] NO_PUBKEY 78\n"));
        assert!(!verified(&format!("{good}[GNUPG:] BADSIG 78 Debian\n")));
        assert!(!verified(""));
    }

    #[test]
    fn the_index_is_read_by_path_and_only_its_sha256() {
        let (md5, sha) = ("0".repeat(32), "a".repeat(64));
        let release = format!(
            "Origin: Debian\nVersion: 13.8\nMD5Sum:\n {md5}  80699 x/SHA256SUMS\nSHA256:\n {sha}  80699 x/SHA256SUMS\n"
        );
        assert_eq!(field(&release, "Version"), Some("13.8"));
        assert_eq!(listed(&release, "x/SHA256SUMS"), Some(sha.as_str()));
        assert_eq!(listed(&release, "SHA256SUMS"), None);
    }
}
