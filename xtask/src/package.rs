//! `cargo xtask package [--target <triple>] [--verify]` (PLAN milestone 22): the release tar
//! for the pxe VM. One `agent-pxe-<version>-<target>.tar.gz` holding the server binary, both
//! systemd units, the example configuration with its content templates, an example of the
//! ruleset the firewall unit renders, and `DEPLOY.md`; its sha256 printed and written beside it.
//! The tar is reproducible: sorted, owned by root, dated at the epoch, gzip without a name or
//! time. The binary is built in the `ship` profile (no debug information, symbols stripped) with
//! the host's paths remapped, and the tar is refused if any member or member header holds the
//! workspace root, the home directory, cargo's or rustup's home, or the user name as a path
//! component. `--verify` builds it twice at once, from copies of the tree under two roots with
//! two home directories, user names and target directories, and requires the two tars to be
//! byte-identical and clean of all of them. Each copy's build is this program again, given the
//! copy as `--root` and its target directory as `--targets`. The copies and their target
//! directories stay in `--scratch` (`package-verify` in the target directory by default), and a
//! later run writes only the files that changed, so cargo builds again only what they reach.
//! `--scratch` without `--verify` builds the first of the two copies alone: its paths are the
//! same wherever the workspace is, so what it built of the dependencies stays usable.
//!
//! Beside the tar, the same files as a Debian package, `agent-pxe_<architecture>.deb`: the
//! binary and the units under `/usr`, the system user, and the maintainer scripts of
//! `deploy/debian`. `agent-pxe setup` writes the configuration.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::debian::sha256;
use crate::lab;

/// The default target: static, so one binary runs on any `x86_64` Linux.
pub(crate) const DEFAULT_TARGET: &str = "x86_64-unknown-linux-musl";

/// Where a file of the tar comes from, under the workspace root, and where it goes in it.
const FILES: &[(&str, &str)] = &[
    ("deploy/agent-pxe.service", "systemd/agent-pxe.service"),
    (
        "deploy/agent-pxe-firewall.service",
        "systemd/agent-pxe-firewall.service",
    ),
    ("deploy/agent-pxe.sysusers", "systemd/agent-pxe.sysusers"),
    ("deploy/agent-pxe.toml", "etc/agent-pxe.toml"),
    ("deploy/grub.cfg.in", "etc/grub.cfg.in"),
    ("deploy/preseed.cfg.in", "etc/preseed.cfg.in"),
    ("deploy/protected.toml", "etc/protected.toml"),
    ("docs/DEPLOY.md", "DEPLOY.md"),
];

/// What the package needs on the host: the ruleset, setup's own commands, and what fetching and
/// checking Debian's installer takes.
const DEPENDS: &str =
    "nftables, iproute2, curl, ca-certificates, gpgv, debian-archive-keyring, systemd";

/// The two builds of `--verify`: a root below the scratch directory, a user name and a home.
/// The roots differ in depth and the names in length, so a path or name that reaches the
/// binary changes it.
const VERIFY_BUILDS: &[(&str, &str)] = &[
    ("a/agent-pxe", "pxeverifya"),
    ("second/tree/src/agent-pxe", "pxe-verify-second"),
];

/// Bytes that continue a path component: a mark followed by one of these is a longer name.
fn continues(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._+@-".contains(&b)
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// The cargo target directory this program was built in (`<dir>/debug/xtask`).
fn target_dir() -> Result<PathBuf, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    me.parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "no target directory above this program".to_owned())
}

/// The ruleset the firewall unit would render for the example configuration, with the
/// documentation address 192.0.2.1 standing in for the interface's own.
fn example_ruleset(root: &Path) -> Result<String, String> {
    let deploy = root.join("deploy");
    let text = std::fs::read_to_string(deploy.join("agent-pxe.toml")).map_err(|e| e.to_string())?;
    let config = agent_pxe::config::Config::parse(&text, &deploy)?;
    let address = |_: &str| Some(std::net::Ipv4Addr::new(192, 0, 2, 1));
    Ok(format!(
        "# An example: the unit renders the live ruleset from the interfaces' current addresses.\n{}",
        agent_pxe::firewall::expected(&config, &address)?
    ))
}

/// The build host's identifying paths, read from the environment now and never stored: the
/// workspace root, the home directory, cargo's and rustup's homes (each as given and as
/// resolved, when a link makes them differ), and the user name as a path component. Each with
/// the name a finding reports it by.
fn host_marks(root: &Path) -> Vec<(&'static str, String)> {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let home = var("HOME");
    let under_home = |d: &str| home.as_ref().map(|h| format!("{h}/{d}"));
    let mut paths = vec![(
        "the workspace root",
        Some(root.to_string_lossy().into_owned()),
    )];
    paths.push(("the home directory", home.clone()));
    paths.push((
        "cargo's home",
        var("CARGO_HOME").or_else(|| under_home(".cargo")),
    ));
    paths.push((
        "rustup's home",
        var("RUSTUP_HOME").or_else(|| under_home(".rustup")),
    ));
    let mut marks = Vec::new();
    for (what, path) in paths {
        let Some(path) = path else { continue };
        let path = path.trim_end_matches('/').to_owned();
        if let Ok(real) = std::fs::canonicalize(&path) {
            let real = real.to_string_lossy().into_owned();
            if real != path {
                marks.push((what, real));
            }
        }
        marks.push((what, path));
    }
    let user = var("USER").or_else(|| var("LOGNAME")).or_else(|| {
        home.as_deref()
            .and_then(|h| Path::new(h).file_name())
            .map(|n| n.to_string_lossy().into_owned())
    });
    if let Some(u) = user {
        marks.push(("the user name", format!("/{u}")));
    }
    marks
}

/// `rustc` flags mapping each host path to a fixed name; the deepest path is given last, as
/// the last matching prefix wins.
fn remaps(marks: &[(&'static str, String)]) -> String {
    let mut paths: Vec<(&str, &str)> = marks
        .iter()
        .filter(|(what, _)| *what != "the user name")
        .map(|(what, path)| {
            let to = match *what {
                "the workspace root" => "/build/agent-pxe",
                "cargo's home" => "/build/cargo",
                "rustup's home" => "/build/rustup",
                _ => "/build/home",
            };
            (path.as_str(), to)
        })
        .collect();
    paths.sort_by_key(|(p, _)| p.len());
    paths
        .iter()
        .map(|(from, to)| format!("--remap-path-prefix={from}={to}"))
        .collect::<Vec<_>>()
        .join("\x1f")
}

/// The marks found in `bytes`, by name. A mark counts only as whole path components: the byte
/// after it ends the component (`/`, a quote, NUL, the end of the data) and does not continue
/// a name, so `/root` does not match the preseed's `passwd/root-login` but does match a
/// string that ends in `/root`. A path counts only from its root: a cargo home of `/cargo` is
/// not in the remapped `/build/cargo`. The user name counts anywhere in a path.
///
/// The text's own search finds the candidates: it is optimized even in this unoptimized program.
/// A byte that is no text becomes a mark no path holds, so it ends a component as before.
fn found(bytes: &[u8], marks: &[(&'static str, String)]) -> Vec<&'static str> {
    let text = String::from_utf8_lossy(bytes);
    let ends = |i: Option<usize>| {
        i.and_then(|i| text.as_bytes().get(i))
            .is_none_or(|&b| !continues(b))
    };
    let mut out: Vec<&'static str> = Vec::new();
    for (what, m) in marks {
        let m = m.trim_end_matches('/');
        if m.is_empty() || out.contains(what) {
            continue;
        }
        let hit = text.match_indices(m).any(|(i, _)| {
            ends(Some(i + m.len())) && (*what == "the user name" || ends(i.checked_sub(1)))
        });
        if hit {
            out.push(what);
        }
    }
    out
}

/// A number in a tar header field: octal digits ended by NUL or space.
fn octal(field: &[u8]) -> Option<u64> {
    let digits: Vec<u8> = field
        .iter()
        .copied()
        .skip_while(|b| *b == b' ')
        .take_while(|b| (b'0'..=b'7').contains(b))
        .collect();
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(std::str::from_utf8(&digits).ok()?, 8).ok()
}

/// A text field of a tar header, up to its first NUL.
fn text(field: &[u8]) -> &[u8] {
    field.split(|b| *b == 0).next().unwrap_or_default()
}

/// What the headers of an uncompressed tar say that they must not: every member owned by 0:0
/// with no user or group name, dated at the epoch, and no extended (pax) header.
fn header_findings(tar: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(h) = tar.get(at..at + 512) {
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let field = |a: usize, b: usize| h.get(a..b).unwrap_or_default();
        let name = String::from_utf8_lossy(text(field(0, 100))).into_owned();
        let kind = field(156, 157).first().copied().unwrap_or(0);
        if kind == b'x' || kind == b'g' {
            out.push(format!("{name}: an extended header"));
        }
        for (what, a, b) in [("uid", 108, 116), ("gid", 116, 124), ("mtime", 136, 148)] {
            if octal(field(a, b)) != Some(0) {
                out.push(format!("{name}: {what} is not 0"));
            }
        }
        for (what, a, b) in [("user name", 265, 297), ("group name", 297, 329)] {
            let v = text(field(a, b));
            if !v.is_empty() {
                out.push(format!(
                    "{name}: {what} {} is recorded",
                    String::from_utf8_lossy(v)
                ));
            }
        }
        let Some(size) = octal(field(124, 136)) else {
            out.push(format!("{name}: an unreadable size"));
            break;
        };
        let blocks = usize::try_from(size.div_ceil(512)).unwrap_or(usize::MAX);
        at = at
            .saturating_add(512)
            .saturating_add(blocks.saturating_mul(512));
    }
    out
}

/// Refuses a tar whose members or headers hold any of `marks`.
fn scan(tar: &Path, marks: &[(&'static str, String)]) -> Result<(), String> {
    let members = output_bounded(
        "gzip",
        &["-dc", &tar.to_string_lossy()],
        Duration::from_mins(5),
    )?;
    let mut findings: Vec<String> = found(&members, marks)
        .into_iter()
        .map(str::to_owned)
        .collect();
    findings.extend(header_findings(&members));
    if findings.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} holds {}; the package is not shipped",
            tar.display(),
            findings.join(", ")
        ))
    }
}

/// A program's standard output as bytes, under `timeout`.
fn output_bounded(program: &str, args: &[&str], bound: Duration) -> Result<Vec<u8>, String> {
    let out = std::process::Command::new("timeout")
        .arg(bound.as_secs().max(1).to_string())
        .arg(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

/// Builds the package binary for `target` from the tree at `root` into the target directory
/// `targets`, stages the files and writes the tar and the Debian package; returns their paths.
fn build(
    root: &Path,
    targets: &Path,
    target: &str,
    marks: &[(&'static str, String)],
) -> Result<Vec<PathBuf>, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let flags = format!("CARGO_ENCODED_RUSTFLAGS={}", remaps(marks));
    lab::run_bounded(
        "env",
        &[
            &flags,
            &cargo,
            "build",
            "--quiet",
            "--locked",
            "--profile",
            "ship",
            "--package",
            "agent-pxe",
            "--bin",
            "agent-pxe",
            "--target",
            target,
        ],
        Duration::from_mins(30),
    )?;
    let binary = targets.join(target).join("ship/agent-pxe");
    let name = format!("agent-pxe-{}-{target}", env!("CARGO_PKG_VERSION"));
    let out = targets.join("package");
    let stage = out.join(&name);
    if stage.exists() {
        std::fs::remove_dir_all(&stage).map_err(|e| format!("{}: {e}", stage.display()))?;
    }
    // Modes are set here, not copied: a checkout on a Windows drive reads as executable.
    let place = |to: &str, from: &Path, mode: u32| -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt as _;
        let dest = stage.join(to);
        if let Some(dir) = dest.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        std::fs::copy(from, &dest).map_err(|e| format!("{}: {e}", from.display()))?;
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(mode))
            .map_err(|e| e.to_string())
    };
    place("bin/agent-pxe", &binary, 0o755)?;
    for (from, to) in FILES {
        place(to, &root.join(from), 0o644)?;
    }
    std::fs::write(stage.join("ruleset.example.nft"), example_ruleset(root)?)
        .map_err(|e| e.to_string())?;
    let tar = out.join(format!("{name}.tar.gz"));
    pack(&out, &name, &tar)?;
    // Nothing of the build host ships: the binary and every member, read back from the tar.
    scan(&tar, marks)?;
    let deb = deb(root, &out, &binary, target, marks)?;
    Ok(vec![tar, deb])
}

/// A reproducible tar of `name` under `dir`.
fn pack(dir: &Path, name: &str, tar: &Path) -> Result<(), String> {
    lab::run_bounded(
        "tar",
        &[
            "--format=gnu",
            "--sort=name",
            "--mtime=@0",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--mode=u+rwX,go+rX,go-w",
            "--use-compress-program=gzip -n",
            "-C",
            &dir.to_string_lossy(),
            "-cf",
            &tar.to_string_lossy(),
            name,
        ],
        Duration::from_mins(5),
    )
    .map(|_| ())
}

/// Debian's name for the architecture of `target`.
fn architecture(target: &str) -> Result<&'static str, String> {
    match target.split('-').next() {
        Some("x86_64") => Ok("amd64"),
        Some("aarch64") => Ok("arm64"),
        _ => Err(format!("no Debian architecture is known for {target}")),
    }
}

/// An ar archive of `members`, as a Debian package is one (deb(5)).
fn ar(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, bytes) in members {
        let size = bytes.len();
        out.extend(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
                0, 0, 0, 100_644
            )
            .bytes(),
        );
        out.extend(bytes);
        if size % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

/// The Debian package of the built `binary`; no version in its name, so that a link to the
/// latest release stays the same.
fn deb(
    root: &Path,
    out: &Path,
    binary: &Path,
    target: &str,
    marks: &[(&'static str, String)],
) -> Result<PathBuf, String> {
    let architecture = architecture(target)?;
    let stage = out.join("deb");
    if stage.exists() {
        std::fs::remove_dir_all(&stage).map_err(|e| format!("{}: {e}", stage.display()))?;
    }
    let read = |from: &str| std::fs::read(root.join(from)).map_err(|e| format!("{from}: {e}"));
    let program = std::fs::read(binary).map_err(|e| format!("{}: {e}", binary.display()))?;
    let kib = program.len().div_ceil(1024);
    let mut files = vec![("data/usr/bin/agent-pxe".to_owned(), program, 0o755)];
    for unit in ["agent-pxe.service", "agent-pxe-firewall.service"] {
        // The units name the paths of an install by hand.
        let text = String::from_utf8_lossy(&read(&format!("deploy/{unit}"))?)
            .replace("/usr/local/", "/usr/");
        let to = format!("data/usr/lib/systemd/system/{unit}");
        files.push((to, text.into_bytes(), 0o644));
    }
    for (from, to) in [
        (
            "deploy/agent-pxe.sysusers",
            "usr/lib/sysusers.d/agent-pxe.conf",
        ),
        ("docs/DEPLOY.md", "usr/share/doc/agent-pxe/DEPLOY.md"),
        ("LICENSE", "usr/share/doc/agent-pxe/copyright"),
    ] {
        files.push((format!("data/{to}"), read(from)?, 0o644));
    }
    for script in ["postinst", "prerm", "postrm"] {
        let text = read(&format!("deploy/debian/{script}"))?;
        files.push((format!("control/{script}"), text, 0o755));
    }
    let control = format!(
        "Package: agent-pxe\nVersion: {}\nArchitecture: {architecture}\n\
         Maintainer: heidrickla <6357770+heidrickla@users.noreply.github.com>\n\
         Installed-Size: {kib}\nDepends: {DEPENDS}\nSection: net\nPriority: optional\n\
         Homepage: https://github.com/heidrickla/agent-pxe\n\
         Description: network boot server beside an existing DHCP server\n \
         Boots the machines you list, and no others, into Debian's installer over the\n \
         network. Set it up with: sudo agent-pxe setup\n",
        env!("CARGO_PKG_VERSION")
    );
    files.push(("control/control".to_owned(), control.into_bytes(), 0o644));
    for (to, bytes, mode) in files {
        use std::os::unix::fs::PermissionsExt as _;
        let dest = stage.join(to);
        if let Some(dir) = dest.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        std::fs::write(&dest, bytes)
            .and_then(|()| std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(mode)))
            .map_err(|e| format!("{}: {e}", dest.display()))?;
    }
    let mut members = vec![("debian-binary", b"2.0\n".to_vec())];
    for (part, member) in [("control", "control.tar.gz"), ("data", "data.tar.gz")] {
        let tar = stage.join(member);
        pack(&stage.join(part), ".", &tar)?;
        scan(&tar, marks)?;
        let bytes = std::fs::read(&tar).map_err(|e| format!("{}: {e}", tar.display()))?;
        members.push((member, bytes));
    }
    let deb = out.join(format!("agent-pxe_{architecture}.deb"));
    std::fs::write(&deb, ar(&members)).map_err(|e| format!("{}: {e}", deb.display()))?;
    Ok(deb)
}

/// Writes `<tar>.sha256` beside the tar and returns the sum.
fn record_sum(tar: &Path) -> Result<String, String> {
    let sum = sha256(tar)?;
    let file = tar
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut side = tar.as_os_str().to_owned();
    side.push(".sha256");
    std::fs::write(PathBuf::from(side), format!("{sum}  {file}\n")).map_err(|e| e.to_string())?;
    Ok(sum)
}

/// Builds the package for `target` here; with `verify`, builds it twice from copies of the
/// tree under other roots, homes, user names and target directories, requires the tars to be
/// byte-identical, and ships the first; with `scratch` alone, builds and ships that first.
/// Returns the path and sha256 of the tar and the package.
/// `place` is another tree to build, with its target directory: a copy `--verify` made.
/// `scratch` is where the copies are.
pub(crate) fn run(
    target: &str,
    verify: bool,
    place: Option<(PathBuf, PathBuf)>,
    scratch: Option<PathBuf>,
) -> Result<Vec<(PathBuf, String)>, String> {
    let (root, targets) = match place {
        Some(place) => place,
        None => (root(), target_dir()?),
    };
    if !verify && scratch.is_none() {
        return build(&root, &targets, target, &host_marks(&root))?
            .into_iter()
            .map(|f| record_sum(&f).map(|sum| (f, sum)))
            .collect();
    }
    let scratch = scratch.unwrap_or_else(|| targets.join("package-verify"));
    let copies = VERIFY_BUILDS.iter().take(if verify { 2 } else { 1 });
    build_copies(&root, &targets, &scratch, target, copies)
}

/// Makes `copy` hold `files` of `root` and nothing else, leaving a file that is already as it
/// should be untouched: cargo takes a source as changed by its time.
fn sync_copy(root: &Path, files: &[PathBuf], copy: &Path) -> Result<(), String> {
    if copy.exists() {
        for old in tree_files(copy)?.iter().filter(|f| !files.contains(f)) {
            let old = copy.join(old);
            std::fs::remove_file(&old).map_err(|e| format!("{}: {e}", old.display()))?;
        }
    }
    for f in files {
        let (from, to) = (root.join(f), copy.join(f));
        let bytes = std::fs::read(&from).map_err(|e| format!("{}: {e}", from.display()))?;
        if std::fs::read(&to).is_ok_and(|old| old == bytes) {
            continue;
        }
        if let Some(dir) = to.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        std::fs::write(&to, bytes).map_err(|e| format!("{}: {e}", to.display()))?;
    }
    Ok(())
}

/// The builds of `copies` under `scratch`, compared and scanned.
fn build_copies(
    root: &Path,
    targets: &Path,
    scratch: &Path,
    target: &str,
    copies: impl Iterator<Item = &'static (&'static str, &'static str)>,
) -> Result<Vec<(PathBuf, String)>, String> {
    let files = tree_files(root)?;
    let homes = scratch.join("homes");
    if homes.exists() {
        std::fs::remove_dir_all(&homes).map_err(|e| format!("{}: {e}", homes.display()))?;
    }
    // Every root, home and user name involved, the invoking one included.
    let mut marks = host_marks(root);
    let mut places = Vec::new();
    for (i, (place, user)) in copies.enumerate() {
        let copy = scratch.join("trees").join(place);
        sync_copy(root, &files, &copy)?;
        let home = homes.join(i.to_string()).join(user);
        let built = scratch.join(format!("target{i}"));
        marks.push(("a verify root", copy.to_string_lossy().into_owned()));
        marks.push(("a verify home", home.to_string_lossy().into_owned()));
        marks.push((
            "a verify target directory",
            built.to_string_lossy().into_owned(),
        ));
        marks.push(("a verify user name", format!("/{user}")));
        places.push((copy, home, *user, built));
    }
    let builds = std::thread::scope(|s| {
        let running: Vec<_> = places
            .iter()
            .map(|(copy, home, user, built)| {
                s.spawn(move || build_as(copy, home, user, built, target))
            })
            .collect();
        running
            .into_iter()
            .map(|b| b.join().map_err(|_| "a verify build panicked".to_owned())?)
            .collect::<Result<Vec<_>, String>>()
    })?;
    let first = builds.first().ok_or("no copy was built")?;
    let second = builds.last().unwrap_or(first);
    first
        .iter()
        .zip(second)
        .map(|(a, b)| same(a, b, targets, &marks))
        .collect()
}

/// Requires the two builds' file to be byte-identical and free of `marks`, and ships the first.
fn same(
    first: &Path,
    second: &Path,
    targets: &Path,
    marks: &[(&'static str, String)],
) -> Result<(PathBuf, String), String> {
    // The package's own tars were each scanned as they were made, and `ar` adds only sizes.
    if first.extension().is_some_and(|e| e == "gz") {
        // Without `--verify` both are the one build's.
        let mut tars = vec![first, second];
        tars.dedup();
        for tar in tars {
            scan(tar, marks)?;
        }
    }
    let a = std::fs::read(first).map_err(|e| format!("{}: {e}", first.display()))?;
    let b = std::fs::read(second).map_err(|e| format!("{}: {e}", second.display()))?;
    if a != b {
        let at = a
            .iter()
            .zip(&b)
            .position(|(x, y)| x != y)
            .unwrap_or(a.len().min(b.len()));
        return Err(format!(
            "the two builds differ ({} and {} bytes, first at byte {at}): {} {} against {} {}",
            a.len(),
            b.len(),
            sha256(first)?,
            first.display(),
            sha256(second)?,
            second.display()
        ));
    }
    let out = targets.join("package");
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let shipped = out.join(first.file_name().ok_or("a file without a name")?);
    std::fs::copy(first, &shipped).map_err(|e| format!("{}: {e}", shipped.display()))?;
    let sum = record_sum(&shipped)?;
    Ok((shipped, sum))
}

/// Top-level entries of the tree that are not build inputs: build output, the loader's own
/// workspace, git's store and the ignored `/agent-pxe/` scratch.
const NOT_INPUTS: &[&str] = &[".git", "target", "loader", "agent-pxe"];

/// The tree's files, relative to `root`, read from the directory itself so an extracted tree
/// without git verifies the same as a checkout: every regular file except under
/// `NOT_INPUTS` and the ignored `*.pending-snap` and `*.profraw`.
fn tree_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut dirs = vec![PathBuf::new()];
    while let Some(rel) = dirs.pop() {
        let dir = root.join(&rel);
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if rel.as_os_str().is_empty() && NOT_INPUTS.contains(&name.as_ref()) {
                continue;
            }
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            let path = rel.join(entry.file_name());
            if kind.is_dir() {
                dirs.push(path);
            } else if kind.is_file()
                && !name.ends_with(".pending-snap")
                && !name.ends_with(".profraw")
            {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Runs this program's `package` on the copy at `root`, as `user` with `home`, building into
/// `targets`, offline; cargo's and rustup's homes are reached through links in `home`.
fn build_as(
    root: &Path,
    home: &Path,
    user: &str,
    targets: &Path,
    target: &str,
) -> Result<Vec<PathBuf>, String> {
    use std::os::unix::fs::symlink;
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let real_home = var("HOME").ok_or("HOME is not set")?;
    let cargo_home = var("CARGO_HOME").unwrap_or_else(|| format!("{real_home}/.cargo"));
    let rustup_home = var("RUSTUP_HOME").unwrap_or_else(|| format!("{real_home}/.rustup"));
    std::fs::create_dir_all(home).map_err(|e| e.to_string())?;
    symlink(&cargo_home, home.join(".cargo")).map_err(|e| e.to_string())?;
    symlink(&rustup_home, home.join(".rustup")).map_err(|e| e.to_string())?;
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new("timeout");
    cmd.arg("3600")
        .arg(me)
        .args(["package", "--target", target, "--root"])
        .arg(root)
        .arg("--targets")
        .arg(targets)
        .current_dir(root)
        .env_clear()
        .env("PATH", var("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("USER", user)
        .env("LOGNAME", user)
        .env("CARGO_HOME", home.join(".cargo"))
        .env("RUSTUP_HOME", home.join(".rustup"))
        .env("CARGO_TARGET_DIR", targets)
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TERM_COLOR", "never")
        .stdin(std::process::Stdio::null());
    if let Some(t) = var("RUSTUP_TOOLCHAIN") {
        cmd.env("RUSTUP_TOOLCHAIN", t);
    }
    let out = cmd.output().map_err(|e| format!("timeout: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "the build in {} failed: {}{}",
            root.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let out = targets.join("package");
    Ok(vec![
        out.join(format!(
            "agent-pxe-{}-{target}.tar.gz",
            env!("CARGO_PKG_VERSION")
        )),
        out.join(format!("agent-pxe_{}.deb", architecture(target)?)),
    ])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn marks() -> Vec<(&'static str, String)> {
        vec![
            ("the workspace root", "/home/u/src/agent-pxe".into()),
            ("the home directory", "/home/u".into()),
            ("cargo's home", "/home/u/.cargo".into()),
            ("the user name", "/u".into()),
        ]
    }

    /// The server confines every open with `openat2`, which the seccomp filter of
    /// `RestrictSUIDSGID=yes` answers with ENOSYS; `DynamicUser=yes` implies that filter. The
    /// unit runs as the static user the package's sysusers file makes (`cargo xtask e2e unit`
    /// proves it by effect).
    #[test]
    fn the_server_unit_runs_as_the_shipped_static_user_without_the_openat2_filter() {
        let unit = std::fs::read_to_string(root().join("deploy/agent-pxe.service")).unwrap();
        let settings: Vec<&str> = unit
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .collect();
        for line in ["User=agent-pxe", "Group=agent-pxe"] {
            assert!(settings.contains(&line), "{line} missing");
        }
        for key in ["DynamicUser=", "RestrictSUIDSGID="] {
            let set: Vec<&&str> = settings.iter().filter(|l| l.starts_with(key)).collect();
            assert!(set.is_empty(), "{key} is set: {set:?}");
        }
        let sysusers = std::fs::read_to_string(root().join("deploy/agent-pxe.sysusers")).unwrap();
        assert!(
            sysusers.lines().any(|l| l.starts_with("u agent-pxe ")),
            "the sysusers file makes no agent-pxe user"
        );
        assert!(
            FILES.contains(&("deploy/agent-pxe.sysusers", "systemd/agent-pxe.sysusers")),
            "the package does not ship the sysusers file"
        );
    }

    #[test]
    fn an_ar_member_has_a_60_byte_header_and_an_even_length() {
        let a = ar(&[("debian-binary", b"2.0\n".to_vec()), ("x", b"odd".to_vec())]);
        assert_eq!(a.len(), 8 + 60 + 4 + 60 + 4);
        assert_eq!(
            &a[8..68],
            b"debian-binary   0           0     0     100644  4         `\n"
        );
        assert_eq!(&a[a.len() - 4..], b"odd\n");
    }

    #[test]
    fn the_deepest_remap_comes_last_and_the_user_name_is_not_remapped() {
        let r = remaps(&marks());
        let flags: Vec<&str> = r.split('\x1f').collect();
        assert_eq!(
            flags,
            [
                "--remap-path-prefix=/home/u=/build/home",
                "--remap-path-prefix=/home/u/.cargo=/build/cargo",
                "--remap-path-prefix=/home/u/src/agent-pxe=/build/agent-pxe",
            ]
        );
    }

    #[test]
    fn a_host_path_in_a_member_is_found_by_name() {
        let clean = b"/build/agent-pxe/crates/x.rs\0/build/cargo/registry\0d-i passwd/u-login";
        assert!(found(clean, &marks()).is_empty());
        let leaked = b"panicked at /home/u/.cargo/registry/src/x.rs";
        assert_eq!(
            found(leaked, &marks()),
            ["the home directory", "cargo's home", "the user name"]
        );
    }

    #[test]
    fn a_mark_counts_at_the_end_of_a_string_and_only_as_whole_components() {
        let root = [("the user name", "/root".to_owned())];
        // The end of the data, a NUL, a quote and a slash all end the component.
        for leaked in [&b"home=/root"[..], b"/root\0x", b"\"/root\"", b"/root/x"] {
            assert_eq!(found(leaked, &root), ["the user name"], "{leaked:?}");
        }
        // A longer name is another name.
        for clean in [
            &b"passwd/root-login"[..],
            b"/rooted",
            b"/root.d",
            b"/root_x",
            b"/root@",
        ] {
            assert!(found(clean, &root).is_empty(), "{clean:?}");
        }
        let home = [("the home directory", "/home/u".to_owned())];
        assert_eq!(found(b"cd /home/u", &home), ["the home directory"]);
        assert!(found(b"/home/user/x", &home).is_empty());
        let cargo = [("cargo's home", "/cargo".to_owned())];
        assert!(found(b"/build/cargo/registry", &cargo).is_empty());
        assert_eq!(found(b"at /cargo/registry", &cargo), ["cargo's home"]);
    }

    /// Every text of up to six bytes over a small alphabet, against the rule written out byte by
    /// byte: marks at both ends, beside each other, and beside bytes that are no text.
    #[test]
    fn the_search_finds_what_the_rule_byte_by_byte_finds() {
        let rule = |bytes: &[u8], what: &str, m: &[u8]| {
            (0..bytes.len()).any(|i| {
                bytes[i..].starts_with(m)
                    && bytes.get(i + m.len()).is_none_or(|&b| !continues(b))
                    && (what == "the user name" || i == 0 || !continues(bytes[i - 1]))
            })
        };
        let marks = [
            ("the user name", "/u".to_owned()),
            ("the home directory", "/u/u".to_owned()),
        ];
        let mut texts = vec![Vec::new()];
        for _ in 0..7 {
            for text in &texts {
                let expected: Vec<&str> = marks
                    .iter()
                    .filter(|(what, m)| rule(text, what, m.as_bytes()))
                    .map(|(what, _)| *what)
                    .collect();
                assert_eq!(found(text, &marks), expected, "{text:?}");
            }
            texts = texts
                .iter()
                .flat_map(|t| b"/u\0\xff\xc3".iter().map(move |b| [t, &[*b][..]].concat()))
                .collect();
        }
    }

    /// A one-member GNU tar header with the given owner fields.
    fn header(uid: &str, uname: &str, mtime: &str, kind: u8) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        let mut put = |at: usize, v: &[u8]| {
            h.get_mut(at..at + v.len()).unwrap().copy_from_slice(v);
        };
        put(0, b"agent-pxe/DEPLOY.md");
        put(108, uid.as_bytes());
        put(116, b"0000000\0");
        put(124, b"00000000000\0");
        put(136, mtime.as_bytes());
        put(156, &[kind]);
        put(265, uname.as_bytes());
        h.extend([0u8; 1024]);
        h
    }

    #[test]
    fn tar_headers_name_no_owner_and_carry_no_time() {
        let clean = header("0000000\0", "", "00000000000\0", b'0');
        assert!(header_findings(&clean).is_empty());
        let named = header("0000000\0", "someone", "00000000000\0", b'0');
        assert_eq!(
            header_findings(&named),
            ["agent-pxe/DEPLOY.md: user name someone is recorded"]
        );
        let owned = header("0001750\0", "", "14712345670\0", b'0');
        assert_eq!(
            header_findings(&owned),
            [
                "agent-pxe/DEPLOY.md: uid is not 0",
                "agent-pxe/DEPLOY.md: mtime is not 0"
            ]
        );
        let pax = header("0000000\0", "", "00000000000\0", b'x');
        assert_eq!(
            header_findings(&pax),
            ["agent-pxe/DEPLOY.md: an extended header"]
        );
    }
}
