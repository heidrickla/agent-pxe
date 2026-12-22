//! The plan: every change an installer will make, in order, shown in full before a yes.

use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::files::{self, has_access, metadata, under};
use crate::run::unit_state;
use crate::{Owner, Result, Run, System};

/// What a file holds.
#[derive(Clone, PartialEq, Eq)]
pub enum Contents {
    Text(String),
    /// Never shown.
    Secret(Zeroizing<String>),
}

impl Contents {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Contents::Text(s) => s.as_bytes(),
            Contents::Secret(s) => s.as_bytes(),
        }
    }
}

impl fmt::Debug for Contents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Contents::Text(s) => f.debug_tuple("Text").field(s).finish(),
            Contents::Secret(_) => f.write_str("Secret(..)"),
        }
    }
}

/// One change. A change that is already in place is left alone, so a second run with the same
/// answers changes nothing.
#[derive(Debug)]
pub enum Action {
    /// A directory with this owner and mode. An undo removes one the run made unless something
    /// else has been put in it.
    Dir {
        path: PathBuf,
        mode: u32,
        owner: Owner,
    },
    File {
        path: PathBuf,
        contents: Contents,
        mode: u32,
        owner: Owner,
        /// Show the text in the plan; for a file that is replaced, the lines that change.
        show: bool,
        /// Write it only when nothing is there: a key, a password, a file the person edits.
        keep_existing: bool,
    },
    /// Remove a file or a directory with everything in it, when it is there.
    Remove { path: PathBuf },
    /// A host command that puts earlier changes of the plan into effect; it runs only when one
    /// of them changed something. `undo` reverses it and is journaled before it runs.
    Command {
        argv: Vec<String>,
        undo: Option<Vec<String>>,
    },
    /// A systemd unit's state when the run ends. One that already runs is restarted when an
    /// earlier action of the plan changed something.
    Unit {
        name: String,
        enabled: bool,
        running: bool,
    },
    /// Something only this installer does.
    Step(Box<dyn Step>),
}

/// An installer's own change.
pub trait Step: fmt::Debug {
    /// What the plan says it will do.
    fn about(&self) -> String;
    /// Whether it is already in place under `root`.
    fn done(&self, root: &Path) -> bool;
    /// Does it, calling [`Run::take`] for each path before changing it, so it can be undone.
    fn run(&self, run: &mut Run<'_>) -> Result<()>;
}

/// The changes, in the order they are made.
#[derive(Debug, Default)]
pub struct Plan {
    pub actions: Vec<Action>,
}

/// What a plan would do to this computer now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preview {
    pub text: String,
    /// Whether anything would change at all.
    pub changes: bool,
}

impl Plan {
    /// The plan as the person reads it, against the files and units as they are now.
    pub fn preview(&self, root: &Path, sys: &mut dyn System) -> Result<Preview> {
        let mut text = String::new();
        let mut same = Vec::new();
        let mut changes = false;
        for a in &self.actions {
            match a.change(root, sys, changes)? {
                Some(line) => {
                    changes = true;
                    let _ = writeln!(text, "  {line}");
                    a.show(root, &mut text)?;
                }
                None => same.extend(a.subject()),
            }
        }
        if !same.is_empty() {
            let _ = writeln!(text, "  already in place: {}", same.join(", "));
        }
        Ok(Preview { text, changes })
    }
}

impl Action {
    /// What this action would do now, or `None` when it is already in place. `changed` is
    /// whether an earlier action of the plan changed something.
    pub(crate) fn change(
        &self,
        root: &Path,
        sys: &mut dyn System,
        changed: bool,
    ) -> Result<Option<String>> {
        Ok(match self {
            Action::Dir { path, mode, owner } => {
                let ids = owner.ids(root)?;
                let there = metadata(&under(root, path))?;
                let verb = match &there {
                    Some(m) if m.is_dir() && has_access(m, *mode, ids) => return Ok(None),
                    Some(_) => "set the owner and mode of",
                    None => "make the directory",
                };
                Some(format!(
                    "{verb} {} ({})",
                    path.display(),
                    access(*mode, owner)
                ))
            }
            Action::File {
                path,
                contents,
                mode,
                owner,
                keep_existing,
                ..
            } => {
                let p = under(root, path);
                let there = metadata(&p)?;
                if *keep_existing && there.is_some() {
                    return Ok(None);
                }
                let ids = owner.ids(root)?;
                let verb = match &there {
                    Some(m)
                        if m.is_file()
                            && has_access(m, *mode, ids)
                            && std::fs::read(&p).is_ok_and(|b| b == contents.bytes()) =>
                    {
                        return Ok(None);
                    }
                    Some(_) => "replace",
                    None => "write",
                };
                let secret = match contents {
                    Contents::Secret(_) => ", a secret, not shown",
                    Contents::Text(_) => "",
                };
                Some(format!(
                    "{verb} {} ({}{secret})",
                    path.display(),
                    access(*mode, owner)
                ))
            }
            Action::Remove { path } => {
                metadata(&under(root, path))?.map(|_| format!("remove {}", path.display()))
            }
            Action::Command { argv, .. } => changed.then(|| format!("run {}", argv.join(" "))),
            Action::Unit {
                name,
                enabled,
                running,
            } => {
                let now = unit_state(sys, name)?;
                let mut does = Vec::new();
                match (now.active, *running) {
                    (true, true) if changed => does.push("restart it"),
                    (false, true) => does.push("start it"),
                    (true, false) => does.push("stop it"),
                    _ => {}
                }
                match (now.enabled, *enabled) {
                    (false, true) => does.push("start it whenever this computer starts"),
                    (true, false) => does.push("no longer start it with this computer"),
                    _ => {}
                }
                (!does.is_empty()).then(|| format!("{name}: {}", does.join(" and ")))
            }
            Action::Step(s) => (!s.done(root)).then(|| s.about()),
        })
    }

    /// The name of what this action is about, for the list of things already in place.
    fn subject(&self) -> Option<String> {
        match self {
            Action::Dir { path, .. } | Action::File { path, .. } => {
                Some(path.display().to_string())
            }
            Action::Unit { name, .. } => Some(name.clone()),
            Action::Remove { .. } | Action::Command { .. } | Action::Step(_) => None,
        }
    }

    /// The text of a file the plan shows; for one that is replaced, the part that differs.
    fn show(&self, root: &Path, out: &mut String) -> Result<()> {
        let Action::File {
            path,
            contents: Contents::Text(new),
            show: true,
            ..
        } = self
        else {
            return Ok(());
        };
        let p = under(root, path);
        let old = match metadata(&p)? {
            Some(m) if m.is_file() => std::fs::read_to_string(&p).unwrap_or_default(),
            _ => String::new(),
        };
        let (old, new): (Vec<_>, Vec<_>) = (old.lines().collect(), new.lines().collect());
        if old.is_empty() {
            for l in new {
                let _ = writeln!(out, "      | {l}");
            }
            return Ok(());
        }
        for (mark, l) in changed_lines(&old, &new) {
            let _ = writeln!(out, "      {mark} {l}");
        }
        Ok(())
    }

    /// Does it. The caller has found that it changes something.
    pub(crate) fn apply(&self, run: &mut Run<'_>) -> Result<()> {
        match self {
            Action::Dir { path, mode, owner } => run.dir(path, *mode, owner),
            Action::File {
                path,
                contents,
                mode,
                owner,
                ..
            } => {
                let ids = owner.ids(run.root())?;
                run.link(path)?;
                files::write(&run.path(path), contents.bytes(), *mode, ids)
            }
            Action::Remove { path } => run.take(path),
            Action::Command { argv, undo } => run.command(argv, undo.as_deref()),
            Action::Unit {
                name,
                enabled,
                running,
            } => run.unit(name, *enabled, *running),
            Action::Step(s) => s.run(run),
        }
    }
}

/// The lines only one side has, `-` for the old and `+` for the new, in the order of the file:
/// what is left beside a longest common subsequence.
fn changed_lines<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<(char, &'a str)> {
    let width = new.len() + 1;
    // common[i * width + j]: how many lines old[i..] and new[j..] have in common.
    let mut common = vec![0u32; (old.len() + 1) * width];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            common[i * width + j] = if old[i] == new[j] {
                common[(i + 1) * width + j + 1] + 1
            } else {
                common[(i + 1) * width + j].max(common[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < old.len() || j < new.len() {
        if i < old.len() && j < new.len() && old[i] == new[j] {
            (i, j) = (i + 1, j + 1);
        } else if j == new.len()
            || (i < old.len() && common[(i + 1) * width + j] >= common[i * width + j + 1])
        {
            out.push(('-', old[i]));
            i += 1;
        } else {
            out.push(('+', new[j]));
            j += 1;
        }
    }
    out
}

fn access(mode: u32, owner: &Owner) -> String {
    format!("{mode:04o} {}:{}", owner.user, owner.group)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_lines_that_differ_are_shown() {
        let changed = |old: &str, new: &str| {
            let (old, new): (Vec<_>, Vec<_>) = (old.split(' ').collect(), new.split(' ').collect());
            changed_lines(&old, &new)
                .iter()
                .map(|(mark, l)| format!("{mark}{l}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(changed("a b c d", "a B c d e"), "-b +B +e");
        assert_eq!(changed("a b c", "a b c"), "");
        assert_eq!(changed("a", "b a c"), "+b +c");
        assert_eq!(changed("a b a", "a"), "-b -a");
    }
}
