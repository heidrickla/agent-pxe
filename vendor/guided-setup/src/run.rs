//! Carrying out a plan as one transaction.
//!
//! The journal, `/var/lib/guided-setup/<app>.json`, holds the undo of every change, each
//! written there before the change it reverses. A file that is replaced or removed keeps its
//! old self beside it under another name until the run is kept: nothing is copied, so an old
//! secret stays the one file it was, with its owner and mode. When a step fails, or the next
//! run finds the journal of one that was interrupted, the undos run in reverse order and the
//! units go back to the state they were in. An undo that fails keeps the journal, and the next
//! run tries again before anything else.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::files::{self, metadata, under};
use crate::{Action, Error, Owner, Plan, Result, System, Ui};

const JOURNALS: &str = "/var/lib/guided-setup";

/// Set by Ctrl-C, SIGTERM and a dropped SSH session; the run stops at the next step and is
/// undone.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// One program's installer on this computer.
#[derive(Clone, Debug)]
pub struct Setup {
    app: String,
    root: PathBuf,
}

/// How [`Setup::carry_out`] ended when nothing failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    /// Everything was already in place.
    Unchanged,
    /// The person said no.
    Declined,
}

/// What [`Setup::recover`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovered {
    Nothing,
    /// An earlier run stopped partway and its changes were put back.
    Undone,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Journal {
    /// The run is kept; only the files set aside are left to delete.
    kept: bool,
    units: Vec<UnitWas>,
    undo: Vec<Undo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UnitWas {
    name: String,
    pub(crate) active: bool,
    pub(crate) enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Undo {
    /// Put what was at `path` back from `aside`, or remove what the run made where nothing was.
    PutBack {
        path: PathBuf,
        aside: Option<PathBuf>,
    },
    /// Give a directory its earlier owner and mode.
    Access {
        path: PathBuf,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    /// Remove a directory the run made, unless something else is in it now.
    RemoveDir {
        path: PathBuf,
    },
    Command {
        argv: Vec<String>,
    },
}

impl Setup {
    /// `app` names the lock and the journal: the program's name.
    pub fn new(app: &str) -> Self {
        Self::at(app, Path::new("/"))
    }

    /// The same with every path under `root`, for tests.
    pub fn at(app: &str, root: &Path) -> Self {
        Self {
            app: app.into(),
            root: root.into(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Held for the whole run; a second one is refused while it is.
    pub fn lock(&self) -> Result<File> {
        let p = self.root.join(format!("run/{}-setup.lock", self.app));
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&p)
            .map_err(|e| Error::io(&p, e))?;
        f.try_lock()
            .map_err(|_| Error::new("another setup is running; let it finish first"))?;
        Ok(f)
    }

    /// Finishes or undoes a run that stopped partway. Call it before reading the host's state.
    pub fn recover(&self, sys: &mut dyn System) -> Result<Recovered> {
        let p = self.journal();
        let text = match fs::read(&p) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Recovered::Nothing),
            Err(e) => return Err(Error::io(&p, e)),
        };
        let journal: Journal = serde_json::from_slice(&text)
            .map_err(|e| Error::new(format!("{} is damaged: {e}", p.display())))?;
        if journal.kept {
            self.settle(&journal)?;
            return Ok(Recovered::Nothing);
        }
        self.undo(&journal, sys)?;
        Ok(Recovered::Undone)
    }

    /// Shows the plan and, after a yes (`yes`: given already), makes its changes. On a failure
    /// everything is put back before the error is returned.
    pub fn carry_out(
        &self,
        plan: &Plan,
        yes: bool,
        ui: &mut dyn Ui,
        sys: &mut dyn System,
    ) -> Result<Outcome> {
        if metadata(&self.journal())?.is_some() {
            return Err("an earlier setup is unfinished; run setup again to put it right".into());
        }
        let preview = plan.preview(&self.root, sys)?;
        if !preview.changes {
            ui.say("\nEverything is already set up this way; nothing to change.");
            return Ok(Outcome::Unchanged);
        }
        ui.say(&format!("\nSetup will:\n{}", preview.text));
        if !yes && !ui.confirm("Make these changes?", "", false)? {
            ui.say("Nothing was changed.");
            return Ok(Outcome::Declined);
        }
        self.apply(plan, ui, sys)?;
        Ok(Outcome::Applied)
    }

    fn apply(&self, plan: &Plan, ui: &mut dyn Ui, sys: &mut dyn System) -> Result<()> {
        INTERRUPTED.store(false, Ordering::SeqCst);
        if self.root == Path::new("/") {
            // Refused only when the program has its own handler, which then decides.
            let _ = ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::SeqCst));
        }
        let mut run = Run {
            setup: self,
            sys,
            tag: format!("before-setup-{}", files::random()?),
            journal: Journal::default(),
        };
        let done = run.all(plan, ui).and_then(|()| {
            run.journal.kept = true;
            run.write()
        });
        let Run { journal, sys, .. } = run;
        let Err(why) = done else {
            return self.settle(&journal);
        };
        ui.say("That did not work; putting everything back.");
        match self.undo(&journal, sys) {
            Ok(()) => Err(Error::new(format!(
                "{why}\nEverything this run changed was put back."
            ))),
            Err(more) => Err(Error::new(format!("{why}\n{more}"))),
        }
    }

    fn journal(&self) -> PathBuf {
        under(&self.root, Path::new(JOURNALS)).join(format!("{}.json", self.app))
    }

    /// Deletes what a kept run set aside, then the journal.
    fn settle(&self, journal: &Journal) -> Result<()> {
        for u in &journal.undo {
            if let Undo::PutBack {
                aside: Some(aside), ..
            } = u
            {
                files::remove(&under(&self.root, aside))?;
            }
        }
        self.forget()
    }

    fn forget(&self) -> Result<()> {
        files::remove(&self.journal())?;
        // Another program's journal keeps the directory.
        let _ = fs::remove_dir(under(&self.root, Path::new(JOURNALS)));
        Ok(())
    }

    /// Reverses the journal: units stopped and disabled while the run's unit files are still
    /// there, every change undone in reverse, then the units that ran started again.
    fn undo(&self, journal: &Journal, sys: &mut dyn System) -> Result<()> {
        let mut failed = Vec::new();
        let mut attempt = |r: Result<()>| {
            if let Err(e) = r {
                failed.push(e.to_string());
            }
        };
        for was in journal.units.iter().rev() {
            attempt(unit_state(sys, &was.name).and_then(|now| {
                if now.active {
                    sys.run(&["systemctl", "stop", &was.name])?;
                }
                match (now.enabled, was.enabled) {
                    (true, false) => sys.run(&["systemctl", "disable", &was.name]).map(drop),
                    (false, true) => sys.run(&["systemctl", "enable", &was.name]).map(drop),
                    _ => Ok(()),
                }
            }));
        }
        for u in journal.undo.iter().rev() {
            attempt(self.reverse(u, sys));
        }
        if !journal.units.is_empty() {
            attempt(sys.run(&["systemctl", "daemon-reload"]).map(drop));
        }
        let mut down = Vec::new();
        for was in journal.units.iter().filter(|u| u.active) {
            if let Err(e) = start(sys, &was.name, "start") {
                down.push(e.to_string());
            }
        }
        if !failed.is_empty() {
            return Err(Error::new(format!(
                "putting it back is not finished: {}. Fix that, then run setup again; it finishes this first",
                failed.join("; ")
            )));
        }
        // Nothing is left to undo, so the journal goes even when an old service stays down:
        // kept, it would stop every later run at a fault that setup cannot repair.
        self.forget()?;
        if down.is_empty() {
            Ok(())
        } else {
            Err(Error::new(format!(
                "everything was put back, but what ran before does not start again: {}",
                down.join("; ")
            )))
        }
    }

    fn reverse(&self, u: &Undo, sys: &mut dyn System) -> Result<()> {
        match u {
            Undo::PutBack { path, aside: None } => files::remove(&under(&self.root, path)),
            Undo::PutBack {
                path,
                aside: Some(aside),
            } => files::put_back(&under(&self.root, aside), &under(&self.root, path)),
            Undo::Access {
                path,
                mode,
                uid,
                gid,
            } => {
                let ids = Owner::root().ids(&self.root)?.map(|_| (*uid, *gid));
                files::set_access(&under(&self.root, path), *mode, ids)
            }
            Undo::RemoveDir { path } => {
                let p = under(&self.root, path);
                match fs::remove_dir(&p) {
                    Err(e)
                        if !matches!(
                            e.kind(),
                            ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty
                        ) =>
                    {
                        Err(Error::io(&p, e))
                    }
                    _ => Ok(()),
                }
            }
            Undo::Command { argv } => {
                let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
                sys.run(&argv).map(drop)
            }
        }
    }
}

/// A run in progress, as a [`crate::Step`] sees it.
pub struct Run<'a> {
    setup: &'a Setup,
    sys: &'a mut dyn System,
    /// Marks the names of what this run sets aside.
    tag: String,
    journal: Journal,
}

impl std::fmt::Debug for Run<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Run")
            .field("setup", &self.setup)
            .field("journal", &self.journal)
            .finish_non_exhaustive()
    }
}

impl Run<'_> {
    pub fn root(&self) -> &Path {
        &self.setup.root
    }

    /// `path` as this run sees it (under the test root, in a test).
    pub fn path(&self, path: &Path) -> PathBuf {
        under(&self.setup.root, path)
    }

    pub fn sys(&mut self) -> &mut dyn System {
        self.sys
    }

    /// Moves whatever is at `path` out of the way, so the step can make its own there. An undo
    /// removes what the step made and puts the old one back; a kept run deletes the old one.
    pub fn take(&mut self, path: &Path) -> Result<()> {
        if let Some((from, aside)) = self.aside(path)? {
            fs::rename(&from, aside).map_err(|e| Error::io(&from, e))?;
        }
        Ok(())
    }

    /// As [`Run::take`], but `path` keeps its old file until the new one replaces it.
    pub(crate) fn link(&mut self, path: &Path) -> Result<()> {
        if let Some((from, aside)) = self.aside(path)? {
            fs::hard_link(&from, aside).map_err(|e| Error::io(&from, e))?;
        }
        Ok(())
    }

    /// Journals that `path` changes; where it is and where its old self goes, if it has one.
    fn aside(&mut self, path: &Path) -> Result<Option<(PathBuf, PathBuf)>> {
        let from = self.path(path);
        let name = path
            .file_name()
            .ok_or_else(|| Error::new(format!("{} has no name", path.display())))?;
        let aside = metadata(&from)?
            .map(|_| path.with_file_name(format!(".{}.{}", name.to_string_lossy(), self.tag)));
        let to = aside.as_deref().map(|a| self.path(a));
        self.will(Undo::PutBack {
            path: path.into(),
            aside,
        })?;
        Ok(to.map(|to| (from, to)))
    }

    pub(crate) fn dir(&mut self, path: &Path, mode: u32, owner: &Owner) -> Result<()> {
        let p = self.path(path);
        let ids = owner.ids(self.root())?;
        if let Some(m) = metadata(&p)? {
            self.will(Undo::Access {
                path: path.into(),
                mode: m.mode() & 0o7777,
                uid: m.uid(),
                gid: m.gid(),
            })?;
        } else {
            self.will(Undo::RemoveDir { path: path.into() })?;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&p)
                .map_err(|e| Error::io(&p, e))?;
        }
        files::set_access(&p, mode, ids)
    }

    pub(crate) fn command(&mut self, argv: &[String], undo: Option<&[String]>) -> Result<()> {
        if let Some(undo) = undo {
            self.will(Undo::Command {
                argv: undo.to_vec(),
            })?;
        }
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        self.sys.run(&argv).map(drop)
    }

    pub(crate) fn unit(&mut self, name: &str, enabled: bool, running: bool) -> Result<()> {
        let now = unit_state(self.sys, name)?;
        match (now.active, running) {
            (true, true) => start(self.sys, name, "restart")?,
            (false, true) => start(self.sys, name, "start")?,
            (true, false) => drop(self.sys.run(&["systemctl", "stop", name])?),
            (false, false) => {}
        }
        // Last, so a service that does not start is never left to try at every boot.
        if now.enabled != enabled {
            let verb = if enabled { "enable" } else { "disable" };
            self.sys.run(&["systemctl", verb, name])?;
        }
        Ok(())
    }

    fn all(&mut self, plan: &Plan, ui: &mut dyn Ui) -> Result<()> {
        let mut changed = false;
        let mut units = false;
        for a in &plan.actions {
            if let (Action::Unit { .. }, false) = (a, units) {
                units = true;
                // Every unit's state before the first one changes: stopping one can stop
                // another that needs it.
                for a in &plan.actions {
                    if let Action::Unit { name, .. } = a {
                        let was = unit_state(self.sys, name)?;
                        self.journal.units.push(was);
                    }
                }
                self.write()?;
                self.sys.run(&["systemctl", "daemon-reload"])?;
            }
            if INTERRUPTED.load(Ordering::SeqCst) {
                return Err("setup was interrupted".into());
            }
            if let Some(line) = a.change(&self.setup.root, self.sys, changed)? {
                changed = true;
                ui.say(&format!("  {line}"));
                a.apply(self)?;
            }
        }
        if INTERRUPTED.load(Ordering::SeqCst) {
            return Err("setup was interrupted".into());
        }
        Ok(())
    }

    /// Journals an undo, before the change it reverses is made.
    fn will(&mut self, u: Undo) -> Result<()> {
        self.journal.undo.push(u);
        self.write()
    }

    fn write(&self) -> Result<()> {
        let p = self.setup.journal();
        if let Some(dir) = p.parent()
            && metadata(dir)?.is_none()
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| Error::io(dir, e))?;
        }
        let text = serde_json::to_vec_pretty(&self.journal)
            .map_err(|e| Error::new(format!("cannot write the journal: {e}")))?;
        files::write(&p, &text, 0o600, None)
    }
}

/// Whether systemd has the unit running and enabled.
pub(crate) fn unit_state(sys: &mut dyn System, name: &str) -> Result<UnitWas> {
    let out = sys.run(&[
        "systemctl",
        "show",
        "--property=ActiveState",
        "--property=UnitFileState",
        name,
    ])?;
    let is = |key: &str, values: &[&str]| {
        out.lines()
            .filter_map(|l| l.split_once('='))
            .any(|(k, v)| k == key && values.contains(&v))
    };
    Ok(UnitWas {
        name: name.into(),
        active: is("ActiveState", &["active", "activating", "reloading"]),
        enabled: is("UnitFileState", &["enabled"]),
    })
}

/// Starts or restarts a unit. systemd refuses one that failed often lately, and this start is
/// the one the person asked for, so its count is cleared first.
fn start(sys: &mut dyn System, name: &str, verb: &str) -> Result<()> {
    let _ = sys.run(&["systemctl", "reset-failed", name]);
    sys.run(&["systemctl", verb, name]).map(drop).map_err(|_| {
        let log = sys
            .run(&[
                "journalctl",
                "-u",
                name,
                "-n",
                "12",
                "-o",
                "cat",
                "--no-pager",
            ])
            .unwrap_or_default();
        Error::new(format!(
            "{name} did not start. Its log ends:\n{}",
            log.trim_end()
        ))
    })
}
