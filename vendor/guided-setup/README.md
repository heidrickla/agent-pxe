# guided-setup

A small Rust crate for programs that install themselves on a Linux host by asking a few questions: `sudo yourapp setup`. It holds the parts every such setup needs and nothing about any one program.

- Questions with a default, one sentence of help and a check of the answer (`ui`).
- An answers file for runs without a person. It names a secret by the path of a file that holds it; a secret written into the file itself is refused, and no message repeats it (`answers`).
- Checks made first and shown together: systemd, free space, which program holds which port (`check`).
- A plan that lists every change, shown before the yes (`plan`).
- One transaction. Each change's undo is written to a journal before the change, so a run that fails is put back, and one that was cut off is put back by the next. What is already in place is left alone, so running again is safe (`Setup`).
- A scripted person and a recording host, to test an installer without a terminal and without changing the machine (`testing`).

It needs systemd and the `ss`, `df` and `systemctl` commands, and runs as root.

## Use

```rust,no_run
use guided_setup::ui::Question;
use guided_setup::{Action, Contents, Owner, Plan, Real, Recovered, Setup, Terminal, Ui, check};

fn setup() -> guided_setup::Result<()> {
    check::root("yourapp setup")?;
    let (mut terminal, mut sys) = (Terminal, Real);
    let ui: &mut dyn Ui = &mut terminal;

    let setup = Setup::new("yourapp");
    let _lock = setup.lock()?;
    if setup.recover(&mut sys)? == Recovered::Undone {
        ui.say("An earlier setup stopped partway; what it had changed was put back.");
    }
    let mut checks = check::Checks::default();
    checks.add(check::systemd(setup.root()));
    checks.finish(ui)?;

    let port: u16 = ui.ask(
        Question { ask: "Port", help: "The port browsers use.", default: "8080" },
        |a| a.parse().map_err(|_| "Enter a number from 1 to 65535.".into()),
    )?;
    let plan = Plan {
        actions: vec![
            Action::File {
                path: "/etc/yourapp/config.toml".into(),
                contents: Contents::Text(format!("port = {port}\n")),
                mode: 0o644,
                owner: Owner::root(),
                show: true,
                keep_existing: false,
            },
            Action::Unit { name: "yourapp.service".into(), enabled: true, running: true },
        ],
    };
    setup.carry_out(&plan, false, ui, &mut sys)?;
    Ok(())
}
```

A change only your program makes, such as unpacking a download, is a `Step`: it calls `Run::take` for a path before it changes it, and the undo follows from that.

## Put it in an application

The crate is not on crates.io. An application carries a copy of one commit, so it builds for everyone without reaching this repository:

```sh
git clone <this repository> guided-setup
guided-setup/vendor.sh copy yourapp/vendor/guided-setup
```

```toml
[workspace]
exclude = ["vendor"]

[workspace.dependencies]
guided-setup = { path = "vendor/guided-setup" }
```

`vendor/guided-setup/vendor.sh check` fails when any file differs from the commit the copy names; run it with the application's tests. To take a newer commit, run `vendor/guided-setup/vendor.sh update <clone>`. Change the crate here, never in a copy.

## Limits

- Files on one file system, by rename: the old version of a file is kept beside it, under another name, until the run succeeds.
- It makes no accounts. A package does that (`sysusers.d`); files are given to accounts by name when they are written.
- A command given without an undo is not undone.
