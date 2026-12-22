//! Questions on the controlling terminal. An installer asks through [`Ui`], so tests answer
//! from a script. A secret is typed hidden here or read from a file that the answers name
//! ([`crate::answers::SecretFile`]); it is never taken from the command line or environment.

use std::io::{self, BufRead, IsTerminal, Write};

use zeroize::Zeroizing;

use crate::{Error, Result};

const ENDED: &str = "input ended before the questions were answered; nothing changed";

/// One question.
#[derive(Clone, Copy, Debug)]
pub struct Question<'a> {
    pub ask: &'a str,
    /// One sentence on what the answer changes, printed above the question.
    pub help: &'a str,
    /// What Enter answers, shown in brackets; empty when an answer has to be typed.
    pub default: &'a str,
}

pub trait Ui {
    /// Prints one block of text.
    fn say(&mut self, text: &str);
    /// Reads one line; `None` when input ended.
    fn line(&mut self, prompt: &str) -> Result<Option<String>>;
    /// Reads one line without showing it.
    fn secret(&mut self, prompt: &str) -> Result<Zeroizing<String>>;
}

impl dyn Ui + '_ {
    /// Asks until `parse` accepts the answer; what it says is wrong is shown and asked again.
    pub fn ask<T>(
        &mut self,
        q: Question<'_>,
        parse: impl Fn(&str) -> std::result::Result<T, String>,
    ) -> Result<T> {
        if !q.help.is_empty() {
            self.say(&format!("\n{}", q.help));
        }
        let prompt = if q.default.is_empty() {
            format!("{}: ", q.ask)
        } else {
            format!("{} [{}]: ", q.ask, q.default)
        };
        loop {
            let line = self.line(&prompt)?.ok_or(ENDED)?;
            let typed = line.trim();
            if typed.len() > 2048 || typed.chars().any(char::is_control) {
                self.say("Please enter one short line.");
                continue;
            }
            let answer = if typed.is_empty() { q.default } else { typed };
            if answer.is_empty() {
                continue;
            }
            match parse(answer) {
                Ok(v) => return Ok(v),
                Err(why) => self.say(&why),
            }
        }
    }

    /// A yes or a no.
    pub fn confirm(&mut self, ask: &str, help: &str, default: bool) -> Result<bool> {
        let default = if default { "yes" } else { "no" };
        self.ask(Question { ask, help, default }, |a| {
            match a.to_ascii_lowercase().as_str() {
                "y" | "yes" => Ok(true),
                "n" | "no" => Ok(false),
                _ => Err("Enter yes or no.".into()),
            }
        })
    }

    /// Numbered choices; returns the index chosen. `default` is the index Enter takes.
    pub fn choose(
        &mut self,
        ask: &str,
        help: &str,
        options: &[String],
        default: usize,
    ) -> Result<usize> {
        self.say(&format!("\n{help}"));
        for (i, o) in options.iter().enumerate() {
            self.say(&format!("  {}  {o}", i + 1));
        }
        let q = Question {
            ask,
            help: "",
            default: &(default + 1).to_string(),
        };
        self.ask(q, |a| match a.parse::<usize>() {
            Ok(n) if (1..=options.len()).contains(&n) => Ok(n - 1),
            _ => Err(format!("Choose a number from 1 to {}.", options.len())),
        })
    }
}

/// The real terminal.
#[derive(Clone, Copy, Debug, Default)]
pub struct Terminal;

impl Terminal {
    /// Whether a person can answer here.
    pub fn present() -> bool {
        io::stdin().is_terminal() && io::stdout().is_terminal()
    }
}

impl Ui for Terminal {
    fn say(&mut self, text: &str) {
        // Not println!, which panics when the terminal is gone: an undo must still finish
        // after an SSH session drops.
        let _ = writeln!(io::stdout(), "{text}");
    }

    fn line(&mut self, prompt: &str) -> Result<Option<String>> {
        let mut out = io::stdout();
        write!(out, "{prompt}")
            .and_then(|()| out.flush())
            .map_err(|e| Error::new(format!("cannot write to the terminal: {e}")))?;
        let mut s = String::new();
        let n = io::stdin()
            .lock()
            .read_line(&mut s)
            .map_err(|e| Error::new(format!("cannot read an answer: {e}")))?;
        Ok((n > 0).then_some(s))
    }

    fn secret(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(|_| Error::new("cannot read hidden input; run this in a terminal"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Scripted;

    #[test]
    fn defaults_validation_and_choices() {
        let mut s = Scripted::new(&["", "70000", "443", "maybe", "Y", "9", "2"]);
        let ui: &mut dyn Ui = &mut s;
        let port = Question {
            ask: "Port",
            help: "The port browsers use.",
            default: "8443",
        };
        let parse = |a: &str| a.parse::<u16>().map_err(|_| "Enter a port.".to_owned());
        assert_eq!(ui.ask(port, parse).unwrap(), 8443);
        assert_eq!(ui.ask(port, parse).unwrap(), 443);
        assert!(ui.confirm("Apply?", "", false).unwrap());
        let options = ["a".to_owned(), "b".to_owned()];
        assert_eq!(ui.choose("Which", "Pick one.", &options, 0).unwrap(), 1);
        for shown in [
            "The port browsers use.\nPort [8443]: ",
            "Enter a port.",
            "Enter yes or no.",
            "Apply? [no]: ",
            "Choose a number from 1 to 2.",
        ] {
            assert!(s.out.contains(shown), "{shown}: {}", s.out);
        }
    }

    #[test]
    fn a_question_without_a_default_is_asked_again_and_ended_input_stops() {
        let mut s = Scripted::new(&["", " x "]);
        let ui: &mut dyn Ui = &mut s;
        let q = Question {
            ask: "Name",
            help: "",
            default: "",
        };
        assert_eq!(ui.ask(q, |a| Ok(a.to_owned())).unwrap(), "x");
        let e = ui.ask(q, |a| Ok(a.to_owned())).unwrap_err();
        assert!(e.to_string().contains("nothing changed"), "{e}");
    }
}
