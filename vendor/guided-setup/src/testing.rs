//! A scripted person and a recording host, for testing an installer's whole run.

use std::collections::VecDeque;

use zeroize::Zeroizing;

use crate::{Error, Result, System, Ui};

/// Answers from a list, in order; everything shown is kept in `out`.
#[derive(Clone, Debug, Default)]
pub struct Scripted {
    pub answers: VecDeque<String>,
    pub out: String,
}

impl Scripted {
    pub fn new(answers: &[&str]) -> Self {
        Self {
            answers: answers.iter().map(|s| (*s).to_owned()).collect(),
            out: String::new(),
        }
    }
}

impl Ui for Scripted {
    fn say(&mut self, text: &str) {
        self.out.push_str(text);
        self.out.push('\n');
    }

    fn line(&mut self, prompt: &str) -> Result<Option<String>> {
        self.out.push_str(prompt);
        let a = self.answers.pop_front();
        self.say(a.as_deref().unwrap_or_default());
        Ok(a)
    }

    fn secret(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        self.say(&format!("{prompt}(hidden)"));
        self.answers
            .pop_front()
            .map(Zeroizing::new)
            .ok_or_else(|| Error::new("input ended"))
    }
}

/// Records every command. It answers from a table and keeps the state `systemctl` is told to
/// put units in; a command that starts with one of `fail_on` fails.
#[derive(Clone, Debug, Default)]
pub struct Recorder {
    pub ran: Vec<String>,
    pub fail_on: Vec<String>,
    pub active: Vec<String>,
    pub enabled: Vec<String>,
    pub answers: Vec<(String, String)>,
}

impl Recorder {
    /// Answers a command that starts with `prefix` with `out`.
    #[must_use]
    pub fn answer(mut self, prefix: &str, out: &str) -> Self {
        self.answers.push((prefix.into(), out.into()));
        self
    }

    /// The commands that changed something: not the questions asked of systemd.
    pub fn changes(&self) -> Vec<&str> {
        self.ran
            .iter()
            .map(String::as_str)
            .filter(|c| !c.starts_with("systemctl show") && !c.starts_with("systemctl reset-"))
            .collect()
    }
}

impl System for Recorder {
    fn run(&mut self, argv: &[&str]) -> Result<String> {
        let line = argv.join(" ");
        self.ran.push(line.clone());
        if self.fail_on.iter().any(|f| line.starts_with(f.as_str())) {
            return Err(Error::new(format!("{line} failed")));
        }
        if let ["systemctl", verb, .., name] = argv {
            let set = |list: &mut Vec<String>, on: bool| {
                list.retain(|n| n != name);
                if on {
                    list.push((*name).to_owned());
                }
            };
            match *verb {
                "start" | "restart" => set(&mut self.active, true),
                "stop" => set(&mut self.active, false),
                "enable" => set(&mut self.enabled, true),
                "disable" => set(&mut self.enabled, false),
                "show" => {
                    let is = |list: &[String]| list.iter().any(|n| n == name);
                    return Ok(format!(
                        "ActiveState={}\nUnitFileState={}\n",
                        if is(&self.active) {
                            "active"
                        } else {
                            "inactive"
                        },
                        if is(&self.enabled) {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ));
                }
                _ => {}
            }
        }
        Ok(self
            .answers
            .iter()
            .find(|(p, _)| line.starts_with(p.as_str()))
            .map(|(_, a)| a.clone())
            .unwrap_or_default())
    }
}
