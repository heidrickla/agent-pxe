//! The answers file: the questions' answers as TOML, for a run that asks nothing.
//!
//! The file may name a secret's path and never its value: an installer gives such a key the
//! type [`SecretFile`], and because its other keys are declared too (`deny_unknown_fields`), no
//! key takes the secret itself. Messages about a bad file name the key and line, never a value.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, Result};

const MAX_ANSWERS: u64 = 64 * 1024;
const MAX_SECRET: u64 = 4096;

/// Reads an answers file into the installer's own type.
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = capped(path, MAX_ANSWERS)?;
    toml::from_str(&text).map_err(|e| {
        let line = e
            .span()
            .and_then(|s| text.get(..s.start))
            .map(|before| format!(" line {}", before.matches('\n').count() + 1));
        Error::new(format!(
            "{}{}: {}",
            path.display(),
            line.unwrap_or_default(),
            // Not the error's Display, which quotes the line it is about.
            e.message()
        ))
    })
}

/// The answers as the file [`read`] takes, to keep for the next run's defaults.
pub fn text<T: Serialize>(answers: &T) -> Result<String> {
    toml::to_string(answers).map_err(|e| Error::new(e.to_string()))
}

/// The path of a file that holds one secret on one line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretFile(PathBuf);

impl TryFrom<String> for SecretFile {
    type Error = &'static str;

    fn try_from(s: String) -> std::result::Result<Self, &'static str> {
        // The text is not repeated: it may be the secret itself.
        if s.starts_with('/') {
            Ok(Self(s.into()))
        } else {
            Err(
                "write the full path of a file that holds the secret here (/root/...), never the secret itself",
            )
        }
    }
}

impl From<SecretFile> for String {
    fn from(f: SecretFile) -> String {
        f.0.to_string_lossy().into_owned()
    }
}

impl SecretFile {
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// The secret; refused when others on this computer may read the file.
    pub fn read(&self) -> Result<Zeroizing<String>> {
        let p = self.0.display();
        let m = std::fs::metadata(&self.0).map_err(|e| Error::io(&self.0, e))?;
        if !m.is_file() {
            return Err(Error::new(format!("{p} is not a file")));
        }
        if m.mode() & 0o077 != 0 {
            return Err(Error::new(format!(
                "other accounts can read {p}; run sudo chmod 600 {p} first"
            )));
        }
        let text = Zeroizing::new(capped(&self.0, MAX_SECRET)?);
        let secret = text.trim_end_matches(['\n', '\r']);
        if secret.is_empty() || secret.chars().any(char::is_control) {
            return Err(Error::new(format!("{p} must hold the secret on one line")));
        }
        Ok(Zeroizing::new(secret.to_owned()))
    }
}

fn capped(path: &Path, max: u64) -> Result<String> {
    let mut text = String::new();
    File::open(path)
        .and_then(|f| f.take(max + 1).read_to_string(&mut text))
        .map_err(|e| Error::io(path, e))?;
    if text.len() as u64 > max {
        return Err(Error::new(format!(
            "{} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        server: String,
        token_file: Option<SecretFile>,
    }

    fn sample(text: &str) -> Result<Sample> {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("answers.toml");
        std::fs::write(&p, text).unwrap();
        read(&p)
    }

    #[test]
    fn answers_round_trip() {
        let a = sample("server = \"x\"\ntoken_file = \"/root/token\"\n").unwrap();
        assert_eq!(sample(&text(&a).unwrap()).unwrap(), a);
        assert_eq!(a.token_file.unwrap().path(), Path::new("/root/token"));
    }

    #[test]
    fn a_secret_in_the_file_is_refused_and_never_repeated() {
        for (text, says) in [
            ("server = \"x\"\ntoken_file = \"hunter2\"\n", "line 2"),
            (
                "server = \"x\"\ntoken = \"hunter2\"\n",
                "unknown field `token`",
            ),
            ("server = \"x\"\ntoken_file = \"hunter2\n", "line 2"),
        ] {
            let e = sample(text).unwrap_err().to_string();
            assert!(e.contains(says), "{e}");
            assert!(!e.contains("hunter2"), "{e}");
        }
    }

    #[test]
    fn a_secret_file_is_private_and_one_line() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("token");
        let file = SecretFile(p.clone());
        let write = |text: &str, mode| {
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, PermissionsExt::from_mode(mode)).unwrap();
        };
        write("hunter2\n", 0o600);
        assert_eq!(*file.read().unwrap(), "hunter2");
        write("hunter2\n", 0o640);
        assert!(file.read().unwrap_err().to_string().contains("chmod 600"));
        for bad in ["", "\n", "a\nb\n"] {
            write(bad, 0o600);
            let e = file.read().unwrap_err().to_string();
            assert!(e.contains("one line"), "{e}");
        }
    }
}
