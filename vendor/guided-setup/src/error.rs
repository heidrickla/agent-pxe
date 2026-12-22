/// One sentence for the person: what is wrong and what to do about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(String);

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// An operation on `path` that the system refused.
    pub fn io(path: impl AsRef<std::path::Path>, e: std::io::Error) -> Self {
        Self(format!("{}: {e}", path.as_ref().display()))
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for Error {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl From<Error> for String {
    fn from(e: Error) -> Self {
        e.0
    }
}
