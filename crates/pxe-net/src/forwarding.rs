//! The forwarding check (SPEC Multi-homing invariants): the server never routes between its
//! interfaces, so an interface is answered only while forwarding is off globally and on it.

use std::path::{Path, PathBuf};

/// Why an interface failed the forwarding check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardingFault {
    /// A forwarding sysctl is on.
    On { key: String },
    /// A forwarding sysctl could not be read or holds something other than 0 or 1; unknown is
    /// treated as on.
    Unreadable { key: String, error: String },
}

impl core::fmt::Display for ForwardingFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ForwardingFault::On { key } => write!(f, "{key} is 1"),
            ForwardingFault::Unreadable { key, error } => write!(f, "{key} unreadable: {error}"),
        }
    }
}

/// The IPv4 sysctls under a `/proc/sys/net/ipv4` directory.
#[derive(Clone, Debug)]
pub struct Sysctls {
    root: PathBuf,
}

impl Sysctls {
    /// The running kernel's, for the network namespace of the reading process.
    pub fn system() -> Sysctls {
        Sysctls::at("/proc/sys/net/ipv4")
    }

    /// A directory laid out like `/proc/sys/net/ipv4`, for tests.
    pub fn at(root: impl AsRef<Path>) -> Sysctls {
        Sysctls {
            root: root.as_ref().to_path_buf(),
        }
    }

    /// Passes when `ip_forward`, `conf/all/forwarding` and `conf/<interface>/forwarding` all
    /// read 0. The caller validates the name (`valid_interface_name`).
    pub fn check_forwarding(&self, interface: &str) -> Result<(), ForwardingFault> {
        let keys = [
            "ip_forward".to_owned(),
            "conf/all/forwarding".to_owned(),
            format!("conf/{interface}/forwarding"),
        ];
        for key in keys {
            let unreadable = |error: String| ForwardingFault::Unreadable {
                key: key.clone(),
                error,
            };
            let text = std::fs::read_to_string(self.root.join(&key))
                .map_err(|e| unreadable(e.to_string()))?;
            match text.trim() {
                "0" => {}
                "1" => return Err(ForwardingFault::On { key }),
                other => return Err(unreadable(format!("value {other:?}"))),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn tree(global: &str, all: &str, iface: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ip_forward"), global).unwrap();
        std::fs::create_dir_all(dir.path().join("conf/all")).unwrap();
        std::fs::write(dir.path().join("conf/all/forwarding"), all).unwrap();
        if let Some(v) = iface {
            std::fs::create_dir_all(dir.path().join("conf/br-a")).unwrap();
            std::fs::write(dir.path().join("conf/br-a/forwarding"), v).unwrap();
        }
        dir
    }

    #[test]
    fn all_off_passes() {
        let dir = tree("0\n", "0\n", Some("0\n"));
        assert_eq!(Sysctls::at(dir.path()).check_forwarding("br-a"), Ok(()));
    }

    #[test]
    fn global_forwarding_refuses() {
        let dir = tree("1\n", "0\n", Some("0\n"));
        assert_eq!(
            Sysctls::at(dir.path()).check_forwarding("br-a"),
            Err(ForwardingFault::On {
                key: "ip_forward".into()
            })
        );
    }

    #[test]
    fn interface_forwarding_refuses() {
        let dir = tree("0\n", "0\n", Some("1\n"));
        assert_eq!(
            Sysctls::at(dir.path()).check_forwarding("br-a"),
            Err(ForwardingFault::On {
                key: "conf/br-a/forwarding".into()
            })
        );
    }

    #[test]
    fn missing_interface_is_unreadable() {
        let dir = tree("0\n", "0\n", None);
        assert!(matches!(
            Sysctls::at(dir.path()).check_forwarding("br-a"),
            Err(ForwardingFault::Unreadable { key, .. }) if key == "conf/br-a/forwarding"
        ));
    }

    #[test]
    fn odd_value_is_unreadable() {
        let dir = tree("2\n", "0\n", Some("0\n"));
        assert!(matches!(
            Sysctls::at(dir.path()).check_forwarding("br-a"),
            Err(ForwardingFault::Unreadable { .. })
        ));
    }
}
