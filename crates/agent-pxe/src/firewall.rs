//! The ruleset this configuration renders, and the check that the loaded one is it (SPEC
//! Answer-only list). `render-firewall`, `selfcheck` and the server all use [`expected`] and
//! [`verify`], so what the unit loads and what the server and self-check compare are one text.

use std::net::Ipv4Addr;
use std::time::Duration;

use crate::config::Config;

/// How often a running server reads the loaded ruleset again.
pub const RECHECK: Duration = Duration::from_secs(2);
/// How long one read of the loaded ruleset may take; one that has not answered by then is
/// killed and counts as the table lost.
pub const READ_BOUND: Duration = Duration::from_secs(1);
/// From removal of the table to the revocation every send path asks: at most one recheck
/// interval, one supervisor tick and one bounded read. After it no write starts; one write
/// already admitted may finish (a TFTP datagram, or at most 64 KiB of an HTTP body).
pub const REVOKED_WITHIN: Duration = Duration::from_millis(3_250);

/// The ruleset text for this configuration, with each interface's current address.
pub fn expected(
    config: &Config,
    address: &dyn Fn(&str) -> Option<Ipv4Addr>,
) -> Result<String, String> {
    let mut interfaces = Vec::new();
    for i in &config.interfaces {
        let address =
            address(&i.name).ok_or_else(|| format!("interface {} has no IPv4 address", i.name))?;
        interfaces.push(pxe_net::FirewallInterface {
            name: i.name.clone(),
            vlan: i.vlan,
            address,
            management: i.management,
        });
    }
    Ok(pxe_net::render(
        &interfaces,
        pxe_net::FirewallPorts {
            http: config.http_port,
            status: config.status_port,
            ssh: pxe_net::firewall::SSH,
        },
        &config.answer_only,
    ))
}

/// Whether `loaded` (the table as nft lists it, or why it could not be read) is the ruleset
/// this configuration renders; the evidence either way.
pub fn verify(
    config: &Config,
    address: &dyn Fn(&str) -> Option<Ipv4Addr>,
    loaded: Result<String, String>,
) -> Result<String, String> {
    let want = expected(config, address)?;
    let have = loaded?;
    pxe_net::ruleset::compare(&want, &have)
        .map(|n| {
            format!(
                "table inet {} holds the {n} rendered lines",
                pxe_net::firewall::TABLE
            )
        })
        .map_err(|e| format!("the loaded ruleset is not the rendered one: {e}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn config() -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::parse(
            "[[interface]]\nname = \"br-a\"\nvlan = 54\n\n[clients]\nanswer_only = [\"52:54:00:e2:e0:01\"]\n",
            dir.path(),
        )
        .unwrap();
        (dir, c)
    }

    #[allow(clippy::unnecessary_wraps)]
    fn at(_: &str) -> Option<Ipv4Addr> {
        Some(Ipv4Addr::new(192, 0, 2, 1))
    }

    #[test]
    fn the_rendered_text_verifies_and_a_missing_or_changed_table_does_not() {
        let (_d, c) = config();
        let text = expected(&c, &at).unwrap();
        assert!(verify(&c, &at, Ok(text.clone())).is_ok());
        assert!(
            verify(&c, &at, Err("no table".into()))
                .unwrap_err()
                .contains("no table")
        );
        let other = text.replace("52:54:00:e2:e0:01", "52:54:00:e2:e0:09");
        assert!(verify(&c, &at, Ok(other)).is_err());
        assert!(
            verify(&c, &|_| None, Ok(text)).is_err(),
            "no address, no ruleset"
        );
    }
}
