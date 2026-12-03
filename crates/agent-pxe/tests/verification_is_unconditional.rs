//! The loaded ruleset is verified for every configuration (SPEC Answer-only list): every
//! configuration carries a list, so the server's start check and its supervisor's recheck read
//! the table under no condition but the recheck interval. Read from the source, which is what
//! a regression would change.
#![allow(clippy::unwrap_used)]

const SERVE: &str = include_str!("../src/serve.rs");

/// The source's code lines, trimmed, comments left out.
fn code(source: &str) -> Vec<&str> {
    source
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .collect()
}

#[test]
fn the_server_verifies_at_start_and_on_every_recheck_under_no_other_condition() {
    let serve = code(SERVE);
    let calls: Vec<&&str> = serve.iter().filter(|l| l.contains("ruleset(&")).collect();
    assert_eq!(
        calls,
        [
            &"if let Err(e) = ruleset(&config) {",
            &"if let Err(e) = ruleset(&common.config) {"
        ],
        "start and supervisor"
    );
    let at = serve
        .iter()
        .position(|l| l.contains("ruleset(&common.config)"))
        .unwrap();
    assert_eq!(serve[at - 2], "if checked.elapsed() >= firewall::RECHECK {");
    assert!(
        serve.iter().all(|l| !l.contains("answer_only")),
        "serve.rs branches on the list"
    );
}
