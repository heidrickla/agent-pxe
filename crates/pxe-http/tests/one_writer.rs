//! The connection's link module is the only code that writes to a peer (SPEC Answer-only
//! list): its writes ask admission, so a write anywhere else would bypass it. Read from the
//! source, which is what a new writer would change.
#![allow(clippy::unwrap_used, clippy::expect_used)]

const SOURCE: &str = include_str!("../src/server.rs");

/// The source without the link module.
fn outside_link() -> String {
    let start = SOURCE.find("\nmod link {").expect("the link module");
    let body = &SOURCE[start..];
    // The module ends at the first line that is a lone closing brace at column zero.
    let end = body.find("\n}\n").expect("the link module's end") + 3;
    format!("{}{}", &SOURCE[..start], &body[end..])
}

#[test]
fn only_the_link_module_writes_to_a_peer() {
    let rest = outside_link();
    for import in ["io::Write", "io::{self, Write", ", Write}", ", Write,"] {
        assert!(
            !rest.contains(import),
            "std::io::Write is imported outside the link module ({import})"
        );
    }
    for call in [".write_all(", ".write_vectored(", ".write_fmt(", ".flush("] {
        assert!(!rest.contains(call), "{call} outside the link module");
    }
    let writes: Vec<&str> = rest
        .match_indices(".write(")
        .map(|(i, _)| &rest[rest[..i].rfind(char::is_whitespace).map_or(0, |w| w + 1)..i])
        .collect();
    assert!(
        writes.iter().all(|w| *w == "self.link"),
        "a write not through the link: {writes:?}"
    );
    assert!(!writes.is_empty(), "the connection writes through its link");
}

#[test]
fn every_link_write_asks_admission_first() {
    let start = SOURCE.find("\nmod link {").unwrap();
    let link = &SOURCE[start..];
    let link = &link[..link.find("\n}\n").unwrap()];
    for name in ["fn write(", "fn write_now("] {
        let at = link.find(name).unwrap_or_else(|| panic!("{name}"));
        let body = &link[at..];
        let wire = body.find(".write(").expect("the socket write");
        let before = &body[..wire];
        // A call of the admission, and a refusal returned on its answer, both before the wire.
        let ask = before
            .find("admit(")
            .or_else(|| before.find("admit)("))
            .unwrap_or_else(|| panic!("{name} writes without calling admission"));
        assert!(
            before[ask..].contains("return Err(refusal());"),
            "{name} writes whatever admission answers"
        );
    }
}
