//! The student binary must not depend on anything that can reach a network.
//! This test runs `cargo tree` for the student package and fails if a forbidden crate is present.

use std::process::Command;

const FORBIDDEN: &[&str] = &[
    "ureq",
    "ctfa-llm",
    "ctfa-agent",
    "ctfa-full",
    "reqwest",
    "hyper",
    "rustls",
    "native-tls",
    "openssl",
];

fn tree(pkg: &str) -> String {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .args([
            "tree",
            "--offline",
            "-e",
            "normal",
            "--prefix",
            "none",
            "-p",
            pkg,
        ])
        .output()
        .expect("failed to run cargo tree");
    assert!(
        out.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn names(tree: &str) -> Vec<String> {
    tree.lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn student_has_no_network_capable_dependencies() {
    let found = names(&tree("ctfa-student"));
    for bad in FORBIDDEN {
        assert!(
            !found.iter().any(|n| n == bad),
            "student depends on forbidden crate: {bad}"
        );
    }
}

#[test]
fn core_has_no_network_capable_dependencies() {
    let found = names(&tree("ctfa-core"));
    for bad in FORBIDDEN {
        assert!(
            !found.iter().any(|n| n == bad),
            "core depends on forbidden crate: {bad}"
        );
    }
}

#[test]
fn the_check_can_fail() {
    // Sanity: the same inspection on a package that does use ureq must see it.
    let found = names(&tree("ctfa-llm"));
    assert!(
        found.iter().any(|n| n == "ureq"),
        "the dependency check cannot see ureq, so it proves nothing"
    );
}
