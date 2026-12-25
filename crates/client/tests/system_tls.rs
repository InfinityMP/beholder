//! What `system-tls` is for: a library without ring, whose licence some games can't take in.
#![cfg(windows)] // as the feature is

use std::process::Command;

#[test]
fn with_windows_own_https_there_is_no_ring() {
    let tree = |features: &[&str]| {
        let mut c = Command::new(env!("CARGO"));
        c.args(["tree", "--locked", "--offline", "-p", "beholder-client", "-e", "normal,build", "--prefix", "none", "-f", "{p}"]);
        let out = c.args(features).current_dir(env!("CARGO_MANIFEST_DIR")).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    let has = |tree: &str, name: &str| tree.lines().any(|l| l.split(' ').next() == Some(name));
    let system = tree(&["--no-default-features", "--features", "system-tls"]);
    for gone in ["ring", "rustls", "webpki-roots"] {
        assert!(!has(&system, gone), "{gone} is there:\n{system}");
    }
    assert!(has(&system, "schannel") && has(&tree(&[]), "ring"), "the names this looks for are still the right ones");
}
