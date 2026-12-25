//! What `system-tls` and `graviola-tls` are for: a library without ring, whose licence some games can't take in.
#![cfg(any(windows, target_os = "linux"))] // as the features are

use std::process::Command;

fn said_by(c: &mut Command) -> String {
    let out = c.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn without_bundled_tls_there_is_no_ring() {
    let tree = |features: &[&str]| {
        let mut c = Command::new(env!("CARGO"));
        c.args(["tree", "--locked", "--offline", "-p", "beholder-client", "-e", "normal,build", "--prefix", "none", "-f", "{p}"]);
        said_by(c.args(features).current_dir(env!("CARGO_MANIFEST_DIR")))
    };
    let has = |tree: &str, name: &str| tree.lines().any(|l| l.split(' ').next() == Some(name));
    let (feature, instead) = if cfg!(windows) { ("system-tls", "schannel") } else { ("graviola-tls", "graviola") };
    let without = tree(&["--no-default-features", "--features", feature]);
    for gone in ["ring", "webpki-roots", "aws-lc-rs", "openssl", if cfg!(windows) { "rustls" } else { "native-tls" }] {
        assert!(!has(&without, gone), "{gone} is there:\n{without}");
    }
    assert!(has(&without, instead) && has(&tree(&[]), "ring"), "the names this looks for are still the right ones");
}

/// One file of graviola is under the Apache-2.0 alone, as ring is: SHA-3 for x86-64 (src/https/linux.rs). Nothing uses it, so the
/// linker leaves it out. All of SHA-3 needs one table, and that is looked for in the library itself: names may be stripped.
#[test]
#[cfg(all(feature = "graviola-tls", target_os = "linux"))]
fn graviolas_sha_3_is_left_out() {
    // From the third of its numbers on, as they lie in memory.
    let table: Vec<u8> = [0x8000_0000_0000_808a_u64, 0x8000_0000_8000_8000, 0x808b, 0x8000_0001].iter().flat_map(|n| n.to_ne_bytes()).collect();
    let has = |file: &std::path::Path| std::fs::read(file).unwrap().windows(table.len()).any(|w| w == table);
    let built = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
    assert!(!has(&built.join("libbeholder_client.so")), "SHA-3 is in the library");
    let all = std::fs::read_dir(&built).unwrap().map(|f| f.unwrap().path());
    let graviola = all.filter(|f| f.extension().is_some_and(|e| e == "rlib") && f.to_string_lossy().contains("libgraviola-"));
    assert!(graviola.map(|f| has(&f)).max().unwrap(), "graviola's own library has it, so this test would see it");
}
