//! How HTTPS is done: by rustls with ring, or without ring: by Windows, or on Linux by rustls with graviola (the features in
//! Cargo.toml).

#[cfg(any(
    all(feature = "bundled-tls", feature = "system-tls"),
    all(feature = "bundled-tls", feature = "graviola-tls"),
    all(feature = "system-tls", feature = "graviola-tls")
))]
compile_error!("bundled-tls, system-tls and graviola-tls are one or the other: build with --no-default-features --features system-tls (on Linux: graviola-tls)");
#[cfg(not(any(feature = "bundled-tls", feature = "system-tls", feature = "graviola-tls")))]
compile_error!("say how HTTPS is done: bundled-tls (the default), system-tls or graviola-tls");
#[cfg(all(feature = "system-tls", not(windows)))]
compile_error!("system-tls is Windows' own: on Linux, graviola-tls does without ring");
#[cfg(all(feature = "graviola-tls", not(target_os = "linux")))]
compile_error!("graviola-tls is for Linux: on Windows, system-tls does without ring");

#[cfg(all(feature = "graviola-tls", target_os = "linux"))]
mod linux;

/// Cargo gives a crate every feature that anything in the same build asks for. So a server built beside this library, or a mod
/// with a ureq of its own, could turn ureq's `tls` on, and ring would be back without a word. This keeps such a build from
/// compiling: with `tls`, ureq has a `tls_config` of its own, which comes first and doesn't take this.
#[cfg(not(feature = "bundled-tls"))]
mod without_ring {
    pub trait Without: Sized {
        fn tls_config(self, _nothing: ()) -> Self {
            self
        }
    }
    impl Without for ureq::AgentBuilder {}

    pub fn checked(with: ureq::AgentBuilder) -> ureq::AgentBuilder {
        with.tls_config(()) // AN ERROR HERE: something in this build turns ureq's "tls" on, and ring is back. Build this library by itself.
    }
}

/// An agent whose HTTPS is the one this library was built with. Every agent of a game comes from here: made without it, one
/// can't open an https:// address at all without `bundled-tls`.
#[cfg(feature = "bundled-tls")]
pub fn agent(with: ureq::AgentBuilder) -> ureq::Agent {
    with.build()
}

/// An agent whose HTTPS is the one this library was built with. Every agent of a game comes from here: made without it, one
/// can't open an https:// address at all without `bundled-tls`.
///
/// TLS 1.2 or later, and Windows decides which certificates are good, as it does for the player's browser.
#[cfg(all(feature = "system-tls", not(any(feature = "bundled-tls", feature = "graviola-tls"))))]
pub fn agent(with: ureq::AgentBuilder) -> ureq::Agent {
    let with = without_ring::checked(with);
    match ureq::native_tls::TlsConnector::new() {
        Ok(tls) => with.tls_connector(std::sync::Arc::new(tls)).build(),
        // Windows is out of memory. Requests then fail, each with its reason.
        Err(_) => with.build(),
    }
}

/// An agent whose HTTPS is the one this library was built with. Every agent of a game comes from here: made without it, one
/// can't open an https:// address at all without `bundled-tls`.
///
/// TLS 1.2 or later, with the certificates that this computer trusts.
#[cfg(all(feature = "graviola-tls", target_os = "linux", not(any(feature = "bundled-tls", feature = "system-tls"))))]
pub fn agent(with: ureq::AgentBuilder) -> ureq::Agent {
    without_ring::checked(with).tls_connector(std::sync::Arc::new(linux::Tls)).build()
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    /// The address of a server that does this with each connection.
    fn server(with: fn(TcpStream)) -> String {
        let on = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = format!("https://{}/", on.local_addr().unwrap());
        std::thread::spawn(move || on.incoming().flatten().for_each(with));
        at
    }

    fn ask(url: &str, wait: u64) -> Result<ureq::Response, String> {
        let wait = Duration::from_secs(wait);
        let agent = super::agent(ureq::AgentBuilder::new().timeout_connect(wait).timeout(wait));
        agent.get(url).call().map_err(|e| e.to_string())
    }

    #[test]
    fn a_server_that_says_nothing_is_not_waited_for() {
        let start = Instant::now();
        let silent = server(|s| {
            std::thread::sleep(Duration::from_secs(20));
            drop(s);
        });
        let said = ask(&silent, 2).unwrap_err();
        // Not at once either: then it had no HTTPS to try.
        assert!((1..6).contains(&start.elapsed().as_secs()), "{:?}: {said}", start.elapsed());
    }

    #[test]
    fn an_answer_without_encryption_is_none() {
        let plain = server(|mut s| {
            let _ = s.read(&mut [0; 1024]);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi");
        });
        let said = ask(&plain, 5).unwrap_err();
        assert!(!said.contains("no TLS backend"), "{said}");
    }

    /// Needs the internet, so it is run by hand, once with each feature:
    /// `cargo test -p beholder-client --no-default-features --features system-tls -- --ignored` (on Linux: graviola-tls)
    #[test]
    #[ignore = "asks real websites"]
    fn a_good_certificate_is_taken_and_a_bad_one_is_not() {
        for good in [crate::DEFAULT_URL, "https://beholder.infinitymp.dev"] {
            assert_eq!(ask(&format!("{good}/v2/games"), 10).map(|r| r.status()), Ok(200), "{good}");
        }
        // badssl.com is made for this. It doesn't always answer, and that is no refusal: what counts is a handshake that this
        // side ends.
        let refused = |bad: &str| {
            let tries = (0..5).map(|_| ask(&format!("https://{bad}/"), 10).expect_err(bad));
            let said = tries.into_iter().find(|said| said.contains("tls connect") && !["10054", "10060"].iter().any(|gone| said.contains(gone)));
            println!("{bad}: {}", said.unwrap_or_else(|| panic!("{bad} doesn't answer: try again later")));
        };
        let bad = ["expired.badssl.com", "wrong.host.badssl.com", "self-signed.badssl.com", "untrusted-root.badssl.com", "tls-v1-0.badssl.com:1010", "tls-v1-1.badssl.com:1011"];
        std::thread::scope(|s| bad.iter().for_each(|b| drop(s.spawn(|| refused(b)))));
    }
}
