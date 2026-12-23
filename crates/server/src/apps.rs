//! Keeps the network's list of apps (`beholder_core::apps`): asks the Identity Provider for it, and keeps the last good copy
//! in a file, so that a Beholder that starts while the Identity Provider is away still has its games.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use beholder_core::apps::Apps;
use beholder_core::http::AppState;

/// The longest list there may be.
const MOST: u64 = 8 * 1024 * 1024;
/// A list that looks like a fault (`Apps::doubt`) counts once it came this often in a row.
const BELIEVED_AFTER: u32 = 5;
/// A failure is logged again after this many more: an hour, at one a minute.
const LOG_AGAIN: u32 = 60;

pub struct Source {
    /// The Identity Provider's address.
    pub identity: String,
    /// Where the last good copy is kept.
    pub file: PathBuf,
    pub every: Duration,
}

/// Whether the list may come from here: whoever is between could close any game, so it is https, or this computer.
pub fn address_ok(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else { return url.starts_with("https://") };
    let host = rest.split('/').next().unwrap_or("");
    host.parse::<std::net::SocketAddr>().map(|a| a.ip()).or_else(|_| host.parse()).is_ok_and(|ip: std::net::IpAddr| ip.is_loopback())
        || host == "localhost"
        || host.starts_with("localhost:")
}

/// Follows the list for as long as the process runs, on a thread of its own.
pub fn follow(source: Source, state: AppState) {
    let file = source.file.display().to_string();
    let mut last = match std::fs::read_to_string(&source.file) {
        Ok(text) => match read(&text, &state) {
            Ok(apps) => {
                println!("beholder: apps: {} (from {file})", apps.summary());
                state.dir().set_apps(apps);
                text
            }
            Err(e) => {
                eprintln!("beholder: apps: {file}: {e}");
                String::new()
            }
        },
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("beholder: apps: {file}: {e}");
            }
            String::new()
        }
    };
    std::thread::spawn(move || {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(15)).redirects(0).build();
        let url = format!("{}/identity/v1/apps", source.identity.trim_end_matches('/'));
        let (mut failures, mut doubts) = (0u32, 0u32);
        loop {
            match fetch(&agent, &url).and_then(|text| Ok((read(&text, &state)?, text))) {
                Ok((apps, text)) => {
                    if std::mem::take(&mut failures) > 0 {
                        println!("beholder: apps: {url} answers again");
                    }
                    let doubt = if text == last { None } else { state.dir().apps().doubt(&apps) };
                    doubts = if doubt.is_some() { doubts + 1 } else { 0 };
                    match doubt {
                        Some(why) if doubts < BELIEVED_AFTER => {
                            eprintln!("beholder: apps: NOT TAKEN ({doubts} of {BELIEVED_AFTER} times before it is): {why}; keeping the last list");
                        }
                        _ if text == last => {}
                        _ => {
                            println!("beholder: apps: {}", apps.summary());
                            state.dir().set_apps(apps);
                            if let Err(e) = keep(&source.file, &text) {
                                eprintln!("beholder: apps: the copy is not kept: {e}");
                            }
                            (last, doubts) = (text, 0);
                        }
                    }
                }
                Err(e) => {
                    if failures.is_multiple_of(LOG_AGAIN) {
                        eprintln!("beholder: apps: {url}: {e}; keeping the last list");
                    }
                    failures = failures.wrapping_add(1);
                }
            }
            std::thread::sleep(source.every);
        }
    });
}

fn read(text: &str, state: &AppState) -> Result<Apps, String> {
    Ok(Apps::from_json(text)?.beside(state.games()))
}
fn fetch(agent: &ureq::Agent, url: &str) -> Result<String, String> {
    let r = agent.get(url).call().map_err(|e| match e {
        ureq::Error::Status(code, _) => format!("HTTP {code}"),
        e => e.to_string(),
    })?;
    // A redirect is an answer to ureq when it follows none.
    if r.status() != 200 {
        return Err(format!("HTTP {}", r.status()));
    }
    let mut text = String::new();
    r.into_reader().take(MOST + 1).read_to_string(&mut text).map_err(|e| e.to_string())?;
    if text.len() as u64 > MOST {
        return Err("the list is too long".into());
    }
    Ok(text)
}

/// The old copy stays until the new one is whole.
fn keep(file: &Path, text: &str) -> std::io::Result<()> {
    let new = file.with_extension("new");
    std::fs::write(&new, text)?;
    std::fs::rename(&new, file)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_list_comes_by_https_or_from_here() {
        for good in ["https://id.example.net", "http://127.0.0.1:7999", "http://localhost", "http://localhost:7999/", "http://[::1]:7999", "http://127.0.0.1"] {
            assert!(super::address_ok(good), "{good}");
        }
        for bad in ["http://id.example.net", "http://localhost.example.net", "http://127.0.0.1.example.net:80", "http://10.0.0.2:7999", "id.example.net", ""] {
            assert!(!super::address_ok(bad), "{bad}");
        }
    }
}
