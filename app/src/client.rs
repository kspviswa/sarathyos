//! Runs the bundled `sc` program and asks it how it is doing.
//!
//! The app holds no policy: every decision is made and recorded by `sc`, so the
//! app can crash, or be replaced, without changing what this Mac allows.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long `sc` may take to stop running jobs and report them.
const STOP_WAIT: Duration = Duration::from_secs(12);

pub struct Client {
    child: Child,
    last_error: Arc<Mutex<String>>,
}

/// Finds `sc` beside this program, where the bundle puts it.
pub fn program() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let sc = exe.with_file_name("sc");
    if sc.is_file() {
        Ok(sc)
    } else {
        Err(format!("{} is missing; reinstall the app", sc.display()))
    }
}

/// Apps opened from Finder get only the system folders in PATH, so Go, Docker and
/// the coding agents would all look uninstalled. These are the usual places; no
/// shell is started to ask, because its startup files can run anything.
pub fn search_path() -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let mut dirs: Vec<String> = std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .map(String::from)
        .collect();
    let mut listed = vec![PathBuf::from("/etc/paths")];
    if let Ok(entries) = std::fs::read_dir("/etc/paths.d") {
        listed.extend(entries.flatten().map(|e| e.path()));
    }
    for file in listed {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        dirs.extend(text.lines().map(|l| l.trim().to_string()));
    }
    dirs.extend(["/opt/homebrew/bin", "/usr/local/bin", "/usr/local/go/bin"].map(String::from));
    for d in [".local/bin", ".opencode/bin", "go/bin", ".cargo/bin", ".pyenv/shims"] {
        dirs.push(format!("{home}/{d}"));
    }
    let mut seen = Vec::new();
    for d in dirs {
        if d.starts_with('/') && !seen.contains(&d) {
            seen.push(d);
        }
    }
    seen.join(":")
}

fn command(protos: &Path) -> Result<Command, String> {
    let mut c = Command::new(program()?);
    c.env("SC_PROTOS_DIR", protos).env("PATH", search_path());
    Ok(c)
}

/// The local page's address, from the owner's config.
pub fn address(protos: &Path) -> Result<SocketAddr, String> {
    let out = command(protos)?.arg("address").output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().trim_start_matches("sc: ").to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let addr: SocketAddr = text.trim().parse().map_err(|_| format!("unexpected address {text:?}"))?;
    if !addr.ip().is_loopback() {
        return Err("the client's page is not on this machine".into());
    }
    Ok(addr)
}

impl Client {
    pub fn start(protos: &Path) -> Result<Client, String> {
        // `sc` stops when this pipe closes, so it cannot outlive the app even if
        // the app crashes.
        let mut child = command(protos)?
            .args(["run", "--stop-with-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("could not start the client: {e}"))?;
        let last_error = Arc::new(Mutex::new(String::new()));
        if let Some(stderr) = child.stderr.take() {
            let last = last_error.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    if let Some(why) = line.strip_prefix("sc: ") {
                        *last.lock().unwrap() = why.to_string();
                    }
                }
            });
        }
        Ok(Client { child, last_error })
    }

    /// Why it stopped, if it has.
    pub fn exited(&mut self) -> Option<String> {
        let status = self.child.try_wait().ok()??;
        // The reader thread may still be on the final line.
        std::thread::sleep(Duration::from_millis(100));
        let why = self.last_error.lock().unwrap().clone();
        Some(match (why.is_empty(), status.success()) {
            (false, _) => why,
            (true, true) => String::new(),
            (true, false) => format!("The client ended unexpectedly ({status})."),
        })
    }

    pub fn stop(mut self) {
        drop(self.child.stdin.take());
        let deadline = Instant::now() + STOP_WAIT;
        while Instant::now() < deadline {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What the menu bar shows.
#[derive(Clone, PartialEq, Debug)]
pub struct Status {
    pub name: String,
    pub linked: bool,
    pub paired: bool,
    pub waiting: usize,
}

/// Reads the client's status. None when nothing that looks like `sc` answers.
pub fn status(addr: SocketAddr) -> Option<Status> {
    parse(&get(addr, "/api/status")?)
}

fn parse(body: &str) -> Option<Status> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("protocol_version")?;
    Some(Status {
        name: v["name"].as_str().unwrap_or_default().to_string(),
        linked: v["connected"].as_bool().unwrap_or(false),
        paired: v["paired"].as_bool().unwrap_or(false),
        waiting: v["pending_approvals"].as_array().map_or(0, Vec::len),
    })
}

/// One request to our own page. HTTP/1.0 keeps the answer unchunked, which is all
/// that a full HTTP library would be needed for.
fn get(addr: SocketAddr, path: &str) -> Option<String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    s.write_all(format!("GET {path} HTTP/1.0\r\nHost: {addr}\r\n\r\n").as_bytes()).ok()?;
    let mut raw = Vec::new();
    s.take(4 << 20).read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n")?;
    head.lines().next()?.contains(" 200 ").then(|| body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_needs_a_real_client() {
        let s = parse(r#"{"protocol_version":2,"name":"Mac","connected":true,"paired":true,"pending_approvals":[{},{}]}"#);
        assert_eq!(s, Some(Status { name: "Mac".into(), linked: true, paired: true, waiting: 2 }));
        assert_eq!(parse(r#"{"hello":"another program on this port"}"#), None);
        assert_eq!(parse("<html>"), None);
    }

    #[test]
    fn search_path_has_no_relative_or_repeated_folders() {
        let path = search_path();
        let dirs: Vec<&str> = path.split(':').collect();
        assert!(dirs.iter().all(|d| d.starts_with('/')), "{path}");
        assert!(dirs.contains(&"/opt/homebrew/bin"));
        for (i, d) in dirs.iter().enumerate() {
            assert!(!dirs[..i].contains(d), "{d} twice");
        }
    }
}
