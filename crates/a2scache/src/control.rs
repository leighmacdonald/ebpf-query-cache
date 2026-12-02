//! Local HTTP control endpoint for game-server plugins (`a2scache serve`).
//!
//! SourceMod plugins using the SteamWorks extension POST a tiny form to
//! `http://127.0.0.1:<port>/event` when a player joins/leaves or the map
//! changes. The only thing the daemon needs from the event is the *game
//! port* (which identifies the backend) — A2S payloads contain no player
//! IPs, and the daemon refetches both INFO and PLAYER from the backend
//! itself, so no addresses are sent over this channel.
//!
//! The endpoint binds to loopback by default and has no authentication:
//! anything that can connect to 127.0.0.1 is already on the host. An event
//! bumps a per-backend generation counter that the refresh loop checks on
//! every 250 ms tick, so the cache is re-warmed without waiting out the
//! normal refresh interval. There is no stale window — no packet ever sees
//! an entry that has been invalidated but not yet refilled.
//!
//! This is deliberately a hand-rolled HTTP/1.1 reader (one request per
//! connection, `Connection: close`) rather than another HTTP crate: the
//! dependency tree is already fixed for the offline/vendored nix build,
//! and the request shape is a single short form POST.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::daemon::SHUTDOWN;
use crate::{Error, Result};

/// Default listen address (loopback only — no auth on this endpoint).
pub const DEFAULT_LISTEN: &str = "127.0.0.1:27299";

/// Largest form body we accept; `port=N&reason=join` is a few dozen bytes.
const MAX_BODY: usize = 4096;
/// Headers + body cap, so a slow/broken client cannot grow the buffer.
const MAX_REQUEST: usize = 8192;
/// Accept-polling granularity (also how quickly shutdown is noticed).
const SLEEP_STEP: Duration = Duration::from_millis(250);
/// Read timeout for one request.
const READ_TIMEOUT: Duration = Duration::from_secs(2);

/// One configured backend plus the signal its refresh loop watches.
#[derive(Clone, Debug)]
pub struct ControlBackend {
    pub ip: Ipv4Addr,
    pub port: u16,
    /// `ip:port` label used in log lines.
    pub label: String,
    /// Bumped on every cache-refresh event for this backend.
    pub signal: Arc<AtomicU64>,
}

/// Decode `application/x-www-form-urlencoded`: `+` → space, `%XX` → byte.
fn form_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                let hi = hex(b[i + 1]);
                let lo = hex(b[i + 2]);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push(hi * 16 + lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_form(body: &str) -> Vec<(String, String)> {
    body.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (form_decode(k), form_decode(v))
        })
        .collect()
}

/// Parse an `/event` form body into `(game port, reason)`.
///
/// `reason` is only used in logs (`join`, `leave`, `map`, …); all events
/// have the same effect on the cache. Public so it can be unit-tested
/// without a socket.
pub fn parse_event(body: &str) -> Result<(u16, String)> {
    if body.len() > MAX_BODY {
        return Err(Error::Bad("control: body too large".into()));
    }
    let form = parse_form(body);
    let port_s = form
        .iter()
        .find(|(k, _)| k == "port")
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| Error::Bad("control: missing `port`".into()))?;
    let port: u16 = port_s
        .parse()
        .map_err(|_| Error::Bad(format!("control: bad game port `{port_s}`")))?;
    if port == 0 {
        return Err(Error::Bad("control: game port must be > 0".into()));
    }
    let reason = form
        .iter()
        .find(|(k, _)| k == "reason")
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty() && v.len() <= 16 && v.chars().all(|c| c.is_ascii_alphanumeric()))
        .ok_or_else(|| Error::Bad("control: missing/invalid `reason`".into()))?
        .to_string();
    Ok((port, reason))
}

/// Read one HTTP request, returning `(request line, body)`.
fn read_request(stream: &mut TcpStream) -> Result<(String, String)> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > MAX_REQUEST {
            return Err(Error::Bad("control: request too large".into()));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(Error::Bad("control: connection closed".into()));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let head = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head.lines();
    let line = lines.next().unwrap_or("").to_string();
    let mut content_len = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v
                .trim()
                .parse()
                .map_err(|_| Error::Bad("control: bad Content-Length".into()))?;
        }
    }
    if content_len > MAX_BODY {
        return Err(Error::Bad("control: body too large".into()));
    }
    let need = header_end.saturating_add(content_len);
    if need > MAX_REQUEST {
        return Err(Error::Bad("control: request too large".into()));
    }
    while raw.len() < need {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let body_end = need.min(raw.len());
    let body = String::from_utf8_lossy(&raw[header_end..body_end]).into_owned();
    Ok((line, body))
}

fn respond(stream: &mut TcpStream, code: u16, text: &str) {
    let reason = if code == 200 { "OK" } else { "Bad Request" };
    let body = format!("{text}\n");
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle(mut stream: TcpStream, peer: SocketAddr, backends: &[ControlBackend]) {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let event = read_request(&mut stream).and_then(|(line, body)| {
        if !line.starts_with("POST /event ") && line != "POST /event" {
            return Err(Error::Bad(format!("control: unexpected request `{line}`")));
        }
        parse_event(&body)
    });

    match event {
        Ok((port, reason)) => match backends.iter().find(|b| b.port == port) {
            Some(b) => {
                b.signal.fetch_add(1, Ordering::SeqCst);
                log::info!(
                    "control: {reason} from {peer} -> [{}] refresh requested",
                    b.label
                );
                respond(&mut stream, 200, "ok");
            }
            None => {
                log::warn!("control: unknown game port {port} from {peer}");
                respond(&mut stream, 400, "unknown game port");
            }
        },
        Err(e) => {
            log::warn!("control: bad request from {peer}: {e}");
            respond(&mut stream, 400, "bad request");
        }
    }
}

/// Reject a non-loopback listen address. There is no authentication on
/// this endpoint, so exposing it on a routable interface would let anyone
/// on the network force backend refreshes.
pub fn validate_listen(listen: SocketAddr) -> Result<()> {
    if !listen.ip().is_loopback() {
        return Err(Error::Bad(format!(
            "control endpoint must bind to loopback, got {listen}"
        )));
    }
    Ok(())
}

/// Start the control listener in a background thread. `control_up` is set
/// true once the socket is bound and false when the accept loop exits; the
/// metrics exporter reads it on every scrape.
///
/// A bind failure is returned to the caller (the daemon logs it and keeps
/// running without plugin events — the interval refresh still works).
pub fn start(
    listen: SocketAddr,
    backends: Vec<ControlBackend>,
    control_up: Arc<AtomicBool>,
) -> Result<()> {
    validate_listen(listen)?;
    let listener = TcpListener::bind(listen)?;
    listener.set_nonblocking(true)?;
    control_up.store(true, Ordering::SeqCst);
    log::info!(
        "control: listening on http://{listen}/event ({} backend(s), loopback only)",
        backends.len()
    );
    thread::spawn(move || {
        loop {
            if SHUTDOWN.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((stream, peer)) => {
                    let backends = backends.clone();
                    thread::spawn(move || handle(stream, peer, &backends));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(SLEEP_STEP);
                }
                Err(e) => {
                    log::warn!("control: accept failed: {e}");
                    thread::sleep(SLEEP_STEP);
                }
            }
        }
        control_up.store(false, Ordering::SeqCst);
        log::info!("control: listener stopped");
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plugin_form() {
        let (port, reason) = parse_event("port=27015&reason=join").unwrap();
        assert_eq!(port, 27015);
        assert_eq!(reason, "join");
    }

    #[test]
    fn decodes_percent_escapes_and_order_does_not_matter() {
        let (port, reason) = parse_event("reason=ma%70&port=271%31%35").unwrap();
        assert_eq!(port, 27115);
        assert_eq!(reason, "map");
    }

    #[test]
    fn rejects_bad_events() {
        for body in [
            "",
            "port=27015",
            "reason=join",
            "port=0&reason=join",
            "port=abc&reason=join",
            "port=70000&reason=join",
            "port=27015&reason=",
            "port=27015&reason=bad-reason!",
            &format!("port=27015&reason=join&pad={}", "x".repeat(MAX_BODY)),
        ] {
            assert!(parse_event(body).is_err(), "accepted bad event `{body}`");
        }
    }

    #[test]
    fn refuses_non_loopback_listen() {
        assert!(validate_listen("127.0.0.1:27299".parse().unwrap()).is_ok());
        assert!(validate_listen("[::1]:27299".parse().unwrap()).is_ok());
        assert!(validate_listen("0.0.0.0:27299".parse().unwrap()).is_err());
        assert!(validate_listen("192.0.2.10:27299".parse().unwrap()).is_err());
    }

    #[test]
    fn form_decode_handles_invalid_escapes() {
        assert_eq!(form_decode("a%2Gz"), "a%2Gz");
        assert_eq!(form_decode("a+b"), "a b");
    }
}
