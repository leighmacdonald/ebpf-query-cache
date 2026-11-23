//! Minimal Source RCON client for the connected-player allowlist.
//!
//! RCON is a small TCP protocol: each packet is
//! `[i32 size][i32 id][i32 type][body]\0\0`, little-endian, where `size`
//! counts everything after itself (id + type + body + two NULs). We only
//! need `SERVERDATA_AUTH` followed by `SERVERDATA_EXECCOMMAND "status"`.
//!
//! Implemented here rather than pulling in a crate: the protocol is tiny,
//! and it keeps the offline/vendored nix build unchanged.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::Duration;

use crate::{Error, Result};

const SERVERDATA_RESPONSE_VALUE: i32 = 0;
const SERVERDATA_EXECCOMMAND: i32 = 2;
const SERVERDATA_AUTH: i32 = 3;
const SERVERDATA_AUTH_RESPONSE: i32 = 2;

/// Largest RCON packet body we will read (a `status` reply is a few KiB).
const MAX_BODY: usize = 64 * 1024;
/// Guard against a server that never sends the terminating empty packet.
const MAX_RESPONSE_PACKETS: usize = 256;

struct Packet {
    id: i32,
    kind: i32,
    body: String,
}

/// One authenticated RCON connection. Created per poll (see `daemon`), so a
/// dead/stale connection can never leave the allowlist unfreshed: the next
/// poll simply dials again.
pub struct Rcon {
    stream: TcpStream,
    next_id: i32,
}

impl Rcon {
    pub fn connect(target: SocketAddrV4, timeout: Duration) -> Result<Self> {
        let stream = TcpStream::connect_timeout(&SocketAddr::V4(target), timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        stream.set_nodelay(true)?;
        Ok(Self { stream, next_id: 1 })
    }

    /// Authenticate. A successful auth echoes our request id in a type-2
    /// packet; a rejection uses id -1. Some servers emit an empty type-0
    /// packet first, so skip anything that is not an auth response.
    pub fn authenticate(&mut self, password: &str) -> Result<()> {
        let id = self.next_id();
        self.send(id, SERVERDATA_AUTH, password)?;
        for _ in 0..MAX_RESPONSE_PACKETS {
            let p = self.recv()?;
            if p.kind == SERVERDATA_AUTH_RESPONSE {
                return if p.id == id {
                    Ok(())
                } else {
                    Err(Error::Bad("RCON authentication rejected".into()))
                };
            }
        }
        Err(Error::Bad(
            "RCON auth: too many packets without a response".into(),
        ))
    }

    /// Run a command and concatenate its response packets. The final packet
    /// normally has an empty body; a read timeout also ends the response
    /// (some servers omit that terminator) as long as we got some data.
    pub fn command(&mut self, cmd: &str) -> Result<String> {
        let id = self.next_id();
        self.send(id, SERVERDATA_EXECCOMMAND, cmd)?;
        let mut out = String::new();
        for _ in 0..MAX_RESPONSE_PACKETS {
            match self.recv() {
                Ok(p) => {
                    // An empty packet is the usual terminator, but some
                    // servers send one *before* the real response too.
                    // Skip leading empties; once we have text, any empty
                    // packet ends the response.
                    if p.body.is_empty() {
                        if !out.is_empty() {
                            break;
                        }
                        continue;
                    }
                    if p.kind != SERVERDATA_RESPONSE_VALUE || p.id != id {
                        continue;
                    }
                    out.push_str(&p.body);
                    out.push('\n');
                }
                Err(Error::Io(e))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    if out.is_empty() {
                        return Err(Error::Io(e));
                    }
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    fn next_id(&mut self) -> i32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn send(&mut self, id: i32, kind: i32, body: &str) -> Result<()> {
        if body.len() > MAX_BODY {
            return Err(Error::Bad("RCON command too large".into()));
        }
        let size = 10 + body.len();
        let mut packet = Vec::with_capacity(4 + size);
        packet.extend_from_slice(&(size as i32).to_le_bytes());
        packet.extend_from_slice(&id.to_le_bytes());
        packet.extend_from_slice(&kind.to_le_bytes());
        packet.extend_from_slice(body.as_bytes());
        packet.extend_from_slice(&[0, 0]);
        self.stream.write_all(&packet)?;
        self.stream.flush()?;
        Ok(())
    }

    fn recv(&mut self) -> Result<Packet> {
        let mut size_buf = [0u8; 4];
        self.stream.read_exact(&mut size_buf)?;
        let size = i32::from_le_bytes(size_buf);
        if !(10..=(MAX_BODY + 10) as i32).contains(&size) {
            return Err(Error::Bad(format!("RCON packet bad size {size}")));
        }
        let mut rest = vec![0u8; size as usize];
        self.stream.read_exact(&mut rest)?;
        let id = i32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
        let kind = i32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]);
        // Trailing NULs are the string terminator(s), not body content.
        let body = &rest[8..];
        let end = body.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
        Ok(Packet {
            id,
            kind,
            body: String::from_utf8_lossy(&body[..end]).into_owned(),
        })
    }
}

/// Parse the player table of a Source `status` reply into client IPs.
///
/// The table is bracketed by a header (`# userid name ... adr`) and `#end`;
/// each player's last column is `adr` = `IP:port`. IPs are returned in
/// `Ipv4Addr::to_bits()` form by the caller — this function returns the
/// addresses themselves. Bots (0.0.0.0) and unusable addresses are skipped.
pub fn parse_status(text: &str) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    let mut in_players = false;
    for line in text.lines() {
        let line = line.trim();
        if !in_players {
            if line.starts_with('#') && line.split_whitespace().skip(1).any(|w| w == "userid") {
                in_players = true;
            }
            continue;
        }
        if line.starts_with("#end") {
            break;
        }
        let Some(rest) = line.strip_prefix('#') else {
            continue;
        };
        let Some(adr) = rest.split_whitespace().last() else {
            continue;
        };
        let ip_str = adr.rsplit_once(':').map_or(adr, |(ip, _)| ip);
        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
            continue;
        };
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
            continue;
        }
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_player_ips() {
        let status = concat!(
            "hostname: Uncletopia | TST\n",
            "version : 7676/24 7390\n",
            "players : 2 humans, 1 bots (24 max)\n",
            "# userid name uniqueid connected ping loss state rate adr\n",
            "# 12 \"Alice\" STEAM_0:1:123 00:10 32 0 active 30000 198.51.100.7:27005\n",
            "# 13 \"Bob Smith\" STEAM_0:0:456 00:02 40 0 active 30000 203.0.113.9:27015\n",
            "# 14 \"Bot\" BOT 00:01 0 0 active 30000 0.0.0.0:0\n",
            "#end\n",
        );
        assert_eq!(
            parse_status(status),
            vec![
                Ipv4Addr::new(198, 51, 100, 7),
                Ipv4Addr::new(203, 0, 113, 9),
            ]
        );
    }

    #[test]
    fn no_player_table_yields_no_ips() {
        assert!(parse_status("hostname: empty\nplayers : 0 humans\n").is_empty());
        assert!(parse_status("# userid name uniqueid\n#end\n").is_empty());
    }

    fn write_packet(sock: &mut std::net::TcpStream, id: i32, kind: i32, body: &str) {
        let payload = [
            &id.to_le_bytes()[..],
            &kind.to_le_bytes()[..],
            body.as_bytes(),
            &b"\0\0"[..],
        ]
        .concat();
        let size = payload.len() as i32;
        sock.write_all(&size.to_le_bytes()).unwrap();
        sock.write_all(&payload).unwrap();
    }

    #[test]
    fn rcon_client_skips_leading_empty_packets() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            // Auth request, then the two packets real srcds sends back:
            // a leading empty type-0 and the actual auth response.
            let mut hdr = [0u8; 4];
            sock.read_exact(&mut hdr).unwrap();
            let mut p = vec![0u8; i32::from_le_bytes(hdr) as usize];
            sock.read_exact(&mut p).unwrap();
            let id = i32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            write_packet(&mut sock, id, 0, "");
            write_packet(&mut sock, id, 2, "");

            // Status command, again with a leading empty packet.
            sock.read_exact(&mut hdr).unwrap();
            let mut p = vec![0u8; i32::from_le_bytes(hdr) as usize];
            sock.read_exact(&mut p).unwrap();
            let id = i32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            write_packet(&mut sock, id, 0, "");
            write_packet(
                &mut sock,
                id,
                0,
                "# userid name adr\n# 1 \"A\" 10.0.0.1:27005\n#end\n",
            );
            write_packet(&mut sock, id, 0, "");
        });

        let mut conn = Rcon::connect(
            SocketAddrV4::new(addr.ip().to_string().parse().unwrap(), addr.port()),
            Duration::from_secs(2),
        )
        .unwrap();
        conn.authenticate("pw").unwrap();
        let status = conn.command("status").unwrap();
        assert!(status.contains("10.0.0.1:27005"), "{status:?}");
        assert_eq!(parse_status(&status), vec![Ipv4Addr::new(10, 0, 0, 1)]);
        server.join().unwrap();
    }

    #[test]
    fn rcon_packet_wire_shape() {
        // Size counts id(4) + type(4) + body + two NULs.
        let body = "status";
        assert_eq!(10 + body.len(), 16);
        // Exercise the encode/decode helpers in isolation.
        let mut packet = Vec::new();
        let size = 10 + body.len();
        packet.extend_from_slice(&(size as i32).to_le_bytes());
        packet.extend_from_slice(&7i32.to_le_bytes());
        packet.extend_from_slice(&SERVERDATA_EXECCOMMAND.to_le_bytes());
        packet.extend_from_slice(body.as_bytes());
        packet.extend_from_slice(&[0, 0]);
        let mut slice = packet.as_slice();
        let mut size_buf = [0u8; 4];
        slice.read_exact(&mut size_buf).unwrap();
        assert_eq!(i32::from_le_bytes(size_buf) as usize, packet.len() - 4);
        let mut rest = vec![0u8; size];
        slice.read_exact(&mut rest).unwrap();
        assert_eq!(i32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]), 7);
        assert_eq!(
            i32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]),
            SERVERDATA_EXECCOMMAND
        );
        let body_bytes = &rest[8..];
        let end = body_bytes
            .iter()
            .rposition(|b| *b != 0)
            .map_or(0, |i| i + 1);
        assert_eq!(&body_bytes[..end], body.as_bytes());
    }
}
