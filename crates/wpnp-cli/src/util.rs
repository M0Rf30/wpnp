//! Small helpers shared by the subcommands: text conversion, formatting, signals.

use std::fmt::Display;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use anyhow::{Result, bail};
use wpnp_proto::types::RawString;
use wpnp_share::names::encode_cp1252;

/// `[HH:MM:SS]` in local time, for event lines.
pub fn ts() -> String {
    jiff::ZonedDateTime::now()
        .strftime("[%H:%M:%S]")
        .to_string()
}

/// Render protocol text for a terminal: control characters (colour codes included) are dropped.
pub fn clean(s: impl Display) -> String {
    s.to_string()
        .chars()
        .filter_map(|c| match c {
            '\t' => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect()
}

/// Encode typed text for the wire (Windows-1252): characters the code page lacks become `?` and
/// NUL bytes are dropped.
pub fn wire_text(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut buf = [0u8; 4];
    for c in s.chars().filter(|&c| c != '\0') {
        match encode_cp1252(c.encode_utf8(&mut buf)) {
            Some(b) => out.extend_from_slice(&b),
            None => out.push(b'?'),
        }
    }
    out
}

/// [`wire_text`] as a [`RawString`].
pub fn raw(s: &str) -> Result<RawString> {
    Ok(RawString::new(wire_text(s))?)
}

/// `1.5 MiB` style size.
#[allow(clippy::cast_precision_loss)]
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    format!("{v:.1} {}", UNITS[unit])
}

/// `m:ss`, or `h:mm:ss` from an hour on.
pub fn clock(secs: u32) -> String {
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

/// `2d03h`, `1h02m`, `5m07s`, `42s`.
pub fn uptime(secs: u32) -> String {
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    if d > 0 {
        format!("{d}d{h:02}h")
    } else if h > 0 {
        format!("{h}h{m:02}m")
    } else if m > 0 {
        format!("{m}m{s:02}s")
    } else {
        format!("{s}s")
    }
}

/// Parse `500ms`, `20s`, `2m`, `1h`; a bare number is seconds.
pub fn parse_duration(s: &str) -> std::result::Result<Duration, String> {
    let s = s.trim();
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: f64 = num
        .parse()
        .map_err(|_| format!("`{s}` is not a duration (try 20s, 500ms, 2m)"))?;
    let secs = match unit.trim() {
        "ms" => n / 1000.0,
        "" | "s" => n,
        "m" => n * 60.0,
        "h" => n * 3600.0,
        other => {
            return Err(format!(
                "unknown duration unit `{other}` (use ms, s, m or h)"
            ));
        }
    };
    if !secs.is_finite() || secs < 0.0 {
        return Err(format!("`{s}` is not a valid duration"));
    }
    if secs > MAX_DURATION_SECS {
        return Err(format!("`{s}` is too long (at most 100 years)"));
    }
    Duration::try_from_secs_f64(secs).map_err(|_| format!("`{s}` is not a valid duration"))
}

/// The longest duration accepted: far beyond any useful timeout, yet small enough that adding
/// it to the clock cannot overflow.
const MAX_DURATION_SECS: f64 = 100.0 * 365.0 * 86_400.0;

/// A 32-digit hex digest.
pub fn parse_digest(s: &str) -> std::result::Result<[u8; 16], String> {
    let s = s.trim().trim_start_matches("HASH>");
    let bytes = hex::decode(s).map_err(|e| format!("bad hex digest: {e}"))?;
    <[u8; 16]>::try_from(bytes.as_slice())
        .map_err(|_| format!("a digest is 16 bytes (32 hex digits), got {}", bytes.len()))
}

/// Say on stderr (whatever the log level) that a file holding secrets can be read by other
/// users. Unix only: elsewhere the file modes say nothing useful.
pub fn warn_if_readable_by_others(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path)
            && meta.permissions().mode() & 0o077 != 0
        {
            eprintln!(
                "warning: {} holds secrets and is readable by other users (chmod 600)",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// A secret kept in a file: its first line. A file that other users can read is reported.
pub fn read_secret_file(path: &std::path::Path) -> anyhow::Result<String> {
    use anyhow::Context;
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    warn_if_readable_by_others(path);
    let secret = text
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end_matches('\r');
    if secret.is_empty() {
        anyhow::bail!("{} is empty", path.display());
    }
    Ok(secret.to_owned())
}

/// Lines of stdin, delivered on a channel that closes at end of input.
pub fn spawn_stdin() -> tokio::sync::mpsc::UnboundedReceiver<String> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    rx
}

/// Resolves on Ctrl-C, and on SIGTERM where it exists.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// The address the kernel would use for outgoing traffic, found without sending anything.
pub fn local_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// Parse `HOST[:PORT]` where the port is optional.
pub fn split_host_port(spec: &str, default_port: u16) -> Result<(String, u16)> {
    match spec.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => match port.parse::<u16>() {
            Ok(p) => Ok((host.to_owned(), p)),
            Err(_) => bail!("`{spec}`: `{port}` is not a port number"),
        },
        Some(_) => bail!("`{spec}` has no host"),
        None => Ok((spec.to_owned(), default_port)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("20s").unwrap(), Duration::from_secs(20));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("7").unwrap(), Duration::from_secs(7));
        assert!(parse_duration("soon").is_err());
        assert!(parse_duration("5x").is_err());
        // Out-of-range values are errors, not panics.
        assert!(parse_duration("99999999999999999999h").is_err());
        assert!(parse_duration("1e400").is_err());
        assert!(parse_duration("1000000h").is_err());
    }

    #[test]
    fn digests() {
        let d = parse_digest("00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(d[0], 0);
        assert_eq!(d[15], 0xff);
        assert!(parse_digest("0011").is_err());
        assert!(parse_digest("zz").is_err());
    }

    #[test]
    fn wire_text_is_lossy_not_fatal() {
        assert_eq!(wire_text("caf\u{e9}"), b"caf\xe9");
        assert_eq!(wire_text("a\u{4e2d}b"), b"a?b");
        assert_eq!(wire_text("a\0b"), b"ab");
    }

    #[test]
    fn host_ports() {
        assert_eq!(
            split_host_port("example.org", 7950).unwrap(),
            ("example.org".to_owned(), 7950)
        );
        assert_eq!(
            split_host_port("127.0.0.1:1234", 7950).unwrap(),
            ("127.0.0.1".to_owned(), 1234)
        );
        assert!(split_host_port("host:abc", 1).is_err());
    }

    #[test]
    fn formatting() {
        assert_eq!(clock(65), "1:05");
        assert_eq!(clock(3725), "1:02:05");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(uptime(3725), "1h02m");
        assert_eq!(clean("a\u{3}b\tc"), "ab c");
    }
}
