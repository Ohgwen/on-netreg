//! A best-effort "is this IP up" liveness probe, used to decide which member
//! of a multi-MAC Identity currently backs the shared DNS record.

use std::time::Duration;

use tokio::net::TcpStream;
use tokio::process::Command;

/// Tried via a raw TCP dial when the system ping binary is unavailable or
/// fails to run at all (as opposed to reporting the host down, which is a
/// normal "not alive" result).
const FALLBACK_PORTS: &[u16] = &[443, 80, 22, 3389];

/// Reports whether `ip` responds to a single ICMP echo (via the system
/// `ping` binary) within `timeout`. If ping can't be run at all (e.g.
/// missing binary, no permission), it falls back to a short TCP dial
/// against a handful of common ports and treats any successful connect as
/// "alive".
pub async fn is_alive(ip: &str, timeout: Duration) -> bool {
    match ping_alive(ip, timeout).await {
        Some(alive) => alive,
        None => tcp_alive(ip, timeout).await,
    }
}

async fn ping_alive(ip: &str, timeout: Duration) -> Option<bool> {
    let secs = timeout.as_secs().max(1);
    let args: Vec<String> = if cfg!(target_os = "windows") {
        vec![
            "-n".into(),
            "1".into(),
            "-w".into(),
            (secs * 1000).to_string(),
            ip.to_string(),
        ]
    } else {
        vec!["-c".into(), "1".into(), "-W".into(), secs.to_string(), ip.to_string()]
    };

    let run = Command::new("ping").args(&args).output();
    match tokio::time::timeout(timeout + Duration::from_secs(1), run).await {
        Ok(Ok(output)) => Some(output.status.success()),
        // ping ran and reported the host unreachable/down (non-zero exit is
        // folded into the Some(false) case above via status.success()).
        Ok(Err(_)) => None, // binary missing, permission denied, etc.
        Err(_) => Some(false), // timed out waiting for ping itself
    }
}

async fn tcp_alive(ip: &str, timeout: Duration) -> bool {
    for &port in FALLBACK_PORTS {
        let addr = format!("{ip}:{port}");
        if let Ok(Ok(_)) = tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
            return true;
        }
    }
    false
}
