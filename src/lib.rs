//! Fail-closed Docker socket wall and microVM launcher broker for Heliosphere.

pub mod config;
pub mod docker;
pub mod http;
pub mod server;
pub mod spec;

use std::io::Write as _;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde_json::Value;

use crate::http::read_http_response;

/// Queries `GET /healthz` on loopback and returns the parsed JSON body.
pub fn fetch_healthz(port: u16) -> Result<Value, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("silica port {port} unreachable: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let req =
        format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("healthz write failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("healthz flush failed: {e}"))?;
    let (status, body) = read_http_response(stream)?;
    if status != 200 {
        return Err(format!("healthz returned HTTP {status}"));
    }
    serde_json::from_slice(&body).map_err(|e| format!("invalid healthz JSON: {e}"))
}

/// Verifies `docker` and `runtime_available` are both true on `GET /healthz`.
pub fn run_healthcheck(port: u16) -> Result<(), String> {
    let val = fetch_healthz(port)?;
    let docker_ok = val.get("docker").and_then(Value::as_bool).unwrap_or(false);
    let runtime_ok = val
        .get("runtime_available")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if docker_ok && runtime_ok {
        Ok(())
    } else {
        Err(format!(
            "unhealthy: docker={docker_ok} runtime_available={runtime_ok}"
        ))
    }
}
