//! Docker Engine HTTP API client over a Unix domain socket, plus stdin attach hijack.

use std::collections::BTreeMap;
use std::io::{BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;

use crate::config::{LogLevel, log_line};
use crate::http::{MAX_HEADERS, percent_encode, read_http_response, read_line_bounded};

#[derive(Debug, Clone)]
pub struct DockerResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl DockerResponse {
    #[must_use]
    pub fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    #[must_use]
    pub fn error_message(&self) -> String {
        if let Some(msg) = self
            .json()
            .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
            && !msg.is_empty()
        {
            return msg;
        }
        self.text()
    }
}

pub trait DockerClient: Send + Sync {
    fn request(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        json_body: Option<&Value>,
        timeout: Option<Duration>,
    ) -> Result<DockerResponse, String>;

    fn stdin_write(&self, container_name: &str, data: &[u8]) -> Result<(), String>;
    /// Explicit EOF close for `/stdin` `{"close": true}`: closes an existing attach or
    /// opens-and-closes a fresh attach so `StdinOnce` sends EOF to the container.
    fn stdin_close(&self, container_name: &str) -> Result<bool, String>;
    /// Best-effort drop of an *already cached* stdin link during kill/teardown.
    /// Makes zero Docker calls when the container has no open attach.
    fn stdin_drop(&self, container_name: &str);
}

#[derive(Debug, Default)]
struct StdinLink {
    stream: Mutex<Option<UnixStream>>,
}

impl StdinLink {
    fn close_existing(&self) -> bool {
        let stream = self.stream.lock().ok().and_then(|mut guard| guard.take());
        if let Some(s) = stream {
            let _ = s.shutdown(Shutdown::Both);
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
pub struct UnixDockerClient {
    socket_path: String,
    api_version: String,
    default_timeout: Duration,
    stdin_links: Mutex<BTreeMap<String, Arc<StdinLink>>>,
}

fn validate_request_target(target: &str) -> Result<(), String> {
    if target.is_empty()
        || !target.starts_with('/')
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("invalid Docker API request target".to_owned());
    }
    Ok(())
}

fn validate_path_segment(segment: &str, label: &str) -> Result<(), String> {
    if segment.is_empty()
        || segment
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#'))
    {
        return Err(format!("invalid Docker {label}"));
    }
    Ok(())
}

impl UnixDockerClient {
    #[must_use]
    pub fn new(socket_path: String, api_version: String, default_timeout: Duration) -> Self {
        Self {
            socket_path,
            api_version,
            default_timeout,
            stdin_links: Mutex::new(BTreeMap::new()),
        }
    }

    fn open_stdin(&self, container_name: &str) -> Result<UnixStream, String> {
        validate_path_segment(&self.api_version, "API version")?;
        validate_path_segment(container_name, "container name")?;
        let mut stream = UnixStream::connect(&self.socket_path)
            .map_err(|e| format!("docker socket connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(self.default_timeout));
        let _ = stream.set_write_timeout(Some(self.default_timeout));
        let req = format!(
            "POST /{}/containers/{}/attach?stream=1&stdin=1 HTTP/1.1\r\n\
             Host: docker\r\n\
             Connection: Upgrade\r\n\
             Upgrade: tcp\r\n\
             Content-Length: 0\r\n\r\n",
            self.api_version, container_name
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("attach write failed: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("attach flush failed: {e}"))?;

        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| format!("attach clone failed: {e}"))?,
        );
        let status_line = read_line_bounded(&mut reader, 4096)?
            .ok_or_else(|| "attach closed before status".to_owned())?;
        if !status_line.contains(" 101 ") && !status_line.contains(" 200 ") {
            return Err(format!("attach refused: {status_line}"));
        }
        let mut saw_end = false;
        for _ in 0..=MAX_HEADERS {
            match read_line_bounded(&mut reader, 4096)? {
                Some(line) if line.is_empty() => {
                    saw_end = true;
                    break;
                }
                Some(_) => {}
                None => return Err("attach closed during headers".to_owned()),
            }
        }
        if !saw_end {
            return Err("attach returned too many headers".to_owned());
        }
        Ok(stream)
    }

    fn take_link(&self, container_name: &str) -> Option<Arc<StdinLink>> {
        self.stdin_links
            .lock()
            .ok()
            .and_then(|mut map| map.remove(container_name))
    }

    fn remove_link_if_same(&self, container_name: &str, link: &Arc<StdinLink>) {
        if let Ok(mut map) = self.stdin_links.lock()
            && map
                .get(container_name)
                .is_some_and(|existing| Arc::ptr_eq(existing, link))
        {
            let _ = map.remove(container_name);
        }
    }
}

impl DockerClient for UnixDockerClient {
    fn request(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        json_body: Option<&Value>,
        timeout: Option<Duration>,
    ) -> Result<DockerResponse, String> {
        validate_path_segment(&self.api_version, "API version")?;
        let mut full_path = format!("/{}{}", self.api_version, path);
        if !query.is_empty() {
            full_path.push('?');
            for (idx, (k, v)) in query.iter().enumerate() {
                if idx > 0 {
                    full_path.push('&');
                }
                full_path.push_str(&percent_encode(k));
                full_path.push('=');
                full_path.push_str(&percent_encode(v));
            }
        }
        validate_request_target(&full_path)?;
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err("invalid Docker HTTP method".to_owned());
        }

        let mut stream = UnixStream::connect(&self.socket_path)
            .map_err(|e| format!("docker socket connect failed: {e}"))?;
        let io_timeout = timeout.unwrap_or(self.default_timeout);
        let _ = stream.set_read_timeout(Some(io_timeout));
        let _ = stream.set_write_timeout(Some(io_timeout));

        let body_bytes = match json_body {
            Some(v) => serde_json::to_vec(v).map_err(|e| format!("JSON encode error: {e}"))?,
            None => Vec::new(),
        };

        let mut head = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\nContent-Length: {}\r\n",
            body_bytes.len()
        );
        if json_body.is_some() {
            head.push_str("Content-Type: application/json\r\n");
        }
        head.push_str("\r\n");

        let mut req_buf = Vec::with_capacity(head.len().saturating_add(body_bytes.len()));
        req_buf.extend_from_slice(head.as_bytes());
        req_buf.extend_from_slice(&body_bytes);

        stream
            .write_all(&req_buf)
            .map_err(|e| format!("docker write failed: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("docker flush failed: {e}"))?;

        let (status, resp_body) = read_http_response(stream)?;
        let resp = DockerResponse {
            status,
            body: resp_body,
        };
        if status >= 400 {
            let preview = resp.text();
            let end = preview.floor_char_boundary(preview.len().min(300));
            let snippet = preview.get(..end).unwrap_or("");
            log_line(
                LogLevel::Warn,
                &format!("docker {method} {path} -> {status}: {snippet}"),
            );
        }
        Ok(resp)
    }

    fn stdin_write(&self, container_name: &str, data: &[u8]) -> Result<(), String> {
        // Hold the map lock only long enough to fetch or insert the per-container handle.
        let link = {
            let mut map = self
                .stdin_links
                .lock()
                .map_err(|_| "stdin lock poisoned".to_owned())?;
            Arc::clone(
                map.entry(container_name.to_owned())
                    .or_insert_with(|| Arc::new(StdinLink::default())),
            )
        };

        let write_res = {
            let mut guard = link
                .stream
                .lock()
                .map_err(|_| "stdin stream lock poisoned".to_owned())?;
            if guard.is_none() {
                match self.open_stdin(container_name) {
                    Ok(opened) => *guard = Some(opened),
                    Err(err) => {
                        drop(guard);
                        self.remove_link_if_same(container_name, &link);
                        return Err(err);
                    }
                }
            }
            if let Some(stream) = guard.as_mut() {
                stream
                    .write_all(data)
                    .and_then(|()| stream.flush())
                    .map_err(|e| format!("stdin write failed: {e}"))
            } else {
                Err("stdin connection missing".to_owned())
            }
        };

        if write_res.is_err() {
            self.remove_link_if_same(container_name, &link);
            let _ = link.close_existing();
        }
        write_res
    }

    fn stdin_close(&self, container_name: &str) -> Result<bool, String> {
        if let Some(link) = self.take_link(container_name)
            && link.close_existing()
        {
            return Ok(true);
        }
        match self.open_stdin(container_name) {
            Ok(stream) => {
                let _ = stream.shutdown(Shutdown::Both);
                Ok(true)
            }
            Err(err) => Err(err),
        }
    }

    fn stdin_drop(&self, container_name: &str) {
        if let Some(link) = self.take_link(container_name) {
            let _ = link.close_existing();
        }
    }
}

/// Decodes Docker's 8-byte multiplexed log stream framing.
#[must_use]
pub fn demux_docker_logs(raw: &[u8]) -> String {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset.saturating_add(8) <= raw.len() {
        let size_bytes = raw.get(offset.saturating_add(4)..offset.saturating_add(8));
        let Some(sb) = size_bytes else {
            break;
        };
        let len_arr = [
            sb.first().copied().unwrap_or(0),
            sb.get(1).copied().unwrap_or(0),
            sb.get(2).copied().unwrap_or(0),
            sb.get(3).copied().unwrap_or(0),
        ];
        let size = usize::try_from(u32::from_be_bytes(len_arr)).unwrap_or(0);
        let payload_start = offset.saturating_add(8);
        let payload_end = payload_start.saturating_add(size).min(raw.len());
        if let Some(slice) = raw.get(payload_start..payload_end) {
            out.extend_from_slice(slice);
        }
        offset = payload_start.saturating_add(size);
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[must_use]
pub fn last_nonempty_line(text: &str, max_chars: usize) -> String {
    let line = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .next_back()
        .unwrap_or("");
    line.chars().take(max_chars).collect()
}
