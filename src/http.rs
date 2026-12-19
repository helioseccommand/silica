//! Bounded pure-stdlib HTTP/1.1 request parsing, response writing, and client framing.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::time::Instant;

pub const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 128;
pub const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
const INITIAL_BODY_CAP: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct HttpRequestHead {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
}

impl HttpRequestHead {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    #[must_use]
    pub fn into_request(self, body: Vec<u8>) -> HttpRequest {
        HttpRequest {
            method: self.method,
            path: self.path,
            query: self.query,
            headers: self.headers,
            body,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub content_type: &'static str,
}

impl HttpResponse {
    #[must_use]
    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            body,
            content_type: "application/json",
        }
    }

    #[must_use]
    pub fn error(status: u16, detail: &str) -> Self {
        Self::json(status, &serde_json::json!({ "detail": detail }))
    }
}

#[must_use]
pub const fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BodyReadError {
    Malformed(String),
    TooLarge(String),
    Timeout,
}

impl BodyReadError {
    fn into_http_err(self) -> (u16, String) {
        match self {
            Self::Malformed(msg) => (400, msg),
            Self::TooLarge(msg) => (413, msg),
            Self::Timeout => (408, "request read timed out".to_owned()),
        }
    }

    fn into_message(self) -> String {
        match self {
            Self::Malformed(msg) | Self::TooLarge(msg) => msg,
            Self::Timeout => "HTTP read timed out".to_owned(),
        }
    }
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), BodyReadError> {
    if deadline.is_some_and(|d| Instant::now() > d) {
        return Err(BodyReadError::Timeout);
    }
    Ok(())
}

pub fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    read_line_bounded_deadline(reader, max_bytes, None).map_err(BodyReadError::into_message)
}

fn read_line_bounded_deadline<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Option<Instant>,
) -> Result<Option<String>, BodyReadError> {
    let mut line = Vec::new();
    loop {
        check_deadline(deadline)?;
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err)
                if err.kind() == ErrorKind::TimedOut || err.kind() == ErrorKind::WouldBlock =>
            {
                return Err(BodyReadError::Timeout);
            }
            Err(err) => return Err(BodyReadError::Malformed(format!("read error: {err}"))),
        };
        if avail.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (take, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos.saturating_add(1), true),
            None => (avail.len(), false),
        };
        if line.len().saturating_add(take) > max_bytes {
            return Err(BodyReadError::Malformed(
                "HTTP line exceeds limit".to_owned(),
            ));
        }
        if let Some(slice) = avail.get(..take) {
            line.extend_from_slice(slice);
        }
        reader.consume(take);
        if done {
            break;
        }
    }
    if line.ends_with(b"\n") {
        let _ = line.pop();
    }
    if line.ends_with(b"\r") {
        let _ = line.pop();
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| BodyReadError::Malformed("invalid UTF-8 in HTTP header".to_owned()))
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    len: usize,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, BodyReadError> {
    let mut buf = Vec::with_capacity(len.min(INITIAL_BODY_CAP));
    let mut chunk = [0u8; 8192];
    while buf.len() < len {
        check_deadline(deadline)?;
        let remaining = len.saturating_sub(buf.len());
        let to_read = remaining.min(chunk.len());
        let Some(slice) = chunk.get_mut(..to_read) else {
            break;
        };
        match reader.read(slice) {
            Ok(0) => {
                return Err(BodyReadError::Malformed(
                    "unexpected EOF reading HTTP body".to_owned(),
                ));
            }
            Ok(n) => {
                if let Some(read_bytes) = slice.get(..n) {
                    buf.extend_from_slice(read_bytes);
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err)
                if err.kind() == ErrorKind::TimedOut || err.kind() == ErrorKind::WouldBlock =>
            {
                return Err(BodyReadError::Timeout);
            }
            Err(err) => {
                return Err(BodyReadError::Malformed(format!(
                    "failed reading HTTP body: {err}"
                )));
            }
        }
    }
    Ok(buf)
}

fn read_chunked_body_inner<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, BodyReadError> {
    let mut out = Vec::new();
    loop {
        let line = read_line_bounded_deadline(reader, 1024, deadline)?
            .ok_or_else(|| BodyReadError::Malformed("unexpected EOF in chunked body".to_owned()))?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| BodyReadError::Malformed(format!("invalid chunk size '{hex}'")))?;
        if size == 0 {
            let mut saw_end = false;
            for _ in 0..=MAX_HEADERS {
                match read_line_bounded_deadline(reader, 1024, deadline)? {
                    Some(l) if l.is_empty() => {
                        saw_end = true;
                        break;
                    }
                    Some(_) => {}
                    None => {
                        saw_end = true;
                        break;
                    }
                }
            }
            if !saw_end {
                return Err(BodyReadError::Malformed(
                    "too many chunked trailers".to_owned(),
                ));
            }
            break;
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err(BodyReadError::TooLarge(
                "chunked body exceeds limit".to_owned(),
            ));
        }
        let chunk_data = read_exact_bounded(reader, size, deadline)?;
        out.extend_from_slice(&chunk_data);
        let crlf = read_exact_bounded(reader, 2, deadline)?;
        if crlf.as_slice() != b"\r\n" {
            return Err(BodyReadError::Malformed(
                "missing CRLF after chunk data".to_owned(),
            ));
        }
    }
    Ok(out)
}

pub fn read_chunked_body<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, String> {
    read_chunked_body_inner(reader, max_bytes, None).map_err(BodyReadError::into_message)
}

pub fn read_http_request<R: Read>(stream: R) -> Result<Option<HttpRequest>, (u16, String)> {
    read_http_request_inner(stream, None, None)
}

pub fn read_http_request_with_deadline<R: Read>(
    stream: R,
    continue_writer: Option<&mut dyn Write>,
    deadline: Option<Instant>,
) -> Result<Option<HttpRequest>, (u16, String)> {
    read_http_request_inner(stream, continue_writer, deadline)
}

fn read_request_headers<R: BufRead>(
    reader: &mut R,
    deadline: Option<Instant>,
) -> Result<BTreeMap<String, String>, (u16, String)> {
    let mut headers = BTreeMap::new();
    let mut saw_end = false;
    for _ in 0..=MAX_HEADERS {
        let line = read_line_bounded_deadline(reader, MAX_HEADER_LINE_BYTES, deadline)
            .map_err(BodyReadError::into_http_err)?
            .ok_or_else(|| (400, "truncated HTTP headers".to_owned()))?;
        if line.is_empty() {
            saw_end = true;
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err((400, "malformed HTTP header".to_owned()));
        };
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err((400, "empty HTTP header name".to_owned()));
        }
        let val = v.trim().to_owned();
        if key == "content-length"
            && let Some(prev) = headers.get(&key)
            && prev != &val
        {
            return Err((400, "conflicting Content-Length headers".to_owned()));
        }
        headers.insert(key, val);
    }
    if !saw_end {
        return Err((431, "too many HTTP headers".to_owned()));
    }
    Ok(headers)
}

pub fn read_http_request_head<R: BufRead>(
    reader: &mut R,
    deadline: Option<Instant>,
) -> Result<Option<HttpRequestHead>, (u16, String)> {
    let Some(request_line) = read_line_bounded_deadline(reader, MAX_HEADER_LINE_BYTES, deadline)
        .map_err(BodyReadError::into_http_err)?
    else {
        return Ok(None);
    };
    if request_line.is_empty() {
        return Ok(None);
    }
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP method".to_owned()))?;
    let target = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP target".to_owned()))?;
    let version = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP version".to_owned()))?;
    if parts.next().is_some() {
        return Err((400, "malformed HTTP request line".to_owned()));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err((400, "unsupported HTTP version".to_owned()));
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (target.to_owned(), String::new()),
    };

    let headers = read_request_headers(reader, deadline)?;

    let has_te = headers.contains_key("transfer-encoding");
    let has_cl = headers.contains_key("content-length");
    if has_te && has_cl {
        return Err((
            400,
            "conflicting Transfer-Encoding and Content-Length".to_owned(),
        ));
    }
    if let Some(te) = headers.get("transfer-encoding")
        && !te.to_ascii_lowercase().contains("chunked")
    {
        return Err((501, "unsupported Transfer-Encoding".to_owned()));
    }
    if let Some(cl_raw) = headers.get("content-length") {
        let len = cl_raw
            .parse::<usize>()
            .map_err(|_| (400, "invalid Content-Length".to_owned()))?;
        if len > MAX_REQUEST_BODY_BYTES {
            return Err((413, "request body exceeds limit".to_owned()));
        }
    }

    Ok(Some(HttpRequestHead {
        method: method.to_owned(),
        path,
        query,
        headers,
    }))
}

pub fn read_http_request_body<R: BufRead>(
    reader: &mut R,
    head: &HttpRequestHead,
    max_body_bytes: usize,
    continue_writer: Option<&mut dyn Write>,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, (u16, String)> {
    let expect_continue = head
        .headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));

    if head.headers.contains_key("transfer-encoding") {
        if expect_continue && let Some(writer) = continue_writer {
            let _ = writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = writer.flush();
        }
        read_chunked_body_inner(reader, max_body_bytes, deadline)
            .map_err(BodyReadError::into_http_err)
    } else if let Some(cl_raw) = head.headers.get("content-length") {
        let len = cl_raw
            .parse::<usize>()
            .map_err(|_| (400, "invalid Content-Length".to_owned()))?;
        if len > max_body_bytes {
            return Err((413, "request body exceeds limit".to_owned()));
        }
        if expect_continue && let Some(writer) = continue_writer {
            let _ = writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = writer.flush();
        }
        read_exact_bounded(reader, len, deadline).map_err(BodyReadError::into_http_err)
    } else {
        Ok(Vec::new())
    }
}

fn read_http_request_inner<R: Read>(
    stream: R,
    continue_writer: Option<&mut dyn Write>,
    deadline: Option<Instant>,
) -> Result<Option<HttpRequest>, (u16, String)> {
    let mut reader = BufReader::new(stream);
    let Some(head) = read_http_request_head(&mut reader, deadline)? else {
        return Ok(None);
    };
    let body = read_http_request_body(
        &mut reader,
        &head,
        MAX_REQUEST_BODY_BYTES,
        continue_writer,
        deadline,
    )?;
    Ok(Some(head.into_request(body)))
}

pub fn write_http_response<W: Write>(stream: &mut W, resp: &HttpResponse) -> std::io::Result<()> {
    let mut head = String::with_capacity(128);
    let _ = write!(
        head,
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp.status,
        status_reason(resp.status),
        resp.content_type,
        resp.body.len()
    );
    let mut buf = Vec::with_capacity(head.len().saturating_add(resp.body.len()));
    buf.extend_from_slice(head.as_bytes());
    buf.extend_from_slice(&resp.body);
    stream.write_all(&buf)?;
    stream.flush()
}

pub fn read_http_response<R: Read>(stream: R) -> Result<(u16, Vec<u8>), String> {
    let mut reader = BufReader::new(stream);
    let status_line = read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES)?
        .ok_or_else(|| "empty HTTP response".to_owned())?;
    let mut parts = status_line.split_whitespace();
    let _ver = parts
        .next()
        .ok_or_else(|| "missing HTTP response version".to_owned())?;
    let status_str = parts
        .next()
        .ok_or_else(|| "missing HTTP response status".to_owned())?;
    let status = status_str
        .parse::<u16>()
        .map_err(|_| format!("invalid HTTP status '{status_str}'"))?;

    let mut headers = BTreeMap::new();
    let mut saw_end = false;
    for _ in 0..=MAX_HEADERS {
        let line = read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES)?
            .ok_or_else(|| "truncated HTTP response headers".to_owned())?;
        if line.is_empty() {
            saw_end = true;
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed HTTP response header".to_owned());
        };
        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
    }
    if !saw_end {
        return Err("too many HTTP response headers".to_owned());
    }

    if status == 204 || status == 304 {
        return Ok((status, Vec::new()));
    }

    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked_body(&mut reader, MAX_RESPONSE_BODY_BYTES)?
    } else if let Some(cl_raw) = headers.get("content-length") {
        let len = cl_raw
            .parse::<usize>()
            .map_err(|_| "invalid response Content-Length".to_owned())?;
        if len > MAX_RESPONSE_BODY_BYTES {
            return Err("HTTP response exceeds limit".to_owned());
        }
        read_exact_bounded(&mut reader, len, None).map_err(BodyReadError::into_message)?
    } else {
        let mut buf = Vec::new();
        reader
            .take(u64::try_from(MAX_RESPONSE_BODY_BYTES.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed reading response EOF body: {e}"))?;
        if buf.len() > MAX_RESPONSE_BODY_BYTES {
            return Err("HTTP response exceeds limit".to_owned());
        }
        buf
    };

    Ok((status, body))
}

#[must_use]
pub fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0f);
            if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
                out.push(char::from(c1));
                out.push(char::from(c2));
            }
        }
    }
    out
}
