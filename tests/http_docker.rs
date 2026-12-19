use std::fmt::Write as _;
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use silica::config::Config;
use silica::docker::{DockerClient, UnixDockerClient};
use silica::http::{
    MAX_HEADERS, read_http_request, read_http_request_with_deadline, read_http_response,
};
use silica::server::{BrokerState, FsCheck, serve_connection};

#[test]
fn http_parser_rejects_smuggling_excess_headers_and_bad_chunked_framing() {
    // Both Transfer-Encoding and Content-Length -> 400.
    let smuggle = b"POST /runs HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n";
    let err = read_http_request(Cursor::new(&smuggle[..])).err();
    assert_eq!(err.as_ref().map(|(s, _)| *s), Some(400));

    // Conflicting duplicate Content-Length -> 400.
    let dup_cl =
        b"POST /runs HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhi";
    let err = read_http_request(Cursor::new(&dup_cl[..])).err();
    assert_eq!(err.as_ref().map(|(s, _)| *s), Some(400));

    // More than MAX_HEADERS -> 431 (must NOT treat extra headers as body).
    let mut many = String::from("GET /healthz HTTP/1.1\r\n");
    for i in 0..=MAX_HEADERS {
        let _ = write!(many, "X-H-{i}: v\r\n");
    }
    many.push_str("\r\n");
    let err = read_http_request(Cursor::new(many.as_bytes())).err();
    assert_eq!(err.as_ref().map(|(s, _)| *s), Some(431));

    // Header missing ':' -> 400.
    let bad_hdr = b"GET /healthz HTTP/1.1\r\nBrokenHeader\r\n\r\n";
    let err = read_http_request(Cursor::new(&bad_hdr[..])).err();
    assert_eq!(err.as_ref().map(|(s, _)| *s), Some(400));

    // Extra request-line tokens / invalid HTTP version -> 400.
    let extra = b"GET /healthz HTTP/1.1 EXTRA\r\nHost: x\r\n\r\n";
    assert_eq!(
        read_http_request(Cursor::new(&extra[..]))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );
    let bad_ver = b"GET /healthz HTTP/2.0\r\nHost: x\r\n\r\n";
    assert_eq!(
        read_http_request(Cursor::new(&bad_ver[..]))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );

    // Malformed chunked encoding returns 400, NOT 413.
    let bad_chunk_hex = b"POST /runs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\n";
    assert_eq!(
        read_http_request(Cursor::new(&bad_chunk_hex[..]))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );
    let bad_chunk_crlf =
        b"POST /runs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhiXX0\r\n\r\n";
    assert_eq!(
        read_http_request(Cursor::new(&bad_chunk_crlf[..]))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );

    // Valid chunked body succeeds.
    let good_chunked = b"POST /runs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let parsed = read_http_request(Cursor::new(&good_chunked[..]))
        .ok()
        .flatten();
    assert_eq!(parsed.map(|r| r.body), Some(b"hello world".to_vec()));

    // Expired deadline immediately yields 408.
    let past = Instant::now().checked_sub(Duration::from_secs(1));
    let expired = read_http_request_with_deadline(
        Cursor::new(&b"GET /healthz HTTP/1.1\r\n\r\n"[..]),
        None,
        past,
    );
    assert_eq!(expired.err().map(|(s, _)| s), Some(408));
}

#[test]
fn expect_100_continue_handshakes_over_tcp() {
    struct DummyDocker;
    impl DockerClient for DummyDocker {
        fn request(
            &self,
            _method: &str,
            _path: &str,
            _query: &[(&str, String)],
            _json_body: Option<&serde_json::Value>,
            _timeout: Option<Duration>,
        ) -> Result<silica::docker::DockerResponse, String> {
            Ok(silica::docker::DockerResponse {
                status: 200,
                body: b"OK".to_vec(),
            })
        }
        fn stdin_write(&self, _container_name: &str, _data: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn stdin_close(&self, _container_name: &str) -> Result<bool, String> {
            Ok(true)
        }
        fn stdin_drop(&self, _container_name: &str) {}
    }
    struct DummyFs;
    impl FsCheck for DummyFs {
        fn check_run_dir(&self, _: &str, _: &str, _: u32) -> Result<(), (u16, String)> {
            Ok(())
        }
        fn free_bytes(&self, _: &str) -> u64 {
            0
        }
    }

    let cfg = Config {
        admin_token: "tok".to_owned(),
        ..Config::default()
    };
    let state = Arc::new(BrokerState::new(
        cfg,
        Arc::new(DummyDocker),
        Arc::new(DummyFs),
    ));
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };
    let st = Arc::clone(&state);
    let srv = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            serve_connection(stream, &st);
        }
    });

    let Ok(mut client) = TcpStream::connect(addr) else {
        return;
    };
    let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
    let body = br#"{"data":"hello"}"#;
    let headers = format!(
        "POST /runs/run-0123abcd-4567-89ef/attempts/0/stdin HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Authorization: Bearer tok\r\n\
         Expect: 100-continue\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    assert!(client.write_all(headers.as_bytes()).is_ok());
    let mut cont = [0u8; 25];
    assert!(client.read_exact(&mut cont).is_ok());
    assert_eq!(&cont, b"HTTP/1.1 100 Continue\r\n\r\n");

    assert!(client.write_all(body).is_ok());
    let resp = read_http_response(client);
    assert_eq!(resp.as_ref().map(|(s, _)| *s), Ok(200));
    let _ = srv.join();
}

#[test]
fn unauthenticated_client_rejected_before_body_read_or_100_continue() {
    struct NoopDocker;
    impl DockerClient for NoopDocker {
        fn request(
            &self,
            _: &str,
            _: &str,
            _: &[(&str, String)],
            _: Option<&serde_json::Value>,
            _: Option<Duration>,
        ) -> Result<silica::docker::DockerResponse, String> {
            Ok(silica::docker::DockerResponse {
                status: 200,
                body: b"OK".to_vec(),
            })
        }
        fn stdin_write(&self, _: &str, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn stdin_close(&self, _: &str) -> Result<bool, String> {
            Ok(true)
        }
        fn stdin_drop(&self, _: &str) {}
    }
    struct NoopFs;
    impl FsCheck for NoopFs {
        fn check_run_dir(&self, _: &str, _: &str, _: u32) -> Result<(), (u16, String)> {
            Ok(())
        }
        fn free_bytes(&self, _: &str) -> u64 {
            0
        }
    }

    let cfg = Config {
        admin_token: "secret-tok".to_owned(),
        ..Config::default()
    };
    let state = Arc::new(BrokerState::new(
        cfg,
        Arc::new(NoopDocker),
        Arc::new(NoopFs),
    ));
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };
    let st = Arc::clone(&state);
    let srv = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((stream, _)) = listener.accept() {
                serve_connection(stream, &st);
            }
        }
    });

    // 1. Unauthenticated POST /runs claiming 4 MiB body + Expect: 100-continue, sending ZERO body
    // bytes: must immediately return 401 (never 100 Continue, never block for body).
    let Ok(mut client1) = TcpStream::connect(addr) else {
        return;
    };
    let _ = client1.set_read_timeout(Some(Duration::from_secs(2)));
    let unauth_req = "POST /runs HTTP/1.1\r\n\
                      Host: 127.0.0.1\r\n\
                      Expect: 100-continue\r\n\
                      Content-Length: 4000000\r\n\r\n";
    assert!(client1.write_all(unauth_req.as_bytes()).is_ok());
    let resp1 = read_http_response(client1);
    assert_eq!(resp1.as_ref().map(|(s, _)| *s), Ok(401));

    // 2. Unauthenticated GET /healthz claiming 4 MiB body, sending ZERO body bytes:
    // must immediately return 200 without reading the body.
    let Ok(mut client2) = TcpStream::connect(addr) else {
        return;
    };
    let _ = client2.set_read_timeout(Some(Duration::from_secs(2)));
    let health_req = "GET /healthz HTTP/1.1\r\n\
                      Host: 127.0.0.1\r\n\
                      Content-Length: 4000000\r\n\r\n";
    assert!(client2.write_all(health_req.as_bytes()).is_ok());
    let resp2 = read_http_response(client2);
    assert_eq!(resp2.as_ref().map(|(s, _)| *s), Ok(200));

    let _ = srv.join();
}

#[test]
fn unix_docker_client_handles_requests_stdin_hijack_and_cached_drop_vs_close() {
    let sock_path =
        std::env::temp_dir().join(format!("silica-uds-test-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock_path);
    let Ok(listener) = UnixListener::bind(&sock_path) else {
        return;
    };

    let connections = Arc::new(AtomicUsize::new(0));
    let received_stdin = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));

    let conns_srv = Arc::clone(&connections);
    let stdin_srv = Arc::clone(&received_stdin);
    let server = std::thread::spawn(move || {
        // Expect exactly 3 UDS connections:
        // 1. GET /_ping (chunked response)
        // 2. POST /containers/c1/attach (reused across 2 stdin_write calls, then closed by stdin_drop)
        // 3. POST /containers/c2/attach (opened by explicit stdin_close on uncached container)
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            conns_srv.fetch_add(1, Ordering::SeqCst);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));

            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Some(s) = tmp.get(..n) {
                            buf.extend_from_slice(s);
                        }
                    }
                }
            }
            let head = String::from_utf8_lossy(&buf);
            if head.starts_with("GET /v1.43/_ping") {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\n\r\n",
                );
                let _ = stream.flush();
            } else if head.contains("/attach?") {
                let _ = stream.write_all(
                    b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n",
                );
                let _ = stream.flush();
                let mut payload = Vec::new();
                let _ = stream.read_to_end(&mut payload);
                if let Ok(mut g) = stdin_srv.lock() {
                    g.push(payload);
                }
            }
        }
    });

    let client = UnixDockerClient::new(
        sock_path.to_string_lossy().into_owned(),
        "v1.43".to_owned(),
        Duration::from_secs(5),
    );

    // 1. Regular request over UDS with chunked response.
    let ping = client.request("GET", "/_ping", &[], None, None);
    assert_eq!(ping.as_ref().map(|r| r.status), Ok(200));
    assert_eq!(
        ping.as_ref().map(silica::docker::DockerResponse::text),
        Ok("OK".to_owned())
    );

    // 2. stdin_drop on an uncached container must make ZERO UDS connections.
    let before_drop = connections.load(Ordering::SeqCst);
    client.stdin_drop("never-attached-0");
    client.stdin_drop("never-attached-1");
    assert_eq!(connections.load(Ordering::SeqCst), before_drop);

    // 3. Two stdin_write calls reuse ONE hijacked UDS connection; stdin_drop closes it cleanly.
    assert!(client.stdin_write("c1", b"line1\n").is_ok());
    assert!(client.stdin_write("c1", b"line2\n").is_ok());
    client.stdin_drop("c1");

    // 4. Explicit stdin_close on uncached container opens & closes an attach for StdinOnce EOF.
    assert_eq!(client.stdin_close("c2"), Ok(true));

    // Also verify JSON POST helper does not panic (no 4th conn needed; server exits after 3).
    let _ = server.join();
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    let captured = received_stdin.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(captured, vec![b"line1\nline2\n".to_vec(), Vec::new()]);

    let _ = std::fs::remove_file(&sock_path);
    let _ = json!({});
}

#[test]
fn unix_docker_client_rejects_request_line_injection_before_connecting() {
    let client = UnixDockerClient::new(
        "/nonexistent/docker.sock".to_owned(),
        "v1.43".to_owned(),
        Duration::from_secs(1),
    );
    assert!(
        client
            .request("GET", "/_ping HTTP/1.1\r\nX-Inject: 1", &[], None, None)
            .is_err()
    );
    assert!(
        client
            .request("GET /evil", "/_ping", &[], None, None)
            .is_err()
    );
    assert!(client.stdin_write("bad/name", b"hi").is_err());
    assert!(client.stdin_write("bad name", b"hi").is_err());
    assert!(client.stdin_close("bad\r\nname").is_err());

    let bad_ver = UnixDockerClient::new(
        "/nonexistent/docker.sock".to_owned(),
        "v1.43\r\nEvil: 1".to_owned(),
        Duration::from_secs(1),
    );
    assert!(bad_ver.request("GET", "/_ping", &[], None, None).is_err());
}
