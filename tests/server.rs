use std::collections::{BTreeMap, VecDeque};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use silica::config::{
    Config, ISOLATION_LABEL, ISOLATION_MICROVM, KIND_CLAUDE, KIND_PYTHON, MICROVM_RUN_ROOT_LABEL,
    MICROVM_SOURCE_IMAGE_ID_LABEL, MICROVM_SOURCE_IMAGE_LABEL, TRACED_LABEL,
};
use silica::docker::{DockerClient, DockerResponse};
use silica::http::HttpRequest;
use silica::server::{BrokerState, FsCheck, SystemFsCheck, serve_connection};
use silica::{fetch_healthz, run_healthcheck};

const RUN: &str = "run-0123abcd-4567-89ef";
const TOKEN: &str = "test-admin-secret";

type RecordedCall = (String, String, Vec<(String, String)>);

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct MockDocker {
    calls: Mutex<Vec<RecordedCall>>,
    fail_container_create: bool,
    fail_proxy_connect: bool,
    network_create_status: u16,
    traced_container: bool,
    microvm_container: bool,
    runsc_registered: bool,
    inspect_statuses: Mutex<VecDeque<(u16, Value)>>,
    image_status: u16,
    image_body: Option<Value>,
    probe_exit_code: Option<i64>,
    probe_logs: Vec<u8>,
    stdin_writes: Mutex<Vec<(String, Vec<u8>)>>,
    stdin_closes: Mutex<Vec<String>>,
    stdin_drops: Mutex<Vec<String>>,
    fail_stdin_write: bool,
    fail_stdin_close: bool,
}

impl MockDocker {
    fn standard() -> Self {
        Self {
            network_create_status: 201,
            runsc_registered: true,
            image_status: 200,
            probe_exit_code: Some(0),
            ..Self::default()
        }
    }

    fn recorded_calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl DockerClient for MockDocker {
    #[allow(clippy::too_many_lines)]
    fn request(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        _json_body: Option<&Value>,
        _timeout: Option<Duration>,
    ) -> Result<DockerResponse, String> {
        if let Ok(mut g) = self.calls.lock() {
            let q = query
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect();
            g.push((method.to_owned(), path.to_owned(), q));
        }
        let resp = match (method, path) {
            ("GET", "/_ping") => DockerResponse {
                status: 200,
                body: b"OK".to_vec(),
            },
            ("GET", "/info") => {
                let runtimes = if self.runsc_registered {
                    json!({ "Runtimes": { "runc": {}, "runsc": {} } })
                } else {
                    json!({ "Runtimes": { "runc": {} } })
                };
                DockerResponse {
                    status: 200,
                    body: serde_json::to_vec(&runtimes).unwrap_or_default(),
                }
            }
            ("GET", p) if p.starts_with("/images/") && p.ends_with("/json") => {
                let body = self
                    .image_body
                    .clone()
                    .unwrap_or_else(|| json!({ "Id": "sha256:aaa" }));
                DockerResponse {
                    status: if self.image_status == 0 {
                        200
                    } else {
                        self.image_status
                    },
                    body: serde_json::to_vec(&body).unwrap_or_default(),
                }
            }
            ("POST", "/networks/create") => DockerResponse {
                status: if self.network_create_status == 0 {
                    201
                } else {
                    self.network_create_status
                },
                body: serde_json::to_vec(&json!({ "Id": "net-1" })).unwrap_or_default(),
            },
            ("POST", p) if p.ends_with("/connect") => {
                if self.fail_proxy_connect {
                    DockerResponse {
                        status: 500,
                        body: b"connect failed".to_vec(),
                    }
                } else {
                    DockerResponse {
                        status: 200,
                        body: Vec::new(),
                    }
                }
            }
            ("POST", p) if p.ends_with("/disconnect") => DockerResponse {
                status: 200,
                body: Vec::new(),
            },
            ("GET", p) if p.starts_with("/networks/") => DockerResponse {
                status: 200,
                body: serde_json::to_vec(&json!({
                    "Containers": {
                        "c1": { "Name": "egress-proxy", "IPv4Address": "172.22.0.2/24" },
                        "c2": { "Name": "net-guard", "IPv4Address": "172.22.0.3/24" }
                    },
                    "IPAM": { "Config": [{ "Subnet": "172.22.0.0/24" }] }
                }))
                .unwrap_or_default(),
            },
            ("POST", "/containers/create") => {
                if self.fail_container_create {
                    DockerResponse {
                        status: 500,
                        body: serde_json::to_vec(&json!({ "message": "boom" })).unwrap_or_default(),
                    }
                } else {
                    DockerResponse {
                        status: 201,
                        body: serde_json::to_vec(&json!({ "Id": "cid-1234567890ab" }))
                            .unwrap_or_default(),
                    }
                }
            }
            ("POST", p) if p.ends_with("/start") => DockerResponse {
                status: 204,
                body: Vec::new(),
            },
            ("POST", p) if p.ends_with("/wait") => DockerResponse {
                status: 200,
                body: serde_json::to_vec(&json!({ "StatusCode": self.probe_exit_code }))
                    .unwrap_or_default(),
            },
            ("GET", p) if p.ends_with("/logs") => DockerResponse {
                status: 200,
                body: self.probe_logs.clone(),
            },
            ("GET", p) if p.starts_with("/containers/") && p.ends_with("/json") => {
                if let Ok(mut q) = self.inspect_statuses.lock()
                    && let Some((st, val)) = q.pop_front()
                {
                    return Ok(DockerResponse {
                        status: st,
                        body: serde_json::to_vec(&val).unwrap_or_default(),
                    });
                }
                let body = if self.microvm_container {
                    json!({
                        "Image": "sha256:launcher",
                        "AppArmorProfile": "aegis-microvm-launcher",
                        "Config": {
                            "Image": "10.250.0.1:5000/aegis-sandbox-microvm:1.0.2.231",
                            "User": "0:0",
                            "Labels": {
                                ISOLATION_LABEL: ISOLATION_MICROVM,
                                TRACED_LABEL: if self.traced_container { "true" } else { "false" },
                                "aegis.kind": KIND_CLAUDE,
                                "aegis.guest.memory_bytes": "1073741824",
                                "aegis.guest.nano_cpus": "1000000000",
                                "aegis.guest.pids": "256",
                                MICROVM_SOURCE_IMAGE_LABEL: "10.250.0.1:5000/aegis-sandbox:1.0.2.231",
                                MICROVM_SOURCE_IMAGE_ID_LABEL: "sha256:source",
                                "io.heliosphere.claude-code.version": "2.1.310",
                                "com.example.ignored": "x"
                            }
                        },
                        "HostConfig": {
                            "Runtime": "runc",
                            "ReadonlyRootfs": true,
                            "Memory": 1_409_286_144u64,
                            "NanoCpus": 1_000_000_000u64,
                            "PidsLimit": 64
                        },
                        "State": { "Running": false, "ExitCode": 0, "OOMKilled": false, "Status": "exited" }
                    })
                } else {
                    json!({
                        "Image": "sha256:abc",
                        "Config": {
                            "Image": "aegis-sandbox:latest",
                            "User": "aegis_sandbox",
                            "Labels": { TRACED_LABEL: if self.traced_container { "true" } else { "false" } }
                        },
                        "HostConfig": {
                            "Runtime": "runsc",
                            "ReadonlyRootfs": true,
                            "Memory": 1_073_741_824u64,
                            "NanoCpus": 1_000_000_000u64,
                            "PidsLimit": 256
                        },
                        "State": { "Running": false, "ExitCode": 0, "OOMKilled": false, "Status": "exited" }
                    })
                };
                DockerResponse {
                    status: 200,
                    body: serde_json::to_vec(&body).unwrap_or_default(),
                }
            }
            ("POST", p) if p.ends_with("/kill") => DockerResponse {
                status: 204,
                body: Vec::new(),
            },
            ("DELETE", _) => DockerResponse {
                status: 204,
                body: Vec::new(),
            },
            ("GET", "/containers/json") => DockerResponse {
                status: 200,
                body: serde_json::to_vec(&json!([
                    { "Id": "cid-orphan", "State": "running", "Created": 1000, "Labels": { "aegis.run_id": RUN } }
                ]))
                .unwrap_or_default(),
            },
            ("GET", "/networks") => DockerResponse {
                status: 200,
                body: serde_json::to_vec(&json!([
                    { "Name": format!("aegis-run-{RUN}"), "Labels": { "aegis.run_id": RUN } }
                ]))
                .unwrap_or_default(),
            },
            _ => DockerResponse {
                status: 404,
                body: Vec::new(),
            },
        };
        Ok(resp)
    }

    fn stdin_write(&self, container_name: &str, data: &[u8]) -> Result<(), String> {
        if self.fail_stdin_write {
            return Err("attach refused".to_owned());
        }
        if let Ok(mut g) = self.stdin_writes.lock() {
            g.push((container_name.to_owned(), data.to_vec()));
        }
        Ok(())
    }

    fn stdin_close(&self, container_name: &str) -> Result<bool, String> {
        if let Ok(mut g) = self.stdin_closes.lock() {
            g.push(container_name.to_owned());
        }
        if self.fail_stdin_close {
            return Err("attach refused: 404".to_owned());
        }
        Ok(true)
    }

    fn stdin_drop(&self, container_name: &str) {
        if let Ok(mut g) = self.stdin_drops.lock() {
            g.push(container_name.to_owned());
        }
    }
}

struct MockFs {
    dir_err: Option<(u16, String)>,
    free: u64,
}

impl Default for MockFs {
    fn default() -> Self {
        Self {
            dir_err: None,
            free: 10 * 1024 * 1024 * 1024,
        }
    }
}

impl FsCheck for MockFs {
    fn check_run_dir(
        &self,
        _run_root: &str,
        _run_id: &str,
        _expected_uid: u32,
    ) -> Result<(), (u16, String)> {
        if let Some(err) = &self.dir_err {
            return Err(err.clone());
        }
        Ok(())
    }
    fn free_bytes(&self, _path: &str) -> u64 {
        self.free
    }
}

fn req(method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> HttpRequest {
    let mut headers = BTreeMap::new();
    if let Some(t) = token {
        headers.insert("authorization".to_owned(), format!("Bearer {t}"));
    }
    HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        query: String::new(),
        headers,
        body: body
            .map(|v| serde_json::to_vec(&v).unwrap_or_default())
            .unwrap_or_default(),
    }
}

fn microvm_cfg() -> Config {
    let mut cfg = Config {
        admin_token: TOKEN.to_owned(),
        sandbox_microvm: true,
        microvm_apparmor_profile: "aegis-microvm-launcher".to_owned(),
        sandbox_runtime: "runsc".to_owned(),
        ..Config::default()
    };
    cfg.kind_images.insert(
        KIND_CLAUDE.to_owned(),
        "10.250.0.1:5000/aegis-sandbox:1.0.2.231".to_owned(),
    );
    cfg.kind_images.insert(
        KIND_PYTHON.to_owned(),
        "aegis-python-sandbox:1.0.2.231".to_owned(),
    );
    cfg
}

fn docker_log_frame(stream: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![stream, 0, 0, 0];
    let len = u32::try_from(payload.len()).unwrap_or(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn lifecycle_auth_routing_stdin_kill_teardown_and_orphans() {
    let cfg = Config {
        admin_token: TOKEN.to_owned(),
        sandbox_runtime: "runsc".to_owned(),
        net_guard_container: "net-guard".to_owned(),
        ..Config::default()
    };
    let mock = Arc::new(MockDocker::standard());
    let state = BrokerState::new(cfg, mock.clone(), Arc::new(MockFs::default()));

    // Auth & routing semantics.
    assert_eq!(
        state.handle(&req("GET", "/orphans", None, None)).status,
        401
    );
    assert_eq!(
        state
            .handle(&req("GET", "/orphans", Some("wrong"), None))
            .status,
        401
    );
    assert_eq!(
        state.handle(&req("POST", "/healthz", None, None)).status,
        405
    );
    assert_eq!(
        state.handle(&req("GET", "/runs", Some(TOKEN), None)).status,
        405
    );
    assert_eq!(
        state.handle(&req("GET", "/unknown", None, None)).status,
        404
    );
    assert_eq!(
        state.handle(&req("GET", "//healthz", None, None)).status,
        404
    );

    // Unconfigured and whitespace-only token brokers fail closed with 503 and redact Debug.
    let unconf = BrokerState::new(Config::default(), mock.clone(), Arc::new(MockFs::default()));
    assert_eq!(
        unconf
            .handle(&req("GET", "/orphans", Some(TOKEN), None))
            .status,
        503
    );
    let ws_cfg = Config {
        admin_token: "   \t  ".to_owned(),
        ..Config::default()
    };
    let ws_state = BrokerState::new(ws_cfg, mock.clone(), Arc::new(MockFs::default()));
    assert!(!ws_state.check_admin(Some("Bearer    ")));
    assert_eq!(
        ws_state
            .handle(&req("GET", "/orphans", Some("   "), None))
            .status,
        503
    );
    assert!(!format!("{state:?}").contains(TOKEN));

    let health = state.handle(&req("GET", "/healthz", None, None));
    assert_eq!(health.status, 200);
    let health_json: Value = serde_json::from_slice(&health.body).unwrap_or(Value::Null);
    assert_eq!(health_json.get("docker"), Some(&json!(true)));
    assert_eq!(health_json.get("runtime_available"), Some(&json!(true)));
    assert_eq!(health_json.get("microvm_available"), Some(&json!(false)));

    let create = state.handle(&req(
        "POST",
        "/runs",
        Some(TOKEN),
        Some(json!({
            "run_id": RUN,
            "argv": ["/usr/local/bin/claude", "-p", "hello"],
            "env": { "HOME": "/tmp" },
            "stdin": true
        })),
    ));
    assert_eq!(create.status, 201);
    let create_json: Value = serde_json::from_slice(&create.body).unwrap_or(Value::Null);
    assert_eq!(create_json.get("proxy_ip"), Some(&json!("172.22.0.2")));
    assert_eq!(create_json.get("net_guard_ip"), Some(&json!("172.22.0.3")));
    assert_eq!(create_json.get("subnet"), Some(&json!("172.22.0.0/24")));
    assert!(
        create_json
            .get("sandbox")
            .and_then(|s| s.get("isolation_requested"))
            .is_none()
    );

    // Stdin write, oversize 413, empty 400, explicit close.
    let stdin_ok = state.handle(&req(
        "POST",
        &format!("/runs/{RUN}/attempts/0/stdin"),
        Some(TOKEN),
        Some(json!({ "data": "hello\n" })),
    ));
    assert_eq!(stdin_ok.status, 200);
    let stdin_empty = state.handle(&req(
        "POST",
        &format!("/runs/{RUN}/attempts/0/stdin"),
        Some(TOKEN),
        Some(json!({ "data": "" })),
    ));
    assert_eq!(stdin_empty.status, 400);
    let stdin_big = state.handle(&req(
        "POST",
        &format!("/runs/{RUN}/attempts/0/stdin"),
        Some(TOKEN),
        Some(json!({ "data": "x".repeat(300_000) })),
    ));
    assert_eq!(stdin_big.status, 413);
    let stdin_close = state.handle(&req(
        "POST",
        &format!("/runs/{RUN}/attempts/0/stdin"),
        Some(TOKEN),
        Some(json!({ "close": true })),
    ));
    assert_eq!(stdin_close.status, 200);
    assert_eq!(mock.stdin_closes.lock().map(|g| g.len()).unwrap_or(0), 1);

    // Kill and teardown must use stdin_drop, NOT stdin_close!
    let kill = state.handle(&req(
        "POST",
        &format!("/runs/{RUN}/attempts/0/kill"),
        Some(TOKEN),
        None,
    ));
    assert_eq!(kill.status, 200);
    let kill_json: Value = serde_json::from_slice(&kill.body).unwrap_or(Value::Null);
    assert_eq!(kill_json.get("signal"), Some(&json!("SIGTERM")));

    let del = state.handle(&req("DELETE", &format!("/runs/{RUN}"), Some(TOKEN), None));
    assert_eq!(del.status, 200);
    assert_eq!(
        mock.stdin_closes.lock().map(|g| g.len()).unwrap_or(0),
        1,
        "kill and teardown must never call stdin_close"
    );
    assert!(
        mock.stdin_drops.lock().map(|g| g.len()).unwrap_or(0) >= 18,
        "kill + teardown should drop cached links across attempts"
    );

    let orph = state.handle(&req("GET", "/orphans", Some(TOKEN), None));
    assert_eq!(orph.status, 200);
}

#[test]
fn runtime_unregistered_refuses_before_creating_network() {
    let cfg = Config {
        admin_token: TOKEN.to_owned(),
        sandbox_runtime: "runsc".to_owned(),
        ..Config::default()
    };
    let mock = Arc::new(MockDocker {
        runsc_registered: false,
        ..MockDocker::standard()
    });
    let state = BrokerState::new(cfg, mock.clone(), Arc::new(MockFs::default()));

    let resp = state.handle(&req(
        "POST",
        "/runs",
        Some(TOKEN),
        Some(json!({
            "run_id": RUN,
            "argv": ["/usr/local/bin/claude", "-p", "hello"]
        })),
    ));
    assert_eq!(resp.status, 503);
    assert!(String::from_utf8_lossy(&resp.body).contains("runsc"));
    assert!(mock.recorded_calls().iter().all(|(m, _, _)| m == "GET"));
}

#[test]
fn prepare_network_rolls_back_only_when_newly_created() {
    let cfg = Config {
        admin_token: TOKEN.to_owned(),
        ..Config::default()
    };

    // Newly created (201) + proxy connect failure -> must delete network.
    let mock_201 = Arc::new(MockDocker {
        network_create_status: 201,
        fail_proxy_connect: true,
        ..MockDocker::standard()
    });
    let st_201 = BrokerState::new(cfg.clone(), mock_201.clone(), Arc::new(MockFs::default()));
    let r1 = st_201.handle(&req(
        "POST",
        &format!("/runs/{RUN}/network"),
        Some(TOKEN),
        None,
    ));
    assert_eq!(r1.status, 502);
    assert!(
        mock_201
            .recorded_calls()
            .iter()
            .any(|(m, p, _)| m == "DELETE" && p == &format!("/networks/aegis-run-{RUN}"))
    );

    // Pre-existing (409) + proxy connect failure -> must NOT delete pre-existing network.
    let mock_409 = Arc::new(MockDocker {
        network_create_status: 409,
        fail_proxy_connect: true,
        ..MockDocker::standard()
    });
    let st_409 = BrokerState::new(cfg, mock_409.clone(), Arc::new(MockFs::default()));
    let r2 = st_409.handle(&req(
        "POST",
        &format!("/runs/{RUN}/network"),
        Some(TOKEN),
        None,
    ));
    assert_eq!(r2.status, 502);
    assert!(
        !mock_409
            .recorded_calls()
            .iter()
            .any(|(m, p, _)| m == "DELETE" && p == &format!("/networks/aegis-run-{RUN}"))
    );
}

#[test]
fn rolls_back_network_when_container_create_fails() {
    let cfg = Config {
        admin_token: TOKEN.to_owned(),
        ..Config::default()
    };
    let mock = Arc::new(MockDocker {
        fail_container_create: true,
        ..MockDocker::standard()
    });
    let state = BrokerState::new(cfg, mock.clone(), Arc::new(MockFs::default()));

    let resp = state.handle(&req(
        "POST",
        "/runs",
        Some(TOKEN),
        Some(json!({
            "run_id": RUN,
            "argv": ["/usr/local/bin/claude", "-p", "hello"]
        })),
    ));
    assert_eq!(resp.status, 502);
    assert!(
        mock.recorded_calls()
            .iter()
            .any(|(m, p, _)| m == "DELETE" && p == &format!("/networks/aegis-run-{RUN}"))
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn microvm_fail_closed_and_facts_and_probe_parity() {
    let cfg = microvm_cfg();

    // 1. Unavailable probe refuses with ZERO Docker calls.
    let mock_unavail = Arc::new(MockDocker::standard());
    let st = BrokerState::new(
        cfg.clone(),
        mock_unavail.clone(),
        Arc::new(MockFs::default()),
    );
    st.set_microvm_state(false, "no /dev/kvm".to_owned());
    let resp = st.handle(&req(
        "POST",
        "/runs",
        Some(TOKEN),
        Some(json!({
            "run_id": RUN,
            "isolation": ISOLATION_MICROVM,
            "argv": ["/usr/local/bin/claude", "-p", "hi"]
        })),
    ));
    assert_eq!(resp.status, 503);
    assert!(String::from_utf8_lossy(&resp.body).contains("container is never substituted"));
    assert!(mock_unavail.recorded_calls().is_empty());

    // 2. Run directory check failure returns 409 with zero Docker calls.
    let fs_bad = Arc::new(MockFs {
        dir_err: Some((
            409,
            "the run directory is not a directory; refusing a microVM run".to_owned(),
        )),
        ..MockFs::default()
    });
    let mock_dir = Arc::new(MockDocker::standard());
    let st_dir = BrokerState::new(cfg.clone(), mock_dir.clone(), fs_bad);
    st_dir.set_microvm_state(true, "ok".to_owned());
    let r_dir = st_dir.handle(&req(
        "POST",
        "/runs",
        Some(TOKEN),
        Some(json!({
            "run_id": RUN,
            "isolation": ISOLATION_MICROVM,
            "argv": ["/usr/local/bin/claude", "-p", "hi"]
        })),
    ));
    assert_eq!(r_dir.status, 409);
    assert!(mock_dir.recorded_calls().is_empty());

    // 3. Low disk space returns 503 with zero Docker calls.
    let fs_full = Arc::new(MockFs {
        dir_err: None,
        free: 1024,
    });
    let mock_full = Arc::new(MockDocker::standard());
    let st_full = BrokerState::new(cfg.clone(), mock_full.clone(), fs_full);
    st_full.set_microvm_state(true, "ok".to_owned());
    let r_full = st_full.handle(&req(
        "POST",
        "/runs",
        Some(TOKEN),
        Some(json!({
            "run_id": RUN,
            "isolation": ISOLATION_MICROVM,
            "argv": ["/usr/local/bin/claude", "-p", "hi"]
        })),
    ));
    assert_eq!(r_full.status, 503);
    assert!(mock_full.recorded_calls().is_empty());

    // 4. Mismatched run-root label on launcher image refuses with GET only.
    let mock_rr = Arc::new(MockDocker {
        image_body: Some(json!({
            "Config": { "Labels": { MICROVM_RUN_ROOT_LABEL: "/other/runs" } }
        })),
        ..MockDocker::standard()
    });
    let st_rr = BrokerState::new(cfg.clone(), mock_rr.clone(), Arc::new(MockFs::default()));
    st_rr.set_microvm_state(true, "ok".to_owned());
    let r_rr = st_rr.handle(&req(
        "POST",
        "/runs",
        Some(TOKEN),
        Some(json!({
            "run_id": RUN,
            "isolation": ISOLATION_MICROVM,
            "argv": ["/usr/local/bin/claude", "-p", "hi"]
        })),
    ));
    assert_eq!(r_rr.status, 503);
    assert!(String::from_utf8_lossy(&r_rr.body).contains("DATA_DIR"));
    assert!(mock_rr.recorded_calls().iter().all(|(m, _, _)| m == "GET"));

    // 5. Available microVM succeeds, skips /info (never asks about runsc), and returns guest facts.
    let mock_ok = Arc::new(MockDocker {
        microvm_container: true,
        runsc_registered: false,
        ..MockDocker::standard()
    });
    let st_ok = BrokerState::new(cfg.clone(), mock_ok.clone(), Arc::new(MockFs::default()));
    st_ok.set_microvm_state(true, "ok firecracker=1.17.0".to_owned());
    let r_ok = st_ok.handle(&req(
        "POST",
        "/runs",
        Some(TOKEN),
        Some(json!({
            "run_id": RUN,
            "isolation": ISOLATION_MICROVM,
            "argv": ["/usr/local/bin/claude", "-p", "hi"]
        })),
    ));
    assert_eq!(r_ok.status, 201);
    assert!(
        !mock_ok
            .recorded_calls()
            .iter()
            .any(|(_, p, _)| p == "/info")
    );
    let body: Value = serde_json::from_slice(&r_ok.body).unwrap_or(Value::Null);
    let facts = body.get("sandbox").cloned().unwrap_or(Value::Null);
    assert_eq!(facts.get("isolation_requested"), Some(&json!("microvm")));
    assert!(facts.get("isolation").is_none());
    assert_eq!(facts.get("runtime"), Some(&json!("firecracker")));
    assert_eq!(
        facts.get("image"),
        Some(&json!("10.250.0.1:5000/aegis-sandbox:1.0.2.231"))
    );
    assert_eq!(facts.get("image_id"), Some(&json!("sha256:source")));
    assert_eq!(
        facts.get("launcher_image"),
        Some(&json!("10.250.0.1:5000/aegis-sandbox-microvm:1.0.2.231"))
    );
    assert_eq!(
        facts.get("apparmor"),
        Some(&json!("aegis-microvm-launcher"))
    );
    assert_eq!(
        facts.get("limits"),
        Some(&json!({
            "memory_bytes": 1_073_741_824i64,
            "nano_cpus": 1_000_000_000i64,
            "pids": 256i64
        }))
    );
    assert_eq!(
        facts
            .get("labels")
            .and_then(|l| l.get("io.heliosphere.claude-code.version")),
        Some(&json!("2.1.310"))
    );
    assert!(
        facts
            .get("labels")
            .and_then(|l| l.get("com.example.ignored"))
            .is_none()
    );

    // 6. Probe parses multiplexed Docker logs, deletes probe container, formats failure cleanly.
    let mut logs = docker_log_frame(1, b"setting up\n");
    logs.extend(docker_log_frame(
        1,
        b"ok firecracker=1.17.0 kernel=6.18.4\n",
    ));
    let mock_probe_ok = Arc::new(MockDocker {
        probe_exit_code: Some(0),
        probe_logs: logs,
        ..MockDocker::standard()
    });
    let st_probe = BrokerState::new(
        cfg.clone(),
        mock_probe_ok.clone(),
        Arc::new(MockFs::default()),
    );
    let (ok, detail) = st_probe.probe_microvm();
    assert!(ok);
    assert_eq!(detail, "ok firecracker=1.17.0 kernel=6.18.4");
    assert!(
        mock_probe_ok
            .recorded_calls()
            .iter()
            .any(|(m, p, _)| m == "DELETE" && p == "/containers/cid-1234567890ab")
    );

    let mock_probe_fail = Arc::new(MockDocker {
        probe_exit_code: Some(126),
        probe_logs: Vec::new(),
        ..MockDocker::standard()
    });
    let st_fail = BrokerState::new(cfg, mock_probe_fail, Arc::new(MockFs::default()));
    let (ok2, detail2) = st_fail.probe_microvm();
    assert!(!ok2);
    assert_eq!(detail2, "the launcher probe exited 126");
}

#[test]
fn kill_signals_for_traced_microvm_and_inspect_500_fallthrough() {
    let base_cfg = Config {
        admin_token: TOKEN.to_owned(),
        kill_grace_seconds: 0.05,
        ..Config::default()
    };

    // Traced container gets SIGKILL immediately.
    let mock_traced = Arc::new(MockDocker {
        traced_container: true,
        ..MockDocker::standard()
    });
    let st_traced = BrokerState::new(
        base_cfg.clone(),
        mock_traced.clone(),
        Arc::new(MockFs::default()),
    );
    let r = st_traced.handle(&req(
        "POST",
        &format!("/runs/{RUN}/attempts/0/kill"),
        Some(TOKEN),
        None,
    ));
    let j: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
    assert_eq!(j, json!({ "killed": true, "signal": "SIGKILL" }));
    let kill_sigs: Vec<String> = mock_traced
        .recorded_calls()
        .into_iter()
        .filter(|(m, p, _)| m == "POST" && p.ends_with("/kill"))
        .flat_map(|(_, _, q)| q.into_iter().map(|(_, v)| v))
        .collect();
    assert_eq!(kill_sigs, vec!["SIGKILL"]);

    // MicroVM launcher (even when traced=false) gets SIGKILL immediately.
    let mock_mvm = Arc::new(MockDocker {
        microvm_container: true,
        traced_container: false,
        ..MockDocker::standard()
    });
    let st_mvm = BrokerState::new(
        base_cfg.clone(),
        mock_mvm.clone(),
        Arc::new(MockFs::default()),
    );
    let rm = st_mvm.handle(&req(
        "POST",
        &format!("/runs/{RUN}/attempts/0/kill"),
        Some(TOKEN),
        None,
    ));
    let jm: Value = serde_json::from_slice(&rm.body).unwrap_or(Value::Null);
    assert_eq!(jm, json!({ "killed": true, "signal": "SIGKILL" }));

    // Untraced container whose grace inspect returns 500 must NOT falsely claim SIGTERM;
    // it must wait out grace and escalate to SIGKILL.
    let mock_500 = Arc::new(MockDocker::standard());
    if let Ok(mut q) = mock_500.inspect_statuses.lock() {
        q.push_back((
            200,
            json!({ "Config": { "Labels": {} }, "State": { "Running": true } }),
        ));
        q.push_back((500, json!({ "message": "transient error" })));
        q.push_back((500, json!({ "message": "transient error" })));
    }
    let st_500 = BrokerState::new(base_cfg, mock_500.clone(), Arc::new(MockFs::default()));
    let r500 = st_500.handle(&req(
        "POST",
        &format!("/runs/{RUN}/attempts/0/kill"),
        Some(TOKEN),
        None,
    ));
    let j500: Value = serde_json::from_slice(&r500.body).unwrap_or(Value::Null);
    assert_eq!(j500, json!({ "killed": true, "signal": "SIGKILL" }));
    let sigs_500: Vec<String> = mock_500
        .recorded_calls()
        .into_iter()
        .filter(|(m, p, _)| m == "POST" && p.ends_with("/kill"))
        .flat_map(|(_, _, q)| q.into_iter().map(|(_, v)| v))
        .collect();
    assert_eq!(sigs_500, vec!["SIGTERM", "SIGKILL"]);
}

#[test]
fn loopback_healthcheck_and_healthz_work_over_tcp() {
    let cfg = Config {
        admin_token: TOKEN.to_owned(),
        ..Config::default()
    };
    let state = Arc::new(BrokerState::new(
        cfg,
        Arc::new(MockDocker::standard()),
        Arc::new(MockFs::default()),
    ));
    let listener = TcpListener::bind("127.0.0.1:0");
    let Ok(listener) = listener else {
        return;
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((stream, _)) = listener.accept() {
                serve_connection(stream, &st);
            }
        }
    });
    assert!(run_healthcheck(port).is_ok());
    let val = fetch_healthz(port).unwrap_or(Value::Null);
    assert_eq!(val.get("status"), Some(&json!("ok")));
    let _ = handle.join();
}

#[test]
fn container_mode_refuses_symlinked_run_dir_before_docker_calls() {
    let base = std::env::temp_dir().join(format!(
        "silica-container-symlink-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let target = base.join("host-target");
    let _ = std::fs::create_dir_all(&target);
    let run_dir = base.join(RUN);
    let _ = std::os::unix::fs::symlink(&target, &run_dir);

    let cfg = Config {
        admin_token: TOKEN.to_owned(),
        run_root: base.to_string_lossy().into_owned(),
        ..Config::default()
    };
    let mock = Arc::new(MockDocker::standard());
    let state = BrokerState::new(cfg, mock.clone(), Arc::new(SystemFsCheck));

    let resp = state.handle(&req(
        "POST",
        "/runs",
        Some(TOKEN),
        Some(json!({
            "run_id": RUN,
            "argv": ["/usr/local/bin/claude", "-p", "hello"]
        })),
    ));
    assert_eq!(resp.status, 409);
    assert!(mock.recorded_calls().is_empty());

    let _ = std::fs::remove_dir_all(&base);
}
