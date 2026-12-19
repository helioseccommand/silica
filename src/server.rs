//! HTTP routing, admin authentication, microVM availability probing, and lifecycle handlers.

use std::io::{BufReader, ErrorKind, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::{
    APPARMOR_UNCONFINED, Config, ISOLATION_LABEL, ISOLATION_MICROVM, KIND_LABEL, LogLevel,
    MAX_ATTEMPT, MICROVM_LAUNCHER_FAILURE_CODES, MICROVM_RUN_ROOT_LABEL, MICROVM_RUNTIME_NAME,
    MICROVM_SOURCE_IMAGE_ID_LABEL, MICROVM_SOURCE_IMAGE_LABEL, ROLE_MICROVM_PROBE, ROLE_SANDBOX,
    TRACED_LABEL, log_line,
};
use crate::docker::{DockerClient, demux_docker_logs, last_nonempty_line};
use crate::http::{
    HttpRequest, HttpRequestHead, HttpResponse, MAX_REQUEST_BODY_BYTES, read_http_request_body,
    read_http_request_head, write_http_response,
};
use crate::spec::{
    build_container_spec, build_microvm_probe_spec, build_network_spec, container_name,
    microvm_config_problem, microvm_image_for, network_name, validate_kind, validate_run_id_str,
};

const PROBE_DETAIL_CHARS: usize = 300;
const REPORTED_LABEL_PREFIXES: &[&str] = &[
    "aegis.traced",
    ISOLATION_LABEL,
    KIND_LABEL,
    "io.heliosphere.",
    "org.opencontainers.",
];

#[derive(Debug, Clone)]
pub struct MicrovmState {
    pub available: bool,
    pub detail: String,
    pub checked_at: f64,
}

impl Default for MicrovmState {
    fn default() -> Self {
        Self {
            available: false,
            detail: "not probed yet".to_owned(),
            checked_at: 0.0,
        }
    }
}

pub trait FsCheck: Send + Sync {
    fn check_run_dir(
        &self,
        run_root: &str,
        run_id: &str,
        expected_uid: u32,
    ) -> Result<(), (u16, String)>;
    /// Container-mode symlink guard: refuses any symlink or non-directory at `{run_root}/{run_id}`.
    fn check_container_run_dir(&self, run_root: &str, run_id: &str) -> Result<(), (u16, String)> {
        let run_dir = format!("{run_root}/{run_id}");
        match std::fs::symlink_metadata(&run_dir) {
            Ok(meta) if meta.file_type().is_dir() => Ok(()),
            Ok(_) => Err((
                409,
                "the run directory is not a directory; refusing a container run".to_owned(),
            )),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(_) => Err((
                409,
                "could not inspect the run directory; refusing a container run".to_owned(),
            )),
        }
    }
    fn free_bytes(&self, path: &str) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemFsCheck;

impl FsCheck for SystemFsCheck {
    fn check_run_dir(
        &self,
        run_root: &str,
        run_id: &str,
        expected_uid: u32,
    ) -> Result<(), (u16, String)> {
        let run_dir = format!("{run_root}/{run_id}");
        let meta = std::fs::symlink_metadata(&run_dir).map_err(|_| {
            (
                409,
                "the run directory does not exist; refusing a microVM run".to_owned(),
            )
        })?;
        if !meta.file_type().is_dir() {
            return Err((
                409,
                "the run directory is not a directory; refusing a microVM run".to_owned(),
            ));
        }
        if meta.uid() != expected_uid {
            return Err((
                409,
                format!(
                    "the run directory is not owned by uid {expected_uid}; refusing a microVM run"
                ),
            ));
        }
        Ok(())
    }

    fn free_bytes(&self, path: &str) -> u64 {
        match rustix::fs::statvfs(Path::new(path)) {
            Ok(stat) => stat.f_bavail.saturating_mul(stat.f_frsize),
            Err(_) => 0,
        }
    }
}

pub struct BrokerState {
    pub config: Config,
    pub docker: Arc<dyn DockerClient>,
    pub fs: Arc<dyn FsCheck>,
    microvm_state: Mutex<MicrovmState>,
    probe_wake: (Mutex<bool>, Condvar),
}

impl std::fmt::Debug for BrokerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerState")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl BrokerState {
    #[must_use]
    pub fn new(config: Config, docker: Arc<dyn DockerClient>, fs: Arc<dyn FsCheck>) -> Self {
        Self {
            config,
            docker,
            fs,
            microvm_state: Mutex::new(MicrovmState::default()),
            probe_wake: (Mutex::new(false), Condvar::new()),
        }
    }

    pub fn set_microvm_state(&self, available: bool, detail: String) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        if let Ok(mut guard) = self.microvm_state.lock() {
            guard.available = available;
            guard.detail = detail;
            guard.checked_at = now;
        }
    }

    #[must_use]
    pub fn get_microvm_state(&self) -> MicrovmState {
        self.microvm_state
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn invalidate_microvm_state(&self) {
        let (lock, cvar) = &self.probe_wake;
        if let Ok(mut woken) = lock.lock() {
            *woken = true;
            cvar.notify_all();
        }
    }

    pub fn spawn_probe_loop(self: &Arc<Self>) {
        if !self.config.sandbox_microvm {
            return;
        }
        let state = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("silica-microvm-probe".to_owned())
            .stack_size(512 * 1024)
            .spawn(move || {
                state.remove_stale_probes();
                loop {
                    let st = state.refresh_microvm_state();
                    let secs = if st.available {
                        state.config.microvm_probe_ttl_seconds
                    } else {
                        state.config.microvm_probe_retry_seconds
                    };
                    let wait_dur = Duration::from_secs_f64(secs.max(0.1));
                    let (lock, cvar) = &state.probe_wake;
                    if let Ok(mut woken) = lock.lock() {
                        let deadline = Instant::now().checked_add(wait_dur);
                        while !*woken {
                            let Some(dl) = deadline else {
                                break;
                            };
                            let now = Instant::now();
                            if now >= dl {
                                break;
                            }
                            let rem = dl.saturating_duration_since(now);
                            match cvar.wait_timeout(woken, rem) {
                                Ok((guard, timeout_res)) => {
                                    woken = guard;
                                    if timeout_res.timed_out() {
                                        break;
                                    }
                                }
                                Err(_) => return,
                            }
                        }
                        *woken = false;
                    }
                }
            });
    }

    fn remove_stale_probes(&self) {
        let filters = json!({ "label": [format!("aegis.role={ROLE_MICROVM_PROBE}")] }).to_string();
        match self.docker.request(
            "GET",
            "/containers/json",
            &[("all", "true".to_owned()), ("filters", filters)],
            None,
            None,
        ) {
            Ok(resp) if resp.status == 200 => {
                if let Some(arr) = resp.json().and_then(|v| v.as_array().cloned()) {
                    for item in arr {
                        if let Some(id) = item.get("Id").and_then(Value::as_str) {
                            let _ = self.docker.request(
                                "DELETE",
                                &format!("/containers/{id}"),
                                &[("force", "true".to_owned()), ("v", "true".to_owned())],
                                None,
                                None,
                            );
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(err) => {
                log_line(
                    LogLevel::Warn,
                    &format!("could not remove stale microVM probe containers: {err}"),
                );
            }
        }
    }

    fn probe_kind(&self) -> Option<String> {
        for kind in self.config.kind_images.keys() {
            if microvm_image_for(&self.config, kind).is_ok() {
                return Some(kind.clone());
            }
        }
        None
    }

    fn launcher_run_root_problem_from_json(&self, body: &Value) -> Option<String> {
        let built_for = body
            .get("Config")
            .and_then(|c| c.get("Labels"))
            .and_then(|l| l.get(MICROVM_RUN_ROOT_LABEL))
            .and_then(Value::as_str)?;
        if built_for.is_empty() || built_for == self.config.run_root {
            return None;
        }
        let msg = format!(
            "launcher image built for run root {built_for}, this host's is {}: the command host that builds the images and the nodes that run them must share one DATA_DIR",
            self.config.run_root
        );
        Some(msg.chars().take(PROBE_DETAIL_CHARS).collect())
    }

    fn launcher_run_root_problem(&self, image: &str) -> Option<String> {
        let resp = self
            .docker
            .request("GET", &format!("/images/{image}/json"), &[], None, None)
            .ok()?;
        if resp.status != 200 {
            return None;
        }
        let body = resp.json()?;
        self.launcher_run_root_problem_from_json(&body)
    }

    #[allow(clippy::too_many_lines)]
    pub fn probe_microvm(&self) -> (bool, String) {
        if let Some(problem) = microvm_config_problem(&self.config) {
            return (false, problem);
        }
        let Some(kind) = self.probe_kind() else {
            return (
                false,
                "no sandbox image is configured to derive a launcher image from".to_owned(),
            );
        };
        let Ok(image) = microvm_image_for(&self.config, &kind) else {
            return (false, "could not derive launcher image".to_owned());
        };
        if let Some(problem) = self.launcher_run_root_problem(&image) {
            return (false, problem);
        }
        let Ok(spec) = build_microvm_probe_spec(&self.config, &kind) else {
            return (false, "could not build microVM probe spec".to_owned());
        };

        let mut container_id: Option<String> = None;
        let outcome = (|| -> (bool, String) {
            let create =
                match self
                    .docker
                    .request("POST", "/containers/create", &[], Some(&spec), None)
                {
                    Ok(r) => r,
                    Err(e) => return (false, format!("the probe could not run: {e}")),
                };
            if create.status != 201 {
                let msg = last_nonempty_line(&create.error_message(), PROBE_DETAIL_CHARS);
                return (
                    false,
                    if msg.is_empty() {
                        format!("docker refused the probe (HTTP {})", create.status)
                    } else {
                        msg
                    },
                );
            }
            let Some(cid) = create
                .json()
                .and_then(|v| v.get("Id").and_then(Value::as_str).map(str::to_owned))
            else {
                return (false, "docker probe create missing container Id".to_owned());
            };
            container_id = Some(cid.clone());

            let start = match self.docker.request(
                "POST",
                &format!("/containers/{cid}/start"),
                &[],
                None,
                None,
            ) {
                Ok(r) => r,
                Err(e) => return (false, format!("the probe could not start: {e}")),
            };
            if start.status != 204 && start.status != 304 {
                let msg = last_nonempty_line(&start.error_message(), PROBE_DETAIL_CHARS);
                return (
                    false,
                    if msg.is_empty() {
                        "docker could not start the probe".to_owned()
                    } else {
                        msg
                    },
                );
            }

            let wait_timeout =
                Duration::from_secs(self.config.microvm_boot_timeout_seconds.saturating_add(30));
            let wait = match self.docker.request(
                "POST",
                &format!("/containers/{cid}/wait"),
                &[],
                None,
                Some(wait_timeout),
            ) {
                Ok(r) => r,
                Err(e) => return (false, format!("the probe wait failed: {e}")),
            };
            let code = if wait.status == 200 {
                wait.json()
                    .and_then(|v| v.get("StatusCode").and_then(Value::as_i64))
            } else {
                None
            };
            let logs = self.docker.request(
                "GET",
                &format!("/containers/{cid}/logs"),
                &[
                    ("stdout", "true".to_owned()),
                    ("stderr", "true".to_owned()),
                    ("tail", "20".to_owned()),
                ],
                None,
                None,
            );
            let said = match logs {
                Ok(r) if r.status == 200 => {
                    last_nonempty_line(&demux_docker_logs(&r.body), PROBE_DETAIL_CHARS)
                }
                _ => String::new(),
            };
            if code == Some(0) {
                (
                    true,
                    if said.is_empty() {
                        "a guest booted".to_owned()
                    } else {
                        said
                    },
                )
            } else {
                let fallback = match code {
                    Some(c) => format!("the launcher probe exited {c}"),
                    None => "the launcher probe exited without a status code".to_owned(),
                };
                (false, if said.is_empty() { fallback } else { said })
            }
        })();

        if let Some(cid) = container_id {
            let _ = self.docker.request(
                "DELETE",
                &format!("/containers/{cid}"),
                &[("force", "true".to_owned()), ("v", "true".to_owned())],
                None,
                None,
            );
        }
        outcome
    }

    pub fn refresh_microvm_state(&self) -> MicrovmState {
        let (ok, detail) = self.probe_microvm();
        self.set_microvm_state(ok, detail.clone());
        if ok {
            log_line(LogLevel::Info, &format!("microVM tier available: {detail}"));
        } else {
            log_line(
                LogLevel::Warn,
                &format!("microVM tier unavailable: {detail}"),
            );
        }
        self.get_microvm_state()
    }

    #[must_use]
    pub fn check_admin(&self, authorization: Option<&str>) -> bool {
        if self.config.admin_token.trim().is_empty() {
            return false;
        }
        let Some(auth) = authorization else {
            return false;
        };
        let Some(token) = auth.strip_prefix("Bearer ") else {
            return false;
        };
        // Hash both sides to fixed 32-byte digests so constant-time equality does not
        // leak token length.
        let provided_digest = Sha256::digest(token.trim().as_bytes());
        let expected_digest = Sha256::digest(self.config.admin_token.as_bytes());
        bool::from(provided_digest.as_slice().ct_eq(expected_digest.as_slice()))
    }

    fn require_admin_header(&self, authorization: Option<&str>) -> Result<(), HttpResponse> {
        if self.config.admin_token.trim().is_empty() {
            return Err(HttpResponse::error(503, "sandbox broker not configured"));
        }
        if !self.check_admin(authorization) {
            return Err(HttpResponse::error(401, "invalid admin credential"));
        }
        Ok(())
    }

    fn require_admin(&self, req: &HttpRequest) -> Result<(), HttpResponse> {
        self.require_admin_header(req.header("authorization"))
    }

    fn runtime_registered(&self) -> bool {
        let resp = match self.docker.request("GET", "/info", &[], None, None) {
            Ok(r) => r,
            Err(err) => {
                log_line(LogLevel::Warn, &format!("docker info failed: {err}"));
                return false;
            }
        };
        if resp.status != 200 {
            return false;
        }
        resp.json()
            .and_then(|v| v.get("Runtimes").and_then(Value::as_object).cloned())
            .is_some_and(|m| m.contains_key(&self.config.sandbox_runtime))
    }

    fn require_runtime_available(&self) -> Result<(), HttpResponse> {
        if self.config.sandbox_runtime.is_empty() {
            return Ok(());
        }
        if !self.runtime_registered() {
            return Err(HttpResponse::error(
                503,
                &format!(
                    "container runtime '{}' is not registered with Docker; refusing to start the run (fail closed)",
                    self.config.sandbox_runtime
                ),
            ));
        }
        Ok(())
    }

    fn require_microvm_available(&self, spec: &Value) -> Result<(), HttpResponse> {
        let state = self.get_microvm_state();
        if !state.available {
            return Err(HttpResponse::error(
                503,
                &format!(
                    "microVM isolation is not available on this host: {}. Refusing to start the run (fail closed; a container is never substituted).",
                    state.detail
                ),
            ));
        }
        let run_id = spec.get("run_id").and_then(Value::as_str).unwrap_or("");
        if let Err((status, detail)) =
            self.fs
                .check_run_dir(&self.config.run_root, run_id, self.config.sandbox_run_uid)
        {
            return Err(HttpResponse::error(status, &detail));
        }
        let free = self.fs.free_bytes(&self.config.run_root);
        if free < self.config.microvm_scratch_min_free_bytes {
            let mib = 1024u64 * 1024;
            return Err(HttpResponse::error(
                503,
                &format!(
                    "the run volume has {} MiB free, under the {} MiB a microVM scratch disk is admitted with",
                    free / mib,
                    self.config.microvm_scratch_min_free_bytes / mib
                ),
            ));
        }
        let kind = validate_kind(&self.config, spec.get("kind"))
            .map_err(|e| HttpResponse::error(400, &e.0))?;
        let image =
            microvm_image_for(&self.config, kind).map_err(|e| HttpResponse::error(400, &e.0))?;
        let resp = self
            .docker
            .request("GET", &format!("/images/{image}/json"), &[], None, None)
            .map_err(|_| {
                HttpResponse::error(
                    503,
                    &format!("the microVM launcher image {image} is not on this host; refusing to start the run"),
                )
            })?;
        if resp.status != 200 {
            return Err(HttpResponse::error(
                503,
                &format!(
                    "the microVM launcher image {image} is not on this host; refusing to start the run"
                ),
            ));
        }
        if let Some(body) = resp.json()
            && let Some(problem) = self.launcher_run_root_problem_from_json(&body)
        {
            return Err(HttpResponse::error(503, &problem));
        }
        Ok(())
    }

    fn attach_net_guard(&self, net_name: &str) {
        if self.config.net_guard_container.is_empty() {
            return;
        }
        let body = json!({
            "Container": self.config.net_guard_container,
            "EndpointConfig": { "Aliases": [self.config.net_guard_alias] }
        });
        if let Ok(resp) = self.docker.request(
            "POST",
            &format!("/networks/{net_name}/connect"),
            &[],
            Some(&body),
            None,
        ) && resp.status != 200
            && resp.status != 403
        {
            log_line(
                LogLevel::Warn,
                &format!("could not attach net-guard to {net_name}: {}", resp.status),
            );
        }
    }

    fn network_facts(&self, net_name: &str) -> (Option<String>, Option<String>, Option<String>) {
        let Ok(resp) =
            self.docker
                .request("GET", &format!("/networks/{net_name}"), &[], None, None)
        else {
            return (None, None, None);
        };
        if resp.status != 200 {
            return (None, None, None);
        }
        let Some(body) = resp.json() else {
            return (None, None, None);
        };
        let mut proxy_ip = None;
        let mut guard_ip = None;
        if let Some(containers) = body.get("Containers").and_then(Value::as_object) {
            for container in containers.values() {
                let addr = container
                    .get("IPv4Address")
                    .and_then(Value::as_str)
                    .and_then(|s| s.split('/').next())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let name = container.get("Name").and_then(Value::as_str).unwrap_or("");
                if name == self.config.egress_proxy_container {
                    proxy_ip = addr;
                } else if !self.config.net_guard_container.is_empty()
                    && name == self.config.net_guard_container
                {
                    guard_ip = addr;
                }
            }
        }
        let subnet = body
            .get("IPAM")
            .and_then(|i| i.get("Config"))
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find_map(|e| e.get("Subnet").and_then(Value::as_str).map(str::to_owned))
            });
        (proxy_ip, guard_ip, subnet)
    }

    #[allow(clippy::too_many_lines)]
    fn container_facts(&self, container_id: &str) -> Value {
        let mut facts = Map::new();
        facts.insert("container_id".to_owned(), json!(container_id));
        let resp = match self.docker.request(
            "GET",
            &format!("/containers/{container_id}/json"),
            &[],
            None,
            None,
        ) {
            Ok(r) => r,
            Err(err) => {
                let prefix = container_id.get(..container_id.len().min(12)).unwrap_or("");
                log_line(
                    LogLevel::Warn,
                    &format!("could not inspect run container {prefix}: {err}"),
                );
                return Value::Object(facts);
            }
        };
        if resp.status != 200 {
            return Value::Object(facts);
        }
        let Some(body) = resp.json() else {
            return Value::Object(facts);
        };
        let config = body.get("Config").and_then(Value::as_object);
        let host = body.get("HostConfig").and_then(Value::as_object);
        let raw_labels = config
            .and_then(|c| c.get("Labels"))
            .and_then(Value::as_object);

        let image = config
            .and_then(|c| c.get("Image"))
            .cloned()
            .unwrap_or(Value::Null);
        let image_id = body.get("Image").cloned().unwrap_or(Value::Null);
        let runtime = host
            .and_then(|h| h.get("Runtime"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let user = config
            .and_then(|c| c.get("User"))
            .cloned()
            .unwrap_or(Value::Null);
        let ro_rootfs = host
            .and_then(|h| h.get("ReadonlyRootfs"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut reported_labels = Map::new();
        if let Some(lbls) = raw_labels {
            for (k, v) in lbls {
                if REPORTED_LABEL_PREFIXES.iter().any(|p| k.starts_with(p)) {
                    reported_labels.insert(k.clone(), v.clone());
                }
            }
        }

        facts.insert("image".to_owned(), image.clone());
        facts.insert("image_id".to_owned(), image_id.clone());
        facts.insert("runtime".to_owned(), json!(runtime));
        facts.insert("user".to_owned(), user);
        facts.insert("read_only_rootfs".to_owned(), json!(ro_rootfs));
        facts.insert(
            "limits".to_owned(),
            json!({
                "memory_bytes": host.and_then(|h| h.get("Memory")).cloned().unwrap_or(Value::Null),
                "nano_cpus": host.and_then(|h| h.get("NanoCpus")).cloned().unwrap_or(Value::Null),
                "pids": host.and_then(|h| h.get("PidsLimit")).cloned().unwrap_or(Value::Null),
            }),
        );
        facts.insert("labels".to_owned(), Value::Object(reported_labels));

        if let Some(lbls) = raw_labels
            && lbls.get(ISOLATION_LABEL).and_then(Value::as_str) == Some(ISOLATION_MICROVM)
        {
            facts.insert("launcher_image".to_owned(), image.clone());
            facts.insert("launcher_image_id".to_owned(), image_id.clone());
            let src_img = lbls
                .get(MICROVM_SOURCE_IMAGE_LABEL)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map_or(image, |s| json!(s));
            let src_img_id = lbls
                .get(MICROVM_SOURCE_IMAGE_ID_LABEL)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map_or(image_id, |s| json!(s));
            let apparmor = body
                .get("AppArmorProfile")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(APPARMOR_UNCONFINED);
            let parse_lbl = |k: &str| -> Value {
                lbls.get(k)
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<i64>().ok())
                    .map_or(Value::Null, |n| json!(n))
            };
            facts.insert("image".to_owned(), src_img);
            facts.insert("image_id".to_owned(), src_img_id);
            facts.insert("runtime".to_owned(), json!(MICROVM_RUNTIME_NAME));
            facts.insert("isolation_requested".to_owned(), json!(ISOLATION_MICROVM));
            facts.insert("apparmor".to_owned(), json!(apparmor));
            facts.insert(
                "limits".to_owned(),
                json!({
                    "memory_bytes": parse_lbl("aegis.guest.memory_bytes"),
                    "nano_cpus": parse_lbl("aegis.guest.nano_cpus"),
                    "pids": parse_lbl("aegis.guest.pids"),
                }),
            );
        }

        Value::Object(facts)
    }

    fn is_traced(&self, name: &str) -> bool {
        let Ok(resp) =
            self.docker
                .request("GET", &format!("/containers/{name}/json"), &[], None, None)
        else {
            return false;
        };
        if resp.status != 200 {
            return false;
        }
        let Some(body) = resp.json() else {
            return false;
        };
        let Some(labels) = body
            .get("Config")
            .and_then(|c| c.get("Labels"))
            .and_then(Value::as_object)
        else {
            return false;
        };
        labels.get(TRACED_LABEL).and_then(Value::as_str) == Some("true")
            || labels.get(ISOLATION_LABEL).and_then(Value::as_str) == Some(ISOLATION_MICROVM)
    }

    fn containers_for_run(&self, run_id: &str) -> Vec<String> {
        let filters = json!({
            "label": [format!("aegis.run_id={run_id}"), format!("aegis.role={ROLE_SANDBOX}")]
        })
        .to_string();
        let Ok(resp) = self.docker.request(
            "GET",
            "/containers/json",
            &[("all", "true".to_owned()), ("filters", filters)],
            None,
            None,
        ) else {
            return Vec::new();
        };
        if resp.status != 200 {
            return Vec::new();
        }
        resp.json()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|c| c.get("Id").and_then(Value::as_str).map(str::to_owned))
            .collect()
    }

    fn disconnect_and_delete_network(&self, run_id: &str) -> bool {
        let net = network_name(run_id);
        for attached in [
            &self.config.egress_proxy_container,
            &self.config.net_guard_container,
        ] {
            if attached.is_empty() {
                continue;
            }
            let body = json!({ "Container": attached, "Force": true });
            let _ = self.docker.request(
                "POST",
                &format!("/networks/{net}/disconnect"),
                &[],
                Some(&body),
                None,
            );
        }
        self.docker
            .request("DELETE", &format!("/networks/{net}"), &[], None, None)
            .is_ok_and(|resp| resp.status == 204 || resp.status == 404)
    }

    fn teardown(&self, run_id: &str, container: Option<&str>, remove_network: bool) -> Value {
        for attempt in 0..=MAX_ATTEMPT {
            self.docker.stdin_drop(&container_name(run_id, attempt));
        }
        let targets: Vec<String> = match container {
            Some(cid) => vec![cid.to_owned()],
            None => self.containers_for_run(run_id),
        };
        let mut removed_container = false;
        for target in targets {
            if let Ok(resp) = self.docker.request(
                "DELETE",
                &format!("/containers/{target}"),
                &[("force", "true".to_owned()), ("v", "true".to_owned())],
                None,
                None,
            ) && (resp.status == 204 || resp.status == 404)
            {
                removed_container = true;
            }
        }
        let network_deleted = if remove_network {
            self.disconnect_and_delete_network(run_id)
        } else {
            false
        };
        json!({
            "run_id": run_id,
            "container_removed": removed_container,
            "network_removed": network_deleted,
        })
    }

    fn path_segments(path: &str) -> Vec<&str> {
        let trimmed = path.strip_prefix('/').unwrap_or(path);
        let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
        if trimmed.is_empty() {
            Vec::new()
        } else {
            trimmed.split('/').collect()
        }
    }

    /// Validates routing and admin authentication on parsed headers *before* sending
    /// `100 Continue` or buffering a request body. Returns `Ok(true)` only for
    /// authenticated endpoints that consume a JSON body (`POST /runs`, `POST .../stdin`).
    pub fn preflight_head(&self, head: &HttpRequestHead) -> Result<bool, HttpResponse> {
        let segments = Self::path_segments(&head.path);
        match (head.method.as_str(), segments.as_slice()) {
            ("GET", ["healthz"]) => Ok(false),
            ("POST", ["runs"] | ["runs", _, "attempts", _, "stdin"]) => {
                self.require_admin_header(head.header("authorization"))?;
                Ok(true)
            }
            ("POST", ["runs", _, "network"] | ["runs", _, "attempts", _, "kill"])
            | ("GET", ["runs", _, "attempts", _] | ["orphans"])
            | ("DELETE", ["runs", _]) => {
                self.require_admin_header(head.header("authorization"))?;
                Ok(false)
            }
            (
                _,
                ["healthz" | "runs" | "orphans"]
                | ["runs", _]
                | ["runs", _, "network"]
                | ["runs", _, "attempts", _]
                | ["runs", _, "attempts", _, "stdin" | "kill"],
            ) => Err(HttpResponse::error(405, "method not allowed")),
            _ => Err(HttpResponse::error(404, "not found")),
        }
    }

    pub fn handle(&self, req: &HttpRequest) -> HttpResponse {
        let segments = Self::path_segments(&req.path);

        match (req.method.as_str(), segments.as_slice()) {
            ("GET", ["healthz"]) => self.handle_healthz(),
            ("POST", ["runs", run_id, "network"]) => self.handle_prepare_network(req, run_id),
            ("POST", ["runs"]) => self.handle_create_run(req),
            ("GET", ["runs", run_id, "attempts", attempt_str]) => {
                self.handle_run_state(req, run_id, attempt_str)
            }
            ("POST", ["runs", run_id, "attempts", attempt_str, "stdin"]) => {
                self.handle_write_stdin(req, run_id, attempt_str)
            }
            ("POST", ["runs", run_id, "attempts", attempt_str, "kill"]) => {
                self.handle_kill_run(req, run_id, attempt_str)
            }
            ("DELETE", ["runs", run_id]) => self.handle_delete_run(req, run_id),
            ("GET", ["orphans"]) => self.handle_orphans(req),
            (
                _,
                ["healthz" | "runs" | "orphans"]
                | ["runs", _]
                | ["runs", _, "network"]
                | ["runs", _, "attempts", _]
                | ["runs", _, "attempts", _, "stdin" | "kill"],
            ) => HttpResponse::error(405, "method not allowed"),
            _ => HttpResponse::error(404, "not found"),
        }
    }

    fn handle_healthz(&self) -> HttpResponse {
        let socket_ok = match self.docker.request("GET", "/_ping", &[], None, None) {
            Ok(r) => r.status == 200,
            Err(err) => {
                log_line(LogLevel::Warn, &format!("docker ping failed: {err}"));
                false
            }
        };
        let runtime_available = if self.config.sandbox_runtime.is_empty() {
            true
        } else {
            self.runtime_registered()
        };
        let mvm = self.get_microvm_state();
        let runtime = if self.config.sandbox_runtime.is_empty() {
            "default"
        } else {
            self.config.sandbox_runtime.as_str()
        };
        let microvm_detail = if self.config.sandbox_microvm {
            mvm.detail
        } else {
            "not enabled (SANDBOX_MICROVM)".to_owned()
        };
        HttpResponse::json(
            200,
            &json!({
                "status": "ok",
                "docker": socket_ok,
                "images": self.config.kind_images,
                "run_root": self.config.run_root,
                "runtime": runtime,
                "runtime_available": runtime_available,
                "max_memory_bytes": self.config.max_memory_bytes,
                "max_cpus": self.config.max_cpus,
                "microvm_available": self.config.sandbox_microvm && mvm.available,
                "microvm_detail": microvm_detail,
            }),
        )
    }

    fn handle_prepare_network(&self, req: &HttpRequest, run_id: &str) -> HttpResponse {
        if let Err(resp) = self.require_admin(req) {
            return resp;
        }
        let net_spec = match build_network_spec(run_id) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error(400, &e.0),
        };
        let net_name = network_name(run_id);

        let created_here =
            match self
                .docker
                .request("POST", "/networks/create", &[], Some(&net_spec), None)
            {
                Ok(r) if r.status == 201 => true,
                Ok(r) if r.status == 409 => false,
                _ => return HttpResponse::error(502, "could not create the run network"),
            };

        let connect_body = json!({
            "Container": self.config.egress_proxy_container,
            "EndpointConfig": { "Aliases": [self.config.egress_proxy_alias] }
        });
        match self.docker.request(
            "POST",
            &format!("/networks/{net_name}/connect"),
            &[],
            Some(&connect_body),
            None,
        ) {
            Ok(r) if r.status == 200 || r.status == 403 => {}
            _ => {
                if created_here {
                    let _ = self.disconnect_and_delete_network(run_id);
                }
                return HttpResponse::error(502, "could not attach the egress proxy");
            }
        }

        self.attach_net_guard(&net_name);
        let (proxy_ip, guard_ip, subnet) = self.network_facts(&net_name);
        let Some(proxy_ip) = proxy_ip else {
            if created_here {
                let _ = self.disconnect_and_delete_network(run_id);
            }
            return HttpResponse::error(502, "egress proxy has no address on the run network");
        };
        HttpResponse::json(
            200,
            &json!({
                "run_id": run_id,
                "network": net_name,
                "proxy_ip": proxy_ip,
                "net_guard_ip": guard_ip,
                "subnet": subnet,
            }),
        )
    }

    #[allow(clippy::too_many_lines)]
    fn handle_create_run(&self, req: &HttpRequest) -> HttpResponse {
        if let Err(resp) = self.require_admin(req) {
            return resp;
        }
        let spec: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::error(400, "body must be valid JSON"),
        };

        if let Err(e) = build_container_spec(&self.config, &spec, None, None) {
            return HttpResponse::error(400, &e.0);
        }
        let run_id = spec
            .get("run_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let network_body = match build_network_spec(&run_id) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error(400, &e.0),
        };

        let is_microvm = spec.get("isolation").and_then(Value::as_str) == Some(ISOLATION_MICROVM);
        if is_microvm {
            if let Err(resp) = self.require_microvm_available(&spec) {
                return resp;
            }
        } else {
            if let Err((status, detail)) = self
                .fs
                .check_container_run_dir(&self.config.run_root, &run_id)
            {
                return HttpResponse::error(status, &detail);
            }
            if let Err(resp) = self.require_runtime_available() {
                return resp;
            }
        }

        let net_name = network_name(&run_id);
        let mut created_network = false;
        let mut container_id: Option<String> = None;

        let result: Result<HttpResponse, HttpResponse> = (|| {
            match self
                .docker
                .request("POST", "/networks/create", &[], Some(&network_body), None)
            {
                Ok(r) if r.status == 201 || r.status == 409 => created_network = true,
                _ => return Err(HttpResponse::error(502, "could not create the run network")),
            }

            let connect_body = json!({
                "Container": self.config.egress_proxy_container,
                "EndpointConfig": { "Aliases": [self.config.egress_proxy_alias] }
            });
            match self.docker.request(
                "POST",
                &format!("/networks/{net_name}/connect"),
                &[],
                Some(&connect_body),
                None,
            ) {
                Ok(r) if r.status == 200 || r.status == 403 => {}
                _ => {
                    return Err(HttpResponse::error(
                        502,
                        "could not attach the egress proxy",
                    ));
                }
            }

            self.attach_net_guard(&net_name);
            let (proxy_ip, guard_ip, subnet) = self.network_facts(&net_name);
            let Some(proxy_ip) = proxy_ip else {
                return Err(HttpResponse::error(
                    502,
                    "egress proxy has no address on the run network",
                ));
            };

            let mut create_body = build_container_spec(
                &self.config,
                &spec,
                guard_ip.as_deref(),
                Some(proxy_ip.as_str()),
            )
            .map_err(|e| HttpResponse::error(400, &e.0))?;
            let name = create_body
                .as_object_mut()
                .and_then(|m| m.remove("name"))
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();

            let create_resp = self
                .docker
                .request(
                    "POST",
                    "/containers/create",
                    &[("name", name)],
                    Some(&create_body),
                    None,
                )
                .map_err(|_| HttpResponse::error(502, "could not create the run container"))?;
            if create_resp.status != 201 {
                return Err(HttpResponse::error(
                    502,
                    "could not create the run container",
                ));
            }
            let cid = create_resp
                .json()
                .and_then(|v| v.get("Id").and_then(Value::as_str).map(str::to_owned))
                .ok_or_else(|| HttpResponse::error(502, "docker create missing container Id"))?;
            container_id = Some(cid.clone());

            let start_resp = self
                .docker
                .request("POST", &format!("/containers/{cid}/start"), &[], None, None)
                .map_err(|_| HttpResponse::error(502, "could not start the run container"))?;
            if start_resp.status != 204 && start_resp.status != 304 {
                return Err(HttpResponse::error(
                    502,
                    "could not start the run container",
                ));
            }
            let sandbox_facts = self.container_facts(&cid);
            Ok(HttpResponse::json(
                201,
                &json!({
                    "run_id": run_id,
                    "container_id": cid,
                    "network": net_name,
                    "proxy_ip": proxy_ip,
                    "net_guard_ip": guard_ip,
                    "subnet": subnet,
                    "workspace": format!("{}/{run_id}/workspace", self.config.run_root),
                    "sandbox": sandbox_facts,
                }),
            ))
        })();

        match result {
            Ok(resp) => resp,
            Err(err_resp) => {
                let _ = self.teardown(&run_id, container_id.as_deref(), created_network);
                err_resp
            }
        }
    }

    fn handle_run_state(&self, req: &HttpRequest, run_id: &str, attempt_str: &str) -> HttpResponse {
        if let Err(resp) = self.require_admin(req) {
            return resp;
        }
        if let Err(e) = validate_run_id_str(run_id) {
            return HttpResponse::error(400, &e.0);
        }
        let Ok(attempt) = attempt_str.parse::<u32>() else {
            return HttpResponse::error(400, "invalid attempt");
        };
        let cname = container_name(run_id, attempt);
        let Ok(resp) =
            self.docker
                .request("GET", &format!("/containers/{cname}/json"), &[], None, None)
        else {
            return HttpResponse::error(502, "could not inspect the run container");
        };
        if resp.status == 404 {
            return HttpResponse::error(404, "no such run");
        }
        if resp.status != 200 {
            return HttpResponse::error(502, "could not inspect the run container");
        }
        let Some(body) = resp.json() else {
            return HttpResponse::error(502, "unreadable docker inspect response");
        };
        let state = body.get("State").and_then(Value::as_object);
        let labels = body
            .get("Config")
            .and_then(|c| c.get("Labels"))
            .and_then(Value::as_object);
        let running = state
            .and_then(|s| s.get("Running"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let exit_code = state
            .and_then(|s| s.get("ExitCode"))
            .and_then(Value::as_i64);
        let oom_killed = state
            .and_then(|s| s.get("OOMKilled"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let status = state
            .and_then(|s| s.get("Status"))
            .cloned()
            .unwrap_or(Value::Null);

        if labels
            .and_then(|l| l.get(ISOLATION_LABEL))
            .and_then(Value::as_str)
            == Some(ISOLATION_MICROVM)
            && !running
            && exit_code.is_some_and(|c| MICROVM_LAUNCHER_FAILURE_CODES.contains(&c))
        {
            self.invalidate_microvm_state();
        }

        HttpResponse::json(
            200,
            &json!({
                "run_id": run_id,
                "running": running,
                "exit_code": exit_code,
                "oom_killed": oom_killed,
                "status": status,
            }),
        )
    }

    fn handle_write_stdin(
        &self,
        req: &HttpRequest,
        run_id: &str,
        attempt_str: &str,
    ) -> HttpResponse {
        if let Err(resp) = self.require_admin(req) {
            return resp;
        }
        if let Err(e) = validate_run_id_str(run_id) {
            return HttpResponse::error(400, &e.0);
        }
        let Ok(attempt) = attempt_str.parse::<u32>() else {
            return HttpResponse::error(400, "invalid attempt");
        };
        let body: Value = match serde_json::from_slice::<Value>(&req.body) {
            Ok(v) if v.is_object() => v,
            _ => return HttpResponse::error(400, "body must be an object"),
        };
        let cname = container_name(run_id, attempt);
        if body.get("close").and_then(Value::as_bool) == Some(true) {
            return match self.docker.stdin_close(&cname) {
                Ok(_) => HttpResponse::json(200, &json!({ "closed": true })),
                Err(err) => {
                    log_line(
                        LogLevel::Info,
                        &format!("stdin close for {cname}: nothing to close ({err})"),
                    );
                    let reason: String = err.chars().take(200).collect();
                    HttpResponse::json(200, &json!({ "closed": false, "reason": reason }))
                }
            };
        }
        let Some(data) = body
            .get("data")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return HttpResponse::error(400, "data must be a non-empty string");
        };
        let raw = data.as_bytes();
        if raw.len() > self.config.max_stdin_chunk_bytes {
            return HttpResponse::error(
                413,
                &format!(
                    "stdin chunk exceeds {} bytes",
                    self.config.max_stdin_chunk_bytes
                ),
            );
        }
        match self.docker.stdin_write(&cname, raw) {
            Ok(()) => HttpResponse::json(200, &json!({ "written": raw.len() })),
            Err(err) => {
                log_line(
                    LogLevel::Warn,
                    &format!("stdin write to {cname} failed: {err}"),
                );
                HttpResponse::error(409, "the container's stdin is not writable")
            }
        }
    }

    fn handle_kill_run(&self, req: &HttpRequest, run_id: &str, attempt_str: &str) -> HttpResponse {
        if let Err(resp) = self.require_admin(req) {
            return resp;
        }
        if let Err(e) = validate_run_id_str(run_id) {
            return HttpResponse::error(400, &e.0);
        }
        let Ok(attempt) = attempt_str.parse::<u32>() else {
            return HttpResponse::error(400, "invalid attempt");
        };
        let cname = container_name(run_id, attempt);
        self.docker.stdin_drop(&cname);

        if self.is_traced(&cname) {
            let _ = self.docker.request(
                "POST",
                &format!("/containers/{cname}/kill"),
                &[("signal", "SIGKILL".to_owned())],
                None,
                None,
            );
            return HttpResponse::json(200, &json!({ "killed": true, "signal": "SIGKILL" }));
        }

        let _ = self.docker.request(
            "POST",
            &format!("/containers/{cname}/kill"),
            &[("signal", "SIGTERM".to_owned())],
            None,
            None,
        );
        let grace_ms = {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let ms = (self.config.kill_grace_seconds.max(0.0) * 1000.0) as u64;
            ms
        };
        let deadline = Instant::now().checked_add(Duration::from_millis(grace_ms));
        while let Some(dl) = deadline {
            let now = Instant::now();
            if now >= dl {
                break;
            }
            if let Ok(resp) =
                self.docker
                    .request("GET", &format!("/containers/{cname}/json"), &[], None, None)
            {
                if resp.status == 404 {
                    return HttpResponse::json(
                        200,
                        &json!({ "killed": true, "signal": "SIGTERM" }),
                    );
                }
                if resp.status == 200 {
                    let running = resp
                        .json()
                        .and_then(|v| {
                            v.get("State")
                                .and_then(|s| s.get("Running"))
                                .and_then(Value::as_bool)
                        })
                        .unwrap_or(false);
                    if !running {
                        return HttpResponse::json(
                            200,
                            &json!({ "killed": true, "signal": "SIGTERM" }),
                        );
                    }
                }
            }
            let remaining = dl.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            std::thread::sleep(Duration::from_millis(500).min(remaining));
        }

        let _ = self.docker.request(
            "POST",
            &format!("/containers/{cname}/kill"),
            &[("signal", "SIGKILL".to_owned())],
            None,
            None,
        );
        HttpResponse::json(200, &json!({ "killed": true, "signal": "SIGKILL" }))
    }

    fn handle_delete_run(&self, req: &HttpRequest, run_id: &str) -> HttpResponse {
        if let Err(resp) = self.require_admin(req) {
            return resp;
        }
        if let Err(e) = validate_run_id_str(run_id) {
            return HttpResponse::error(400, &e.0);
        }
        HttpResponse::json(200, &self.teardown(run_id, None, true))
    }

    fn handle_orphans(&self, req: &HttpRequest) -> HttpResponse {
        if let Err(resp) = self.require_admin(req) {
            return resp;
        }
        let filters = json!({ "label": [format!("aegis.role={ROLE_SANDBOX}")] }).to_string();
        let containers = self
            .docker
            .request(
                "GET",
                "/containers/json",
                &[("all", "true".to_owned()), ("filters", filters.clone())],
                None,
                None,
            )
            .ok()
            .filter(|r| r.status == 200)
            .and_then(|r| r.json())
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .map(|c| {
                json!({
                    "id": c.get("Id").cloned().unwrap_or(Value::Null),
                    "run_id": c.get("Labels").and_then(|l| l.get("aegis.run_id")).cloned().unwrap_or(Value::Null),
                    "state": c.get("State").cloned().unwrap_or(Value::Null),
                    "created": c.get("Created").cloned().unwrap_or(Value::Null),
                })
            })
            .collect::<Vec<_>>();

        let networks = self
            .docker
            .request("GET", "/networks", &[("filters", filters)], None, None)
            .ok()
            .filter(|r| r.status == 200)
            .and_then(|r| r.json())
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .map(|n| {
                json!({
                    "name": n.get("Name").cloned().unwrap_or(Value::Null),
                    "run_id": n.get("Labels").and_then(|l| l.get("aegis.run_id")).cloned().unwrap_or(Value::Null),
                })
            })
            .collect::<Vec<_>>();

        HttpResponse::json(
            200,
            &json!({ "containers": containers, "networks": networks }),
        )
    }
}

pub const MAX_CONCURRENT_CONNECTIONS: usize = 128;
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECTION_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const WORKER_STACK_BYTES: usize = 512 * 1024;

struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn(counter: &Arc<AtomicUsize>, max: usize) -> Option<ActiveConnGuard> {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= max {
            return None;
        }
        match counter.compare_exchange_weak(
            current,
            current.saturating_add(1),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(ActiveConnGuard {
                    counter: Arc::clone(counter),
                });
            }
            Err(actual) => current = actual,
        }
    }
}

struct DeadlineTcpReader {
    stream: TcpStream,
    deadline: Option<Instant>,
}

impl Read for DeadlineTcpReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(dl) = self.deadline {
            let remaining = dl.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "request read timed out",
                ));
            }
            let _ = self.stream.set_read_timeout(Some(remaining));
        }
        self.stream.read(buf)
    }
}

pub fn serve_connection(mut stream: TcpStream, state: &BrokerState) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(CONNECTION_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONNECTION_WRITE_TIMEOUT));
    let Ok(reader_clone) = stream.try_clone() else {
        return;
    };
    let deadline = Instant::now().checked_add(CONNECTION_READ_TIMEOUT);
    let mut reader = BufReader::new(DeadlineTcpReader {
        stream: reader_clone,
        deadline,
    });

    let head = match read_http_request_head(&mut reader, deadline) {
        Ok(Some(h)) => h,
        Ok(None) => return,
        Err((status, msg)) => {
            let _ = write_http_response(&mut stream, &HttpResponse::error(status, &msg));
            return;
        }
    };

    let needs_body = match state.preflight_head(&head) {
        Ok(b) => b,
        Err(resp) => {
            let _ = write_http_response(&mut stream, &resp);
            return;
        }
    };

    let body = if needs_body {
        match read_http_request_body(
            &mut reader,
            &head,
            MAX_REQUEST_BODY_BYTES,
            Some(&mut stream),
            deadline,
        ) {
            Ok(b) => b,
            Err((status, msg)) => {
                let _ = write_http_response(&mut stream, &HttpResponse::error(status, &msg));
                return;
            }
        }
    } else {
        Vec::new()
    };

    let req = head.into_request(body);
    let resp = state.handle(&req);
    let _ = write_http_response(&mut stream, &resp);
}

pub fn run_server(addr: SocketAddr, state: &Arc<BrokerState>) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                let Some(guard) = try_acquire_conn(&active, MAX_CONCURRENT_CONNECTIONS) else {
                    // Best-effort non-blocking 503 so slow/stalled clients cannot block accept().
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_nonblocking(true);
                    let resp = HttpResponse::error(503, "broker overloaded");
                    let _ = write_http_response(&mut stream, &resp);
                    continue;
                };
                let st = Arc::clone(state);
                let spawn_res = std::thread::Builder::new()
                    .name("silica-http".to_owned())
                    .stack_size(WORKER_STACK_BYTES)
                    .spawn(move || {
                        let _guard = guard;
                        serve_connection(stream, &st);
                    });
                if let Err(err) = spawn_res {
                    log_line(LogLevel::Warn, &format!("worker spawn failed: {err}"));
                }
            }
            Err(err) => log_line(LogLevel::Warn, &format!("accept error: {err}")),
        }
    }
    Ok(())
}
