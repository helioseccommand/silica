//! Configuration and structured stderr logging for `silica`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

pub const KIND_CLAUDE: &str = "claude";
pub const KIND_PYTHON: &str = "python";
pub const KIND_TOOL: &str = "tool";

pub const ISOLATION_CONTAINER: &str = "container";
pub const ISOLATION_MICROVM: &str = "microvm";
pub const ISOLATION_LABEL: &str = "aegis.isolation";
pub const KIND_LABEL: &str = "aegis.kind";
pub const TRACED_LABEL: &str = "aegis.traced";
pub const ROLE_SANDBOX: &str = "agent-sandbox";
pub const ROLE_MICROVM_PROBE: &str = "microvm-probe";
pub const MICROVM_RUNTIME_NAME: &str = "firecracker";
pub const MICROVM_LAUNCHER_BIN: &str = "/usr/local/bin/aegis-microvm-launcher";
pub const MICROVM_CONTROL_ENV_PREFIX: &str = "AEGIS_MICROVM_";
pub const APPARMOR_UNCONFINED: &str = "unconfined";
pub const MICROVM_RUN_ROOT_LABEL: &str = "io.heliosphere.microvm.run-root";
pub const MICROVM_SOURCE_IMAGE_LABEL: &str = "io.heliosphere.microvm.source-image";
pub const MICROVM_SOURCE_IMAGE_ID_LABEL: &str = "io.heliosphere.microvm.source-image-id";

pub const MAX_ATTEMPT: u32 = 16;
pub const MICROVM_PROTO: u32 = 1;
pub const MICROVM_EXEC_CHUNK_CHARS: usize = 96 * 1024;
pub const MICROVM_EXEC_MAX_CHARS: usize = 1536 * 1024;
pub const MICROVM_LAUNCHER_FAILURE_CODES: &[i64] = &[124, 125, 126];
pub const MICROVM_READ_ONLY_EXTRAS: &[&str] = &["ca", "etc", "harness"];
pub const MICROVM_LAUNCHER_CAPS: &[&str] = &[
    "CHOWN",
    "DAC_OVERRIDE",
    "MKNOD",
    "NET_ADMIN",
    "SETGID",
    "SETUID",
    "SYS_ADMIN",
];

pub const FORBIDDEN_ENV_VARS: &[&str] = &[
    "DATABASE_URL",
    "SECRET_KEY",
    "ENCRYPTION_SALT",
    "JWT_SECRET",
    "AUDIT_SYSTEM_TOKEN",
    "REDIS_URL",
    "CELERY_RESULT_BACKEND",
    "SANDBOX_BROKER_ADMIN_TOKEN",
    "MEMORY_BROKER_ADMIN_TOKEN",
    "MEMPALACE_TOKEN",
    "NET_GUARD_ADMIN_TOKEN",
    "BROWSER_BROKER_ADMIN_TOKEN",
    "AGENT_BUS_ADMIN_TOKEN",
    "RECORDS_BROKER_ADMIN_TOKEN",
    "MODEL_GATEWAY_ADMIN_TOKEN",
    "MODEL_GATEWAY_SECRET_KEY",
];

/// Dynamic-linker and shell-startup env vars refused on the container tier, where
/// caller env is passed directly to PID 1 (`/bin/sh` / `strace`). Runs on the microVM
/// tier seal caller env inside the opaque `AEGIS_MICROVM_EXEC_*` payload instead.
pub const CONTAINER_FORBIDDEN_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_DEBUG_OUTPUT",
    "GCONV_PATH",
    "BASH_ENV",
    "ENV",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl LogLevel {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ERROR" | "CRITICAL" => Self::Error,
            "WARN" | "WARNING" => Self::Warn,
            "DEBUG" => Self::Debug,
            _ => Self::Info,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
}

static LOG_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn set_log_level(level: LogLevel) {
    LOG_LEVEL.store(level as u8, Ordering::Relaxed);
}

#[must_use]
pub fn log_enabled(level: LogLevel) -> bool {
    (level as u8) <= LOG_LEVEL.load(Ordering::Relaxed)
}

fn needs_log_escape(ch: char) -> bool {
    ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}')
}

#[must_use]
pub fn sanitize_log_msg(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for ch in msg.chars() {
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if needs_log_escape(c) => {
                let code = u32::from(c);
                if code <= 0xff {
                    let _ = write!(out, "\\x{code:02x}");
                } else {
                    let _ = write!(out, "\\u{{{code:04x}}}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

pub fn log_line(level: LogLevel, msg: &str) {
    if log_enabled(level) {
        if msg.chars().any(needs_log_escape) {
            let escaped = sanitize_log_msg(msg);
            eprintln!("{} silica: {escaped}", level.as_str());
        } else {
            eprintln!("{} silica: {msg}", level.as_str());
        }
    }
}

#[must_use]
pub fn is_truthy(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "no" | "off"
    )
}

#[derive(Clone)]
pub struct Config {
    pub docker_socket: String,
    pub docker_api_version: String,
    pub admin_token: String,
    pub listen_port: u16,
    pub kind_images: BTreeMap<String, String>,
    pub sandbox_user: String,
    pub run_root: String,
    pub egress_proxy_container: String,
    pub egress_proxy_alias: String,
    pub net_guard_container: String,
    pub net_guard_alias: String,
    pub claude_bin: String,
    pub strace_bin: String,
    pub python_bin: String,
    pub sandbox_runtime: String,
    pub max_cpus: f64,
    pub max_memory_bytes: u64,
    pub max_pids: u64,
    pub default_cpus: f64,
    pub default_memory_bytes: u64,
    pub default_pids: u64,
    pub tmpfs_size: String,
    pub kill_grace_seconds: f64,
    pub docker_timeout: Duration,
    pub max_stdin_chunk_bytes: usize,
    pub sandbox_microvm: bool,
    pub microvm_image_suffix: String,
    pub microvm_apparmor_profile: String,
    pub sandbox_run_uid: u32,
    pub sandbox_run_gid: u32,
    pub microvm_vmm_uid: u32,
    pub microvm_vmm_gid: u32,
    pub microvm_guest_reserve_bytes: u64,
    pub microvm_vmm_overhead_bytes: u64,
    pub microvm_scratch_bytes: u64,
    pub microvm_scratch_min_free_bytes: u64,
    pub microvm_boot_timeout_seconds: u64,
    pub microvm_launcher_pids: u64,
    pub microvm_mirror_max_file_bytes: u64,
    pub microvm_mirror_max_total_bytes: u64,
    pub microvm_mirror_max_entries: u64,
    pub microvm_probe_ttl_seconds: f64,
    pub microvm_probe_retry_seconds: f64,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let token_repr = if self.admin_token.trim().is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        f.debug_struct("Config")
            .field("docker_socket", &self.docker_socket)
            .field("docker_api_version", &self.docker_api_version)
            .field("admin_token", &token_repr)
            .field("listen_port", &self.listen_port)
            .field("kind_images", &self.kind_images)
            .field("sandbox_user", &self.sandbox_user)
            .field("run_root", &self.run_root)
            .field("egress_proxy_container", &self.egress_proxy_container)
            .field("egress_proxy_alias", &self.egress_proxy_alias)
            .field("net_guard_container", &self.net_guard_container)
            .field("net_guard_alias", &self.net_guard_alias)
            .field("sandbox_runtime", &self.sandbox_runtime)
            .field("max_cpus", &self.max_cpus)
            .field("max_memory_bytes", &self.max_memory_bytes)
            .field("max_pids", &self.max_pids)
            .field("sandbox_microvm", &self.sandbox_microvm)
            .field("microvm_apparmor_profile", &self.microvm_apparmor_profile)
            .finish_non_exhaustive()
    }
}

impl Default for Config {
    fn default() -> Self {
        let mut kind_images = BTreeMap::new();
        kind_images.insert(KIND_CLAUDE.to_owned(), "aegis-sandbox:latest".to_owned());
        kind_images.insert(
            KIND_PYTHON.to_owned(),
            "aegis-python-sandbox:latest".to_owned(),
        );
        kind_images.insert(KIND_TOOL.to_owned(), "aegis-tool-sandbox:latest".to_owned());
        Self {
            docker_socket: "/var/run/docker.sock".to_owned(),
            docker_api_version: "v1.43".to_owned(),
            admin_token: String::new(),
            listen_port: 8770,
            kind_images,
            sandbox_user: "aegis_sandbox".to_owned(),
            run_root: "/var/lib/aegis/runs".to_owned(),
            egress_proxy_container: "egress-proxy".to_owned(),
            egress_proxy_alias: "egress-proxy".to_owned(),
            net_guard_container: String::new(),
            net_guard_alias: "net-guard".to_owned(),
            claude_bin: "/usr/local/bin/claude".to_owned(),
            strace_bin: "/usr/bin/strace".to_owned(),
            python_bin: "/usr/local/bin/python3".to_owned(),
            sandbox_runtime: String::new(),
            max_cpus: 2.0,
            max_memory_bytes: 2 * 1024 * 1024 * 1024,
            max_pids: 512,
            default_cpus: 1.0,
            default_memory_bytes: 1024 * 1024 * 1024,
            default_pids: 256,
            tmpfs_size: "512m".to_owned(),
            kill_grace_seconds: 10.0,
            docker_timeout: Duration::from_secs(60),
            max_stdin_chunk_bytes: 256 * 1024,
            sandbox_microvm: false,
            microvm_image_suffix: "-microvm".to_owned(),
            microvm_apparmor_profile: String::new(),
            sandbox_run_uid: 100,
            sandbox_run_gid: 101,
            microvm_vmm_uid: 65534,
            microvm_vmm_gid: 65534,
            microvm_guest_reserve_bytes: 192 * 1024 * 1024,
            microvm_vmm_overhead_bytes: 128 * 1024 * 1024,
            microvm_scratch_bytes: 8 * 1024 * 1024 * 1024,
            microvm_scratch_min_free_bytes: 2 * 1024 * 1024 * 1024,
            microvm_boot_timeout_seconds: 30,
            microvm_launcher_pids: 64,
            microvm_mirror_max_file_bytes: 256 * 1024 * 1024,
            microvm_mirror_max_total_bytes: 1024 * 1024 * 1024,
            microvm_mirror_max_entries: 2000,
            microvm_probe_ttl_seconds: 600.0,
            microvm_probe_retry_seconds: 30.0,
        }
    }
}

fn env_string(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_owned())
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

fn env_positive_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

/// Parses a POSIX UID/GID env var fail-closed: an explicit negative integer maps to `0`
/// so `microvm_config_problem` refuses it rather than silently falling back to a valid default.
fn env_uid_gid(key: &str, default: u32) -> u32 {
    let Ok(raw) = std::env::var(key) else {
        return default;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return default;
    }
    match trimmed.parse::<i64>() {
        Ok(n) if n <= 0 => 0,
        Ok(n) => u32::try_from(n).unwrap_or(0),
        Err(_) => default,
    }
}

fn env_f64(key: &str, default: f64) -> f64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(default)
}

fn env_positive_f64(key: &str, default: f64) -> f64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(default)
}

impl Config {
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn from_env() -> Self {
        let def = Self::default();
        if let Ok(raw) = std::env::var("LOG_LEVEL") {
            set_log_level(LogLevel::parse(&raw));
        }

        let mut kind_images = BTreeMap::new();
        kind_images.insert(
            KIND_CLAUDE.to_owned(),
            env_string("SANDBOX_IMAGE", "aegis-sandbox:latest"),
        );
        kind_images.insert(
            KIND_PYTHON.to_owned(),
            env_string("SANDBOX_PYTHON_IMAGE", "aegis-python-sandbox:latest"),
        );
        kind_images.insert(
            KIND_TOOL.to_owned(),
            env_string("SANDBOX_TOOL_IMAGE", "aegis-tool-sandbox:latest"),
        );

        let listen_port = std::env::var("SANDBOX_BROKER_PORT")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(def.listen_port);
        let docker_timeout_secs = env_positive_f64("SANDBOX_DOCKER_TIMEOUT", 60.0).max(0.1);
        let max_stdin = usize::try_from(env_positive_u64(
            "SANDBOX_MAX_STDIN_CHUNK_BYTES",
            256 * 1024,
        ))
        .unwrap_or(def.max_stdin_chunk_bytes);

        Self {
            docker_socket: env_string("DOCKER_SOCKET", &def.docker_socket),
            docker_api_version: env_string("DOCKER_API_VERSION", &def.docker_api_version),
            admin_token: env_string("SANDBOX_BROKER_ADMIN_TOKEN", ""),
            listen_port,
            kind_images,
            sandbox_user: env_string("SANDBOX_USER", &def.sandbox_user),
            run_root: env_string("AGENT_RUN_ROOT", &def.run_root),
            egress_proxy_container: env_string(
                "EGRESS_PROXY_CONTAINER",
                &def.egress_proxy_container,
            ),
            egress_proxy_alias: env_string("EGRESS_PROXY_ALIAS", &def.egress_proxy_alias),
            net_guard_container: env_string("NET_GUARD_CONTAINER", ""),
            net_guard_alias: env_string("NET_GUARD_ALIAS", &def.net_guard_alias),
            claude_bin: env_string("CLAUDE_BIN", &def.claude_bin),
            strace_bin: env_string("STRACE_BIN", &def.strace_bin),
            python_bin: env_string("SANDBOX_PYTHON_BIN", &def.python_bin),
            sandbox_runtime: env_string("SANDBOX_RUNTIME", "").trim().to_owned(),
            max_cpus: env_positive_f64("SANDBOX_MAX_CPUS", def.max_cpus),
            max_memory_bytes: env_positive_u64("SANDBOX_MAX_MEMORY_BYTES", def.max_memory_bytes),
            max_pids: env_positive_u64("SANDBOX_MAX_PIDS", def.max_pids),
            default_cpus: env_positive_f64("SANDBOX_DEFAULT_CPUS", def.default_cpus),
            default_memory_bytes: env_positive_u64(
                "SANDBOX_DEFAULT_MEMORY_BYTES",
                def.default_memory_bytes,
            ),
            default_pids: env_positive_u64("SANDBOX_DEFAULT_PIDS", def.default_pids),
            tmpfs_size: env_string("SANDBOX_TMPFS_SIZE", &def.tmpfs_size),
            kill_grace_seconds: env_f64("SANDBOX_KILL_GRACE_SECONDS", def.kill_grace_seconds)
                .max(0.0),
            docker_timeout: Duration::from_secs_f64(docker_timeout_secs),
            max_stdin_chunk_bytes: max_stdin,
            sandbox_microvm: is_truthy(&env_string("SANDBOX_MICROVM", "")),
            microvm_image_suffix: env_string("MICROVM_IMAGE_SUFFIX", &def.microvm_image_suffix),
            microvm_apparmor_profile: env_string("MICROVM_APPARMOR_PROFILE", "").trim().to_owned(),
            sandbox_run_uid: env_uid_gid("SANDBOX_RUN_UID", def.sandbox_run_uid),
            sandbox_run_gid: env_uid_gid("SANDBOX_RUN_GID", def.sandbox_run_gid),
            microvm_vmm_uid: env_uid_gid("MICROVM_VMM_UID", def.microvm_vmm_uid),
            microvm_vmm_gid: env_uid_gid("MICROVM_VMM_GID", def.microvm_vmm_gid),
            microvm_guest_reserve_bytes: env_u64(
                "MICROVM_GUEST_RESERVE_BYTES",
                def.microvm_guest_reserve_bytes,
            ),
            microvm_vmm_overhead_bytes: env_u64(
                "MICROVM_VMM_OVERHEAD_BYTES",
                def.microvm_vmm_overhead_bytes,
            ),
            microvm_scratch_bytes: env_positive_u64(
                "MICROVM_SCRATCH_BYTES",
                def.microvm_scratch_bytes,
            ),
            microvm_scratch_min_free_bytes: env_u64(
                "MICROVM_SCRATCH_MIN_FREE_BYTES",
                def.microvm_scratch_min_free_bytes,
            ),
            microvm_boot_timeout_seconds: env_positive_u64(
                "MICROVM_BOOT_TIMEOUT_SECONDS",
                def.microvm_boot_timeout_seconds,
            ),
            microvm_launcher_pids: env_positive_u64(
                "MICROVM_LAUNCHER_PIDS",
                def.microvm_launcher_pids,
            ),
            microvm_mirror_max_file_bytes: env_positive_u64(
                "MICROVM_MIRROR_MAX_FILE_BYTES",
                def.microvm_mirror_max_file_bytes,
            ),
            microvm_mirror_max_total_bytes: env_positive_u64(
                "MICROVM_MIRROR_MAX_TOTAL_BYTES",
                def.microvm_mirror_max_total_bytes,
            ),
            microvm_mirror_max_entries: env_positive_u64(
                "MICROVM_MIRROR_MAX_ENTRIES",
                def.microvm_mirror_max_entries,
            ),
            microvm_probe_ttl_seconds: env_positive_f64(
                "MICROVM_PROBE_TTL_SECONDS",
                def.microvm_probe_ttl_seconds,
            ),
            microvm_probe_retry_seconds: env_positive_f64(
                "MICROVM_PROBE_RETRY_SECONDS",
                def.microvm_probe_retry_seconds,
            ),
        }
    }

    #[must_use]
    pub fn startup_warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.sandbox_runtime.is_empty() {
            warnings.push(
                "SANDBOX_RUNTIME is empty: runs use the daemon default (runc) and share the host kernel. Install gVisor (infra/host/install-gvisor.sh) and set runsc."
                    .to_owned(),
            );
        }
        for (kind, image) in &self.kind_images {
            let tag = image.rsplit('/').next().unwrap_or(image.as_str());
            if !tag.contains(':') || tag.ends_with(":latest") {
                warnings.push(format!(
                    "{kind} image '{image}' is a moving tag; pin an explicit release tag."
                ));
            }
        }
        if self.sandbox_microvm {
            if let Some(problem) = crate::spec::microvm_config_problem(self) {
                warnings.push(format!(
                    "SANDBOX_MICROVM is set but the tier cannot be offered: {problem}"
                ));
            } else if self.microvm_apparmor_profile == APPARMOR_UNCONFINED {
                warnings.push(
                    "MICROVM_APPARMOR_PROFILE=unconfined: launcher root stage relies on capabilities and seccomp only."
                        .to_owned(),
                );
            }
        }
        warnings
    }
}
