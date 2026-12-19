//! Pure validation and Docker container / microVM launcher specification builder.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::config::{
    APPARMOR_UNCONFINED, CONTAINER_FORBIDDEN_ENV_VARS, Config, FORBIDDEN_ENV_VARS,
    ISOLATION_CONTAINER, ISOLATION_LABEL, ISOLATION_MICROVM, KIND_CLAUDE, KIND_LABEL, KIND_PYTHON,
    KIND_TOOL, MAX_ATTEMPT, MICROVM_CONTROL_ENV_PREFIX, MICROVM_EXEC_CHUNK_CHARS,
    MICROVM_EXEC_MAX_CHARS, MICROVM_LAUNCHER_BIN, MICROVM_LAUNCHER_CAPS, MICROVM_PROTO,
    MICROVM_READ_ONLY_EXTRAS, MICROVM_RUNTIME_NAME, ROLE_MICROVM_PROBE, ROLE_SANDBOX, TRACED_LABEL,
};

pub const ALLOWED_SPEC_KEYS: &[&str] = &[
    "run_id",
    "attempt",
    "argv",
    "env",
    "cpus",
    "memory_bytes",
    "pids",
    "kind",
    "stdin",
    "isolation",
];

pub const SECCOMP_DEFAULT_SOURCE: &str = "moby/profiles@6049e40058759e8a1673ac1090ec6a7e36b9c9bd";
pub const SECCOMP_DEFAULT_SHA256: &str =
    "15434cc9c9037d85b35027a60721bf45f381782b4283b01d94663366e71569f8";
pub const CLONE_NEWNS: u64 = 0x0002_0000;
pub const TRACE_PREFIX_FLAGS: &[&str] = &["-f", "-qq", "-ttt", "-y"];

static VENDORED_SECCOMP_RAW: &[u8] = include_bytes!("../seccomp-docker-default.json");
static DERIVED_SECCOMP_CACHE: OnceLock<Result<String, String>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecRejected(pub String);

impl fmt::Display for SpecRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SpecRejected {}

#[must_use]
pub fn network_name(run_id: &str) -> String {
    format!("aegis-run-{run_id}")
}

#[must_use]
pub fn container_name(run_id: &str, attempt: u32) -> String {
    format!("aegis-agent-{run_id}-{attempt}")
}

#[must_use]
pub fn is_valid_run_id(run_id: &str) -> bool {
    let bytes = run_id.as_bytes();
    if bytes.len() < 8 || bytes.len() > 64 {
        return false;
    }
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn validate_run_id(value: Option<&Value>) -> Result<&str, SpecRejected> {
    let Some(s) = value.and_then(Value::as_str) else {
        return Err(SpecRejected(
            "run_id must be 8-64 chars of [a-z0-9-] starting alphanumeric; it becomes a container and network name"
                .to_owned(),
        ));
    };
    if !is_valid_run_id(s) {
        return Err(SpecRejected(
            "run_id must be 8-64 chars of [a-z0-9-] starting alphanumeric; it becomes a container and network name"
                .to_owned(),
        ));
    }
    Ok(s)
}

pub fn validate_run_id_str(run_id: &str) -> Result<&str, SpecRejected> {
    if !is_valid_run_id(run_id) {
        return Err(SpecRejected(
            "run_id must be 8-64 chars of [a-z0-9-] starting alphanumeric; it becomes a container and network name"
                .to_owned(),
        ));
    }
    Ok(run_id)
}

fn is_python_kind(kind: &str) -> bool {
    kind == KIND_PYTHON || kind == KIND_TOOL
}

pub fn validate_kind<'a>(
    config: &'a Config,
    value: Option<&'a Value>,
) -> Result<&'a str, SpecRejected> {
    let Some(val) = value else {
        return Ok(KIND_CLAUDE);
    };
    if val.is_null() {
        return Ok(KIND_CLAUDE);
    }
    let Some(s) = val.as_str() else {
        let mut keys: Vec<&str> = config.kind_images.keys().map(String::as_str).collect();
        keys.sort_unstable();
        return Err(SpecRejected(format!("kind must be one of {keys:?}")));
    };
    if !config.kind_images.contains_key(s) {
        let mut keys: Vec<&str> = config.kind_images.keys().map(String::as_str).collect();
        keys.sort_unstable();
        return Err(SpecRejected(format!("kind must be one of {keys:?}")));
    }
    Ok(s)
}

pub fn validate_argv(
    config: &Config,
    value: Option<&Value>,
    kind: &str,
) -> Result<Vec<String>, SpecRejected> {
    let Some(arr) = value.and_then(Value::as_array) else {
        return Err(SpecRejected(
            "argv must be a non-empty list of strings".to_owned(),
        ));
    };
    if arr.is_empty() {
        return Err(SpecRejected(
            "argv must be a non-empty list of strings".to_owned(),
        ));
    }
    let mut argv = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(SpecRejected(
                "argv must be a non-empty list of strings".to_owned(),
            ));
        };
        if s.as_bytes().contains(&0) {
            return Err(SpecRejected("argv must not contain NUL bytes".to_owned()));
        }
        argv.push(s.to_owned());
    }

    let required = if is_python_kind(kind) {
        config.python_bin.as_str()
    } else {
        config.claude_bin.as_str()
    };
    let head = argv.first().map_or("", String::as_str);
    let cmd_pos = if head == config.strace_bin.as_str() {
        validate_strace_wrapper(&argv, required)?
    } else if head == required {
        0
    } else {
        return Err(SpecRejected(format!(
            "argv[0] must be {required} (optionally wrapped in {})",
            config.strace_bin
        )));
    };

    if is_python_kind(kind)
        && let Some(rest) = argv.get(cmd_pos.saturating_add(1)..)
    {
        validate_python_flags(rest)?;
    }

    Ok(argv)
}

/// Validates a container-mode `strace` wrapper so only allowlisted tracing flags may
/// appear before the pinned workload binary and the pinned binary is `strace`'s actual
/// target command (not a trailing dummy argument after `/bin/sh`).
fn validate_strace_wrapper(argv: &[String], required: &str) -> Result<usize, SpecRejected> {
    let mut idx = 1usize;
    while let Some(arg) = argv.get(idx).map(String::as_str) {
        if arg == required {
            return Ok(idx);
        }
        if arg == "--" {
            let next = idx.saturating_add(1);
            if argv.get(next).map(String::as_str) == Some(required) {
                return Ok(next);
            }
            return Err(SpecRejected(format!(
                "an strace-wrapped argv must invoke {required} directly"
            )));
        }
        match arg {
            "-f" | "-q" | "-qq" | "-t" | "-tt" | "-ttt" | "-y" | "-yy" => {
                idx = idx.saturating_add(1);
            }
            "-s" => {
                let val = argv.get(idx.saturating_add(1)).map(String::as_str);
                if !val.is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())) {
                    return Err(SpecRejected(
                        "strace -s flag requires an unsigned integer argument".to_owned(),
                    ));
                }
                idx = idx.saturating_add(2);
            }
            "-e" => {
                let val = argv.get(idx.saturating_add(1)).map(String::as_str);
                if !val.is_some_and(is_valid_trace_expr) {
                    return Err(SpecRejected(
                        "strace -e flag requires a valid trace=... expression".to_owned(),
                    ));
                }
                idx = idx.saturating_add(2);
            }
            "-o" => {
                let val = argv.get(idx.saturating_add(1)).map(String::as_str);
                if !val.is_some_and(|v| !v.is_empty() && !v.starts_with('-')) {
                    return Err(SpecRejected(
                        "strace -o flag requires an output path".to_owned(),
                    ));
                }
                idx = idx.saturating_add(2);
            }
            _ => {
                return Err(SpecRejected(format!(
                    "an strace-wrapped argv may only pass allowlisted tracing flags before {required}"
                )));
            }
        }
    }
    Err(SpecRejected(format!(
        "an strace-wrapped argv must still invoke {required}"
    )))
}

fn validate_python_flags(rest: &[String]) -> Result<(), SpecRejected> {
    // Reject exact -c / -m anywhere (parity with original broker).
    if rest.iter().any(|a| a == "-c" || a == "-m") {
        return Err(SpecRejected(
            "python runs execute a workspace script, not -c or -m".to_owned(),
        ));
    }

    // Walk CPython interpreter options before the script path (or `--`) so
    // `-I` cannot be smuggled after the script and `-c`/`-m` cannot be
    // bypassed via attached values (`-cimport`) or short-flag clusters (`-Ic`).
    let mut has_isolated = false;
    let mut skip_next = false;
    let mut script_pos: Option<usize> = None;
    for (idx, arg) in rest.iter().enumerate() {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--" {
            script_pos = Some(idx.saturating_add(1));
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            script_pos = Some(idx);
            break;
        }
        if arg == "-W" || arg == "-X" || arg == "--check-hash-based-pycs" {
            skip_next = true;
            continue;
        }
        if arg == "-I" {
            has_isolated = true;
            continue;
        }
        if !arg.starts_with("--") {
            let bytes = arg.as_bytes().get(1..).unwrap_or(&[]);
            for &b in bytes {
                if b == b'W' || b == b'X' {
                    // Remainder of this token is the option's value.
                    break;
                }
                if b == b'c' || b == b'm' {
                    return Err(SpecRejected(
                        "python runs execute a workspace script, not -c or -m".to_owned(),
                    ));
                }
            }
        }
    }

    if !has_isolated {
        return Err(SpecRejected(
            "a python argv must pass -I (isolated mode)".to_owned(),
        ));
    }

    // Require an explicit script path (reject missing script or `-`, which executes stdin).
    let script = script_pos.and_then(|pos| rest.get(pos)).map(String::as_str);
    if !script.is_some_and(|s| !s.is_empty() && s != "-") {
        return Err(SpecRejected(
            "python runs must specify a workspace script path (stdin '-' is refused)".to_owned(),
        ));
    }
    Ok(())
}

pub fn validate_env_map(value: Option<&Value>) -> Result<BTreeMap<String, String>, SpecRejected> {
    let Some(val) = value else {
        return Ok(BTreeMap::new());
    };
    if val.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(obj) = val.as_object() else {
        return Err(SpecRejected("env must be an object".to_owned()));
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let Some(vs) = v.as_str() else {
            return Err(SpecRejected(
                "env keys and values must both be strings".to_owned(),
            ));
        };
        if k.is_empty() || k.contains('=') {
            return Err(SpecRejected(
                "env keys must be non-empty and must not contain '='".to_owned(),
            ));
        }
        if FORBIDDEN_ENV_VARS.contains(&k.as_str()) {
            return Err(SpecRejected(format!(
                "env var '{k}' is a platform secret and is refused"
            )));
        }
        if k.starts_with(MICROVM_CONTROL_ENV_PREFIX) {
            return Err(SpecRejected(format!(
                "env var '{k}' uses a prefix reserved for the broker"
            )));
        }
        if k.as_bytes().contains(&0) || vs.as_bytes().contains(&0) {
            return Err(SpecRejected("env must not contain NUL bytes".to_owned()));
        }
        out.insert(k.clone(), vs.to_owned());
    }
    Ok(out)
}

pub fn validate_env(value: Option<&Value>) -> Result<Vec<String>, SpecRejected> {
    let map = validate_env_map(value)?;
    for key in map.keys() {
        if CONTAINER_FORBIDDEN_ENV_VARS.contains(&key.as_str()) {
            return Err(SpecRejected(format!(
                "env var '{key}' is refused on the container tier"
            )));
        }
    }
    let mut out: Vec<String> = map.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
    out.sort();
    Ok(out)
}

pub fn validate_stdin(value: Option<&Value>) -> Result<bool, SpecRejected> {
    let Some(val) = value else {
        return Ok(false);
    };
    if val.is_null() {
        return Ok(false);
    }
    val.as_bool()
        .ok_or_else(|| SpecRejected("stdin must be a boolean".to_owned()))
}

pub fn validate_attempt(value: Option<&Value>) -> Result<u32, SpecRejected> {
    let Some(val) = value else {
        return Ok(0);
    };
    if val.is_boolean() || val.is_null() {
        return Err(SpecRejected(format!(
            "attempt must be an int in 0..{MAX_ATTEMPT}"
        )));
    }
    let Some(n) = val.as_i64() else {
        return Err(SpecRejected(format!(
            "attempt must be an int in 0..{MAX_ATTEMPT}"
        )));
    };
    if n < 0 || n > i64::from(MAX_ATTEMPT) {
        return Err(SpecRejected(format!(
            "attempt must be an int in 0..{MAX_ATTEMPT}"
        )));
    }
    u32::try_from(n)
        .map_err(|_| SpecRejected(format!("attempt must be an int in 0..{MAX_ATTEMPT}")))
}

pub fn validate_isolation(
    config: &Config,
    value: Option<&Value>,
) -> Result<&'static str, SpecRejected> {
    let Some(val) = value else {
        return Ok(ISOLATION_CONTAINER);
    };
    if val.is_null() {
        return Ok(ISOLATION_CONTAINER);
    }
    let Some(s) = val.as_str() else {
        return Err(SpecRejected(format!(
            "isolation must be one of ['{ISOLATION_CONTAINER}', '{ISOLATION_MICROVM}']"
        )));
    };
    match s {
        ISOLATION_CONTAINER => Ok(ISOLATION_CONTAINER),
        ISOLATION_MICROVM => {
            if !config.sandbox_microvm {
                return Err(SpecRejected(
                    "isolation 'microvm' is not enabled on this broker (SANDBOX_MICROVM); refusing rather than substituting a container"
                        .to_owned(),
                ));
            }
            Ok(ISOLATION_MICROVM)
        }
        _ => Err(SpecRejected(format!(
            "isolation must be one of ['{ISOLATION_CONTAINER}', '{ISOLATION_MICROVM}']"
        ))),
    }
}

fn clamp_f64(requested: Option<&Value>, default: f64, ceiling: f64) -> f64 {
    let val = requested.and_then(|v| {
        if let Some(f) = v.as_f64() {
            Some(f)
        } else if let Some(s) = v.as_str() {
            s.parse::<f64>().ok()
        } else {
            None
        }
    });
    match val {
        Some(v) if v.is_finite() && v > 0.0 => v.min(ceiling),
        _ => default.min(ceiling),
    }
}

fn clamp_u64(requested: Option<&Value>, default: u64, ceiling: u64) -> u64 {
    let val = requested.and_then(|v| {
        if let Some(u) = v.as_u64() {
            Some(u)
        } else if let Some(f) = v.as_f64() {
            if f.is_finite() && f > 0.0 {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let n = f as u64;
                Some(n)
            } else {
                None
            }
        } else if let Some(s) = v.as_str() {
            s.parse::<u64>().ok().or_else(|| {
                s.parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite() && *f > 0.0)
                    .map(|f| {
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        let n = f as u64;
                        n
                    })
            })
        } else {
            None
        }
    });
    match val {
        Some(v) if v > 0 => v.min(ceiling),
        _ => default.min(ceiling),
    }
}

fn compute_nano_cpus(cpus: f64, default_cpus: f64, max_cpus: f64) -> u64 {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let raw = (cpus * 1_000_000_000.0) as u64;
    if raw > 0 {
        return raw;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let fallback = (default_cpus.min(max_cpus) * 1_000_000_000.0) as u64;
    fallback.max(1)
}

/// POSIX shell quoting matching Python's `shlex.quote`.
#[must_use]
pub fn shlex_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_owned();
    }
    let safe = arg.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
            )
    });
    if safe {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len().saturating_add(2));
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[must_use]
pub fn shlex_join(argv: &[String]) -> String {
    argv.iter()
        .map(|a| shlex_quote(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out =
        String::with_capacity(input.len().saturating_add(2).div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let b0 = usize::from(chunk.first().copied().unwrap_or(0));
        let b1 = usize::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = usize::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        for shift in [18usize, 12, 6, 0] {
            let idx = (n >> shift) & 0x3f;
            if let Some(&c) = TABLE.get(idx) {
                out.push(char::from(c));
            }
        }
        if chunk.len() == 1 {
            let _ = out.pop();
            let _ = out.pop();
            out.push_str("==");
        } else if chunk.len() == 2 {
            let _ = out.pop();
            out.push('=');
        }
    }
    out
}

pub fn build_network_spec(run_id: &str) -> Result<Value, SpecRejected> {
    let valid = validate_run_id_str(run_id)?;
    Ok(json!({
        "Name": network_name(valid),
        "Driver": "bridge",
        "Internal": true,
        "CheckDuplicate": true,
        "Labels": {
            "aegis.run_id": valid,
            "aegis.role": ROLE_SANDBOX,
        }
    }))
}

pub fn microvm_image_for(config: &Config, kind: &str) -> Result<String, SpecRejected> {
    let ref_str = config.kind_images.get(kind).map_or("", String::as_str);
    if ref_str.is_empty() || ref_str.contains('@') {
        return Err(SpecRejected(format!(
            "the '{kind}' sandbox image ({}) has no microVM launcher image: it must be named by tag",
            if ref_str.is_empty() { "unset" } else { ref_str }
        )));
    }
    let (head, slash, last) = match ref_str.rsplit_once('/') {
        Some((h, l)) => (h, "/", l),
        None => ("", "", ref_str),
    };
    let Some((repo, tag)) = last.split_once(':') else {
        return Err(SpecRejected(format!(
            "the '{kind}' sandbox image ({ref_str}) carries no tag to derive a launcher image from"
        )));
    };
    if repo.is_empty() || tag.is_empty() {
        return Err(SpecRejected(format!(
            "the '{kind}' sandbox image ({ref_str}) carries no tag to derive a launcher image from"
        )));
    }
    Ok(format!(
        "{head}{slash}{repo}{}:{tag}",
        config.microvm_image_suffix
    ))
}

fn is_valid_trace_expr(expr: &str) -> bool {
    let Some(rest) = expr.strip_prefix("trace=") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.split(',').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    })
}

fn is_valid_audit_log_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".log") else {
        return false;
    };
    if stem == "syscalls" {
        return true;
    }
    if let Some(num) = stem.strip_prefix("syscalls-") {
        return !num.is_empty() && num.len() <= 3 && num.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

pub fn validate_trace_prefix(
    config: &Config,
    argv: &[String],
    run_dir: &str,
    kind: &str,
) -> Result<Option<String>, SpecRejected> {
    if argv.first().map(String::as_str) != Some(config.strace_bin.as_str()) {
        return Ok(None);
    }
    let required = if is_python_kind(kind) {
        config.python_bin.as_str()
    } else {
        config.claude_bin.as_str()
    };
    let flags_len = TRACE_PREFIX_FLAGS.len();
    let head_ok = argv
        .get(1..1usize.saturating_add(flags_len))
        .is_some_and(|slice| {
            slice
                .iter()
                .map(String::as_str)
                .eq(TRACE_PREFIX_FLAGS.iter().copied())
        });
    let rest_start = 1usize.saturating_add(flags_len);
    let rest = argv.get(rest_start..rest_start.saturating_add(7));
    let Some(rest) = rest else {
        return Err(SpecRejected(format!(
            "a traced microVM argv must be exactly the audit prefix ({} {} -s N -e trace=... -o LOG) followed by {required}",
            config.strace_bin,
            TRACE_PREFIX_FLAGS.join(" ")
        )));
    };
    let s_flag = rest.first().map(String::as_str);
    let s_val = rest.get(1).map(String::as_str);
    let e_flag = rest.get(2).map(String::as_str);
    let e_val = rest.get(3).map(String::as_str);
    let o_flag = rest.get(4).map(String::as_str);
    let log_path = rest.get(5).map(String::as_str);
    let target = rest.get(6).map(String::as_str);

    if !head_ok
        || s_flag != Some("-s")
        || !s_val.is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        || e_flag != Some("-e")
        || !e_val.is_some_and(is_valid_trace_expr)
        || o_flag != Some("-o")
        || target != Some(required)
    {
        return Err(SpecRejected(format!(
            "a traced microVM argv must be exactly the audit prefix ({} {} -s N -e trace=... -o LOG) followed by {required}",
            config.strace_bin,
            TRACE_PREFIX_FLAGS.join(" ")
        )));
    }
    let log_path = log_path.unwrap_or("");
    let expected_dir = format!("{run_dir}/audit");
    let (dir, name) = log_path.rsplit_once('/').unwrap_or(("", log_path));
    if dir != expected_dir || !is_valid_audit_log_name(name) {
        return Err(SpecRejected(
            "the audit log of a microVM run must be syscalls[-N].log in its own audit directory"
                .to_owned(),
        ));
    }
    Ok(Some(log_path.to_owned()))
}

pub fn exec_blob(
    argv: &[String],
    env: &BTreeMap<String, String>,
) -> Result<Vec<String>, SpecRejected> {
    let payload = json!({ "argv": argv, "env": env });
    let json_bytes = serde_json::to_vec(&payload)
        .map_err(|e| SpecRejected(format!("failed serializing exec payload: {e}")))?;
    let encoded = base64_encode(&json_bytes);
    if encoded.len() > MICROVM_EXEC_MAX_CHARS {
        return Err(SpecRejected(format!(
            "argv and env are too large for a microVM run ({} > {MICROVM_EXEC_MAX_CHARS} encoded bytes)",
            encoded.len()
        )));
    }
    let mut chunks = Vec::new();
    if encoded.is_empty() {
        chunks.push(String::new());
    } else {
        let mut start = 0usize;
        while start < encoded.len() {
            let end = start
                .saturating_add(MICROVM_EXEC_CHUNK_CHARS)
                .min(encoded.len());
            if let Some(piece) = encoded.get(start..end) {
                chunks.push(piece.to_owned());
            }
            start = end;
        }
    }
    let mut entries = Vec::with_capacity(chunks.len().saturating_add(1));
    entries.push(format!(
        "{MICROVM_CONTROL_ENV_PREFIX}EXEC_CHUNKS={}",
        chunks.len()
    ));
    for (idx, chunk) in chunks.into_iter().enumerate() {
        entries.push(format!("{MICROVM_CONTROL_ENV_PREFIX}EXEC_{idx}={chunk}"));
    }
    Ok(entries)
}

fn hex_sha256(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Derives the launcher container's inline seccomp JSON from the vendored Docker default profile.
pub fn launcher_seccomp_profile() -> Result<&'static str, String> {
    DERIVED_SECCOMP_CACHE
        .get_or_init(|| derive_seccomp_profile(VENDORED_SECCOMP_RAW))
        .as_deref()
        .map_err(Clone::clone)
}

pub fn derive_seccomp_profile(raw: &[u8]) -> Result<String, String> {
    if hex_sha256(raw) != SECCOMP_DEFAULT_SHA256 {
        return Err(format!(
            "seccomp-docker-default.json is not the vendored profile ({SECCOMP_DEFAULT_SOURCE})"
        ));
    }
    let mut profile: Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid seccomp JSON: {e}"))?;
    let Some(obj) = profile.as_object_mut() else {
        return Err("seccomp profile must be a JSON object".to_owned());
    };
    let Some(syscalls_val) = obj.get("syscalls").and_then(Value::as_array) else {
        return Err("seccomp profile missing syscalls array".to_owned());
    };

    let mut filtered = Vec::with_capacity(syscalls_val.len().saturating_add(2));
    for entry in syscalls_val {
        let mut cloned = entry.clone();
        let has_sys_admin_include = cloned
            .get("includes")
            .and_then(|v| v.get("caps"))
            .and_then(Value::as_array)
            .is_some_and(|caps| caps.iter().any(|c| c.as_str() == Some("CAP_SYS_ADMIN")));
        if has_sys_admin_include {
            continue;
        }
        if let Some(entry_obj) = cloned.as_object_mut() {
            let drop_excludes = if let Some(excl_obj) =
                entry_obj.get_mut("excludes").and_then(Value::as_object_mut)
            {
                if let Some(caps) = excl_obj.get("caps").and_then(Value::as_array)
                    && caps.iter().any(|c| c.as_str() == Some("CAP_SYS_ADMIN"))
                {
                    let remaining: Vec<Value> = caps
                        .iter()
                        .filter(|c| c.as_str() != Some("CAP_SYS_ADMIN"))
                        .cloned()
                        .collect();
                    if remaining.is_empty() {
                        excl_obj.remove("caps");
                    } else {
                        excl_obj.insert("caps".to_owned(), Value::Array(remaining));
                    }
                }
                excl_obj.is_empty()
            } else {
                false
            };
            if drop_excludes {
                entry_obj.remove("excludes");
            }
        }
        filtered.push(cloned);
    }

    filtered.push(json!({
        "names": ["mount", "pivot_root", "umount2"],
        "action": "SCMP_ACT_ALLOW"
    }));
    filtered.push(json!({
        "names": ["unshare"],
        "action": "SCMP_ACT_ALLOW",
        "args": [{ "index": 0, "value": CLONE_NEWNS, "op": "SCMP_CMP_EQ" }]
    }));

    obj.insert("syscalls".to_owned(), Value::Array(filtered));
    serde_json::to_string(&profile).map_err(|e| format!("failed serializing seccomp profile: {e}"))
}

#[must_use]
pub fn microvm_config_problem(config: &Config) -> Option<String> {
    if !config.sandbox_microvm {
        return Some("the microVM tier is not enabled on this host (SANDBOX_MICROVM)".to_owned());
    }
    if config.microvm_apparmor_profile.is_empty() {
        return Some(format!(
            "MICROVM_APPARMOR_PROFILE is not set: name the launcher's AppArmor profile, or say '{APPARMOR_UNCONFINED}' for a host without AppArmor"
        ));
    }
    if !config
        .microvm_apparmor_profile
        .chars()
        .all(|c| !c.is_control() && !c.is_whitespace() && c != ',')
    {
        return Some(
            "MICROVM_APPARMOR_PROFILE must not contain whitespace, commas, or control characters"
                .to_owned(),
        );
    }
    if config.sandbox_run_uid == 0 || config.sandbox_run_gid == 0 {
        return Some(
            "SANDBOX_RUN_UID/GID must be the agents worker's unprivileged ids, never 0".to_owned(),
        );
    }
    if config.microvm_vmm_uid == 0
        || config.microvm_vmm_gid == 0
        || config.microvm_vmm_uid == config.sandbox_run_uid
    {
        return Some(
            "MICROVM_VMM_UID/GID must be unprivileged and MICROVM_VMM_UID different from SANDBOX_RUN_UID"
                .to_owned(),
        );
    }
    if let Err(err) = launcher_seccomp_profile() {
        return Some(format!(
            "the launcher seccomp profile cannot be built: {err}"
        ));
    }
    None
}

#[must_use]
pub fn guest_sizing(config: &Config, cpus: f64, memory: u64) -> (u32, u64, u64) {
    let mib: u64 = 1024 * 1024;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let vcpus = cpus.ceil().clamp(1.0, 32.0) as u32;
    let total_guest_bytes = memory.saturating_add(config.microvm_guest_reserve_bytes);
    let guest_mib = total_guest_bytes.div_ceil(mib);
    let container_mem = guest_mib
        .saturating_mul(mib)
        .saturating_add(config.microvm_vmm_overhead_bytes);
    (vcpus, guest_mib, container_mem)
}

fn launcher_host_config(
    config: &Config,
    memory_bytes: u64,
    nano_cpus: u64,
) -> Result<Map<String, Value>, SpecRejected> {
    let seccomp = launcher_seccomp_profile().map_err(SpecRejected)?;
    let mut map = Map::new();
    map.insert("ReadonlyRootfs".to_owned(), Value::Bool(true));
    map.insert(
        "Tmpfs".to_owned(),
        json!({ "/j": "rw,exec,dev,nosuid,size=64m,mode=0755" }),
    );
    map.insert("CapDrop".to_owned(), json!(["ALL"]));
    map.insert("CapAdd".to_owned(), json!(MICROVM_LAUNCHER_CAPS));
    map.insert("Privileged".to_owned(), Value::Bool(false));
    map.insert(
        "SecurityOpt".to_owned(),
        json!([
            "no-new-privileges:true",
            format!("seccomp={seccomp}"),
            format!("apparmor={}", config.microvm_apparmor_profile),
        ]),
    );
    map.insert(
        "Devices".to_owned(),
        json!([
            { "PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm", "CgroupPermissions": "rwm" },
            { "PathOnHost": "/dev/net/tun", "PathInContainer": "/dev/net/tun", "CgroupPermissions": "rwm" },
        ]),
    );
    map.insert(
        "Sysctls".to_owned(),
        json!({
            "net.ipv4.ip_forward": "1",
            "net.ipv6.conf.all.disable_ipv6": "1",
            "net.ipv6.conf.default.disable_ipv6": "1",
        }),
    );
    map.insert("NanoCpus".to_owned(), json!(nano_cpus));
    map.insert("Memory".to_owned(), json!(memory_bytes));
    map.insert("MemorySwap".to_owned(), json!(memory_bytes));
    map.insert("PidsLimit".to_owned(), json!(config.microvm_launcher_pids));
    map.insert("AutoRemove".to_owned(), Value::Bool(false));
    map.insert("RestartPolicy".to_owned(), json!({ "Name": "no" }));
    map.insert("Runtime".to_owned(), json!("runc"));
    Ok(map)
}

fn validate_allowed_keys(obj: &Map<String, Value>) -> Result<(), SpecRejected> {
    let mut unknown: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !ALLOWED_SPEC_KEYS.contains(k))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(SpecRejected(format!(
            "unsupported keys: {}",
            unknown.join(", ")
        )));
    }
    Ok(())
}

fn is_regular_non_symlink_resolv_conf(run_dir: &str) -> bool {
    let run_ok =
        std::fs::symlink_metadata(Path::new(run_dir)).is_ok_and(|meta| meta.file_type().is_dir());
    if !run_ok {
        return false;
    }
    let etc_dir = format!("{run_dir}/etc");
    let resolv_conf = format!("{etc_dir}/resolv.conf");
    let etc_ok =
        std::fs::symlink_metadata(Path::new(&etc_dir)).is_ok_and(|meta| meta.file_type().is_dir());
    let file_ok = std::fs::symlink_metadata(Path::new(&resolv_conf))
        .is_ok_and(|meta| meta.file_type().is_file());
    etc_ok && file_ok
}

#[allow(clippy::too_many_lines)]
pub fn build_container_spec(
    config: &Config,
    spec: &Value,
    dns_ip: Option<&str>,
    proxy_ip: Option<&str>,
) -> Result<Value, SpecRejected> {
    let Some(obj) = spec.as_object() else {
        return Err(SpecRejected("spec must be an object".to_owned()));
    };
    validate_allowed_keys(obj)?;

    if validate_isolation(config, obj.get("isolation"))? == ISOLATION_MICROVM {
        return build_microvm_launcher_spec(config, spec, dns_ip, proxy_ip);
    }

    let run_id = validate_run_id(obj.get("run_id"))?;
    let kind = validate_kind(config, obj.get("kind"))?;
    let argv = validate_argv(config, obj.get("argv"), kind)?;
    let env = validate_env(obj.get("env"))?;
    let attempt = validate_attempt(obj.get("attempt"))?;

    let cpus = clamp_f64(obj.get("cpus"), config.default_cpus, config.max_cpus);
    let memory = clamp_u64(
        obj.get("memory_bytes"),
        config.default_memory_bytes,
        config.max_memory_bytes,
    );
    let pids = clamp_u64(obj.get("pids"), config.default_pids, config.max_pids);
    let stdin = validate_stdin(obj.get("stdin"))?;

    let run_dir = format!("{}/{run_id}", config.run_root);
    let next_attempt = attempt.saturating_add(1);
    let stdout_path = format!("{run_dir}/stream/stdout-{next_attempt}.jsonl");
    let stderr_path = format!("{run_dir}/stream/stderr-{next_attempt}.log");
    let wrapped = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        format!(
            "exec {} > {} 2> {}",
            shlex_join(&argv),
            shlex_quote(&stdout_path),
            shlex_quote(&stderr_path)
        ),
    ];

    let mut binds = vec![format!("{run_dir}:{run_dir}:rw")];
    if is_regular_non_symlink_resolv_conf(&run_dir) {
        binds.push(format!("{run_dir}/etc/resolv.conf:/etc/resolv.conf:ro"));
    }

    let nano_cpus = compute_nano_cpus(cpus, config.default_cpus, config.max_cpus);
    let net = network_name(run_id);

    let mut host_config = Map::new();
    host_config.insert("Binds".to_owned(), json!(binds));
    host_config.insert("ReadonlyRootfs".to_owned(), Value::Bool(true));
    host_config.insert(
        "Tmpfs".to_owned(),
        json!({ "/tmp": format!("rw,exec,nosuid,nodev,size={}", config.tmpfs_size) }),
    );
    host_config.insert("CapDrop".to_owned(), json!(["ALL"]));
    host_config.insert("Privileged".to_owned(), Value::Bool(false));
    host_config.insert("SecurityOpt".to_owned(), json!(["no-new-privileges:true"]));
    host_config.insert("NetworkMode".to_owned(), json!(net));
    host_config.insert("NanoCpus".to_owned(), json!(nano_cpus));
    host_config.insert("Memory".to_owned(), json!(memory));
    host_config.insert("PidsLimit".to_owned(), json!(pids));
    host_config.insert("AutoRemove".to_owned(), Value::Bool(false));
    host_config.insert("RestartPolicy".to_owned(), json!({ "Name": "no" }));
    host_config.insert("LogConfig".to_owned(), json!({ "Type": "none" }));

    if let Some(dns) = dns_ip.filter(|s| !s.is_empty()) {
        host_config.insert("Dns".to_owned(), json!([dns]));
        host_config.insert("DnsSearch".to_owned(), json!(["."]));
        host_config.insert("DnsOptions".to_owned(), json!(["ndots:1"]));
    }
    if !config.sandbox_runtime.is_empty() {
        host_config.insert("Runtime".to_owned(), json!(config.sandbox_runtime));
    }

    let image = config.kind_images.get(kind).cloned().unwrap_or_default();
    let traced = argv.first().map(String::as_str) == Some(config.strace_bin.as_str());
    let runtime_label = if config.sandbox_runtime.is_empty() {
        "default"
    } else {
        config.sandbox_runtime.as_str()
    };

    Ok(json!({
        "name": container_name(run_id, attempt),
        "Image": image,
        "Cmd": wrapped,
        "Env": env,
        "User": config.sandbox_user,
        "WorkingDir": format!("{run_dir}/workspace"),
        "AttachStdout": false,
        "AttachStderr": false,
        "OpenStdin": stdin,
        "StdinOnce": stdin,
        "AttachStdin": false,
        "Tty": false,
        "NetworkDisabled": false,
        "Labels": {
            "aegis.run_id": run_id,
            "aegis.role": ROLE_SANDBOX,
            "aegis.runtime": runtime_label,
            TRACED_LABEL: if traced { "true" } else { "false" },
        },
        "HostConfig": Value::Object(host_config),
        "NetworkingConfig": {
            "EndpointsConfig": {
                net: {}
            }
        }
    }))
}

#[allow(clippy::too_many_lines)]
pub fn build_microvm_launcher_spec(
    config: &Config,
    spec: &Value,
    dns_ip: Option<&str>,
    proxy_ip: Option<&str>,
) -> Result<Value, SpecRejected> {
    if let Some(problem) = microvm_config_problem(config) {
        return Err(SpecRejected(problem));
    }
    let Some(obj) = spec.as_object() else {
        return Err(SpecRejected("spec must be an object".to_owned()));
    };
    validate_allowed_keys(obj)?;
    let run_id = validate_run_id(obj.get("run_id"))?;
    let kind = validate_kind(config, obj.get("kind"))?;
    let argv = validate_argv(config, obj.get("argv"), kind)?;
    let env_map = validate_env_map(obj.get("env"))?;
    let attempt = validate_attempt(obj.get("attempt"))?;

    let cpus = clamp_f64(obj.get("cpus"), config.default_cpus, config.max_cpus);
    let memory = clamp_u64(
        obj.get("memory_bytes"),
        config.default_memory_bytes,
        config.max_memory_bytes,
    );
    let pids = clamp_u64(obj.get("pids"), config.default_pids, config.max_pids);
    let stdin = validate_stdin(obj.get("stdin"))?;

    let run_dir = format!("{}/{run_id}", config.run_root);
    let audit_log = validate_trace_prefix(config, &argv, &run_dir, kind)?;
    let image = microvm_image_for(config, kind)?;
    let (vcpus, guest_mib, container_memory) = guest_sizing(config, cpus, memory);
    let nano_cpus = compute_nano_cpus(cpus, config.default_cpus, config.max_cpus);
    let python_kind = is_python_kind(kind);
    let next_attempt = attempt.saturating_add(1);

    let hosts_val = proxy_ip
        .filter(|s| !s.is_empty())
        .map_or_else(String::new, |ip| {
            format!("{}={ip}", config.egress_proxy_alias)
        });

    let control_entries: [(&str, String); 26] = [
        ("PROTO", MICROVM_PROTO.to_string()),
        ("KIND", kind.to_owned()),
        ("RUN_ID", run_id.to_owned()),
        ("ATTEMPT", attempt.to_string()),
        ("RUN_DIR", run_dir.clone()),
        ("WORKDIR", format!("{run_dir}/workspace")),
        (
            "STDOUT",
            format!("{run_dir}/stream/stdout-{next_attempt}.jsonl"),
        ),
        (
            "STDERR",
            format!("{run_dir}/stream/stderr-{next_attempt}.log"),
        ),
        (
            "EVENTS",
            format!("{run_dir}/stream/microvm-{next_attempt}.jsonl"),
        ),
        ("AUDIT_LOG", audit_log.unwrap_or_default()),
        ("STDIN", if stdin { "1" } else { "0" }.to_owned()),
        ("USER", config.sandbox_user.clone()),
        ("UID", config.sandbox_run_uid.to_string()),
        ("GID", config.sandbox_run_gid.to_string()),
        ("VMM_UID", config.microvm_vmm_uid.to_string()),
        ("VMM_GID", config.microvm_vmm_gid.to_string()),
        ("VCPUS", vcpus.to_string()),
        ("GUEST_MEM_MIB", guest_mib.to_string()),
        ("MEMORY_BYTES", memory.to_string()),
        ("PIDS", pids.to_string()),
        ("TMPFS_SIZE", config.tmpfs_size.clone()),
        ("SCRATCH_BYTES", config.microvm_scratch_bytes.to_string()),
        ("HOSTS", hosts_val),
        ("DNS", dns_ip.unwrap_or("").to_owned()),
        (
            "MIRROR_OUT",
            if python_kind {
                "output.json"
            } else {
                "outputs"
            }
            .to_owned(),
        ),
        ("LIVE_IN", if python_kind { "" } else { "inbox" }.to_owned()),
    ];

    let extra_control: [(&str, String); 6] = [
        ("RO_EXTRAS", MICROVM_READ_ONLY_EXTRAS.join(",")),
        (
            "MIRROR_MAX_FILE_BYTES",
            config.microvm_mirror_max_file_bytes.to_string(),
        ),
        (
            "MIRROR_MAX_TOTAL_BYTES",
            config.microvm_mirror_max_total_bytes.to_string(),
        ),
        (
            "MIRROR_MAX_ENTRIES",
            config.microvm_mirror_max_entries.to_string(),
        ),
        (
            "BOOT_TIMEOUT",
            config.microvm_boot_timeout_seconds.to_string(),
        ),
        ("APPARMOR", config.microvm_apparmor_profile.clone()),
    ];

    let mut environment: Vec<String> = control_entries
        .into_iter()
        .chain(extra_control)
        .map(|(k, v)| format!("{MICROVM_CONTROL_ENV_PREFIX}{k}={v}"))
        .collect();
    environment.extend(exec_blob(&argv, &env_map)?);
    environment.sort();

    let net = network_name(run_id);
    let mut host_config = launcher_host_config(config, container_memory, nano_cpus)?;
    host_config.insert(
        "Mounts".to_owned(),
        json!([{
            "Type": "bind",
            "Source": run_dir,
            "Target": run_dir,
            "ReadOnly": false,
            "BindOptions": { "Propagation": "rprivate" }
        }]),
    );
    host_config.insert("NetworkMode".to_owned(), json!(net));
    host_config.insert("LogConfig".to_owned(), json!({ "Type": "none" }));

    let traced = argv.first().map(String::as_str) == Some(config.strace_bin.as_str());

    Ok(json!({
        "name": container_name(run_id, attempt),
        "Image": image,
        "Entrypoint": [MICROVM_LAUNCHER_BIN, "run"],
        "Cmd": [],
        "Env": environment,
        "User": "0:0",
        "WorkingDir": "/",
        "AttachStdout": false,
        "AttachStderr": false,
        "OpenStdin": stdin,
        "StdinOnce": stdin,
        "AttachStdin": false,
        "Tty": false,
        "NetworkDisabled": false,
        "Labels": {
            "aegis.run_id": run_id,
            "aegis.role": ROLE_SANDBOX,
            "aegis.runtime": MICROVM_RUNTIME_NAME,
            TRACED_LABEL: if traced { "true" } else { "false" },
            ISOLATION_LABEL: ISOLATION_MICROVM,
            KIND_LABEL: kind,
            "aegis.guest.memory_bytes": memory.to_string(),
            "aegis.guest.nano_cpus": nano_cpus.to_string(),
            "aegis.guest.pids": pids.to_string(),
        },
        "HostConfig": Value::Object(host_config),
        "NetworkingConfig": {
            "EndpointsConfig": {
                net: {}
            }
        }
    }))
}

pub fn build_microvm_probe_spec(config: &Config, kind: &str) -> Result<Value, SpecRejected> {
    let (_, guest_mib, container_mem) = guest_sizing(config, 1.0, config.default_memory_bytes);
    let mut host_config = launcher_host_config(config, container_mem, 1_000_000_000)?;
    host_config.insert("NetworkMode".to_owned(), json!("none"));
    host_config.insert("LogConfig".to_owned(), json!({ "Type": "json-file" }));

    let mut env = vec![
        format!("{MICROVM_CONTROL_ENV_PREFIX}PROTO={MICROVM_PROTO}"),
        format!("{MICROVM_CONTROL_ENV_PREFIX}KIND={kind}"),
        format!("{MICROVM_CONTROL_ENV_PREFIX}UID={}", config.sandbox_run_uid),
        format!("{MICROVM_CONTROL_ENV_PREFIX}GID={}", config.sandbox_run_gid),
        format!(
            "{MICROVM_CONTROL_ENV_PREFIX}VMM_UID={}",
            config.microvm_vmm_uid
        ),
        format!(
            "{MICROVM_CONTROL_ENV_PREFIX}VMM_GID={}",
            config.microvm_vmm_gid
        ),
        format!("{MICROVM_CONTROL_ENV_PREFIX}VCPUS=1"),
        format!("{MICROVM_CONTROL_ENV_PREFIX}GUEST_MEM_MIB={guest_mib}"),
        format!(
            "{MICROVM_CONTROL_ENV_PREFIX}BOOT_TIMEOUT={}",
            config.microvm_boot_timeout_seconds
        ),
        format!(
            "{MICROVM_CONTROL_ENV_PREFIX}APPARMOR={}",
            config.microvm_apparmor_profile
        ),
    ];
    env.sort();

    Ok(json!({
        "Image": microvm_image_for(config, kind)?,
        "Entrypoint": [MICROVM_LAUNCHER_BIN, "--probe"],
        "Cmd": [],
        "Env": env,
        "User": "0:0",
        "WorkingDir": "/",
        "AttachStdout": false,
        "AttachStderr": false,
        "OpenStdin": false,
        "AttachStdin": false,
        "Tty": false,
        "NetworkDisabled": true,
        "Labels": {
            "aegis.role": ROLE_MICROVM_PROBE,
            KIND_LABEL: kind,
        },
        "HostConfig": Value::Object(host_config),
    }))
}
