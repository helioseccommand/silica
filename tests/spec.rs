use serde_json::{Value, json};
use silica::config::{
    APPARMOR_UNCONFINED, CONTAINER_FORBIDDEN_ENV_VARS, Config, FORBIDDEN_ENV_VARS,
    ISOLATION_CONTAINER, ISOLATION_LABEL, ISOLATION_MICROVM, KIND_CLAUDE, KIND_LABEL, KIND_PYTHON,
    KIND_TOOL, MICROVM_CONTROL_ENV_PREFIX, MICROVM_LAUNCHER_BIN, MICROVM_RUNTIME_NAME,
    ROLE_MICROVM_PROBE, TRACED_LABEL, sanitize_log_msg,
};
use silica::spec::{
    build_container_spec, build_microvm_launcher_spec, build_microvm_probe_spec,
    build_network_spec, derive_seccomp_profile, launcher_seccomp_profile, microvm_config_problem,
    microvm_image_for, shlex_join,
};

const RUN: &str = "run-0123abcd-4567-89ef";
const RUN_DIR: &str = "/var/lib/aegis/runs/run-0123abcd-4567-89ef";

fn valid_spec() -> Value {
    json!({
        "run_id": RUN,
        "argv": ["/usr/local/bin/claude", "-p", "hello", "--output-format", "stream-json"],
        "env": {
            "HOME": "/runs/x/workspace",
            "HTTPS_PROXY": "http://run-x:tok@egress-proxy:3128"
        }
    })
}

fn frozen_config() -> Config {
    let mut cfg = Config {
        run_root: "/var/lib/aegis/runs".to_owned(),
        sandbox_runtime: String::new(),
        sandbox_user: "aegis_sandbox".to_owned(),
        tmpfs_size: "512m".to_owned(),
        default_cpus: 1.0,
        default_memory_bytes: 1024 * 1024 * 1024,
        default_pids: 256,
        max_cpus: 2.0,
        max_memory_bytes: 2 * 1024 * 1024 * 1024,
        max_pids: 512,
        ..Config::default()
    };
    cfg.kind_images
        .insert(KIND_CLAUDE.to_owned(), "aegis-sandbox:frozen".to_owned());
    cfg.kind_images.insert(
        KIND_PYTHON.to_owned(),
        "aegis-python-sandbox:frozen".to_owned(),
    );
    cfg
}

fn microvm_config() -> Config {
    let mut cfg = Config {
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
    cfg.kind_images.insert(
        KIND_TOOL.to_owned(),
        "aegis-tool-sandbox:1.0.2.231".to_owned(),
    );
    cfg
}

fn control_map(body: &Value) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    if let Some(arr) = body.get("Env").and_then(Value::as_array) {
        for item in arr {
            if let Some(entry) = item.as_str()
                && let Some((name, value)) = entry.split_once('=')
            {
                assert!(
                    name.starts_with(MICROVM_CONTROL_ENV_PREFIX),
                    "{name} is not a broker-derived env name"
                );
                if let Some(stripped) = name.strip_prefix(MICROVM_CONTROL_ENV_PREFIX) {
                    out.insert(stripped.to_owned(), value.to_owned());
                }
            }
        }
    }
    out
}

fn decode_base64(input: &str) -> Vec<u8> {
    fn val(b: u8) -> u8 {
        match b {
            b'A'..=b'Z' => b.saturating_sub(b'A'),
            b'a'..=b'z' => b.saturating_sub(b'a').saturating_add(26),
            b'0'..=b'9' => b.saturating_sub(b'0').saturating_add(52),
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() / 4).saturating_mul(3));
    for chunk in bytes.chunks(4) {
        let v0 = u32::from(val(chunk.first().copied().unwrap_or(b'A')));
        let v1 = u32::from(val(chunk.get(1).copied().unwrap_or(b'A')));
        let v2 = u32::from(val(chunk.get(2).copied().unwrap_or(b'A')));
        let v3 = u32::from(val(chunk.get(3).copied().unwrap_or(b'A')));
        let combined = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(u8::try_from((combined >> 16) & 0xff).unwrap_or(0));
        if chunk.get(2) != Some(&b'=') {
            out.push(u8::try_from((combined >> 8) & 0xff).unwrap_or(0));
        }
        if chunk.get(3) != Some(&b'=') {
            out.push(u8::try_from(combined & 0xff).unwrap_or(0));
        }
    }
    out
}

fn exec_payload(body: &Value) -> Value {
    let env = control_map(body);
    let chunks: usize = env
        .get("EXEC_CHUNKS")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut joined = String::new();
    for idx in 0..chunks {
        if let Some(piece) = env.get(&format!("EXEC_{idx}")) {
            joined.push_str(piece);
        }
    }
    let decoded = decode_base64(&joined);
    serde_json::from_slice(&decoded).unwrap_or(Value::Null)
}

#[test]
#[allow(clippy::too_many_lines)]
fn frozen_container_body_matches_original_broker_key_for_key() {
    let cfg = frozen_config();
    let actual = build_container_spec(&cfg, &valid_spec(), None, None).unwrap_or(Value::Null);
    let expected = json!({
        "name": format!("aegis-agent-{RUN}-0"),
        "Image": "aegis-sandbox:frozen",
        "Cmd": [
            "/bin/sh",
            "-c",
            format!(
                "exec /usr/local/bin/claude -p hello --output-format stream-json > {RUN_DIR}/stream/stdout-1.jsonl 2> {RUN_DIR}/stream/stderr-1.log"
            ),
        ],
        "Env": [
            "HOME=/runs/x/workspace",
            "HTTPS_PROXY=http://run-x:tok@egress-proxy:3128",
        ],
        "User": "aegis_sandbox",
        "WorkingDir": format!("{RUN_DIR}/workspace"),
        "AttachStdout": false,
        "AttachStderr": false,
        "OpenStdin": false,
        "StdinOnce": false,
        "AttachStdin": false,
        "Tty": false,
        "NetworkDisabled": false,
        "Labels": {
            "aegis.run_id": RUN,
            "aegis.role": "agent-sandbox",
            "aegis.runtime": "default",
            "aegis.traced": "false",
        },
        "HostConfig": {
            "Binds": [format!("{RUN_DIR}:{RUN_DIR}:rw")],
            "ReadonlyRootfs": true,
            "Tmpfs": { "/tmp": "rw,exec,nosuid,nodev,size=512m" },
            "CapDrop": ["ALL"],
            "Privileged": false,
            "SecurityOpt": ["no-new-privileges:true"],
            "NetworkMode": format!("aegis-run-{RUN}"),
            "NanoCpus": 1_000_000_000u64,
            "Memory": 1_073_741_824u64,
            "PidsLimit": 256u64,
            "AutoRemove": false,
            "RestartPolicy": { "Name": "no" },
            "LogConfig": { "Type": "none" },
        },
        "NetworkingConfig": {
            "EndpointsConfig": {
                format!("aegis-run-{RUN}"): {}
            }
        }
    });
    assert_eq!(actual, expected);

    // Traced python conversation on guarded network under gVisor.
    let mut gvisor_cfg = cfg;
    gvisor_cfg.sandbox_runtime = "runsc".to_owned();
    let spec = json!({
        "run_id": RUN,
        "kind": KIND_PYTHON,
        "attempt": 2,
        "stdin": true,
        "cpus": 8,
        "memory_bytes": 512 * 1024 * 1024,
        "pids": 64,
        "env": {},
        "argv": [
            "/usr/bin/strace", "-f", "-o", format!("{RUN_DIR}/audit/syscalls.log"),
            "/usr/local/bin/python3", "-I", "-B", format!("{RUN_DIR}/workspace/main.py"),
        ]
    });
    let body =
        build_container_spec(&gvisor_cfg, &spec, Some("172.20.5.3"), None).unwrap_or(Value::Null);
    assert_eq!(
        body.get("name"),
        Some(&json!(format!("aegis-agent-{RUN}-2")))
    );
    assert_eq!(
        body.get("Image"),
        Some(&json!("aegis-python-sandbox:frozen"))
    );
    assert_eq!(body.get("OpenStdin"), Some(&json!(true)));
    assert_eq!(body.get("StdinOnce"), Some(&json!(true)));
    assert_eq!(body.get("AttachStdin"), Some(&json!(false)));
    assert_eq!(
        body.get("Labels"),
        Some(&json!({
            "aegis.run_id": RUN,
            "aegis.role": "agent-sandbox",
            "aegis.runtime": "runsc",
            "aegis.traced": "true",
        }))
    );
    assert_eq!(
        body.get("HostConfig"),
        Some(&json!({
            "Binds": [format!("{RUN_DIR}:{RUN_DIR}:rw")],
            "ReadonlyRootfs": true,
            "Tmpfs": { "/tmp": "rw,exec,nosuid,nodev,size=512m" },
            "CapDrop": ["ALL"],
            "Privileged": false,
            "SecurityOpt": ["no-new-privileges:true"],
            "NetworkMode": format!("aegis-run-{RUN}"),
            "NanoCpus": 2_000_000_000u64,
            "Memory": 536_870_912u64,
            "PidsLimit": 64u64,
            "AutoRemove": false,
            "RestartPolicy": { "Name": "no" },
            "LogConfig": { "Type": "none" },
            "Dns": ["172.20.5.3"],
            "DnsSearch": ["."],
            "DnsOptions": ["ndots:1"],
            "Runtime": "runsc",
        }))
    );
}

#[test]
fn rejects_unsafe_run_ids_and_bad_attempts() {
    let cfg = Config::default();
    let too_long = "x".repeat(65);
    for bad in [
        "",
        "short",
        "-leading-hyphen-ok",
        "UPPERCASE-IS-NOT-ALLOWED",
        "has_underscores_here_x",
        "has spaces in it xx",
        "../../etc/passwd-aaa",
        "semi;colon-injection",
        "run-0123abcd\n",
        too_long.as_str(),
    ] {
        let mut s = valid_spec();
        if let Some(m) = s.as_object_mut() {
            m.insert("run_id".to_owned(), json!(bad));
        }
        assert!(
            build_container_spec(&cfg, &s, None, None).is_err(),
            "expected reject for {bad:?}"
        );
    }

    for bad_attempt in [
        json!(-1),
        json!(17),
        json!(999),
        json!("0"),
        json!(1.5),
        json!(true),
        Value::Null,
    ] {
        let mut s = valid_spec();
        if let Some(m) = s.as_object_mut() {
            m.insert("attempt".to_owned(), bad_attempt.clone());
        }
        assert!(
            build_container_spec(&cfg, &s, None, None).is_err(),
            "expected reject for attempt {bad_attempt}"
        );
    }
}

#[test]
fn rejects_unknown_keys_on_both_tiers_including_direct_launcher_call() {
    let cfg = microvm_config();
    for hostile_key in [
        "HostConfig",
        "Image",
        "User",
        "Entrypoint",
        "Devices",
        "CapAdd",
        "Mounts",
        "Runtime",
        "dns",
        "Dns",
        "Binds",
        "Privileged",
    ] {
        let mut s = valid_spec();
        if let Some(m) = s.as_object_mut() {
            m.insert(hostile_key.to_owned(), json!("evil"));
        }
        assert!(
            build_container_spec(&cfg, &s, None, None).is_err(),
            "expected container reject for key {hostile_key}"
        );
        if let Some(m) = s.as_object_mut() {
            m.insert("isolation".to_owned(), json!(ISOLATION_MICROVM));
        }
        assert!(
            build_container_spec(&cfg, &s, None, None).is_err(),
            "expected microvm reject for key {hostile_key}"
        );
        assert!(
            build_microvm_launcher_spec(&cfg, &s, None, None).is_err(),
            "expected direct launcher reject for key {hostile_key}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn enforces_argv_pinning_nul_rejection_and_python_flag_hardening() {
    let cfg = Config::default();

    // Bare binary, wrong binary, and strace-wrapper bypasses refused.
    for bad_argv in [
        json!([]),
        json!(["claude", "-p", "x"]),
        json!(["/bin/sh", "-c", "id"]),
        json!(["/usr/bin/strace", "-f", "/bin/sh", "-c", "id"]),
        json!([
            "/usr/bin/strace",
            "-f",
            "/bin/sh",
            "-c",
            "id",
            "/usr/local/bin/claude"
        ]),
        json!([
            "/usr/bin/strace",
            "-o",
            "/usr/local/bin/claude",
            "/bin/sh",
            "-c",
            "id"
        ]),
        json!([
            "/usr/bin/strace",
            "-E",
            "LD_PRELOAD=/evil.so",
            "/usr/local/bin/claude",
            "-p",
            "x"
        ]),
        json!([
            "/usr/bin/strace",
            "-p",
            "1",
            "/usr/local/bin/claude",
            "-p",
            "x"
        ]),
        json!(["/usr/local/bin/claude", "-p", "hello\u{0000}world"]),
    ] {
        let mut s = valid_spec();
        if let Some(m) = s.as_object_mut() {
            m.insert("argv".to_owned(), bad_argv.clone());
        }
        assert!(
            build_container_spec(&cfg, &s, None, None).is_err(),
            "expected reject for argv {bad_argv}"
        );
    }

    // Legitimate strace wrappers accepted on container tier.
    for good_strace in [
        json!([
            "/usr/bin/strace",
            "-f",
            "-o",
            "/runs/x/audit/s.log",
            "/usr/local/bin/claude",
            "-p",
            "x"
        ]),
        json!([
            "/usr/bin/strace",
            "-f",
            "-qq",
            "-ttt",
            "-y",
            "-s",
            "512",
            "-e",
            "trace=network,process",
            "-o",
            "/runs/x/audit/syscalls-1.log",
            "/usr/local/bin/claude",
            "-p",
            "x"
        ]),
    ] {
        let mut s = valid_spec();
        if let Some(m) = s.as_object_mut() {
            m.insert("argv".to_owned(), good_strace.clone());
        }
        assert!(
            build_container_spec(&cfg, &s, None, None).is_ok(),
            "expected accept for strace argv {good_strace}"
        );
    }

    // Python and tool kinds enforce -I before script, require an explicit non-stdin script,
    // and block -c/-m, flag clusters, and strace command smuggling.
    for kind in [KIND_PYTHON, KIND_TOOL] {
        for bad_py in [
            json!(["/usr/local/bin/python3", "script.py"]),
            json!(["/usr/local/bin/python3", "script.py", "-I"]),
            json!(["/usr/local/bin/python3", "--", "-I", "script.py"]),
            json!(["/usr/local/bin/python3", "-I"]),
            json!(["/usr/local/bin/python3", "-I", "-"]),
            json!(["/usr/local/bin/python3", "-I", "--", "-"]),
            json!(["/usr/local/bin/python3", "-I", "-c", "print(1)"]),
            json!(["/usr/local/bin/python3", "-I", "-m", "http.server"]),
            json!(["/usr/local/bin/python3", "-I", "-cimport os"]),
            json!(["/usr/local/bin/python3", "-I", "-mhttp.server"]),
            json!(["/usr/local/bin/python3", "-Ic", "print(1)"]),
            json!(["/usr/local/bin/python3", "-BIc", "print(1)"]),
            json!(["/usr/local/bin/python3", "-Im", "http.server"]),
            json!([
                "/usr/bin/strace",
                "/bin/sh",
                "-c",
                "id",
                "/usr/local/bin/python3",
                "-I",
                "/runs/x/main.py"
            ]),
        ] {
            let mut s = valid_spec();
            if let Some(m) = s.as_object_mut() {
                m.insert("kind".to_owned(), json!(kind));
                m.insert("argv".to_owned(), bad_py.clone());
            }
            assert!(
                build_container_spec(&cfg, &s, None, None).is_err(),
                "expected reject for {kind} argv {bad_py}"
            );
        }

        for good_py in [
            json!([
                "/usr/local/bin/python3",
                "-I",
                "/var/lib/aegis/runs/r/workspace/run.py"
            ]),
            json!([
                "/usr/local/bin/python3",
                "-I",
                "--",
                "/var/lib/aegis/runs/r/workspace/run.py"
            ]),
            json!([
                "/usr/local/bin/python3",
                "-W",
                "ignore",
                "-I",
                "-B",
                "/var/lib/aegis/runs/r/workspace/main.py"
            ]),
            json!([
                "/usr/local/bin/python3",
                "-Wdefault",
                "-I",
                "/var/lib/aegis/runs/r/workspace/main.py"
            ]),
        ] {
            let mut s = valid_spec();
            if let Some(m) = s.as_object_mut() {
                m.insert("kind".to_owned(), json!(kind));
                m.insert("argv".to_owned(), good_py.clone());
            }
            assert!(
                build_container_spec(&cfg, &s, None, None).is_ok(),
                "expected accept for {kind} argv {good_py}"
            );
        }
    }
}

#[test]
fn rejects_forbidden_env_vars_invalid_keys_and_reserved_prefix() {
    let cfg = microvm_config();
    for key in FORBIDDEN_ENV_VARS {
        let mut s = valid_spec();
        if let Some(m) = s.as_object_mut() {
            m.insert("env".to_owned(), json!({ *key: "leak" }));
        }
        assert!(build_container_spec(&cfg, &s, None, None).is_err());

        if let Some(m) = s.as_object_mut() {
            m.insert("isolation".to_owned(), json!(ISOLATION_MICROVM));
        }
        assert!(build_container_spec(&cfg, &s, None, None).is_err());
    }

    for bad_env in [
        json!({ format!("{MICROVM_CONTROL_ENV_PREFIX}UID"): "0" }),
        json!({ "": "empty-key" }),
        json!({ "FOO=BAR": "eq-in-key" }),
        json!({ "GOOD": "has\u{0000}nul" }),
        json!({ "NESTED": { "a": 1 } }),
        json!(["not-an-object"]),
    ] {
        let mut s = valid_spec();
        if let Some(m) = s.as_object_mut() {
            m.insert("env".to_owned(), bad_env.clone());
        }
        assert!(
            build_container_spec(&cfg, &s, None, None).is_err(),
            "expected reject for env {bad_env}"
        );
    }

    // Dynamic-linker and shell-startup vars are refused on the container tier,
    // while microVM mode seals them inside the opaque exec payload.
    for key in CONTAINER_FORBIDDEN_ENV_VARS {
        let mut s = valid_spec();
        if let Some(m) = s.as_object_mut() {
            m.insert("env".to_owned(), json!({ *key: "/evil" }));
        }
        assert!(
            build_container_spec(&cfg, &s, None, None).is_err(),
            "expected container reject for {key}"
        );
        if let Some(m) = s.as_object_mut() {
            m.insert("isolation".to_owned(), json!(ISOLATION_MICROVM));
        }
        assert!(
            build_container_spec(&cfg, &s, None, None).is_ok(),
            "microvm tier should seal {key} in opaque exec blob"
        );
    }
}

#[test]
fn clamps_resources_and_never_emits_zero_limits() {
    let cfg = Config::default();

    // Ceiling clamp.
    let mut s = valid_spec();
    if let Some(m) = s.as_object_mut() {
        m.insert("cpus".to_owned(), json!(99.0));
        m.insert("memory_bytes".to_owned(), json!(999_999_999_999u64));
        m.insert("pids".to_owned(), json!(99999));
        m.insert("attempt".to_owned(), json!(2));
    }
    let body = build_container_spec(&cfg, &s, Some("172.20.0.3"), None).unwrap_or(Value::Null);
    assert_eq!(
        body.get("HostConfig").and_then(|h| h.get("NanoCpus")),
        Some(&json!(2_000_000_000u64))
    );
    assert_eq!(
        body.get("HostConfig").and_then(|h| h.get("Memory")),
        Some(&json!(cfg.max_memory_bytes))
    );
    assert_eq!(
        body.get("HostConfig").and_then(|h| h.get("PidsLimit")),
        Some(&json!(cfg.max_pids))
    );

    // Tiny positive cpus (1e-12) or non-positive values must never yield NanoCpus == 0.
    for bad_cpu in [json!(0), json!(-1), json!(1e-12), json!("nan"), json!(true)] {
        let mut t = valid_spec();
        if let Some(m) = t.as_object_mut() {
            m.insert("cpus".to_owned(), bad_cpu);
            m.insert("memory_bytes".to_owned(), json!(0.5));
            m.insert("pids".to_owned(), json!(0));
        }
        let b = build_container_spec(&cfg, &t, None, None).unwrap_or(Value::Null);
        let nano = b
            .get("HostConfig")
            .and_then(|h| h.get("NanoCpus"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mem = b
            .get("HostConfig")
            .and_then(|h| h.get("Memory"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let pids = b
            .get("HostConfig")
            .and_then(|h| h.get("PidsLimit"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        assert!(nano > 0);
        assert!(mem > 0);
        assert!(pids > 0);
    }

    // Numeric float string for memory_bytes matches Python float() conversion.
    let mut fs = valid_spec();
    if let Some(m) = fs.as_object_mut() {
        m.insert("memory_bytes".to_owned(), json!("268435456.0"));
    }
    let fb = build_container_spec(&cfg, &fs, None, None).unwrap_or(Value::Null);
    assert_eq!(
        fb.get("HostConfig").and_then(|h| h.get("Memory")),
        Some(&json!(268_435_456u64))
    );

    // Hostile shell characters stay inert.
    let quoted = shlex_join(&[
        "/usr/local/bin/claude".to_owned(),
        "'; rm -rf / #".to_owned(),
        "$(curl evil.example)".to_owned(),
    ]);
    assert_eq!(
        quoted,
        "/usr/local/bin/claude ''\"'\"'; rm -rf / #' '$(curl evil.example)'"
    );
}

#[test]
fn container_resolv_conf_bind_ignores_symlinks_and_accepts_regular_file() {
    let base = std::env::temp_dir().join(format!("silica-resolv-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let run_dir = base.join(RUN);
    let etc_dir = run_dir.join("etc");
    let _ = std::fs::create_dir_all(&etc_dir);

    let cfg = Config {
        run_root: base.to_string_lossy().into_owned(),
        ..Config::default()
    };

    // Regular file is bind-mounted read-only.
    let resolv = etc_dir.join("resolv.conf");
    let _ = std::fs::write(&resolv, b"nameserver 172.20.0.3\n");
    let body = build_container_spec(&cfg, &valid_spec(), None, None).unwrap_or(Value::Null);
    let binds = body
        .get("HostConfig")
        .and_then(|h| h.get("Binds"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(binds.len(), 2);

    // Symlinked resolv.conf must NOT be bind-mounted.
    let target = base.join("host-secret");
    let _ = std::fs::write(&target, b"secret");
    let _ = std::fs::remove_file(&resolv);
    let _ = std::os::unix::fs::symlink(&target, &resolv);
    let body_sym = build_container_spec(&cfg, &valid_spec(), None, None).unwrap_or(Value::Null);
    let binds_sym = body_sym
        .get("HostConfig")
        .and_then(|h| h.get("Binds"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(binds_sym.len(), 1);

    // Symlinked run_dir pointing to a directory with real etc/resolv.conf must NOT bind resolv.conf.
    let real_target = base.join("real-target");
    let _ = std::fs::create_dir_all(real_target.join("etc"));
    let _ = std::fs::write(real_target.join("etc/resolv.conf"), b"nameserver 1.1.1.1\n");
    let _ = std::fs::remove_dir_all(&run_dir);
    let _ = std::os::unix::fs::symlink(&real_target, &run_dir);
    let body_run_sym = build_container_spec(&cfg, &valid_spec(), None, None).unwrap_or(Value::Null);
    let binds_run_sym = body_run_sym
        .get("HostConfig")
        .and_then(|h| h.get("Binds"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(binds_run_sym.len(), 1);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
#[allow(clippy::too_many_lines)]
fn microvm_launcher_spec_opaque_env_chunking_trace_and_probe_parity() {
    let cfg = microvm_config();

    // Isolation enum parity.
    let plain = build_container_spec(&cfg, &valid_spec(), None, None).unwrap_or(Value::Null);
    let mut explicit_c = valid_spec();
    if let Some(m) = explicit_c.as_object_mut() {
        m.insert("isolation".to_owned(), json!(ISOLATION_CONTAINER));
    }
    assert_eq!(
        build_container_spec(&cfg, &explicit_c, None, None).unwrap_or(Value::Null),
        plain
    );
    assert!(
        plain
            .get("Labels")
            .and_then(|l| l.get(ISOLATION_LABEL))
            .is_none()
    );

    for bad_iso in [
        json!("vm"),
        json!(""),
        json!("MICROVM"),
        json!(true),
        json!(1),
    ] {
        let mut s = valid_spec();
        if let Some(m) = s.as_object_mut() {
            m.insert("isolation".to_owned(), bad_iso);
        }
        assert!(build_container_spec(&cfg, &s, None, None).is_err());
    }

    // Image derivation rejects untagged and digest refs.
    assert_eq!(
        microvm_image_for(&cfg, KIND_CLAUDE).ok().as_deref(),
        Some("10.250.0.1:5000/aegis-sandbox-microvm:1.0.2.231")
    );
    for bad_ref in [
        "",
        "aegis-sandbox",
        "registry:5000/aegis-sandbox",
        "aegis-sandbox@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let mut bad_cfg = cfg.clone();
        bad_cfg
            .kind_images
            .insert(KIND_CLAUDE.to_owned(), bad_ref.to_owned());
        assert!(microvm_image_for(&bad_cfg, KIND_CLAUDE).is_err());
    }

    // Hostile env vars never become top-level launcher env vars, and arrive intact in opaque blob.
    let mut s = valid_spec();
    if let Some(m) = s.as_object_mut() {
        m.insert("isolation".to_owned(), json!(ISOLATION_MICROVM));
        m.insert(
            "env".to_owned(),
            json!({
                "LD_PRELOAD": "/evil.so",
                "PATH": "/evil",
                "HOME": "/runs/x/workspace",
            }),
        );
    }
    let body = build_container_spec(&cfg, &s, Some("172.20.0.3"), Some("172.20.0.2"))
        .unwrap_or(Value::Null);
    let ctrl = control_map(&body);
    assert_eq!(
        ctrl.get("HOSTS").map(String::as_str),
        Some("egress-proxy=172.20.0.2")
    );
    assert_eq!(ctrl.get("DNS").map(String::as_str), Some("172.20.0.3"));
    assert_eq!(ctrl.get("MIRROR_OUT").map(String::as_str), Some("outputs"));
    assert_eq!(ctrl.get("LIVE_IN").map(String::as_str), Some("inbox"));
    assert_eq!(
        ctrl.get("RO_EXTRAS").map(String::as_str),
        Some("ca,etc,harness")
    );
    let payload = exec_payload(&body);
    assert_eq!(
        payload.get("env").and_then(|e| e.get("LD_PRELOAD")),
        Some(&json!("/evil.so"))
    );

    // Large prompt splits under 128 KiB per env var; >1.5 MiB is refused.
    let big_prompt = "p".repeat(400_000);
    let mut big = valid_spec();
    if let Some(m) = big.as_object_mut() {
        m.insert("isolation".to_owned(), json!(ISOLATION_MICROVM));
        m.insert(
            "argv".to_owned(),
            json!(["/usr/local/bin/claude", "-p", big_prompt]),
        );
    }
    let big_body = build_container_spec(&cfg, &big, None, None).unwrap_or(Value::Null);
    let big_ctrl = control_map(&big_body);
    let chunk_count: usize = big_ctrl
        .get("EXEC_CHUNKS")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    assert!(chunk_count > 1);
    if let Some(env_arr) = big_body.get("Env").and_then(Value::as_array) {
        assert!(
            env_arr
                .iter()
                .filter_map(Value::as_str)
                .all(|e| e.len() < 128 * 1024)
        );
    }

    let mut huge = valid_spec();
    if let Some(m) = huge.as_object_mut() {
        m.insert("isolation".to_owned(), json!(ISOLATION_MICROVM));
        m.insert(
            "argv".to_owned(),
            json!(["/usr/local/bin/claude", "-p", "p".repeat(2_000_000)]),
        );
    }
    assert!(build_container_spec(&cfg, &huge, None, None).is_err());

    // Strict microVM trace prefix validation.
    let mut traced = valid_spec();
    if let Some(m) = traced.as_object_mut() {
        m.insert("isolation".to_owned(), json!(ISOLATION_MICROVM));
        m.insert(
            "argv".to_owned(),
            json!([
                "/usr/bin/strace",
                "-f",
                "-qq",
                "-ttt",
                "-y",
                "-s",
                "256",
                "-e",
                "trace=network,process",
                "-o",
                format!("{RUN_DIR}/audit/syscalls-1.log"),
                "/usr/local/bin/claude",
                "-p",
                "hi"
            ]),
        );
    }
    let traced_body = build_container_spec(&cfg, &traced, None, None).unwrap_or(Value::Null);
    assert_eq!(
        control_map(&traced_body)
            .get("AUDIT_LOG")
            .map(String::as_str),
        Some(format!("{RUN_DIR}/audit/syscalls-1.log").as_str())
    );
    assert_eq!(
        traced_body.get("Labels").and_then(|l| l.get(TRACED_LABEL)),
        Some(&json!("true"))
    );

    // Tampered audit log path rejected.
    let mut bad_trace = traced;
    if let Some(m) = bad_trace.as_object_mut() {
        m.insert(
            "argv".to_owned(),
            json!([
                "/usr/bin/strace",
                "-f",
                "-qq",
                "-ttt",
                "-y",
                "-s",
                "256",
                "-e",
                "trace=network",
                "-o",
                "/var/lib/aegis/runs/other-run-0000/audit/syscalls-1.log",
                "/usr/local/bin/claude",
                "-p",
                "hi"
            ]),
        );
    }
    assert!(build_container_spec(&cfg, &bad_trace, None, None).is_err());

    // Probe confinement matches launcher HostConfig controls.
    let probe = build_microvm_probe_spec(&cfg, KIND_CLAUDE).unwrap_or(Value::Null);
    assert_eq!(
        probe.get("Entrypoint"),
        Some(&json!([MICROVM_LAUNCHER_BIN, "--probe"]))
    );
    assert_eq!(
        probe.get("Labels").and_then(|l| l.get("aegis.role")),
        Some(&json!(ROLE_MICROVM_PROBE))
    );
    assert_eq!(
        probe.get("Labels").and_then(|l| l.get(KIND_LABEL)),
        Some(&json!(KIND_CLAUDE))
    );
    assert_eq!(
        body.get("Labels").and_then(|l| l.get("aegis.runtime")),
        Some(&json!(MICROVM_RUNTIME_NAME))
    );
    for key in [
        "CapAdd",
        "CapDrop",
        "SecurityOpt",
        "Devices",
        "Tmpfs",
        "ReadonlyRootfs",
        "Privileged",
        "Runtime",
        "Sysctls",
        "PidsLimit",
    ] {
        assert_eq!(
            probe.get("HostConfig").and_then(|h| h.get(key)),
            body.get("HostConfig").and_then(|h| h.get(key)),
            "probe/run mismatch on HostConfig.{key}"
        );
    }
}

#[test]
fn seccomp_profile_tamper_and_config_problem_and_startup_warnings() {
    assert!(derive_seccomp_profile(b"tampered").is_err());

    let seccomp = launcher_seccomp_profile().unwrap_or("");
    let parsed: Value = serde_json::from_str(seccomp).unwrap_or(Value::Null);
    assert_eq!(parsed.get("defaultAction"), Some(&json!("SCMP_ACT_ERRNO")));
    let syscalls = parsed
        .get("syscalls")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for entry in &syscalls {
        let inc_admin = entry
            .get("includes")
            .and_then(|i| i.get("caps"))
            .and_then(Value::as_array)
            .is_some_and(|c| c.iter().any(|x| x.as_str() == Some("CAP_SYS_ADMIN")));
        let exc_admin = entry
            .get("excludes")
            .and_then(|i| i.get("caps"))
            .and_then(Value::as_array)
            .is_some_and(|c| c.iter().any(|x| x.as_str() == Some("CAP_SYS_ADMIN")));
        assert!(!inc_admin && !exc_admin);
    }

    let mut cfg = microvm_config();
    assert!(microvm_config_problem(&cfg).is_none());

    cfg.sandbox_run_uid = 0;
    assert!(microvm_config_problem(&cfg).is_some());
    cfg.sandbox_run_uid = 100;

    cfg.microvm_vmm_uid = 0;
    assert!(microvm_config_problem(&cfg).is_some());
    cfg.microvm_vmm_uid = 100;
    assert!(microvm_config_problem(&cfg).is_some());
    cfg.microvm_vmm_uid = 65534;
    cfg.microvm_vmm_gid = 0;
    assert!(microvm_config_problem(&cfg).is_some());
    cfg.microvm_vmm_gid = 65534;

    cfg.microvm_apparmor_profile = "bad,seccomp=unconfined".to_owned();
    assert!(microvm_config_problem(&cfg).is_some());
    cfg.microvm_apparmor_profile = "bad profile".to_owned();
    assert!(microvm_config_problem(&cfg).is_some());
    cfg.microvm_apparmor_profile = "aegis-microvm-launcher".to_owned();

    // Config Debug must redact admin_token; sanitize_log_msg must escape ASCII + C1 + Unicode line seps.
    let secret_cfg = Config {
        admin_token: "super-secret-bearer-token-999".to_owned(),
        ..Config::default()
    };
    let dbg_str = format!("{secret_cfg:?}");
    assert!(!dbg_str.contains("super-secret-bearer-token-999"));
    assert!(dbg_str.contains("[REDACTED]"));

    let sanitized = sanitize_log_msg("ok\r\n\x1b[31m\u{009b}31m\u{0085}\u{2028}\u{2029}end");
    assert!(!sanitized.contains('\r'));
    assert!(!sanitized.contains('\n'));
    assert!(!sanitized.contains('\x1b'));
    assert!(!sanitized.contains('\u{009b}'));
    assert!(!sanitized.contains('\u{0085}'));
    assert!(!sanitized.contains('\u{2028}'));
    assert!(!sanitized.contains('\u{2029}'));
    assert!(sanitized.contains("\\x9b"));
    assert!(sanitized.contains("\\u{2028}"));

    // Startup warnings parity.
    let def = Config::default();
    assert!(def.startup_warnings().iter().any(|w| w.contains("gVisor")));
    assert!(
        def.startup_warnings()
            .iter()
            .any(|w| w.contains("moving tag"))
    );
    assert!(cfg.startup_warnings().is_empty());

    cfg.microvm_apparmor_profile = APPARMOR_UNCONFINED.to_owned();
    assert!(
        cfg.startup_warnings()
            .iter()
            .any(|w| w.contains("unconfined"))
    );

    let net = build_network_spec(RUN).unwrap_or(Value::Null);
    assert_eq!(net.get("Internal"), Some(&json!(true)));
}
