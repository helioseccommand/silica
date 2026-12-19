use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use silica::config::{Config, LogLevel, log_line};
use silica::docker::UnixDockerClient;
use silica::server::{BrokerState, SystemFsCheck, run_server};
use silica::{fetch_healthz, run_healthcheck};

fn listen_port_from_env() -> u16 {
    std::env::var("SANDBOX_BROKER_PORT")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(8770)
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("healthcheck") => match run_healthcheck(listen_port_from_env()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                eprintln!("silica healthcheck failed: {msg}");
                ExitCode::FAILURE
            }
        },
        Some("healthz") => match fetch_healthz(listen_port_from_env()) {
            Ok(val) => {
                println!("{val}");
                ExitCode::SUCCESS
            }
            Err(msg) => {
                eprintln!("silica healthz failed: {msg}");
                ExitCode::FAILURE
            }
        },
        None => run_daemon(),
        Some(other) => {
            eprintln!("unknown subcommand '{other}'; expected: healthcheck | healthz");
            ExitCode::from(2)
        }
    }
}

fn run_daemon() -> ExitCode {
    let config = Config::from_env();
    if config.admin_token.trim().is_empty() {
        log_line(
            LogLevel::Error,
            "SANDBOX_BROKER_ADMIN_TOKEN is required; refusing to start",
        );
        return ExitCode::FAILURE;
    }
    for warning in config.startup_warnings() {
        log_line(LogLevel::Warn, &warning);
    }
    let port = config.listen_port;
    let docker = Arc::new(UnixDockerClient::new(
        config.docker_socket.clone(),
        config.docker_api_version.clone(),
        config.docker_timeout,
    ));
    let state = Arc::new(BrokerState::new(config, docker, Arc::new(SystemFsCheck)));
    state.spawn_probe_loop();

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    log_line(
        LogLevel::Info,
        &format!("sandbox broker listening on :{port}"),
    );
    match run_server(addr, &state) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("silica failed to bind {addr}: {err}");
            ExitCode::FAILURE
        }
    }
}
