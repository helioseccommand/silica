# HELIOSPHERE SECURITY SILICA

Fail-closed Docker socket wall and microVM launcher broker for isolated agent sandboxes.

`silica` is the only container that holds `/var/run/docker.sock`. Callers supply only an allowlisted run spec (`run_id`, `attempt`, `argv`, `env`, `cpus`, `memory_bytes`, `pids`, `kind`, `stdin`, `isolation`); unknown keys, unpinned binaries, and platform secret env vars are refused.

## Features

- **Minimal static binary** (`#![forbid(unsafe_code)]`, `FROM scratch`, no Python/shell/package manager in the Docker-socket container).
- **Container & microVM isolation tiers:** Builds hardened read-only, `CapDrop: ALL`, `no-new-privileges` containers or Firecracker launcher containers with derived SHA-256-verified seccomp profiles and AppArmor enforcement.
- **Interactive stdin hijack:** Supports `/runs/{run_id}/attempts/{attempt}/stdin` via Docker UDS `Upgrade: tcp` attach with `StdinOnce` EOF handling.
- **Built-in healthcheck:** `silica healthcheck` (verifies `docker` and `runtime_available`) and `silica healthz` (prints `/healthz` JSON).

## Usage

```sh
SANDBOX_BROKER_ADMIN_TOKEN=... ./silica
./silica healthcheck
./silica healthz
```

## Verification

```sh
./check.sh
```

## License

Licensed under [GPL-3.0-only](LICENSE). See [TRADEMARKS.md](TRADEMARKS.md) for trademark terms.
