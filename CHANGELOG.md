# Changelog

All notable changes to `pq-edge-bridge` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-23

### Added
- **Cryptographic Core:**
  - `ML-KEM-768` (NIST FIPS 203) key encapsulation and `HKDF-SHA256` key derivation (`crypto/kem.py`).
  - `ML-DSA-65` (NIST FIPS 204) digital signing and verification (`crypto/signer.py`).
  - Versioned `PQEB` v1 hybrid PQC wire envelope with `AES-256-GCM` AEAD, `Verify-then-Decrypt`, and sliding-window replay protection (`crypto/envelope.py`).
  - Session key caching and automatic rotation by message count or elapsed time (`crypto/session.py`).
  - Atomic keypair generation with strict `chmod 600` private key permissions (`crypto/keys.py`).
- **Transports & Offline Resilience:**
  - SQLite WAL-mode FIFO store-and-forward buffer with atomic dequeue-on-ack and disk quotas (`storage/buffer.py`).
  - Production `paho-mqtt` v2 async bridge adapter (`transport/mqtt_adapter.py`).
  - Optional ROS 2 / DDS bridge adapter via `rclpy` (`transport/ros2_adapter.py`).
- **CLI, Observability, Benchmarks & Packaging:**
  - Typer + Rich CLI (`keygen`, `init-config`, `buffer-stats`, `encrypt`, `decrypt`, `verify`, `inspect`, `run`).
  - Opt-in localhost `/healthz` and Prometheus `/metrics` HTTP endpoint (`observability.py`).
  - Runnable MQTT/ROS 2 configuration templates and cloud receiver example (`examples/`).
  - Weekly Dependabot configuration (`.github/dependabot.yml`) for `pip`, `github-actions`, and `docker`.
  - Updated minimum dependency bounds to verified latest releases (`cryptography>=51.0.1`, `pydantic>=2.14.4`, `paho-mqtt>=2.2.0`, `typer>=0.29.3`, `rich>=15.0.0`, `pyyaml>=6.0.4`).
  - Hardened GitHub Actions CI (`permissions: contents: read`, `concurrency`, isolated `/opt/liboqs` cache, Python 3.11–3.13 matrix, `ruff format --check`, and updated actions to `checkout@v7`, `setup-python@v7`, `cache@v6`, `setup-qemu-action@v4`, `build-push-action@v7`).
  - Real benchmark suite (`benchmarks/run_benchmarks.py`) for latency, throughput, wire overhead, CPU, and RSS memory.
  - Reproducible `liboqs` build script (`deploy/scripts/install_liboqs.sh`), hardened `systemd` unit, multi-arch `Dockerfile` (`linux/amd64`, `linux/arm64`), and GitHub Actions CI workflow.
  - Complete architecture, protocol specification, operator manual, and benchmark documentation.
