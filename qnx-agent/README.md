# Cyber Clarity AI — QNX Neutrino RTOS 8.0 Security Agent

This directory contains the standalone C security monitoring agent (`src/cyber_clarity_qnx_agent.c`), cross-compilation `Makefile`, and QNX Security Policy (`secpol/cyber_clarity.secpol`) targeting **QNX Neutrino RTOS 8.0 (QNX SDP 8.0)**.

## Official QNX 8.0 APIs & Architecture

| Capability | Official QNX 8.0 API / Mechanism | Purpose |
|---|---|---|
| Process & Credential Inspection | `/proc/<pid>/ctl` + `devctl(DCMD_PROC_INFO)` & `DCMD_PROC_MAPDEBUG_BASE` (`<sys/procfs.h>`) | Monitors active PIDs, `start_time` (PID reuse), `ruid`/`euid` privilege escalations, and binary paths without opening `/proc/<pid>/as` |
| Native RTOS Logging | `slog2_register()`, `slog2f()`, `slog2_reset()` (`<sys/slog2.h>`) | Emits structured security alerts to `slogger2` |
| Least-Privilege Abilities | `procmgr_ability()` (`<sys/procmgr.h>`) + `secpol/cyber_clarity.secpol` | Locks `PROCMGR_AID_XPROCESS_QUERY` & `PROCMGR_AID_PUBLIC_CHANNEL`; explicitly denies & locks `REBOOT`, `MEM_PHYS`, `SPAWN_SETUID`, `XPROCESS_DEBUG` |
| Encrypted Telemetry Transport | OpenSSL TLS 1.2+ (`-lssl -lcrypto -lsocket`) | Enforces `SSL_VERIFY_PEER`, SNI, and `SSL_set1_host()` X.509 hostname verification before sending `Authorization: Bearer` |
| Secret Handling | `CYBER_CLARITY_TOKEN_FILE` (`0600` enforced via `stat()`) + `secure_zero()` | Prevents token leakage in `pidin env` and wipes memory on shutdown |
| Offline Embedded Resilience | `/var/log/cyber_clarity_qnx.jsonl` (2 MB rotation) + `.queue.jsonl` replay | Guarantees zero telemetry loss when disconnected and replays buffered alerts once HTTPS returns |

## Verification Boundaries (Full Transparency)

1. **Source-Code Implementation (`qnx-agent/`)**: Written against official QNX SDP 8.0 headers and APIs.
2. **Host POSIX Logic Verification (`make host-test`)**: Compiled with `gcc -std=c11 -Wall -Wextra -Werror -DENABLE_TLS=0` on Linux to verify JSON escaping, PID lifecycle + compaction, PID reuse via `start_time`, UID escalation tracking, `0600` token file enforcement, HTTP status parsing, and offline JSONL buffering.
3. **Dashboard Ingestion Verification (`POST /api/qnx/ingest`)**: Tested end-to-end against the live Express + PostgreSQL backend using real SHA-256-hashed device Bearer tokens.
4. **Requires Licensed QNX SDP 8.0 Host & Target**: Cross-compilation with `qcc -Vgcc_ntoaarch64le` / `-Vgcc_ntox86_64`, compiling `secpol.bin` via `secpolcompile`, and running live `/proc/<pid>/ctl` + `slog2` monitoring on a QNX 8.0 QEMU VM or Raspberry Pi 4 target.

## Build & Deployment on QNX SDP 8.0

```sh
# 1. Source QNX SDP 8.0 toolchain
source ~/qnx800/qnxsdp-env.sh

# 2. Cross-compile with OpenSSL TLS enabled (default)
cd qnx-agent
make ARCH=aarch64le      # ARM64 (Raspberry Pi 4 / automotive SoCs)
# or: make ARCH=x86_64   # QNX 8.0 QEMU x86_64 VM

# 3. Compile QNX Security Policy fragment
make secpol

# 4. Provision the node in Cyber Clarity Dashboard -> QNX 8.0 Embedded,
#    then store the one-time device token in an owner-only file on the target:
mkdir -p /etc/cyber_clarity
printf '%s\n' '<one-time-token>' > /etc/cyber_clarity/device.token
chmod 0600 /etc/cyber_clarity/device.token

# 5. Launch on the QNX 8.0 target over verified HTTPS (TLS 1.2+)
export CYBER_CLARITY_HOST="your-dashboard-domain.example.com"
export CYBER_CLARITY_PORT="443"
export CYBER_CLARITY_NODE_ID="qnx-ecu-gateway-01"
export CYBER_CLARITY_TOKEN_FILE="/etc/cyber_clarity/device.token"
export CYBER_CLARITY_CA_FILE="/etc/ssl/certs/ca-certificates.crt"
./cyber_clarity_qnx_agent_aarch64le
```

For isolated local lab testing over HTTP without TLS, explicitly opt in with `export CYBER_CLARITY_INSECURE_HTTP=1` and `export CYBER_CLARITY_PORT="3000"`. The agent refuses plaintext HTTP by default.
