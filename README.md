# Cyber Clarity AI

**Intelligent Cybersecurity Monitoring, Multi-Channel Threat Detection, Automated Incident Response, and QNX Neutrino RTOS 8.0 Embedded Security Platform**

Built for both everyday individuals (**Personal Mode**) and security operations teams (**Enterprise Mode**), **Cyber Clarity AI** pairs deterministic threat detection, plain-language AI explanations, safe non-destructive incident response, and a least-privilege **QNX Neutrino RTOS 8.0** C monitoring daemon (`qnx-agent/`).

---

## Key Capabilities

### 1. Multi-Channel Threat Detection & Plain-Language AI Analysis
- **4 Inspection Channels**: Email headers/bodies, SMS/text messages, URLs, and uploaded file attachments (via Multer static inspection with SHA-256 hashing, double-extension detection, PE/ELF/macro header analysis, and safe non-destructive quarantine).
- **Deterministic + AI Hybrid Pipeline**: A transparent, repeatable scoring engine (`src/shared/detectionEngine.ts`) classifies threats (`safe`, `suspicious`, `malicious`) with zero black-box guesswork, enriched on demand by Google Gemini (`src/lib/gemini.ts`) to explain *why* an artifact is risky, potential consequences, and clear next steps for non-technical users.
- **Interactive AI Cybersecurity Assistant**: Context-aware guidance for phishing triage, post-click remediation, account hardening, and incident reporting.

### 2. Personal & Enterprise Workspaces + Offline Resilience
- **Personal Mode**: Individual scanning, personal threat history, AI assistant, protection steps, and PDF report export (`jsPDF`).
- **Enterprise Mode**: Organization-wide monitoring, role-based access control (`admin`, `analyst`, `member`), automatic incident creation and status workflow (`open` -> `investigating` -> `contained` -> `resolved`), URL blocklist, quarantined file vault, and centralized audit logs.
- **Offline Local Mode**: Browser-local scanning and history fallback (`src/lib/offlineStore.ts`) when disconnected from cloud services.

### 3. QNX Neutrino RTOS 8.0 Embedded Security Agent (`qnx-agent/`)
- **Native QNX 8.0 Kernel Inspection**: Iterates `/proc/<pid>/ctl` using official `devctl(DCMD_PROC_INFO)` and `devctl(DCMD_PROC_MAPDEBUG_BASE)` (`<sys/procfs.h>`, `<sys/debug.h>`).
- **Behavioral RTOS Anomaly Detection**: Detects non-root-to-`euid=0` privilege transitions, volatile partition execution (`/tmp`, `/dev/shmem`, `/var/tmp`), and PID-reuse via kernel `start_time` tracking with exited-PID table compaction.
- **Least-Privilege Security Policy**: Drops and locks destructive QNX abilities via `procmgr_ability()` (retaining only `PROCMGR_AID_XPROCESS_QUERY` and `PROCMGR_AID_PUBLIC_CHANNEL`) paired with an official QNX 8.0 `secpolcompile` policy (`qnx-agent/secpol/cyber_clarity.secpol`).
- **Hardened Transport & Token Handling**: Native OpenSSL **TLS 1.2+** (`SSL_VERIFY_PEER`, SNI, hostname verification via `SSL_set1_host`), strict `0600` owner-only token files (`CYBER_CLARITY_TOKEN_FILE`), `secure_zero()` memory wiping on exit, and refusal to downgrade to plaintext HTTP without explicit lab opt-in.
- **Offline RTOS Audit Logging & Replay**: Writes local `0600` JSONL logs with 2 MB size rotation, logs to native `slog2` (`slog2_register`/`slog2f`), and queues undelivered telemetry for automatic replay on reconnect.
- **Non-Destructive RTOS Guardrail**: The agent and backend **never** terminate safety-critical RTOS processes or delete files automatically; high/critical events escalate to Enterprise incidents and audit logs for authorized human action.

---

## Architecture

```
+-------------------------------------+        HTTPS (TLS 1.2+ / Cert Verify)
|  QNX Neutrino RTOS 8.0 Target       |        Bearer Token (0600 File)
|  (aarch64le RPi 4 / x86_64 QEMU)    |------------------------------------+
|                                     |                                    |
|  cyber_clarity_qnx_agent (C11)      |                                    v
|   - /proc/<pid>/ctl (DCMD_PROC_*)   |    +-----------------------------------------------+
|   - procmgr_ability() + secpol.bin  |    |  Cyber Clarity AI Backend (Express + TS)      |
|   - slog2f() + 0600 JSONL + Queue   |    |  server.ts (Port 3000)                        |
+-------------------------------------+    |   - Firebase Admin ID Token Auth + RBAC       |
                                           |   - SHA-256 QNX Device Token Auth + Revoke    |
+-------------------------------------+    |   - Sliding-Window Rate Limiters              |
|  React 19 + Tailwind CSS Frontend   |<-->|   - Deterministic Detection + QNX Analyzer    |
|  - Personal & Enterprise Dashboards |    |   - Google Gemini AI Explanations & Chat      |
|  - Multi-Channel Scanner & PDF      |    +-----------------------+-----------------------+
|  - QNX Fleet & Contract Verifier    |                            |
|  - Evaluation Benchmark Suite       |                            v
+-------------------------------------+    +-----------------------------------------------+
                                           |  PostgreSQL (Cloud SQL) + Drizzle ORM         |
                                           |  9 Tables: organizations, users, threat_scans,|
                                           |  incidents, blocked_urls, quarantined_files,  |
                                           |  qnx_nodes, qnx_events, audit_logs            |
                                           +-----------------------------------------------+
```

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Frontend** | React 19, TypeScript, Tailwind CSS v4, Recharts, Lucide React, jsPDF |
| **Backend** | Node.js, Express 4, Zod, Multer, `tsx` |
| **Database** | PostgreSQL (Google Cloud SQL), Drizzle ORM (`src/db/schema.ts`) |
| **Authentication** | Firebase Authentication (Client SDK + `firebase-admin` token verification), RBAC (`admin`, `analyst`, `member`), SHA-256 QNX Device Tokens |
| **AI Engine** | Google Gemini API (`@google/genai`) via server-side proxy routes |
| **Embedded RTOS** | QNX Neutrino RTOS 8.0 C11 Agent (`qcc`, `secpolcompile`, `slog2`, OpenSSL `libssl`/`libcrypto`) |

---

## Local Setup & Installation

### Prerequisites
- Node.js 20+ and npm
- PostgreSQL 15+ (or provisioned Google Cloud SQL PostgreSQL instance)
- Firebase project with Authentication enabled
- Google Gemini API key
- *(For QNX target builds)* Licensed **BlackBerry QNX SDP 8.0** host (`qnxsdp-env.sh`)

### 1. Configure Environment Variables
Copy `.env.example` to `.env` and populate your runtime secrets:

```bash
cp .env.example .env
```

Required variables:
- `DATABASE_URL`: PostgreSQL connection string (for Drizzle ORM)
- `GEMINI_API_KEY`: Server-side Google Gemini API key
- `APP_URL`: Public URL of the deployed dashboard

Place your Firebase client configuration in `firebase-applet-config.json` (used by `src/lib/firebase.ts` and `src/lib/firebase-admin.ts`).

### 2. Install Dependencies & Push Database Schema
```bash
npm install
npx drizzle-kit push --config=src/db/drizzle.config.ts
```

### 3. Run Development Server / Production Build
```bash
# Development (Express + Vite middleware on port 3000)
npm run dev

# Production build & start
npm run build
npm start
```

---

## Building & Deploying the QNX 8.0 Agent (`qnx-agent/`)

### Host POSIX Logic Verification (Linux / macOS — No QNX SDP Required)
Verify JSON escaping, volatile-path detection, PID lifecycle + `start_time` reuse tracking, `0600` token permission enforcement, HTTP status parsing, TLS downgrade refusal, and offline JSONL replay queue durability:

```bash
cd qnx-agent
make host-test
```

### QNX SDP 8.0 Cross-Compilation & Policy Compilation (Licensed QNX Host Required)
```bash
source ~/qnx800/qnxsdp-env.sh
cd qnx-agent

# Build hardened ARM64 (Raspberry Pi 4) or x86_64 (QEMU) binary with OpenSSL TLS 1.2+
make ARCH=aarch64le
# or: make ARCH=x86_64

# Compile the official QNX 8.0 security policy
make secpol
```

### Target Deployment on QNX Neutrino RTOS 8.0
1. Register the node in the Cyber Clarity dashboard (**QNX 8.0 Integration** tab) as an `admin` or `analyst` and copy the one-time Bearer token.
2. Store the token on the QNX target with strict `0600` permissions:
   ```sh
   mkdir -p /etc/cyber_clarity
   printf '%s\n' '<one-time-device-token>' > /etc/cyber_clarity/device.token
   chmod 0600 /etc/cyber_clarity/device.token
   ```
3. Launch the agent over verified HTTPS (TLS 1.2+):
   ```sh
   export CYBER_CLARITY_HOST="your-dashboard-domain.example.com"
   export CYBER_CLARITY_PORT="443"
   export CYBER_CLARITY_NODE_ID="qnx-ecu-gateway-01"
   export CYBER_CLARITY_TOKEN_FILE="/etc/cyber_clarity/device.token"
   export CYBER_CLARITY_CA_FILE="/etc/ssl/certs/ca-certificates.crt"
   ./cyber_clarity_qnx_agent_aarch64le
   ```

> **Note for local lab testing without TLS**: Plaintext HTTP is refused by default. Only on isolated loopback/lab networks should you explicitly set `CYBER_CLARITY_INSECURE_HTTP=1` and `CYBER_CLARITY_PORT=3000`.

---

## Testing & Evaluation

### Deterministic Detection Benchmark (60 Labeled Cases)
Run the repeatable evaluation suite covering emails, SMS, URLs, file metadata, and QNX RTOS telemetry:

```bash
npm run evaluate
```

### Verification Scope Transparency
To maintain strict engineering integrity for QNX Global Hackathon 2026 judging, verification is separated into three clear tiers:

| Tier | What Was Verified | Where Verified |
| --- | --- | --- |
| **1. Source Implementation** | Full React/Express/PostgreSQL platform + QNX 8.0 C agent (`/proc/<pid>/ctl`, `DCMD_PROC_INFO`, `DCMD_PROC_MAPDEBUG_BASE`, `procmgr_ability`, `slog2f`, OpenSSL TLS 1.2+, `secpolcompile` policy). | Repository codebase |
| **2. Host & Live Backend Verification** | TypeScript/Vite build, ESLint, 60-case evaluation suite (`npm run evaluate`), `qnx-agent` C11 host POSIX self-test (`make host-test` with `-Wall -Wextra -Werror`), live Express API + RBAC + PostgreSQL + `/api/qnx/ingest` contract tests. | Linux host & Cloud SQL environment |
| **3. QNX SDP 8.0 Target Verification** | Cross-compilation via `qcc -Vgcc_ntoaarch64le` / `qcc -Vgcc_ntox86_64`, `secpolcompile` binary generation, live QNX `/proc/<pid>/ctl` + `slog2info` inspection, and live QNX OpenSSL TLS handshake against the dashboard. | **Requires licensed QNX SDP 8.0 host + QNX 8.0 target (RPi 4 or QEMU x86_64)** |

---

## Hackathon Demonstration Guide

See [`HACKATHON_DEMO.md`](./HACKATHON_DEMO.md) for the complete 5-minute demo script, recommended screenshot checklist, sample threat payloads, and pre-submission QNX SDP 8.0 hardware verification steps.

---

## License

This project is licensed under the **Apache License 2.0** — see the [`LICENSE`](./LICENSE) file for details.
