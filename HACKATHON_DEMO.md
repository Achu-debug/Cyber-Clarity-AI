# QNX Global Hackathon 2026 — Demonstration Script & Screenshot Checklist

This guide outlines the recommended live demonstration flow, high-impact screenshots, and final QNX SDP 8.0 target verification steps required before submission.

---

## 1. Recommended Screenshot Checklist (10 Captures)

Capture high-resolution `1440x900` (or `1920x1080`) screenshots with clean, realistic security data:

1. **Enterprise Security Overview Dashboard** — KPI cards, threat severity trends chart, recent scans, and QNX fleet posture (`Overview` tab in Enterprise Mode).
2. **Personal Mode vs. Enterprise Mode Switch** — Clean side-by-side or header switcher showing accessibility for everyday users alongside organization-wide SOC controls.
3. **Multi-Channel Threat Scanner (Phishing Email / Malicious URL)** — Deterministic risk score breakdown, extracted indicators, automated safe response badge (URL blocked / message flagged), and plain-language Gemini AI explanation.
4. **File Attachment Static Inspection & Safe Quarantine** — Uploaded suspicious file (e.g., `invoice_update.pdf.exe`) showing SHA-256 digest, indicators, and non-destructive quarantine vault entry.
5. **AI Cybersecurity Assistant** — Interactive Q&A demonstrating simple, non-technical remediation steps (e.g., *"What should I do after clicking a suspicious payroll link?"*).
6. **Automatic Incident Reporting & PDF Export** — Enterprise incident ticket created automatically from a high-severity detection or QNX alert, plus a preview of the exported `jsPDF` incident report.
7. **QNX 8.0 Embedded Integration Panel** — Registered QNX 8.0 node (`qnx-ecu-gateway-01`), one-time Bearer token provisioning, Admin revoke button, and live `/api/qnx/ingest` contract test response (`HTTP 201 Created`).
8. **QNX 8.0 Target Terminal Proof** *(capture on your licensed QNX SDP 8.0 machine)* — Terminal output showing `make ARCH=aarch64le`, `make secpol`, `slog2info -b cyber_clarity_agent`, and the agent sending a TLS-verified event from QNX 8.0 (Raspberry Pi 4 or QEMU x86_64) to the live dashboard.
9. **Audit Logs & Role-Based Access Control** — Centralized audit log table and Admin member role management view (`Audit & Admin` tab).
10. **Evaluation Benchmark Results** — Live 60-case evaluation suite (`Evaluation` tab or `npm run evaluate` terminal output) showing Accuracy, Precision, Recall, and F1 across Email, SMS, URL, Attachment, and QNX telemetry channels.

---

## 2. 5-Minute Hackathon Live Demo Flow

### Minute 0:00–1:00 — Problem & Dual-Mode Introduction
- Open **Cyber Clarity AI** and sign in with Firebase Auth.
- Show the **Personal / Enterprise** workspace toggle, highlighting how the same engine serves non-technical individuals and enterprise SOC teams.

### Minute 1:00–2:00 — Multi-Channel Threat Detection + AI Explanation
- Navigate to **Threat Scanner**.
- Paste a realistic phishing email (e.g., urgent wire transfer with mismatched domain `payroll-verify-login.tk/reset` and credential harvesting language) and click **Analyze**.
- Highlight the deterministic indicators, risk score, **AI Threat Explanation** in plain English, and automatic safe response (URL flagged/blocked without destructive actions).
- Open **AI Assistant** and ask: *"Why was this email flagged, and what should I do if an employee clicked the link?"*

### Minute 2:00–3:30 — QNX Neutrino RTOS 8.0 Embedded Security Integration
- Navigate to **QNX 8.0 Integration**.
- Register a new QNX 8.0 target (`qnx-ecu-gateway-01`, `aarch64le`) and show the **one-time Bearer token** (stored only as a SHA-256 hash in PostgreSQL).
- Explain the C11 QNX agent (`qnx-agent/src/cyber_clarity_qnx_agent.c`):
  - Queries `/proc/<pid>/ctl` via `devctl(DCMD_PROC_INFO)` and `DCMD_PROC_MAPDEBUG_BASE`.
  - Enforces least privilege via `procmgr_ability()` + compiled `secpol.bin`.
  - Connects over verified **OpenSSL TLS 1.2+** using a `0600` token file, with local `slog2` + `0600` JSONL offline replay.
  - **Never kills critical RTOS processes** automatically.
- Trigger a real `unauthorized_uid_change` or `/tmp` execution alert (from your live QNX 8.0 target, or via the signed `/api/qnx/ingest` contract verifier if offline from hardware).
- Show the ingested QNX event immediately appearing in **Ingested QNX Security Events** and auto-creating a linked **Enterprise Incident**.

### Minute 3:30–4:30 — Incident Lifecycle, Audit Trail & Revocation
- Open **Incidents** -> advance the linked QNX incident from `open` to `investigating` -> click **Export PDF Report**.
- Return to **QNX 8.0 Integration** -> demonstrate Admin **Revoke** on a test node to show instant compromised-device containment.
- Open **Audit & Admin** -> show every scan, QNX registration, alert, and incident transition logged in PostgreSQL.

### Minute 4:30–5:00 — Evaluation Metrics & Closing
- Open **Evaluation** -> run the 60-case benchmark suite to show transparent, reproducible accuracy metrics across all five telemetry channels.

---

## 3. Pre-Submission Checklist on Licensed QNX SDP 8.0 Environment

Before recording your final hackathon video or submitting:

1. **Cross-Compile Both Architectures**:
   ```bash
   source ~/qnx800/qnxsdp-env.sh
   cd qnx-agent
   make ARCH=aarch64le
   make ARCH=x86_64
   ```
   Verify zero compiler errors/warnings with `-lssl -lcrypto -lslog2 -lsocket`.
2. **Compile Security Policy**:
   ```bash
   make secpol
   ```
   Confirm `build/secpol.bin` builds cleanly with `secpolcompile`.
3. **Run Live QNX Target Verification (Raspberry Pi 4 or QEMU x86_64)**:
   - Deploy binary, `0600` token file, and CA bundle (`ca-certificates.crt`).
   - Verify `slog2info -b cyber_clarity_agent` prints clean startup and `procmgr_ability()` success.
   - Launch a harmless test binary from `/tmp/` (e.g., `cp /bin/sleep /tmp/test_probe && /tmp/test_probe 5`) and confirm the agent detects the volatile `/tmp` execution via `/proc/<pid>/ctl`, delivers it over verified HTTPS to `POST /api/qnx/ingest`, and creates an Enterprise incident.
   - Disconnect network temporarily, trigger another `/tmp` execution, verify `0600` JSONL log + `.queue.jsonl` capture, restore network, and confirm queued replay delivery.
4. **Capture Screenshots & Short Demo Video** showing real QNX terminal output alongside the live Cyber Clarity AI dashboard.
