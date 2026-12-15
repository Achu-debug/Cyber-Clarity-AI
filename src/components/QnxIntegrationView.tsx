import { useState, type FormEvent } from 'react';
import { Check, Copy, Cpu, ShieldAlert, Terminal } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { QnxEventEntry, QnxNodeEntry } from '../lib/types.ts';
import { formatTimestamp } from '../lib/types.ts';

interface QnxIntegrationViewProps {
  nodes: QnxNodeEntry[];
  events: QnxEventEntry[];
  userRole: 'admin' | 'analyst' | 'member';
  isSignedIn: boolean;
  offlineMode: boolean;
  onRefresh: () => void;
}

const QNX_BUILD_COMMANDS = `# On a QNX SDP 8.0 host (after sourcing qnxsdp-env.sh):
cd qnx-agent
make ARCH=aarch64le   # or ARCH=x86_64 (links -lslog2 -lsocket -lssl -lcrypto)
make secpol           # compiles secpol/cyber_clarity.secpol -> build/secpol.bin

# Store one-time token securely (mode 0600 enforced by agent):
mkdir -p /etc/cyber_clarity
printf '%s\\n' '<one-time-bearer-token>' > /etc/cyber_clarity/device.token
chmod 0600 /etc/cyber_clarity/device.token

# Launch over verified HTTPS (TLS 1.2+):
export CYBER_CLARITY_HOST="<dashboard-hostname>"
export CYBER_CLARITY_PORT="443"
export CYBER_CLARITY_NODE_ID="<node-id>"
export CYBER_CLARITY_TOKEN_FILE="/etc/cyber_clarity/device.token"
export CYBER_CLARITY_CA_FILE="/etc/ssl/certs/ca-certificates.crt"
./cyber_clarity_qnx_agent_aarch64le`;

const SECPOL_PREVIEW = `# Official QNX SDP 8.0 secpolcompile syntax
type cyber_clarity_agent_t;

# Least-privilege abilities only (destructive abilities omitted & locked out)
allow cyber_clarity_agent_t self:ability {
    xprocess_query
    public_channel
};`;

export function QnxIntegrationView({
  nodes,
  events,
  userRole,
  isSignedIn,
  offlineMode,
  onRefresh,
}: QnxIntegrationViewProps) {
  const [nodeId, setNodeId] = useState('qnx-ecu-gateway-01');
  const [hostname, setHostname] = useState('adas-controller-01.local');
  const [architecture, setArchitecture] = useState<'aarch64le' | 'x86_64'>('aarch64le');
  const [provisionedSecret, setProvisionedSecret] = useState<{ nodeId: string; token: string } | null>(null);
  const [copied, setCopied] = useState(false);

  // Live API Contract Test state (calls real POST /api/qnx/ingest with real device Bearer token)
  const [testNodeId, setTestNodeId] = useState('');
  const [testToken, setTestToken] = useState('');
  const [testEventType, setTestEventType] = useState<
    'unauthorized_uid_change' | 'proc_anomaly' | 'secpol_violation' | 'ipc_flood' | 'fs_integrity'
  >('unauthorized_uid_change');
  const [testProcName, setTestProcName] = useState('diag_helper');
  const [testPid, setTestPid] = useState('4182');
  const [testBinaryPath, setTestBinaryPath] = useState('/tmp/diag_helper');
  const [testDetails, setTestDetails] = useState(
    'DCMD_PROC_INFO observed effective UID transition from ruid=1000 to euid=0 on volatile /tmp executable.',
  );
  const [testResponse, setTestResponse] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canManage = (userRole === 'admin' || userRole === 'analyst') && isSignedIn && !offlineMode;

  const handleRegisterNode = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await authFetch('/api/qnx/nodes', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          hostname,
          qnxVersion: 'QNX Neutrino RTOS 8.0',
          architecture,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to register QNX node');
      setProvisionedSecret({ nodeId: data.node.nodeId, token: data.deviceToken });
      setTestNodeId(data.node.nodeId);
      setTestToken(data.deviceToken);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setBusy(false);
    }
  };

  const handleSendSignedApiTest = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setTestResponse(null);
    setBusy(true);
    try {
      const res = await fetch('/api/qnx/ingest', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-QNX-Node-Id': testNodeId.trim(),
          Authorization: `Bearer ${testToken.trim()}`,
        },
        body: JSON.stringify({
          eventType: testEventType,
          pid: Number(testPid) || 4182,
          processName: testProcName.trim() || 'diag_helper',
          ruid: 1000,
          euid: testEventType === 'unauthorized_uid_change' ? 0 : 1000,
          binaryPath: testBinaryPath.trim() || undefined,
          secpolType: testEventType === 'secpol_violation' ? 'unconfined_diag_t' : undefined,
          ipcRatePerSec: testEventType === 'ipc_flood' ? 6400 : undefined,
          details: testDetails.trim(),
          timestamp: new Date().toISOString(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status} ingest failed`);
      setTestResponse(
        `HTTP 201 Accepted — Verdict: ${data.analysis.verdict.toUpperCase()} (${data.analysis.severity}, score ${data.analysis.riskScore}/100)${data.incident ? ` · Created Enterprise Incident #INC-${data.incident.id}` : ''}`,
      );
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'API ingest test failed');
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeNode = async (targetNodeId: string) => {
    setError(null);
    setBusy(true);
    try {
      const res = await authFetch(`/api/qnx/nodes/${encodeURIComponent(targetNodeId)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to revoke QNX node');
      if (provisionedSecret?.nodeId === targetNodeId) {
        setProvisionedSecret(null);
      }
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Node revocation failed');
    } finally {
      setBusy(false);
    }
  };

  const copyToken = async () => {
    if (!provisionedSecret) return;
    await navigator.clipboard.writeText(provisionedSecret.token);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-200 pb-6">
        <p className="text-xs font-medium text-slate-500">
          Embedded RTOS Security Component · QNX Neutrino RTOS 8.0 (aarch64le / x86_64)
        </p>
        <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
          QNX 8.0 Embedded Security Integration
        </h1>
        <p className="mt-1 text-sm text-slate-600 max-w-3xl">
          Cyber Clarity pairs a standalone C monitoring daemon targeting QNX SDP 8.0 (<code className="font-mono text-xs">qnx-agent/</code>) with an authenticated dashboard ingestion API (<code className="font-mono text-xs">POST /api/qnx/ingest</code>).
        </p>
      </div>

      {/* Honest Transparency Disclosure */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-900">
          Implementation Scope &amp; Host Environment Transparency
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-xs text-slate-700">
          <div>
            <p className="font-semibold text-emerald-800">Implemented &amp; Live-Verified in This Environment</p>
            <ul className="mt-1.5 list-disc pl-4 space-y-1">
              <li>Complete QNX 8.0 C agent source (<code className="font-mono">qnx-agent/src/cyber_clarity_qnx_agent.c</code>) using official <code className="font-mono">/proc/&lt;pid&gt;/ctl</code>, <code className="font-mono">devctl(DCMD_PROC_INFO)</code>, <code className="font-mono">DCMD_PROC_MAPDEBUG_BASE</code>, <code className="font-mono">slog2f()</code>, <code className="font-mono">procmgr_ability()</code>, OpenSSL TLS 1.2+ certificate verification, <code className="font-mono">0600</code> token files, and offline JSONL replay logging.</li>
              <li>QNX SDP 8.0 <code className="font-mono">Makefile</code>, host POSIX self-test (<code className="font-mono">make host-test</code>), and official <code className="font-mono">secpolcompile</code> policy (<code className="font-mono">secpol/cyber_clarity.secpol</code>).</li>
              <li>Live PostgreSQL node registry, SHA-256 Bearer device authentication, Admin node revocation (<code className="font-mono">DELETE /api/qnx/nodes/:nodeId</code>), <code className="font-mono">POST /api/qnx/ingest</code>, QNX anomaly rules, automatic incident creation, and RTOS non-destructive guardrails.</li>
            </ul>
          </div>
          <div>
            <p className="font-semibold text-amber-800">Requires External QNX SDP 8.0 Toolchain / Kernel</p>
            <ul className="mt-1.5 list-disc pl-4 space-y-1">
              <li>This cloud preview container runs Linux and does not include the proprietary BlackBerry QNX SDP 8.0 <code className="font-mono">qcc</code> cross-compiler, <code className="font-mono">secpolcompile</code>, or a live QNX Neutrino kernel.</li>
              <li>Target binary compilation (<code className="font-mono">qcc -Vgcc_ntoaarch64le</code> with <code className="font-mono">-lssl -lcrypto</code>), <code className="font-mono">secpol.bin</code> generation, and live <code className="font-mono">/proc/&lt;pid&gt;/ctl</code> + TLS execution must be verified on a licensed QNX SDP 8.0 host/target (Raspberry Pi 4 or QEMU x86_64).</li>
              <li>The verification form below exercises the real authenticated HTTP ingestion contract; it is explicitly an API contract test, not a live QNX kernel probe.</li>
            </ul>
          </div>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">{error}</div>
      )}

      {/* Node Registration + Live API Contract Test */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-6 rounded-xl border border-slate-200 bg-white p-6 space-y-5">
          <div>
            <h2 className="text-base font-semibold text-slate-900">1. Register QNX 8.0 Target Node</h2>
            <p className="text-xs text-slate-500">
              Issues a one-time Bearer device token (stored strictly as a SHA-256 hash in PostgreSQL).
            </p>
          </div>

          <form onSubmit={handleRegisterNode} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Node ID</label>
                <input
                  type="text"
                  required
                  value={nodeId}
                  onChange={(e) => setNodeId(e.target.value)}
                  className="w-full font-mono rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Target Architecture</label>
                <select
                  value={architecture}
                  onChange={(e) => setArchitecture(e.target.value as 'aarch64le' | 'x86_64')}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 bg-white focus:border-blue-600 focus:outline-none"
                >
                  <option value="aarch64le">aarch64le (ARM64 Embedded / RPi 4)</option>
                  <option value="x86_64">x86_64 (QEMU / Industrial PC)</option>
                </select>
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Device Hostname</label>
              <input
                type="text"
                required
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                className="w-full font-mono rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={!canManage || busy}
              className="w-full rounded-lg bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 disabled:opacity-50 cursor-pointer"
            >
              {canManage ? 'Provision QNX Node & Generate Token' : 'Sign In as Admin/Analyst to Register Nodes'}
            </button>
          </form>

          {provisionedSecret && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <p className="text-xs font-semibold text-slate-900">
                  One-Time Device Token ({provisionedSecret.nodeId})
                </p>
                <button
                  type="button"
                  onClick={() => void copyToken()}
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-900 cursor-pointer"
                >
                  {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copied ? 'Copied' : 'Copy Token'}
                </button>
              </div>
              <p className="font-mono text-xs text-slate-800 break-all bg-white border border-slate-200 rounded p-2">
                {provisionedSecret.token}
              </p>
              <p className="text-xs text-slate-500">
                Save this token now — only its SHA-256 hash is persisted on the server. It has also been pre-filled in the API contract verifier on the right.
              </p>
            </div>
          )}
        </div>

        {/* Live HTTP Ingestion Contract Verifier */}
        <div className="lg:col-span-6 rounded-xl border border-slate-200 bg-white p-6 space-y-5">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              2. Verify Live <code className="font-mono text-sm">/api/qnx/ingest</code> Contract
            </h2>
            <p className="text-xs text-slate-500">
              Sends a real Bearer-authenticated JSON event to the backend ingestion endpoint to test token verification, QNX anomaly scoring, and incident creation.
            </p>
          </div>

          <form onSubmit={handleSendSignedApiTest} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">X-QNX-Node-Id</label>
                <input
                  type="text"
                  required
                  value={testNodeId}
                  onChange={(e) => setTestNodeId(e.target.value)}
                  placeholder="Register a node first"
                  className="w-full font-mono rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Device Bearer Token</label>
                <input
                  type="password"
                  required
                  value={testToken}
                  onChange={(e) => setTestToken(e.target.value)}
                  placeholder="qnx_..."
                  className="w-full font-mono rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Event Type</label>
                <select
                  value={testEventType}
                  onChange={(e) => setTestEventType(e.target.value as any)}
                  className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs bg-white text-slate-900"
                >
                  <option value="unauthorized_uid_change">UID Escalation</option>
                  <option value="proc_anomaly">Volatile /tmp Exec</option>
                  <option value="secpol_violation">secpol Violation</option>
                  <option value="ipc_flood">IPC MsgSend Flood</option>
                  <option value="fs_integrity">Flash Integrity Drift</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Process Name</label>
                <input
                  type="text"
                  value={testProcName}
                  onChange={(e) => setTestProcName(e.target.value)}
                  className="w-full font-mono rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">PID</label>
                <input
                  type="number"
                  value={testPid}
                  onChange={(e) => setTestPid(e.target.value)}
                  className="w-full font-mono rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-900 tabular-nums"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Binary Path &amp; Telemetry Details</label>
              <input
                type="text"
                value={testBinaryPath}
                onChange={(e) => setTestBinaryPath(e.target.value)}
                className="w-full font-mono rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-900 mb-2"
              />
              <textarea
                rows={2}
                required
                value={testDetails}
                onChange={(e) => setTestDetails(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
              />
            </div>

            <button
              type="submit"
              disabled={busy || !testNodeId || !testToken || offlineMode}
              className="w-full rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
            >
              Send Signed Payload to Live POST /api/qnx/ingest
            </button>

            {testResponse && (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-900 font-medium">
                {testResponse}
              </div>
            )}
          </form>
        </div>
      </div>

      {/* Registered QNX Fleet & Ingested Events */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 rounded-xl border border-slate-200 bg-white overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Registered QNX 8.0 Nodes</h2>
            <span className="font-mono text-xs text-slate-500 tabular-nums">{nodes.length} nodes</span>
          </div>
          {nodes.length === 0 ? (
            <div className="p-8 text-center">
              <Cpu className="mx-auto h-8 w-8 text-slate-300" />
              <p className="mt-2 text-xs text-slate-500">No QNX nodes registered yet.</p>
            </div>
          ) : (
            <div className="divide-y divide-slate-200">
              {nodes.map((n) => (
                <div key={n.id} className="px-5 py-3.5 flex items-center justify-between gap-3 text-xs">
                  <div className="min-w-0">
                    <p className="font-mono font-semibold text-slate-900 truncate">{n.nodeId}</p>
                    <p className="text-slate-500 truncate">
                      {n.hostname} · {n.architecture} · {n.qnxVersion}
                    </p>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <div className="text-right">
                      <p
                        className={`font-semibold uppercase ${
                          n.status === 'alert'
                            ? 'text-red-700'
                            : n.status === 'active'
                              ? 'text-emerald-700'
                              : 'text-slate-600'
                        }`}
                      >
                        {n.status}
                      </p>
                      <p className="font-mono text-slate-400 tabular-nums">{formatTimestamp(n.lastSeenAt)}</p>
                    </div>
                    {userRole === 'admin' && isSignedIn && !offlineMode && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleRevokeNode(n.nodeId)}
                        className="rounded border border-red-200 px-2 py-1 text-[11px] font-medium text-red-700 hover:bg-red-50 disabled:opacity-50 cursor-pointer"
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-7 rounded-xl border border-slate-200 bg-white overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Ingested QNX Security Events</h2>
            <span className="font-mono text-xs text-slate-500 tabular-nums">{events.length} events</span>
          </div>
          {events.length === 0 ? (
            <div className="p-8 text-center">
              <ShieldAlert className="mx-auto h-8 w-8 text-slate-300" />
              <p className="mt-2 text-xs text-slate-500">
                Events sent by the QNX C agent or API verifier will appear here and trigger automatic incidents.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-200">
              {events.map((ev) => (
                <div key={ev.id} className="px-5 py-3.5 space-y-1 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-mono font-semibold text-slate-900">
                      {ev.nodeId} · {ev.eventType}
                      {ev.processName ? ` (${ev.processName}, PID ${ev.pid ?? '?'})` : ''}
                    </p>
                    <span
                      className={`font-semibold uppercase ${
                        ev.severity === 'critical' || ev.severity === 'high'
                          ? 'text-red-700'
                          : ev.severity === 'medium'
                            ? 'text-amber-700'
                            : 'text-emerald-700'
                      }`}
                    >
                      {ev.severity}
                    </span>
                  </div>
                  <p className="text-slate-600">{ev.details}</p>
                  <p className="font-mono text-slate-400 tabular-nums">
                    {formatTimestamp(ev.createdAt)}
                    {ev.incidentId ? ` · Linked Incident #INC-${ev.incidentId}` : ''}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Build & Security Policy Reference */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-200 bg-white p-5 space-y-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Terminal className="h-4 w-4 text-slate-500" />
            QNX SDP 8.0 Build &amp; Deployment (<code className="font-mono text-xs">qnx-agent/Makefile</code>)
          </div>
          <pre className="overflow-x-auto rounded-lg bg-slate-900 p-4 font-mono text-xs text-slate-100 leading-relaxed">
            {QNX_BUILD_COMMANDS}
          </pre>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 space-y-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Cpu className="h-4 w-4 text-slate-500" />
            Least-Privilege QNX Security Policy (<code className="font-mono text-xs">qnx-agent/secpol/cyber_clarity.secpol</code>)
          </div>
          <pre className="overflow-x-auto rounded-lg bg-slate-900 p-4 font-mono text-xs text-slate-100 leading-relaxed">
            {SECPOL_PREVIEW}
          </pre>
        </div>
      </div>
    </div>
  );
}
