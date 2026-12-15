import type { DetectionIndicator, ThreatSeverity, ThreatVerdict } from './detectionEngine.ts';

export type QnxEventType =
  | 'proc_anomaly'
  | 'unauthorized_uid_change'
  | 'slog2_alert'
  | 'secpol_violation'
  | 'ipc_flood'
  | 'fs_integrity';

export interface QnxEventPayload {
  nodeId: string;
  hostname?: string;
  eventType: QnxEventType;
  pid?: number;
  processName?: string;
  ruid?: number;
  euid?: number;
  binaryPath?: string;
  secpolType?: string;
  ipcRatePerSec?: number;
  details: string;
  timestamp?: string;
}

export interface QnxAnalysisResult {
  verdict: ThreatVerdict;
  severity: ThreatSeverity;
  riskScore: number;
  indicators: DetectionIndicator[];
  safeResponseActions: string[];
}

const CRITICAL_QNX_PROCESSES = new Set([
  'procnto',
  'procnto-smp-instr',
  'slogger2',
  'io-sock',
  'io-pkt-v6-hc',
  'devb-ahci',
  'devb-sdmmc',
  'devc-ser8250',
  'secpolgenerate',
]);

const UNTRUSTED_PATH_PREFIXES = ['/tmp/', '/dev/shmem/', '/var/tmp/', '/home/'];

export function analyzeQnxEvent(payload: QnxEventPayload): QnxAnalysisResult {
  const indicators: DetectionIndicator[] = [];
  let score = 0;

  const add = (ind: DetectionIndicator) => {
    if (!indicators.some((i) => i.id === ind.id)) {
      indicators.push(ind);
      score += ind.weight;
    }
  };

  if (payload.eventType === 'unauthorized_uid_change') {
    add({
      id: 'qnx_uid_escalation',
      category: 'qnx_anomaly',
      title: 'Privilege Escalation Detected via /proc/<pid>/as',
      detail: `Process "${payload.processName ?? 'unknown'}" (PID ${payload.pid ?? '?'}) transitioned to effective UID ${payload.euid ?? 0} from real UID ${payload.ruid ?? '?'}.`,
      weight: 68,
    });
  }

  if (payload.eventType === 'secpol_violation') {
    add({
      id: 'qnx_secpol_violation',
      category: 'qnx_anomaly',
      title: 'QNX Security Policy (secpol) Violation',
      detail: `Process "${payload.processName ?? 'unknown'}" attempted an action outside its assigned secpol type (${payload.secpolType ?? 'unmapped'}).`,
      weight: 62,
    });
  }

  if (payload.eventType === 'fs_integrity') {
    add({
      id: 'qnx_fs_integrity',
      category: 'qnx_anomaly',
      title: 'Read-Only System Partition / Binary Integrity Drift',
      detail: payload.details,
      weight: 72,
    });
  }

  if (payload.eventType === 'ipc_flood') {
    const rate = payload.ipcRatePerSec ?? 0;
    add({
      id: 'qnx_ipc_flood',
      category: 'qnx_anomaly',
      title: 'QNX Message Passing (IPC) Anomaly',
      detail: `Abnormal MsgSend/Pulse burst detected (${rate > 0 ? `${rate} msgs/sec` : 'threshold exceeded'}) targeting system resource manager.`,
      weight: rate >= 5000 ? 64 : 44,
    });
  }

  if (payload.eventType === 'proc_anomaly') {
    add({
      id: 'qnx_proc_anomaly',
      category: 'qnx_anomaly',
      title: 'Unexpected Process Spawn on QNX Target',
      detail: payload.details,
      weight: 42,
    });
  }

  if (payload.eventType === 'slog2_alert') {
    add({
      id: 'qnx_slog2_alert',
      category: 'qnx_anomaly',
      title: 'QNX slog2 Security Event',
      detail: payload.details,
      weight: 36,
    });
  }

  if (payload.binaryPath && UNTRUSTED_PATH_PREFIXES.some((p) => payload.binaryPath!.startsWith(p))) {
    add({
      id: 'qnx_untrusted_exec_path',
      category: 'qnx_anomaly',
      title: 'Execution from Writable Volatile Partition',
      detail: `Binary path "${payload.binaryPath}" resides in a writable runtime directory rather than signed read-only flash.`,
      weight: 34,
    });
  }

  if (payload.euid === 0 && payload.ruid !== undefined && payload.ruid !== 0) {
    add({
      id: 'qnx_setuid_root',
      category: 'qnx_anomaly',
      title: 'Non-Root Process Running with Effective Root UID 0',
      detail: `DCMD_PROC_INFO reported ruid=${payload.ruid}, euid=0 on PID ${payload.pid ?? '?'}.`,
      weight: 30,
    });
  }

  const riskScore = Math.min(100, score);
  const verdict: ThreatVerdict = riskScore >= 70 ? 'malicious' : riskScore >= 35 ? 'suspicious' : 'safe';
  const severity: ThreatSeverity =
    riskScore >= 85 ? 'critical' : riskScore >= 60 ? 'high' : riskScore >= 35 ? 'medium' : 'low';

  const safeResponseActions: string[] = [
    'Recorded immutable event in QNX security audit log',
  ];

  if (verdict !== 'safe') {
    safeResponseActions.push('Generated high-visibility Enterprise Incident Report and notified security administrators');
    safeResponseActions.push('Marked QNX node status as "alert" for operator inspection');
  }

  if (payload.processName && CRITICAL_QNX_PROCESSES.has(payload.processName.toLowerCase())) {
    safeResponseActions.push(
      `Protected RTOS guardrail active: automated termination disabled for critical QNX subsystem "${payload.processName}"`,
    );
  } else if (verdict === 'malicious') {
    safeResponseActions.push(
      'Recommended operator action: verify secpol type enforcement and isolate external network interface (no destructive auto-kill executed)',
    );
  }

  return {
    verdict,
    severity,
    riskScore,
    indicators,
    safeResponseActions,
  };
}
