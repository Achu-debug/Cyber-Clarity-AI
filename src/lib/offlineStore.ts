import type { AuditLogEntry, PersistedScan } from './types.ts';
import type { ThreatAnalysisResult } from '../shared/detectionEngine.ts';

const SCANS_KEY = 'cyber_clarity_offline_scans_v1';
const AUDIT_KEY = 'cyber_clarity_offline_audit_v1';

export function loadOfflineScans(): PersistedScan[] {
  try {
    const raw = localStorage.getItem(SCANS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function loadOfflineAuditLogs(): AuditLogEntry[] {
  try {
    const raw = localStorage.getItem(AUDIT_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveOfflineScan(
  analysis: ThreatAnalysisResult,
  workspaceType: 'personal' | 'enterprise',
): { scan: PersistedScan; audit: AuditLogEntry } {
  const now = new Date().toISOString();
  const id = -Date.now();
  const scan: PersistedScan = {
    id,
    userId: 0,
    organizationId: 0,
    workspaceType,
    channel: analysis.channel,
    targetLabel: analysis.targetLabel,
    rawExcerpt: analysis.rawExcerpt,
    verdict: analysis.verdict,
    severity: analysis.severity,
    riskScore: analysis.riskScore,
    analysisMode: 'offline_local',
    indicatorsJson: JSON.stringify(analysis.indicators),
    aiExplanationJson: JSON.stringify(analysis.offlineExplanation),
    quarantined: analysis.channel === 'attachment' && analysis.verdict !== 'safe',
    fileSha256: analysis.fileMetadata?.sha256 ?? null,
    createdAt: now,
    isLocalOnly: true,
  };

  const existingScans = loadOfflineScans();
  localStorage.setItem(SCANS_KEY, JSON.stringify([scan, ...existingScans].slice(0, 50)));

  const audit: AuditLogEntry = {
    id,
    actorLabel: 'local-offline-user',
    action: analysis.verdict === 'safe' ? 'offline.scan_completed' : 'offline.threat_detected',
    resourceType: 'local_scan',
    resourceId: String(Math.abs(id)),
    outcome: 'success',
    metadataJson: JSON.stringify({
      channel: analysis.channel,
      verdict: analysis.verdict,
      severity: analysis.severity,
      riskScore: analysis.riskScore,
    }),
    createdAt: now,
    isLocalOnly: true,
  };

  const existingAudit = loadOfflineAuditLogs();
  localStorage.setItem(AUDIT_KEY, JSON.stringify([audit, ...existingAudit].slice(0, 100)));

  return { scan, audit };
}

export function clearOfflineHistory() {
  localStorage.removeItem(SCANS_KEY);
  localStorage.removeItem(AUDIT_KEY);
}

export async function sha256BytesBrowser(bytes: Uint8Array): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const buffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
    const digest = await crypto.subtle.digest('SHA-256', buffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  // Deterministic fallback if Web Crypto subtle is unavailable in insecure HTTP context
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < bytes.length; i++) {
    h1 = Math.imul(h1 ^ bytes[i], 2654435761);
    h2 = Math.imul(h2 ^ bytes[i], 1597334677);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}`.repeat(4);
}
