import type {
  DetectionIndicator,
  OfflineExplanation,
  ThreatChannel,
  ThreatSeverity,
  ThreatVerdict,
} from '../shared/detectionEngine.ts';

export interface UserProfile {
  id: number;
  uid: string;
  email: string;
  displayName: string;
  role: 'admin' | 'analyst' | 'member';
  organizationId: number;
  workspaceMode: 'personal' | 'enterprise';
}

export interface OrganizationProfile {
  id: number;
  name: string;
  slug: string;
  plan: string;
}

export interface PersistedScan {
  id: number;
  userId: number;
  organizationId: number;
  workspaceType: 'personal' | 'enterprise';
  channel: ThreatChannel;
  targetLabel: string;
  rawExcerpt: string;
  verdict: ThreatVerdict;
  severity: ThreatSeverity;
  riskScore: number;
  analysisMode: 'offline_local' | 'hybrid_gemini';
  indicatorsJson: string;
  aiExplanationJson: string | null;
  quarantined: boolean;
  fileSha256: string | null;
  createdAt: string;
  isLocalOnly?: boolean;
}

export interface PersistedIncident {
  id: number;
  scanId: number | null;
  organizationId: number;
  reportedByUserId: number;
  workspaceType: string;
  title: string;
  channel: string;
  severity: ThreatSeverity;
  status: 'open' | 'investigating' | 'contained' | 'resolved';
  automatedActionsJson: string;
  adminNotified: boolean;
  resolutionNotes: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface BlockedUrlEntry {
  id: number;
  organizationId: number;
  urlPattern: string;
  reason: string;
  active: boolean;
  createdAt: string;
}

export interface QuarantinedFileEntry {
  id: number;
  scanId: number | null;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  magicBytesHex: string;
  entropy: number;
  status: 'quarantined' | 'released' | 'archived';
  quarantineRef: string;
  createdAt: string;
}

export interface QnxNodeEntry {
  id: number;
  nodeId: string;
  hostname: string;
  qnxVersion: string;
  architecture: string;
  status: string;
  lastSeenAt: string | null;
  createdAt: string;
}

export interface QnxEventEntry {
  id: number;
  nodeId: string;
  eventType: string;
  severity: ThreatSeverity;
  pid: number | null;
  processName: string | null;
  details: string;
  ruleMatchesJson: string;
  incidentId: number | null;
  createdAt: string;
}

export interface AuditLogEntry {
  id: number;
  actorLabel: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  outcome: string;
  metadataJson: string;
  createdAt: string;
  isLocalOnly?: boolean;
}

export interface OrgMember {
  id: number;
  email: string;
  displayName: string;
  role: 'admin' | 'analyst' | 'member';
  createdAt: string;
}

export interface DashboardPayload {
  user: UserProfile;
  organization: OrganizationProfile;
  workspaceMode: 'personal' | 'enterprise';
  geminiConfigured: boolean;
  scans: PersistedScan[];
  incidents: PersistedIncident[];
  blockedUrls: BlockedUrlEntry[];
  quarantinedFiles: QuarantinedFileEntry[];
  qnxNodes: QnxNodeEntry[];
  qnxEvents: QnxEventEntry[];
  auditLogs: AuditLogEntry[];
  members: OrgMember[];
}

export function safeParseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function parseIndicators(raw: string): DetectionIndicator[] {
  return safeParseJson<DetectionIndicator[]>(raw, []);
}

export function parseExplanation(raw: string | null): OfflineExplanation | null {
  return safeParseJson<OfflineExplanation | null>(raw, null);
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}
