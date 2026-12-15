import crypto from 'node:crypto';
import { and, count, desc, eq } from 'drizzle-orm';
import { db } from './index.ts';
import {
  auditLogs,
  blockedUrls,
  incidents,
  organizations,
  qnxEvents,
  qnxNodes,
  quarantinedFiles,
  threatScans,
  users,
} from './schema.ts';
import type { OfflineExplanation, ThreatAnalysisResult } from '../shared/detectionEngine.ts';
import type { QnxAnalysisResult, QnxEventPayload } from '../shared/qnxAnalyzer.ts';

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function sha256Buffer(buf: Buffer | Uint8Array): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function getInitialAdminEmails(): Set<string> {
  const envList = (process.env['ADMIN_EMAILS'] ?? '')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
  return new Set(['achumalayil14@gmail.com', ...envList]);
}

export async function getOrCreateUserWithOrg(params: {
  uid: string;
  email: string;
  displayName?: string | null;
}) {
  try {
    // Ensure a default Enterprise organization exists
    const defaultSlug = 'cyber-clarity-hq';
    const [org] = await db
      .insert(organizations)
      .values({
        name: 'Cyber Clarity Security Operations',
        slug: defaultSlug,
        plan: 'enterprise',
      })
      .onConflictDoUpdate({
        target: organizations.slug,
        set: { name: 'Cyber Clarity Security Operations' },
      })
      .returning();

    // Check if user already exists
    const existing = await db.select().from(users).where(eq(users.uid, params.uid)).limit(1);
    if (existing.length > 0) {
      const [updated] = await db
        .update(users)
        .set({
          email: params.email,
          displayName: params.displayName || existing[0].displayName,
        })
        .where(eq(users.uid, params.uid))
        .returning();
      return { user: updated, organization: org };
    }

    // Determine initial role: first user in org or listed admin email gets 'admin'
    const [{ totalUsers }] = await db
      .select({ totalUsers: count() })
      .from(users)
      .where(eq(users.organizationId, org.id));

    const isInitialAdmin =
      Number(totalUsers) === 0 || getInitialAdminEmails().has(params.email.toLowerCase());

    const [created] = await db
      .insert(users)
      .values({
        uid: params.uid,
        email: params.email,
        displayName: params.displayName || params.email.split('@')[0] || 'Security User',
        role: isInitialAdmin ? 'admin' : 'member',
        organizationId: org.id,
        workspaceMode: 'enterprise',
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: { email: params.email },
      })
      .returning();

    await recordAuditLog({
      organizationId: org.id,
      actorUserId: created.id,
      actorLabel: created.email,
      action: 'user.provisioned',
      resourceType: 'user',
      resourceId: String(created.id),
      metadata: { role: created.role },
    });

    return { user: created, organization: org };
  } catch (error) {
    console.error('Database user/org provisioning failed:', error);
    throw new Error('Failed to load user workspace profile.', { cause: error });
  }
}

export async function recordAuditLog(params: {
  organizationId: number;
  actorUserId?: number | null;
  actorLabel: string;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  outcome?: string;
  metadata?: Record<string, unknown>;
}) {
  try {
    await db.insert(auditLogs).values({
      organizationId: params.organizationId,
      actorUserId: params.actorUserId ?? null,
      actorLabel: params.actorLabel,
      action: params.action,
      resourceType: params.resourceType,
      resourceId: params.resourceId ?? null,
      outcome: params.outcome ?? 'success',
      metadataJson: JSON.stringify(params.metadata ?? {}),
    });
  } catch (error) {
    console.error('Audit log insert failed:', error);
    throw new Error('Failed to record security audit log.', { cause: error });
  }
}

export async function getActiveBlockedUrlPatterns(organizationId: number): Promise<string[]> {
  try {
    const rows = await db
      .select({ urlPattern: blockedUrls.urlPattern })
      .from(blockedUrls)
      .where(and(eq(blockedUrls.organizationId, organizationId), eq(blockedUrls.active, true)));
    return rows.map((r) => r.urlPattern);
  } catch (error) {
    console.error('Failed to read blocked URLs:', error);
    throw new Error('Failed to retrieve organization URL blocklist.', { cause: error });
  }
}

export async function persistThreatScanAndRespond(params: {
  userId: number;
  userEmail: string;
  organizationId: number;
  workspaceType: 'personal' | 'enterprise';
  analysis: ThreatAnalysisResult;
  aiExplanation?: OfflineExplanation | null;
}) {
  try {
    const { analysis, aiExplanation } = params;
    const isThreat = analysis.verdict === 'suspicious' || analysis.verdict === 'malicious';
    const shouldQuarantine = analysis.channel === 'attachment' && isThreat && Boolean(analysis.fileMetadata);

    const [scan] = await db
      .insert(threatScans)
      .values({
        userId: params.userId,
        organizationId: params.organizationId,
        workspaceType: params.workspaceType,
        channel: analysis.channel,
        targetLabel: analysis.targetLabel,
        rawExcerpt: analysis.rawExcerpt,
        verdict: analysis.verdict,
        severity: analysis.severity,
        riskScore: analysis.riskScore,
        analysisMode: aiExplanation?.source === 'gemini_ai' ? 'hybrid_gemini' : 'offline_local',
        indicatorsJson: JSON.stringify(analysis.indicators),
        aiExplanationJson: JSON.stringify(aiExplanation ?? analysis.offlineExplanation),
        quarantined: shouldQuarantine,
        fileSha256: analysis.fileMetadata?.sha256 ?? null,
      })
      .returning();

    const automatedActions: string[] = [];
    let createdIncident = null;
    let quarantinedRecord = null;

    if (shouldQuarantine && analysis.fileMetadata) {
      const qRef = `QRN-${Date.now()}-${analysis.fileMetadata.sha256.slice(0, 10)}`;
      const [qRow] = await db
        .insert(quarantinedFiles)
        .values({
          scanId: scan.id,
          organizationId: params.organizationId,
          userId: params.userId,
          originalFilename: analysis.fileMetadata.filename,
          mimeType: analysis.fileMetadata.mimeType,
          sizeBytes: analysis.fileMetadata.sizeBytes,
          sha256: analysis.fileMetadata.sha256,
          magicBytesHex: analysis.fileMetadata.magicBytesHex,
          entropy: analysis.fileMetadata.entropy,
          status: 'quarantined',
          quarantineRef: qRef,
        })
        .returning();
      quarantinedRecord = qRow;
      automatedActions.push(`Quarantined attachment "${analysis.fileMetadata.filename}" (${qRef}) — non-executable isolation`);
    }

    // Safe automated URL blocking for high-confidence malicious URLs
    if (analysis.verdict === 'malicious' && analysis.extractedUrls.length > 0) {
      const targetUrl = analysis.extractedUrls[0];
      let hostPattern = targetUrl;
      try {
        const parsed = new URL(/^https?:\/\//i.test(targetUrl) ? targetUrl : `http://${targetUrl}`);
        hostPattern = parsed.hostname || targetUrl;
      } catch {
        hostPattern = targetUrl.slice(0, 100);
      }

      const existingBlock = await db
        .select()
        .from(blockedUrls)
        .where(
          and(
            eq(blockedUrls.organizationId, params.organizationId),
            eq(blockedUrls.urlPattern, hostPattern),
          ),
        )
        .limit(1);

      if (existingBlock.length === 0) {
        await db.insert(blockedUrls).values({
          organizationId: params.organizationId,
          urlPattern: hostPattern,
          reason: `Auto-blocked from ${analysis.channel} threat scan #${scan.id} (score ${analysis.riskScore}/100)`,
          addedByUserId: params.userId,
          active: true,
        });
        automatedActions.push(`Added "${hostPattern}" to organization URL blocklist (reversible by admin)`);
      }
    }

    if (isThreat) {
      if (analysis.channel === 'email' || analysis.channel === 'sms') {
        automatedActions.push(`Flagged ${analysis.channel.toUpperCase()} message as ${analysis.verdict}`);
      }
      automatedActions.push('Generated automatic incident report and notified security administrators');

      const [inc] = await db
        .insert(incidents)
        .values({
          scanId: scan.id,
          organizationId: params.organizationId,
          reportedByUserId: params.userId,
          workspaceType: params.workspaceType,
          title: `[${analysis.channel.toUpperCase()}] ${analysis.targetLabel}`.slice(0, 140),
          channel: analysis.channel,
          severity: analysis.severity,
          status: 'open',
          automatedActionsJson: JSON.stringify(automatedActions),
          adminNotified: true,
        })
        .returning();
      createdIncident = inc;
    }

    await recordAuditLog({
      organizationId: params.organizationId,
      actorUserId: params.userId,
      actorLabel: params.userEmail,
      action: isThreat ? 'threat.detected_and_responded' : 'threat.scan_completed',
      resourceType: 'threat_scan',
      resourceId: String(scan.id),
      metadata: {
        channel: analysis.channel,
        verdict: analysis.verdict,
        severity: analysis.severity,
        riskScore: analysis.riskScore,
        incidentId: createdIncident?.id ?? null,
        automatedActions,
      },
    });

    return {
      scan,
      incident: createdIncident,
      quarantinedFile: quarantinedRecord,
      automatedActions,
    };
  } catch (error) {
    console.error('Failed to persist threat scan:', error);
    throw new Error('Failed to save scan results to database.', { cause: error });
  }
}

export async function getDashboardOverview(params: {
  userId: number;
  organizationId: number;
  role: string;
  workspaceMode: 'personal' | 'enterprise';
}) {
  try {
    const canViewOrgWide =
      params.workspaceMode === 'enterprise' &&
      (params.role === 'admin' || params.role === 'analyst');

    const scanWhere = canViewOrgWide
      ? eq(threatScans.organizationId, params.organizationId)
      : and(eq(threatScans.organizationId, params.organizationId), eq(threatScans.userId, params.userId));

    const incidentWhere = canViewOrgWide
      ? eq(incidents.organizationId, params.organizationId)
      : and(eq(incidents.organizationId, params.organizationId), eq(incidents.reportedByUserId, params.userId));

    const [scans, incList, blockedList, quarantineList, nodesList, qnxEvtList, auditList, memberList] =
      await Promise.all([
        db.select().from(threatScans).where(scanWhere).orderBy(desc(threatScans.createdAt)).limit(60),
        db.select().from(incidents).where(incidentWhere).orderBy(desc(incidents.createdAt)).limit(50),
        db
          .select()
          .from(blockedUrls)
          .where(eq(blockedUrls.organizationId, params.organizationId))
          .orderBy(desc(blockedUrls.createdAt))
          .limit(50),
        db
          .select()
          .from(quarantinedFiles)
          .where(
            canViewOrgWide
              ? eq(quarantinedFiles.organizationId, params.organizationId)
              : and(
                  eq(quarantinedFiles.organizationId, params.organizationId),
                  eq(quarantinedFiles.userId, params.userId),
                ),
          )
          .orderBy(desc(quarantinedFiles.createdAt))
          .limit(50),
        canViewOrgWide
          ? db
              .select({
                id: qnxNodes.id,
                nodeId: qnxNodes.nodeId,
                hostname: qnxNodes.hostname,
                qnxVersion: qnxNodes.qnxVersion,
                architecture: qnxNodes.architecture,
                status: qnxNodes.status,
                lastSeenAt: qnxNodes.lastSeenAt,
                createdAt: qnxNodes.createdAt,
              })
              .from(qnxNodes)
              .where(eq(qnxNodes.organizationId, params.organizationId))
              .orderBy(desc(qnxNodes.createdAt))
          : Promise.resolve([]),
        canViewOrgWide
          ? db
              .select()
              .from(qnxEvents)
              .where(eq(qnxEvents.organizationId, params.organizationId))
              .orderBy(desc(qnxEvents.createdAt))
              .limit(40)
          : Promise.resolve([]),
        db
          .select()
          .from(auditLogs)
          .where(
            canViewOrgWide
              ? eq(auditLogs.organizationId, params.organizationId)
              : and(
                  eq(auditLogs.organizationId, params.organizationId),
                  eq(auditLogs.actorUserId, params.userId),
                ),
          )
          .orderBy(desc(auditLogs.createdAt))
          .limit(80),
        canViewOrgWide
          ? db
              .select({
                id: users.id,
                email: users.email,
                displayName: users.displayName,
                role: users.role,
                createdAt: users.createdAt,
              })
              .from(users)
              .where(eq(users.organizationId, params.organizationId))
              .orderBy(desc(users.createdAt))
          : Promise.resolve([]),
      ]);

    return {
      scans,
      incidents: incList,
      blockedUrls: blockedList,
      quarantinedFiles: quarantineList,
      qnxNodes: nodesList,
      qnxEvents: qnxEvtList,
      auditLogs: auditList,
      members: memberList,
    };
  } catch (error) {
    console.error('Failed to fetch dashboard overview:', error);
    throw new Error('Failed to load workspace security data.', { cause: error });
  }
}

export async function updateIncidentStatus(params: {
  incidentId: number;
  organizationId: number;
  actorUserId: number;
  actorEmail: string;
  status: 'open' | 'investigating' | 'contained' | 'resolved';
  resolutionNotes?: string;
}) {
  try {
    const [updated] = await db
      .update(incidents)
      .set({
        status: params.status,
        resolutionNotes: params.resolutionNotes ?? null,
        updatedAt: new Date(),
      })
      .where(and(eq(incidents.id, params.incidentId), eq(incidents.organizationId, params.organizationId)))
      .returning();

    if (!updated) return null;

    await recordAuditLog({
      organizationId: params.organizationId,
      actorUserId: params.actorUserId,
      actorLabel: params.actorEmail,
      action: 'incident.status_updated',
      resourceType: 'incident',
      resourceId: String(updated.id),
      metadata: { status: params.status, resolutionNotes: params.resolutionNotes },
    });

    return updated;
  } catch (error) {
    console.error('Incident status update failed:', error);
    throw new Error('Failed to update incident status.', { cause: error });
  }
}

export async function updateQuarantineStatus(params: {
  fileId: number;
  organizationId: number;
  actorUserId: number;
  actorEmail: string;
  status: 'quarantined' | 'released' | 'archived';
}) {
  try {
    const [updated] = await db
      .update(quarantinedFiles)
      .set({ status: params.status })
      .where(
        and(eq(quarantinedFiles.id, params.fileId), eq(quarantinedFiles.organizationId, params.organizationId)),
      )
      .returning();

    if (!updated) return null;

    await recordAuditLog({
      organizationId: params.organizationId,
      actorUserId: params.actorUserId,
      actorLabel: params.actorEmail,
      action: `quarantine.${params.status}`,
      resourceType: 'quarantined_file',
      resourceId: String(updated.id),
      metadata: { filename: updated.originalFilename, sha256: updated.sha256 },
    });

    return updated;
  } catch (error) {
    console.error('Quarantine status update failed:', error);
    throw new Error('Failed to update quarantined file status.', { cause: error });
  }
}

export async function toggleBlockedUrl(params: {
  blockId: number;
  organizationId: number;
  actorUserId: number;
  actorEmail: string;
  active: boolean;
}) {
  try {
    const [updated] = await db
      .update(blockedUrls)
      .set({ active: params.active })
      .where(and(eq(blockedUrls.id, params.blockId), eq(blockedUrls.organizationId, params.organizationId)))
      .returning();

    if (!updated) return null;

    await recordAuditLog({
      organizationId: params.organizationId,
      actorUserId: params.actorUserId,
      actorLabel: params.actorEmail,
      action: params.active ? 'blocklist.enabled' : 'blocklist.disabled',
      resourceType: 'blocked_url',
      resourceId: String(updated.id),
      metadata: { urlPattern: updated.urlPattern },
    });

    return updated;
  } catch (error) {
    console.error('Blocked URL toggle failed:', error);
    throw new Error('Failed to update URL blocklist entry.', { cause: error });
  }
}

export async function addBlockedUrl(params: {
  organizationId: number;
  actorUserId: number;
  actorEmail: string;
  urlPattern: string;
  reason: string;
}) {
  try {
    const [created] = await db
      .insert(blockedUrls)
      .values({
        organizationId: params.organizationId,
        urlPattern: params.urlPattern.trim(),
        reason: params.reason.trim(),
        addedByUserId: params.actorUserId,
        active: true,
      })
      .returning();

    await recordAuditLog({
      organizationId: params.organizationId,
      actorUserId: params.actorUserId,
      actorLabel: params.actorEmail,
      action: 'blocklist.added',
      resourceType: 'blocked_url',
      resourceId: String(created.id),
      metadata: { urlPattern: created.urlPattern },
    });

    return created;
  } catch (error) {
    console.error('Add blocked URL failed:', error);
    throw new Error('Failed to add URL to blocklist.', { cause: error });
  }
}

export async function updateMemberRole(params: {
  targetUserId: number;
  organizationId: number;
  actorUserId: number;
  actorEmail: string;
  role: 'admin' | 'analyst' | 'member';
}) {
  try {
    // Prevent locking out the organization by demoting its last remaining administrator
    const existing = await db
      .select({ id: users.id, role: users.role })
      .from(users)
      .where(and(eq(users.id, params.targetUserId), eq(users.organizationId, params.organizationId)))
      .limit(1);

    if (existing.length === 0) return null;

    if (existing[0].role === 'admin' && params.role !== 'admin') {
      const [{ adminCount }] = await db
        .select({ adminCount: count() })
        .from(users)
        .where(and(eq(users.organizationId, params.organizationId), eq(users.role, 'admin')));
      if (Number(adminCount) <= 1) {
        throw new Error('Cannot demote the last remaining administrator in this organization.');
      }
    }

    const [updated] = await db
      .update(users)
      .set({ role: params.role })
      .where(and(eq(users.id, params.targetUserId), eq(users.organizationId, params.organizationId)))
      .returning({
        id: users.id,
        email: users.email,
        displayName: users.displayName,
        role: users.role,
      });

    if (!updated) return null;

    await recordAuditLog({
      organizationId: params.organizationId,
      actorUserId: params.actorUserId,
      actorLabel: params.actorEmail,
      action: 'rbac.role_updated',
      resourceType: 'user',
      resourceId: String(updated.id),
      metadata: { targetEmail: updated.email, newRole: params.role },
    });

    return updated;
  } catch (error) {
    if (error instanceof Error && error.message.includes('last remaining administrator')) {
      throw error;
    }
    console.error('Role update failed:', error);
    throw new Error('Failed to update member role.', { cause: error });
  }
}

export async function updateUserWorkspaceMode(userId: number, workspaceMode: 'personal' | 'enterprise') {
  try {
    const [updated] = await db
      .update(users)
      .set({ workspaceMode })
      .where(eq(users.id, userId))
      .returning();
    return updated;
  } catch (error) {
    console.error('Workspace mode update failed:', error);
    throw new Error('Failed to switch workspace mode.', { cause: error });
  }
}

export async function registerQnxNode(params: {
  organizationId: number;
  actorUserId: number;
  actorEmail: string;
  nodeId: string;
  hostname: string;
  qnxVersion: string;
  architecture: string;
}) {
  try {
    const cleanNodeId = params.nodeId.trim();
    const existing = await db
      .select({ id: qnxNodes.id, organizationId: qnxNodes.organizationId })
      .from(qnxNodes)
      .where(eq(qnxNodes.nodeId, cleanNodeId))
      .limit(1);

    // Strictly isolate QNX node ownership across organizations (prevent cross-org token takeover)
    if (existing.length > 0 && existing[0].organizationId !== params.organizationId) {
      throw new Error('CONFLICT: Node ID is already registered to another organization.');
    }

    const rawToken = `qnx_${crypto.randomBytes(24).toString('hex')}`;
    const tokenHash = hashToken(rawToken);

    const [node] =
      existing.length > 0
        ? await db
            .update(qnxNodes)
            .set({
              hostname: params.hostname.trim(),
              qnxVersion: params.qnxVersion.trim() || 'QNX Neutrino RTOS 8.0',
              architecture: params.architecture.trim() || 'aarch64le',
              tokenHash,
            })
            .where(and(eq(qnxNodes.id, existing[0].id), eq(qnxNodes.organizationId, params.organizationId)))
            .returning({
              id: qnxNodes.id,
              nodeId: qnxNodes.nodeId,
              hostname: qnxNodes.hostname,
              qnxVersion: qnxNodes.qnxVersion,
              architecture: qnxNodes.architecture,
              status: qnxNodes.status,
              lastSeenAt: qnxNodes.lastSeenAt,
              createdAt: qnxNodes.createdAt,
            })
        : await db
            .insert(qnxNodes)
            .values({
              organizationId: params.organizationId,
              nodeId: cleanNodeId,
              hostname: params.hostname.trim(),
              qnxVersion: params.qnxVersion.trim() || 'QNX Neutrino RTOS 8.0',
              architecture: params.architecture.trim() || 'aarch64le',
              tokenHash,
              status: 'registered',
            })
            .returning({
              id: qnxNodes.id,
              nodeId: qnxNodes.nodeId,
              hostname: qnxNodes.hostname,
              qnxVersion: qnxNodes.qnxVersion,
              architecture: qnxNodes.architecture,
              status: qnxNodes.status,
              lastSeenAt: qnxNodes.lastSeenAt,
              createdAt: qnxNodes.createdAt,
            });

    await recordAuditLog({
      organizationId: params.organizationId,
      actorUserId: params.actorUserId,
      actorLabel: params.actorEmail,
      action: existing.length > 0 ? 'qnx.node_token_rotated' : 'qnx.node_registered',
      resourceType: 'qnx_node',
      resourceId: node.nodeId,
      metadata: { hostname: node.hostname, architecture: node.architecture },
    });

    return { node, deviceToken: rawToken };
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('CONFLICT:')) {
      throw error;
    }
    console.error('QNX node registration failed:', error);
    throw new Error('Failed to register QNX 8.0 node.', { cause: error });
  }
}

export async function revokeQnxNode(params: {
  nodeId: string;
  organizationId: number;
  actorUserId: number;
  actorEmail: string;
}) {
  try {
    const [deleted] = await db
      .delete(qnxNodes)
      .where(and(eq(qnxNodes.nodeId, params.nodeId), eq(qnxNodes.organizationId, params.organizationId)))
      .returning({ id: qnxNodes.id, nodeId: qnxNodes.nodeId });

    if (!deleted) return null;

    await recordAuditLog({
      organizationId: params.organizationId,
      actorUserId: params.actorUserId,
      actorLabel: params.actorEmail,
      action: 'qnx.node_revoked',
      resourceType: 'qnx_node',
      resourceId: deleted.nodeId,
      metadata: {},
    });

    return deleted;
  } catch (error) {
    console.error('QNX node revocation failed:', error);
    throw new Error('Failed to revoke QNX node.', { cause: error });
  }
}

export async function verifyQnxNodeToken(nodeId: string, rawToken: string) {
  try {
    const rows = await db.select().from(qnxNodes).where(eq(qnxNodes.nodeId, nodeId)).limit(1);
    if (rows.length === 0) return null;
    const node = rows[0];
    const incomingHash = hashToken(rawToken);
    const a = Buffer.from(node.tokenHash, 'hex');
    const b = Buffer.from(incomingHash, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return null;
    }
    return node;
  } catch (error) {
    console.error('QNX token verification error:', error);
    throw new Error('Failed to authenticate QNX node.', { cause: error });
  }
}

export async function ingestQnxSecurityEvent(params: {
  node: typeof qnxNodes.$inferSelect;
  payload: QnxEventPayload;
  analysis: QnxAnalysisResult;
  reporterUserId?: number;
}) {
  try {
    const isThreat = params.analysis.verdict !== 'safe';

    await db
      .update(qnxNodes)
      .set({
        lastSeenAt: new Date(),
        status: isThreat ? 'alert' : 'active',
      })
      .where(eq(qnxNodes.id, params.node.id));

    // Find an org admin to associate incident ownership if automated ingest
    let ownerUserId = params.reporterUserId;
    if (!ownerUserId) {
      const orgUsers = await db
        .select({ id: users.id })
        .from(users)
        .where(eq(users.organizationId, params.node.organizationId))
        .limit(1);
      ownerUserId = orgUsers[0]?.id;
    }

    let createdIncident = null;
    if (isThreat && ownerUserId) {
      const [inc] = await db
        .insert(incidents)
        .values({
          organizationId: params.node.organizationId,
          reportedByUserId: ownerUserId,
          workspaceType: 'enterprise',
          title: `[QNX 8.0 / ${params.node.nodeId}] ${params.payload.eventType}: ${params.payload.processName ?? 'system'}`.slice(
            0,
            140,
          ),
          channel: 'qnx_event',
          severity: params.analysis.severity,
          status: 'open',
          automatedActionsJson: JSON.stringify(params.analysis.safeResponseActions),
          adminNotified: true,
        })
        .returning();
      createdIncident = inc;
    }

    const [evt] = await db
      .insert(qnxEvents)
      .values({
        nodeId: params.node.nodeId,
        organizationId: params.node.organizationId,
        eventType: params.payload.eventType,
        severity: params.analysis.severity,
        pid: params.payload.pid ?? null,
        processName: params.payload.processName ?? null,
        details: params.payload.details,
        ruleMatchesJson: JSON.stringify(params.analysis.indicators),
        incidentId: createdIncident?.id ?? null,
      })
      .returning();

    await recordAuditLog({
      organizationId: params.node.organizationId,
      actorUserId: ownerUserId ?? null,
      actorLabel: `qnx-agent:${params.node.nodeId}`,
      action: isThreat ? 'qnx.threat_ingested' : 'qnx.event_ingested',
      resourceType: 'qnx_event',
      resourceId: String(evt.id),
      metadata: {
        eventType: params.payload.eventType,
        severity: params.analysis.severity,
        riskScore: params.analysis.riskScore,
        incidentId: createdIncident?.id ?? null,
      },
    });

    return { event: evt, incident: createdIncident };
  } catch (error) {
    console.error('QNX event persistence failed:', error);
    throw new Error('Failed to store QNX security event.', { cause: error });
  }
}

export async function updateScanAiExplanation(params: {
  scanId: number;
  organizationId: number;
  userId: number;
  role: string;
  explanation: OfflineExplanation;
}) {
  try {
    const isPrivileged = params.role === 'admin' || params.role === 'analyst';
    const whereClause = isPrivileged
      ? and(eq(threatScans.id, params.scanId), eq(threatScans.organizationId, params.organizationId))
      : and(
          eq(threatScans.id, params.scanId),
          eq(threatScans.organizationId, params.organizationId),
          eq(threatScans.userId, params.userId),
        );

    const [updated] = await db
      .update(threatScans)
      .set({
        aiExplanationJson: JSON.stringify(params.explanation),
        analysisMode: 'hybrid_gemini',
      })
      .where(whereClause)
      .returning();
    return updated;
  } catch (error) {
    console.error('Failed to attach AI explanation to scan:', error);
    throw new Error('Failed to save AI explanation.', { cause: error });
  }
}
