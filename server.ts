import 'dotenv/config';
import express from 'express';
import multer from 'multer';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { requireAuth, type AuthRequest } from './src/middleware/auth.ts';
import {
  addBlockedUrl,
  getActiveBlockedUrlPatterns,
  getDashboardOverview,
  getOrCreateUserWithOrg,
  ingestQnxSecurityEvent,
  persistThreatScanAndRespond,
  registerQnxNode,
  revokeQnxNode,
  sha256Buffer,
  toggleBlockedUrl,
  updateIncidentStatus,
  updateMemberRole,
  updateQuarantineStatus,
  updateScanAiExplanation,
  updateUserWorkspaceMode,
  verifyQnxNodeToken,
} from './src/db/repository.ts';
import {
  analyzeAttachment,
  analyzeEmail,
  analyzeSms,
  analyzeUrl,
  type OfflineExplanation,
} from './src/shared/detectionEngine.ts';
import { analyzeQnxEvent, type QnxEventType } from './src/shared/qnxAnalyzer.ts';
import { runEvaluationSuite } from './src/shared/evaluationDataset.ts';
import { generateAiThreatExplanation, generateCyberAssistantReply } from './src/lib/gemini.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));

// Defensive HTTP response headers (iframe-compatible & Google popup-compatible)
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  next();
});

// Bounded in-memory sliding-window rate limiter for device ingest & AI routes
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
function createRateLimiter(bucketPrefix: string, maxRequests: number, windowMs: number) {
  return (req: express.Request, res: express.Response, next: express.NextFunction): void => {
    const now = Date.now();
    if (rateBuckets.size > 5000) {
      for (const [k, v] of rateBuckets) {
        if (v.resetAt <= now) rateBuckets.delete(k);
      }
    }
    const key = `${bucketPrefix}:${req.ip || 'unknown'}`;
    const entry = rateBuckets.get(key);
    if (!entry || entry.resetAt <= now) {
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    if (entry.count >= maxRequests) {
      res.status(429).json({ error: 'Too many requests. Please wait before retrying.' });
      return;
    }
    entry.count += 1;
    next();
  };
}

const qnxIngestLimiter = createRateLimiter('qnx_ingest', 60, 60_000);
const aiLimiter = createRateLimiter('ai_api', 30, 60_000);

// Safe in-memory Multer storage: suspicious uploaded attachments are NEVER written to executable disk paths
const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 10 * 1024 * 1024, // 10 MB cap
    files: 1,
  },
});

const emailScanSchema = z.object({
  sender: z.string().min(1).max(320),
  replyTo: z.string().max(320).optional(),
  subject: z.string().min(1).max(400),
  body: z.string().min(1).max(20000),
  workspaceType: z.enum(['personal', 'enterprise']).default('personal'),
  useGemini: z.boolean().default(true),
});

const smsScanSchema = z.object({
  sender: z.string().min(1).max(120),
  message: z.string().min(1).max(4000),
  workspaceType: z.enum(['personal', 'enterprise']).default('personal'),
  useGemini: z.boolean().default(true),
});

const urlScanSchema = z.object({
  url: z.string().min(3).max(2048),
  workspaceType: z.enum(['personal', 'enterprise']).default('personal'),
  useGemini: z.boolean().default(true),
});

const qnxNodeRegisterSchema = z.object({
  nodeId: z
    .string()
    .min(3)
    .max(64)
    .regex(/^[a-zA-Z0-9._-]+$/, 'Node ID may only contain letters, digits, dots, underscores, and hyphens'),
  hostname: z.string().min(1).max(128),
  qnxVersion: z.string().max(80).default('QNX Neutrino RTOS 8.0'),
  architecture: z.enum(['aarch64le', 'x86_64']).default('aarch64le'),
});

const qnxIngestSchema = z.object({
  eventType: z.enum([
    'proc_anomaly',
    'unauthorized_uid_change',
    'slog2_alert',
    'secpol_violation',
    'ipc_flood',
    'fs_integrity',
  ]),
  pid: z.number().int().min(0).max(9999999).optional(),
  processName: z.string().max(128).optional(),
  ruid: z.number().int().min(0).optional(),
  euid: z.number().int().min(0).optional(),
  binaryPath: z.string().max(512).optional(),
  secpolType: z.string().max(128).optional(),
  ipcRatePerSec: z.number().int().min(0).optional(),
  details: z.string().min(3).max(2000),
  timestamp: z.string().max(64).optional(),
});

// Public health & benchmark evaluation endpoints (deterministic, no PII)
app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'cyber-clarity-ai',
    geminiConfigured: Boolean(process.env['GEMINI_API_KEY']),
    timestamp: new Date().toISOString(),
  });
});

app.get('/api/evaluation/run', (_req, res) => {
  const report = runEvaluationSuite();
  res.json(report);
});

// Authenticated user & workspace bootstrap
app.get('/api/me', requireAuth, async (req: AuthRequest, res) => {
  try {
    const uid = req.user!.uid;
    const email = req.user!.email ?? 'unknown@user';
    const displayName = req.user!.name ?? null;
    const { user, organization } = await getOrCreateUserWithOrg({ uid, email, displayName });
    res.json({ user, organization });
  } catch (error) {
    console.error('/api/me error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load profile' });
  }
});

app.patch('/api/me/workspace', requireAuth, async (req: AuthRequest, res) => {
  try {
    const parsed = z.object({ workspaceMode: z.enum(['personal', 'enterprise']) }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid workspace mode' });
      return;
    }
    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });
    const updated = await updateUserWorkspaceMode(user.id, parsed.data.workspaceMode);
    res.json({ user: updated });
  } catch (error) {
    console.error('/api/me/workspace error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update workspace mode' });
  }
});

// Unified workspace overview
app.get('/api/dashboard', requireAuth, async (req: AuthRequest, res) => {
  try {
    const { user, organization } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });
    const modeQuery = req.query.mode === 'personal' || req.query.mode === 'enterprise'
      ? req.query.mode
      : (user.workspaceMode as 'personal' | 'enterprise');

    const overview = await getDashboardOverview({
      userId: user.id,
      organizationId: user.organizationId,
      role: user.role,
      workspaceMode: modeQuery,
    });

    res.json({
      user,
      organization,
      workspaceMode: modeQuery,
      geminiConfigured: Boolean(process.env['GEMINI_API_KEY']),
      ...overview,
    });
  } catch (error) {
    console.error('/api/dashboard error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load dashboard' });
  }
});

// Multi-channel Threat Analysis Routes
app.post('/api/scans/email', requireAuth, async (req: AuthRequest, res) => {
  try {
    const parsed = emailScanSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid email scan input', details: parsed.error.flatten() });
      return;
    }
    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    const blockedPatterns = await getActiveBlockedUrlPatterns(user.organizationId);
    const analysis = analyzeEmail({
      sender: parsed.data.sender,
      replyTo: parsed.data.replyTo,
      subject: parsed.data.subject,
      body: parsed.data.body,
      blockedUrlPatterns: blockedPatterns,
    });

    let aiExplanation: OfflineExplanation | null = null;
    let aiWarning: string | null = null;
    if (parsed.data.useGemini && process.env['GEMINI_API_KEY']) {
      try {
        aiExplanation = await generateAiThreatExplanation({
          channel: 'email',
          targetLabel: analysis.targetLabel,
          rawExcerpt: analysis.rawExcerpt,
          verdict: analysis.verdict,
          severity: analysis.severity,
          riskScore: analysis.riskScore,
          indicators: analysis.indicators,
        });
      } catch (aiErr) {
        console.error('Gemini explanation unavailable for email scan:', aiErr);
        aiWarning = 'Cloud AI explanation was unavailable; local deterministic explanation was used.';
      }
    }

    const persisted = await persistThreatScanAndRespond({
      userId: user.id,
      userEmail: user.email,
      organizationId: user.organizationId,
      workspaceType: parsed.data.workspaceType,
      analysis,
      aiExplanation,
    });

    res.status(201).json({
      analysis,
      explanation: aiExplanation ?? analysis.offlineExplanation,
      aiWarning,
      ...persisted,
    });
  } catch (error) {
    console.error('/api/scans/email error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Email scan failed' });
  }
});

app.post('/api/scans/sms', requireAuth, async (req: AuthRequest, res) => {
  try {
    const parsed = smsScanSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid SMS scan input', details: parsed.error.flatten() });
      return;
    }
    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    const blockedPatterns = await getActiveBlockedUrlPatterns(user.organizationId);
    const analysis = analyzeSms({
      sender: parsed.data.sender,
      message: parsed.data.message,
      blockedUrlPatterns: blockedPatterns,
    });

    let aiExplanation: OfflineExplanation | null = null;
    let aiWarning: string | null = null;
    if (parsed.data.useGemini && process.env['GEMINI_API_KEY']) {
      try {
        aiExplanation = await generateAiThreatExplanation({
          channel: 'sms',
          targetLabel: analysis.targetLabel,
          rawExcerpt: analysis.rawExcerpt,
          verdict: analysis.verdict,
          severity: analysis.severity,
          riskScore: analysis.riskScore,
          indicators: analysis.indicators,
        });
      } catch (aiErr) {
        console.error('Gemini explanation unavailable for SMS scan:', aiErr);
        aiWarning = 'Cloud AI explanation was unavailable; local deterministic explanation was used.';
      }
    }

    const persisted = await persistThreatScanAndRespond({
      userId: user.id,
      userEmail: user.email,
      organizationId: user.organizationId,
      workspaceType: parsed.data.workspaceType,
      analysis,
      aiExplanation,
    });

    res.status(201).json({
      analysis,
      explanation: aiExplanation ?? analysis.offlineExplanation,
      aiWarning,
      ...persisted,
    });
  } catch (error) {
    console.error('/api/scans/sms error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'SMS scan failed' });
  }
});

app.post('/api/scans/url', requireAuth, async (req: AuthRequest, res) => {
  try {
    const parsed = urlScanSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid URL scan input', details: parsed.error.flatten() });
      return;
    }
    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    const blockedPatterns = await getActiveBlockedUrlPatterns(user.organizationId);
    // Security guarantee: NEVER fetches or visits the untrusted URL over the network — purely static lexical/structural inspection
    const analysis = analyzeUrl({
      url: parsed.data.url,
      blockedUrlPatterns: blockedPatterns,
    });

    let aiExplanation: OfflineExplanation | null = null;
    let aiWarning: string | null = null;
    if (parsed.data.useGemini && process.env['GEMINI_API_KEY']) {
      try {
        aiExplanation = await generateAiThreatExplanation({
          channel: 'url',
          targetLabel: analysis.targetLabel,
          rawExcerpt: analysis.rawExcerpt,
          verdict: analysis.verdict,
          severity: analysis.severity,
          riskScore: analysis.riskScore,
          indicators: analysis.indicators,
        });
      } catch (aiErr) {
        console.error('Gemini explanation unavailable for URL scan:', aiErr);
        aiWarning = 'Cloud AI explanation was unavailable; local deterministic explanation was used.';
      }
    }

    const persisted = await persistThreatScanAndRespond({
      userId: user.id,
      userEmail: user.email,
      organizationId: user.organizationId,
      workspaceType: parsed.data.workspaceType,
      analysis,
      aiExplanation,
    });

    res.status(201).json({
      analysis,
      explanation: aiExplanation ?? analysis.offlineExplanation,
      aiWarning,
      ...persisted,
    });
  } catch (error) {
    console.error('/api/scans/url error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'URL scan failed' });
  }
});

app.post('/api/scans/attachment', requireAuth, upload.single('file'), async (req: AuthRequest, res) => {
  try {
    if (!req.file) {
      res.status(400).json({ error: 'No attachment file was provided.' });
      return;
    }

    const workspaceType = req.body?.workspaceType === 'enterprise' ? 'enterprise' : 'personal';
    const useGemini = req.body?.useGemini !== 'false';

    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    // Safe static buffer inspection — file is held in memory only and NEVER executed
    const bytes = new Uint8Array(req.file.buffer);
    const sha256 = sha256Buffer(req.file.buffer);
    const safeFilename = path.basename(req.file.originalname || 'attachment.bin').slice(0, 180);

    const analysis = analyzeAttachment({
      filename: safeFilename,
      mimeType: req.file.mimetype || 'application/octet-stream',
      bytes,
      sha256,
    });

    let aiExplanation: OfflineExplanation | null = null;
    let aiWarning: string | null = null;
    if (useGemini && process.env['GEMINI_API_KEY']) {
      try {
        aiExplanation = await generateAiThreatExplanation({
          channel: 'attachment',
          targetLabel: analysis.targetLabel,
          rawExcerpt: analysis.rawExcerpt,
          verdict: analysis.verdict,
          severity: analysis.severity,
          riskScore: analysis.riskScore,
          indicators: analysis.indicators,
        });
      } catch (aiErr) {
        console.error('Gemini explanation unavailable for attachment scan:', aiErr);
        aiWarning = 'Cloud AI explanation was unavailable; local deterministic explanation was used.';
      }
    }

    const persisted = await persistThreatScanAndRespond({
      userId: user.id,
      userEmail: user.email,
      organizationId: user.organizationId,
      workspaceType,
      analysis,
      aiExplanation,
    });

    res.status(201).json({
      analysis,
      explanation: aiExplanation ?? analysis.offlineExplanation,
      aiWarning,
      ...persisted,
    });
  } catch (error) {
    console.error('/api/scans/attachment error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Attachment inspection failed' });
  }
});

// On-demand Gemini Threat Explanation refresh for an existing scan
app.post('/api/ai/explain', requireAuth, aiLimiter, async (req: AuthRequest, res) => {
  try {
    const schema = z.object({
      scanId: z.number().int().positive().optional(),
      channel: z.enum(['email', 'sms', 'url', 'attachment', 'qnx_event']),
      targetLabel: z.string().min(1).max(200),
      rawExcerpt: z.string().max(1500),
      verdict: z.enum(['safe', 'suspicious', 'malicious']),
      severity: z.enum(['low', 'medium', 'high', 'critical']),
      riskScore: z.number().min(0).max(100),
      indicators: z
        .array(
          z.object({
            id: z.string().max(80),
            category: z.enum([
              'phishing',
              'impersonation',
              'url_structure',
              'credential_harvest',
              'urgency_coercion',
              'file_signature',
              'macro_script',
              'entropy_obfuscation',
              'blocklist',
              'qnx_anomaly',
            ]),
            title: z.string().max(160),
            detail: z.string().max(500),
            weight: z.number().min(0).max(100),
          }),
        )
        .max(30),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid explanation request payload' });
      return;
    }

    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    const explanation = await generateAiThreatExplanation({
      channel: parsed.data.channel,
      targetLabel: parsed.data.targetLabel,
      rawExcerpt: parsed.data.rawExcerpt,
      verdict: parsed.data.verdict,
      severity: parsed.data.severity,
      riskScore: parsed.data.riskScore,
      indicators: parsed.data.indicators,
    });

    if (parsed.data.scanId) {
      await updateScanAiExplanation({
        scanId: parsed.data.scanId,
        organizationId: user.organizationId,
        userId: user.id,
        role: user.role,
        explanation,
      });
    }

    res.json({ explanation });
  } catch (error) {
    console.error('/api/ai/explain error:', error);
    res.status(502).json({
      error: error instanceof Error ? error.message : 'Gemini AI threat explanation failed',
    });
  }
});

// AI Cybersecurity Assistant Chat Route
app.post('/api/ai/chat', requireAuth, aiLimiter, async (req: AuthRequest, res) => {
  try {
    const schema = z.object({
      message: z.string().min(1).max(4000),
      workspaceMode: z.enum(['personal', 'enterprise']).default('personal'),
      history: z
        .array(
          z.object({
            role: z.enum(['user', 'assistant']),
            content: z.string().max(4000),
          }),
        )
        .max(20)
        .default([]),
      recentContextSummary: z.string().max(2000).optional(),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid chat message payload' });
      return;
    }

    const reply = await generateCyberAssistantReply({
      message: parsed.data.message,
      history: parsed.data.history,
      workspaceMode: parsed.data.workspaceMode,
      recentContextSummary: parsed.data.recentContextSummary,
    });

    res.json({ reply });
  } catch (error) {
    console.error('/api/ai/chat error:', error);
    res.status(502).json({
      error: error instanceof Error ? error.message : 'AI Cybersecurity Assistant request failed',
    });
  }
});

// Incident Management (RBAC: Admin or Analyst can update status)
app.patch('/api/incidents/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const incidentId = Number(req.params.id);
    if (!Number.isInteger(incidentId) || incidentId <= 0) {
      res.status(400).json({ error: 'Invalid incident ID' });
      return;
    }
    const parsed = z
      .object({
        status: z.enum(['open', 'investigating', 'contained', 'resolved']),
        resolutionNotes: z.string().max(1000).optional(),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid incident status update' });
      return;
    }

    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    if (user.role !== 'admin' && user.role !== 'analyst') {
      res.status(403).json({ error: 'Forbidden: Only security administrators or analysts can update incidents.' });
      return;
    }

    const updated = await updateIncidentStatus({
      incidentId,
      organizationId: user.organizationId,
      actorUserId: user.id,
      actorEmail: user.email,
      status: parsed.data.status,
      resolutionNotes: parsed.data.resolutionNotes,
    });

    if (!updated) {
      res.status(404).json({ error: 'Incident not found in your organization.' });
      return;
    }

    res.json({ incident: updated });
  } catch (error) {
    console.error('PATCH /api/incidents/:id error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update incident' });
  }
});

// Quarantine Vault Management (RBAC: Admin or Analyst)
app.patch('/api/quarantine/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const fileId = Number(req.params.id);
    if (!Number.isInteger(fileId) || fileId <= 0) {
      res.status(400).json({ error: 'Invalid quarantine file ID' });
      return;
    }
    const parsed = z.object({ status: z.enum(['quarantined', 'released', 'archived']) }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid quarantine status' });
      return;
    }

    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    if (user.role !== 'admin' && user.role !== 'analyst') {
      res.status(403).json({ error: 'Forbidden: Administrator or analyst role required to modify quarantine items.' });
      return;
    }

    const updated = await updateQuarantineStatus({
      fileId,
      organizationId: user.organizationId,
      actorUserId: user.id,
      actorEmail: user.email,
      status: parsed.data.status,
    });

    if (!updated) {
      res.status(404).json({ error: 'Quarantined file record not found.' });
      return;
    }

    res.json({ quarantinedFile: updated });
  } catch (error) {
    console.error('PATCH /api/quarantine/:id error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update quarantine record' });
  }
});

// Organization URL Blocklist Management (RBAC: Admin or Analyst)
app.post('/api/blocklist', requireAuth, async (req: AuthRequest, res) => {
  try {
    const parsed = z
      .object({
        urlPattern: z.string().min(3).max(300),
        reason: z.string().min(3).max(400),
      })
      .safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid URL blocklist entry' });
      return;
    }

    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    if (user.role !== 'admin' && user.role !== 'analyst') {
      res.status(403).json({ error: 'Forbidden: Administrator or analyst role required.' });
      return;
    }

    const created = await addBlockedUrl({
      organizationId: user.organizationId,
      actorUserId: user.id,
      actorEmail: user.email,
      urlPattern: parsed.data.urlPattern,
      reason: parsed.data.reason,
    });
    res.status(201).json({ blockedUrl: created });
  } catch (error) {
    console.error('POST /api/blocklist error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to add blocked URL' });
  }
});

app.patch('/api/blocklist/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const blockId = Number(req.params.id);
    if (!Number.isInteger(blockId) || blockId <= 0) {
      res.status(400).json({ error: 'Invalid blocklist ID' });
      return;
    }
    const parsed = z.object({ active: z.boolean() }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid active flag' });
      return;
    }

    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    if (user.role !== 'admin' && user.role !== 'analyst') {
      res.status(403).json({ error: 'Forbidden: Administrator or analyst role required.' });
      return;
    }

    const updated = await toggleBlockedUrl({
      blockId,
      organizationId: user.organizationId,
      actorUserId: user.id,
      actorEmail: user.email,
      active: parsed.data.active,
    });
    if (!updated) {
      res.status(404).json({ error: 'Blocklist entry not found.' });
      return;
    }
    res.json({ blockedUrl: updated });
  } catch (error) {
    console.error('PATCH /api/blocklist/:id error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to toggle blocked URL' });
  }
});

// Enterprise RBAC Member Role Updates (Admin only)
app.patch('/api/admin/members/:id/role', requireAuth, async (req: AuthRequest, res) => {
  try {
    const targetUserId = Number(req.params.id);
    if (!Number.isInteger(targetUserId) || targetUserId <= 0) {
      res.status(400).json({ error: 'Invalid member ID' });
      return;
    }
    const parsed = z.object({ role: z.enum(['admin', 'analyst', 'member']) }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid role' });
      return;
    }

    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    if (user.role !== 'admin') {
      res.status(403).json({ error: 'Forbidden: Only organization administrators can change roles.' });
      return;
    }

    const updated = await updateMemberRole({
      targetUserId,
      organizationId: user.organizationId,
      actorUserId: user.id,
      actorEmail: user.email,
      role: parsed.data.role,
    });

    if (!updated) {
      res.status(404).json({ error: 'Organization member not found.' });
      return;
    }
    res.json({ member: updated });
  } catch (error) {
    if (error instanceof Error && error.message.includes('last remaining administrator')) {
      res.status(400).json({ error: error.message });
      return;
    }
    console.error('PATCH /api/admin/members/:id/role error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update member role' });
  }
});

// QNX 8.0 Node Registration (Admin/Analyst) — generates one-time device Bearer token
app.post('/api/qnx/nodes', requireAuth, async (req: AuthRequest, res) => {
  try {
    const parsed = qnxNodeRegisterSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid QNX node registration payload', details: parsed.error.flatten() });
      return;
    }

    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    if (user.role !== 'admin' && user.role !== 'analyst') {
      res.status(403).json({ error: 'Forbidden: Admin or analyst role required to register QNX nodes.' });
      return;
    }

    const result = await registerQnxNode({
      organizationId: user.organizationId,
      actorUserId: user.id,
      actorEmail: user.email,
      nodeId: parsed.data.nodeId,
      hostname: parsed.data.hostname,
      qnxVersion: parsed.data.qnxVersion,
      architecture: parsed.data.architecture,
    });

    res.status(201).json(result);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('CONFLICT:')) {
      res.status(409).json({ error: error.message.replace(/^CONFLICT:\s*/, '') });
      return;
    }
    console.error('POST /api/qnx/nodes error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to register QNX node' });
  }
});

// QNX 8.0 Node Revocation (Admin only) — immediately invalidates device Bearer token
app.delete('/api/qnx/nodes/:nodeId', requireAuth, async (req: AuthRequest, res) => {
  try {
    const targetNodeId = String(req.params.nodeId || '').trim();
    if (!/^[a-zA-Z0-9._-]{3,64}$/.test(targetNodeId)) {
      res.status(400).json({ error: 'Invalid QNX node ID format.' });
      return;
    }

    const { user } = await getOrCreateUserWithOrg({
      uid: req.user!.uid,
      email: req.user!.email ?? 'unknown@user',
      displayName: req.user!.name ?? null,
    });

    if (user.role !== 'admin') {
      res.status(403).json({ error: 'Forbidden: Only organization administrators can revoke QNX nodes.' });
      return;
    }

    const deleted = await revokeQnxNode({
      nodeId: targetNodeId,
      organizationId: user.organizationId,
      actorUserId: user.id,
      actorEmail: user.email,
    });

    if (!deleted) {
      res.status(404).json({ error: 'QNX node not found in your organization.' });
      return;
    }

    res.json({ revoked: true, nodeId: deleted.nodeId });
  } catch (error) {
    console.error('DELETE /api/qnx/nodes/:nodeId error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to revoke QNX node' });
  }
});

// QNX 8.0 Embedded Agent Telemetry Ingestion Endpoint
// Authenticated via X-QNX-Node-Id + Authorization: Bearer <deviceToken> (verified against SHA-256 hash in PostgreSQL)
app.post('/api/qnx/ingest', qnxIngestLimiter, async (req, res) => {
  try {
    const nodeIdHeader = req.headers['x-qnx-node-id'];
    const authHeader = req.headers.authorization;
    const nodeId = typeof nodeIdHeader === 'string' ? nodeIdHeader.trim() : '';

    if (!nodeId || !authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Unauthorized: X-QNX-Node-Id and Bearer device token required.' });
      return;
    }

    const rawToken = authHeader.slice('Bearer '.length).trim();
    const node = await verifyQnxNodeToken(nodeId, rawToken);
    if (!node) {
      res.status(401).json({ error: 'Unauthorized: Invalid QNX node credentials.' });
      return;
    }

    const parsed = qnxIngestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid QNX event payload', details: parsed.error.flatten() });
      return;
    }

    const payload = {
      nodeId: node.nodeId,
      hostname: node.hostname,
      eventType: parsed.data.eventType as QnxEventType,
      pid: parsed.data.pid,
      processName: parsed.data.processName,
      ruid: parsed.data.ruid,
      euid: parsed.data.euid,
      binaryPath: parsed.data.binaryPath,
      secpolType: parsed.data.secpolType,
      ipcRatePerSec: parsed.data.ipcRatePerSec,
      details: parsed.data.details,
      timestamp: parsed.data.timestamp,
    };

    const analysis = analyzeQnxEvent(payload);
    const result = await ingestQnxSecurityEvent({
      node,
      payload,
      analysis,
    });

    res.status(201).json({
      accepted: true,
      nodeId: node.nodeId,
      analysis,
      ...result,
    });
  } catch (error) {
    console.error('POST /api/qnx/ingest error:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'QNX event ingestion failed' });
  }
});

// Start server with Vite dev middleware or production static assets
async function startServer() {
  const isProd = process.env['NODE_ENV'] === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const port = Number(process.env['PORT'] || 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`Cyber Clarity AI server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start Cyber Clarity AI server:', err);
  process.exit(1);
});
