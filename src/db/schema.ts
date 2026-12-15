import { relations } from 'drizzle-orm';
import {
  boolean,
  integer,
  pgTable,
  real,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const organizations = pgTable('organizations', {
  id: serial('id').primaryKey(),
  name: text('name').notNull(),
  slug: text('slug').notNull().unique(),
  plan: text('plan').notNull().default('enterprise'), // 'personal' | 'enterprise'
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(), // Firebase Auth UID
  email: text('email').notNull(),
  displayName: text('display_name').notNull().default('Security User'),
  role: text('role').notNull().default('member'), // 'admin' | 'analyst' | 'member'
  organizationId: integer('organization_id')
    .references(() => organizations.id)
    .notNull(),
  workspaceMode: text('workspace_mode').notNull().default('personal'), // 'personal' | 'enterprise'
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const threatScans = pgTable('threat_scans', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id)
    .notNull(),
  organizationId: integer('organization_id')
    .references(() => organizations.id)
    .notNull(),
  workspaceType: text('workspace_type').notNull().default('personal'), // 'personal' | 'enterprise'
  channel: text('channel').notNull(), // 'email' | 'sms' | 'url' | 'attachment' | 'qnx_event'
  targetLabel: text('target_label').notNull(),
  rawExcerpt: text('raw_excerpt').notNull(),
  verdict: text('verdict').notNull(), // 'safe' | 'suspicious' | 'malicious'
  severity: text('severity').notNull(), // 'low' | 'medium' | 'high' | 'critical'
  riskScore: integer('risk_score').notNull(),
  analysisMode: text('analysis_mode').notNull().default('offline_local'), // 'offline_local' | 'hybrid_gemini'
  indicatorsJson: text('indicators_json').notNull().default('[]'),
  aiExplanationJson: text('ai_explanation_json'),
  quarantined: boolean('quarantined').notNull().default(false),
  fileSha256: text('file_sha256'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const incidents = pgTable('incidents', {
  id: serial('id').primaryKey(),
  scanId: integer('scan_id').references(() => threatScans.id),
  organizationId: integer('organization_id')
    .references(() => organizations.id)
    .notNull(),
  reportedByUserId: integer('reported_by_user_id')
    .references(() => users.id)
    .notNull(),
  workspaceType: text('workspace_type').notNull().default('enterprise'),
  title: text('title').notNull(),
  channel: text('channel').notNull(),
  severity: text('severity').notNull(), // 'low' | 'medium' | 'high' | 'critical'
  status: text('status').notNull().default('open'), // 'open' | 'investigating' | 'contained' | 'resolved'
  automatedActionsJson: text('automated_actions_json').notNull().default('[]'),
  adminNotified: boolean('admin_notified').notNull().default(true),
  resolutionNotes: text('resolution_notes'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const blockedUrls = pgTable('blocked_urls', {
  id: serial('id').primaryKey(),
  organizationId: integer('organization_id')
    .references(() => organizations.id)
    .notNull(),
  urlPattern: text('url_pattern').notNull(),
  reason: text('reason').notNull(),
  addedByUserId: integer('added_by_user_id').references(() => users.id),
  active: boolean('active').notNull().default(true),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const quarantinedFiles = pgTable('quarantined_files', {
  id: serial('id').primaryKey(),
  scanId: integer('scan_id').references(() => threatScans.id),
  organizationId: integer('organization_id')
    .references(() => organizations.id)
    .notNull(),
  userId: integer('user_id')
    .references(() => users.id)
    .notNull(),
  originalFilename: text('original_filename').notNull(),
  mimeType: text('mime_type').notNull(),
  sizeBytes: integer('size_bytes').notNull(),
  sha256: text('sha256').notNull(),
  magicBytesHex: text('magic_bytes_hex').notNull(),
  entropy: real('entropy').notNull(),
  status: text('status').notNull().default('quarantined'), // 'quarantined' | 'released' | 'archived'
  quarantineRef: text('quarantine_ref').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const qnxNodes = pgTable('qnx_nodes', {
  id: serial('id').primaryKey(),
  organizationId: integer('organization_id')
    .references(() => organizations.id)
    .notNull(),
  nodeId: text('node_id').notNull().unique(),
  hostname: text('hostname').notNull(),
  qnxVersion: text('qnx_version').notNull().default('QNX Neutrino RTOS 8.0'),
  architecture: text('architecture').notNull().default('aarch64le'),
  tokenHash: text('token_hash').notNull(),
  status: text('status').notNull().default('registered'), // 'registered' | 'active' | 'alert'
  lastSeenAt: timestamp('last_seen_at'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const qnxEvents = pgTable('qnx_events', {
  id: serial('id').primaryKey(),
  nodeId: text('node_id').notNull(),
  organizationId: integer('organization_id')
    .references(() => organizations.id)
    .notNull(),
  eventType: text('event_type').notNull(),
  severity: text('severity').notNull(),
  pid: integer('pid'),
  processName: text('process_name'),
  details: text('details').notNull(),
  ruleMatchesJson: text('rule_matches_json').notNull().default('[]'),
  incidentId: integer('incident_id').references(() => incidents.id),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const auditLogs = pgTable('audit_logs', {
  id: serial('id').primaryKey(),
  organizationId: integer('organization_id')
    .references(() => organizations.id)
    .notNull(),
  actorUserId: integer('actor_user_id').references(() => users.id),
  actorLabel: text('actor_label').notNull(),
  action: text('action').notNull(),
  resourceType: text('resource_type').notNull(),
  resourceId: text('resource_id'),
  outcome: text('outcome').notNull().default('success'),
  metadataJson: text('metadata_json').notNull().default('{}'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const organizationsRelations = relations(organizations, ({ many }) => ({
  users: many(users),
  threatScans: many(threatScans),
  incidents: many(incidents),
  blockedUrls: many(blockedUrls),
  quarantinedFiles: many(quarantinedFiles),
  qnxNodes: many(qnxNodes),
  qnxEvents: many(qnxEvents),
  auditLogs: many(auditLogs),
}));

export const usersRelations = relations(users, ({ one, many }) => ({
  organization: one(organizations, {
    fields: [users.organizationId],
    references: [organizations.id],
  }),
  threatScans: many(threatScans),
  incidents: many(incidents),
}));
