import { useState } from 'react';
import { Search, Shield, Trash2 } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AuditLogEntry, OrgMember } from '../lib/types.ts';
import { formatTimestamp } from '../lib/types.ts';

interface AuditAndAdminViewProps {
  workspaceMode: 'personal' | 'enterprise';
  auditLogs: AuditLogEntry[];
  members: OrgMember[];
  currentUserId: number | null;
  userRole: 'admin' | 'analyst' | 'member';
  offlineMode: boolean;
  onRefresh: () => void;
  onClearOfflineLogs: () => void;
}

export function AuditAndAdminView({
  workspaceMode,
  auditLogs,
  members,
  currentUserId,
  userRole,
  offlineMode,
  onRefresh,
  onClearOfflineLogs,
}: AuditAndAdminViewProps) {
  const [search, setSearch] = useState('');
  const [busyUserId, setBusyUserId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const filteredLogs = auditLogs.filter((log) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      log.action.toLowerCase().includes(q) ||
      log.actorLabel.toLowerCase().includes(q) ||
      log.resourceType.toLowerCase().includes(q) ||
      log.metadataJson.toLowerCase().includes(q)
    );
  });

  const handleRoleChange = async (memberId: number, role: 'admin' | 'analyst' | 'member') => {
    setError(null);
    setBusyUserId(memberId);
    try {
      const res = await authFetch(`/api/admin/members/${memberId}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to update role');
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Role update failed');
    } finally {
      setBusyUserId(null);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-6">
        <div>
          <p className="text-xs font-medium text-slate-500">
            Compliance &amp; Governance · {offlineMode ? 'Local Browser Audit Queue' : 'PostgreSQL Centralized Audit Trail'}
          </p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
            Security Audit Logs &amp; Access Controls
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-2xl">
            Immutable chronological trail of threat detections, automated responses, administrator decisions, QNX events, and role changes.
          </p>
        </div>
        {offlineMode && auditLogs.length > 0 && (
          <button
            type="button"
            onClick={onClearOfflineLogs}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer shrink-0"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear Local Offline Logs
          </button>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">{error}</div>
      )}

      {/* Enterprise RBAC Section */}
      {workspaceMode === 'enterprise' && !offlineMode && (
        <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Organization Role-Based Access Control (RBAC)</h2>
              <p className="text-xs text-slate-500">
                Admins manage roles and policies; Analysts resolve incidents, quarantine files, and register QNX nodes; Members run scans and view guidance.
              </p>
            </div>
            <span className="text-xs font-medium text-slate-600">Your role: {userRole}</span>
          </div>

          {members.length === 0 ? (
            <div className="px-6 py-8 text-center text-xs text-slate-500">
              Sign in to view and manage organization members.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                    <th className="py-3 pl-6 pr-3">Member</th>
                    <th className="py-3 px-3">Email</th>
                    <th className="py-3 px-3">Joined</th>
                    <th className="py-3 pl-3 pr-6 text-right">Assigned Role</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {members.map((m) => (
                    <tr key={m.id} className="hover:bg-slate-50">
                      <td className="py-3 pl-6 pr-3 font-medium text-slate-900">
                        {m.displayName} {m.id === currentUserId ? '(You)' : ''}
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-600">{m.email}</td>
                      <td className="py-3 px-3 font-mono text-slate-500 tabular-nums">
                        {formatTimestamp(m.createdAt)}
                      </td>
                      <td className="py-3 pl-3 pr-6 text-right">
                        {userRole === 'admin' ? (
                          <select
                            value={m.role}
                            disabled={busyUserId === m.id}
                            onChange={(e) =>
                              void handleRoleChange(m.id, e.target.value as 'admin' | 'analyst' | 'member')
                            }
                            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800"
                          >
                            <option value="admin">Admin</option>
                            <option value="analyst">Analyst</option>
                            <option value="member">Member</option>
                          </select>
                        ) : (
                          <span className="font-medium uppercase text-slate-700">{m.role}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Audit Log Stream */}
      <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between px-6 py-4 border-b border-slate-200">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Audit Event History</h2>
            <p className="text-xs text-slate-500">
              Showing {filteredLogs.length} of {auditLogs.length} recorded security events
            </p>
          </div>
          <div className="relative w-full sm:w-72">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by action, actor, or resource..."
              className="w-full rounded-lg border border-slate-300 pl-9 pr-3 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
            />
          </div>
        </div>

        {filteredLogs.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <Shield className="mx-auto h-9 w-9 text-slate-300" />
            <p className="mt-2 text-sm font-medium text-slate-900">No audit records yet</p>
            <p className="mt-1 text-xs text-slate-500">
              Run a threat scan, update an incident, or ingest a QNX event to generate verifiable audit entries.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-3 pl-6 pr-3">Timestamp</th>
                  <th className="py-3 px-3">Actor</th>
                  <th className="py-3 px-3">Action</th>
                  <th className="py-3 px-3">Resource</th>
                  <th className="py-3 pl-3 pr-6">Metadata</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {filteredLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50">
                    <td className="py-3 pl-6 pr-3 font-mono text-slate-500 tabular-nums whitespace-nowrap">
                      {formatTimestamp(log.createdAt)}
                    </td>
                    <td className="py-3 px-3 font-medium text-slate-800 whitespace-nowrap">{log.actorLabel}</td>
                    <td className="py-3 px-3 font-mono text-slate-900 whitespace-nowrap">{log.action}</td>
                    <td className="py-3 px-3 text-slate-600 whitespace-nowrap">
                      {log.resourceType}
                      {log.resourceId ? ` #${log.resourceId}` : ''}
                    </td>
                    <td className="py-3 pl-3 pr-6 font-mono text-slate-500 max-w-md truncate">
                      {log.metadataJson}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
