import { useState, type FormEvent } from 'react';
import { Download, Lock, ShieldAlert, ShieldOff } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import { exportIncidentPdfReport } from '../lib/pdfReport.ts';
import type { BlockedUrlEntry, PersistedIncident, QuarantinedFileEntry } from '../lib/types.ts';
import { formatTimestamp, safeParseJson } from '../lib/types.ts';

interface IncidentsViewProps {
  incidents: PersistedIncident[];
  quarantinedFiles: QuarantinedFileEntry[];
  blockedUrls: BlockedUrlEntry[];
  userRole: 'admin' | 'analyst' | 'member';
  isSignedIn: boolean;
  offlineMode: boolean;
  onRefresh: () => void;
}

export function IncidentsView({
  incidents,
  quarantinedFiles,
  blockedUrls,
  userRole,
  isSignedIn,
  offlineMode,
  onRefresh,
}: IncidentsViewProps) {
  const [subTab, setSubTab] = useState<'incidents' | 'quarantine' | 'blocklist'>('incidents');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [notesDraft, setNotesDraft] = useState<Record<number, string>>({});
  const [newBlockUrl, setNewBlockUrl] = useState('');
  const [newBlockReason, setNewBlockReason] = useState('');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const canManage = (userRole === 'admin' || userRole === 'analyst') && isSignedIn && !offlineMode;

  const filteredIncidents =
    statusFilter === 'all' ? incidents : incidents.filter((i) => i.status === statusFilter);

  const handleIncidentStatus = async (
    incidentId: number,
    status: 'open' | 'investigating' | 'contained' | 'resolved',
  ) => {
    setError(null);
    setBusyId(`inc-${incidentId}`);
    try {
      const res = await authFetch(`/api/incidents/${incidentId}`, {
        method: 'PATCH',
        body: JSON.stringify({
          status,
          resolutionNotes: notesDraft[incidentId] ?? undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to update incident');
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Update failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleQuarantineAction = async (fileId: number, status: 'quarantined' | 'released' | 'archived') => {
    setError(null);
    setBusyId(`q-${fileId}`);
    try {
      const res = await authFetch(`/api/quarantine/${fileId}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to update quarantine status');
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Update failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleAddBlocklist = async (e: FormEvent) => {
    e.preventDefault();
    if (!newBlockUrl.trim() || !newBlockReason.trim()) return;
    setError(null);
    setBusyId('add-block');
    try {
      const res = await authFetch('/api/blocklist', {
        method: 'POST',
        body: JSON.stringify({ urlPattern: newBlockUrl, reason: newBlockReason }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to add URL to blocklist');
      setNewBlockUrl('');
      setNewBlockReason('');
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Add failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleBlock = async (blockId: number, active: boolean) => {
    setError(null);
    setBusyId(`blk-${blockId}`);
    try {
      const res = await authFetch(`/api/blocklist/${blockId}`, {
        method: 'PATCH',
        body: JSON.stringify({ active }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to toggle blocklist rule');
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Toggle failed');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-6">
        <div>
          <p className="text-xs font-medium text-slate-500">
            Automated Reporting &amp; Reversible Containment · Role: {userRole}
          </p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
            Incidents &amp; Safe Automated Response
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-2xl">
            Every flagged threat automatically generates an incident record and applies non-destructive safeguards (file quarantine, URL blocklisting, and message flagging). Files are never auto-deleted without explicit review.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-1 shrink-0">
          {(
            [
              { id: 'incidents', label: `Incidents (${incidents.length})` },
              { id: 'quarantine', label: `Quarantine (${quarantinedFiles.length})` },
              { id: 'blocklist', label: `URL Blocklist (${blockedUrls.length})` },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSubTab(t.id)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                subTab === t.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">{error}</div>
      )}

      {subTab === 'incidents' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            {(['all', 'open', 'investigating', 'contained', 'resolved'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  statusFilter === st
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                {st.charAt(0).toUpperCase() + st.slice(1)}
              </button>
            ))}
          </div>

          <div className="rounded-xl border border-slate-200 bg-white divide-y divide-slate-200">
            {filteredIncidents.length === 0 ? (
              <div className="px-6 py-12 text-center">
                <ShieldAlert className="mx-auto h-9 w-9 text-slate-300" />
                <p className="mt-2 text-sm font-medium text-slate-900">No incidents match this filter</p>
                <p className="mt-1 text-xs text-slate-500">
                  Detected threats from the scanner or QNX 8.0 agents automatically create tracked incidents here.
                </p>
              </div>
            ) : (
              filteredIncidents.map((inc) => {
                const actions = safeParseJson<string[]>(inc.automatedActionsJson, []);
                return (
                  <div key={inc.id} className="p-6 space-y-4">
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                      <div>
                        <p className="text-xs font-mono text-slate-500 tabular-nums">
                          INC-{inc.id} · {inc.channel.toUpperCase()} ·{' '}
                          <span
                            className={
                              inc.severity === 'critical' || inc.severity === 'high'
                                ? 'text-red-700 font-semibold'
                                : inc.severity === 'medium'
                                  ? 'text-amber-700 font-semibold'
                                  : 'text-emerald-700 font-semibold'
                            }
                          >
                            {inc.severity.toUpperCase()} SEVERITY
                          </span>
                          {' · '}
                          Status: <span className="font-semibold text-slate-800 uppercase">{inc.status}</span>
                          {' · '}
                          {formatTimestamp(inc.createdAt)}
                        </p>
                        <h3 className="mt-1 text-base font-semibold text-slate-900">{inc.title}</h3>
                      </div>

                      <button
                        type="button"
                        onClick={() => exportIncidentPdfReport(inc)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Export PDF
                      </button>
                    </div>

                    {actions.length > 0 && (
                      <div>
                        <p className="text-xs font-medium text-slate-500">Automated Safe Actions Executed</p>
                        <ul className="mt-1 list-disc pl-5 text-xs text-slate-700 space-y-0.5">
                          {actions.map((a, idx) => (
                            <li key={idx}>{a}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {canManage && (
                      <div className="flex flex-col gap-3 sm:flex-row sm:items-center pt-2 border-t border-slate-100">
                        <input
                          type="text"
                          value={notesDraft[inc.id] ?? inc.resolutionNotes ?? ''}
                          onChange={(e) => setNotesDraft({ ...notesDraft, [inc.id]: e.target.value })}
                          placeholder="Add administrator investigation or resolution notes..."
                          className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
                        />
                        <div className="flex items-center gap-2 shrink-0">
                          {(['investigating', 'contained', 'resolved'] as const).map((nextStatus) => (
                            <button
                              key={nextStatus}
                              type="button"
                              disabled={busyId === `inc-${inc.id}` || inc.status === nextStatus}
                              onClick={() => void handleIncidentStatus(inc.id, nextStatus)}
                              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 cursor-pointer whitespace-nowrap"
                            >
                              Mark {nextStatus}
                            </button>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {subTab === 'quarantine' && (
        <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h2 className="text-base font-semibold text-slate-900">Quarantined Attachments Vault</h2>
            <p className="text-xs text-slate-500">
              Suspicious files are isolated as non-executable metadata records with cryptographic SHA-256 digests. Administrators can release false positives or archive confirmed malware.
            </p>
          </div>
          {quarantinedFiles.length === 0 ? (
            <div className="px-6 py-12 text-center">
              <Lock className="mx-auto h-9 w-9 text-slate-300" />
              <p className="mt-2 text-sm font-medium text-slate-900">Quarantine vault is empty</p>
              <p className="mt-1 text-xs text-slate-500">
                Suspicious attachments detected in the Threat Scanner are automatically quarantined here.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                    <th className="py-3 pl-6 pr-3">Filename &amp; Ref</th>
                    <th className="py-3 px-3">SHA-256 / Magic Bytes</th>
                    <th className="py-3 px-3 text-right">Entropy</th>
                    <th className="py-3 px-3">Status</th>
                    <th className="py-3 pl-3 pr-6 text-right">Admin Control</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {quarantinedFiles.map((qf) => (
                    <tr key={qf.id} className="hover:bg-slate-50">
                      <td className="py-3 pl-6 pr-3">
                        <p className="font-medium text-slate-900">{qf.originalFilename}</p>
                        <p className="font-mono text-slate-500">{qf.quarantineRef}</p>
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-600">
                        <p>{qf.sha256.slice(0, 24)}...</p>
                        <p className="text-slate-400">HDR: {qf.magicBytesHex || 'N/A'}</p>
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-800">
                        {qf.entropy.toFixed(2)} b/B
                      </td>
                      <td className="py-3 px-3 font-medium uppercase text-slate-800">{qf.status}</td>
                      <td className="py-3 pl-3 pr-6 text-right whitespace-nowrap">
                        {canManage ? (
                          <div className="inline-flex items-center gap-2">
                            {qf.status !== 'released' && (
                              <button
                                type="button"
                                disabled={busyId === `q-${qf.id}`}
                                onClick={() => void handleQuarantineAction(qf.id, 'released')}
                                className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 cursor-pointer"
                              >
                                Release
                              </button>
                            )}
                            {qf.status !== 'archived' && (
                              <button
                                type="button"
                                disabled={busyId === `q-${qf.id}`}
                                onClick={() => void handleQuarantineAction(qf.id, 'archived')}
                                className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 cursor-pointer"
                              >
                                Archive
                              </button>
                            )}
                          </div>
                        ) : (
                          <span className="text-slate-400">Admin only</span>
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

      {subTab === 'blocklist' && (
        <div className="space-y-6">
          {canManage && (
            <form
              onSubmit={handleAddBlocklist}
              className="rounded-xl border border-slate-200 bg-white p-5 grid grid-cols-1 sm:grid-cols-12 gap-3 items-end"
            >
              <div className="sm:col-span-5">
                <label className="block text-xs font-medium text-slate-700 mb-1">Domain or URL Pattern</label>
                <input
                  type="text"
                  required
                  value={newBlockUrl}
                  onChange={(e) => setNewBlockUrl(e.target.value)}
                  placeholder="e.g. paypal-secure-verify.xyz"
                  className="w-full font-mono rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
                />
              </div>
              <div className="sm:col-span-5">
                <label className="block text-xs font-medium text-slate-700 mb-1">Reason</label>
                <input
                  type="text"
                  required
                  value={newBlockReason}
                  onChange={(e) => setNewBlockReason(e.target.value)}
                  placeholder="Confirmed credential phishing domain"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
                />
              </div>
              <div className="sm:col-span-2">
                <button
                  type="submit"
                  disabled={busyId === 'add-block'}
                  className="w-full rounded-lg bg-blue-700 px-3 py-2 text-xs font-medium text-white hover:bg-blue-800 cursor-pointer whitespace-nowrap"
                >
                  Block Pattern
                </button>
              </div>
            </form>
          )}

          <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
            {blockedUrls.length === 0 ? (
              <div className="px-6 py-12 text-center">
                <ShieldOff className="mx-auto h-9 w-9 text-slate-300" />
                <p className="mt-2 text-sm font-medium text-slate-900">No blocked URL patterns yet</p>
                <p className="mt-1 text-xs text-slate-500">
                  High-confidence malicious URLs are automatically added here and enforced on all subsequent scans.
                </p>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                      <th className="py-3 pl-6 pr-3">Blocked Pattern</th>
                      <th className="py-3 px-3">Reason</th>
                      <th className="py-3 px-3">State</th>
                      <th className="py-3 px-3">Added</th>
                      <th className="py-3 pl-3 pr-6 text-right">Control</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 text-xs">
                    {blockedUrls.map((b) => (
                      <tr key={b.id} className="hover:bg-slate-50">
                        <td className="py-3 pl-6 pr-3 font-mono font-medium text-slate-900">{b.urlPattern}</td>
                        <td className="py-3 px-3 text-slate-600">{b.reason}</td>
                        <td className="py-3 px-3 font-medium">
                          <span className={b.active ? 'text-red-700' : 'text-slate-400'}>
                            {b.active ? 'Active Block' : 'Disabled'}
                          </span>
                        </td>
                        <td className="py-3 px-3 font-mono text-slate-500 tabular-nums whitespace-nowrap">
                          {formatTimestamp(b.createdAt)}
                        </td>
                        <td className="py-3 pl-3 pr-6 text-right whitespace-nowrap">
                          {canManage ? (
                            <button
                              type="button"
                              disabled={busyId === `blk-${b.id}`}
                              onClick={() => void handleToggleBlock(b.id, !b.active)}
                              className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 cursor-pointer"
                            >
                              {b.active ? 'Disable' : 'Re-enable'}
                            </button>
                          ) : (
                            <span className="text-slate-400">Admin only</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
