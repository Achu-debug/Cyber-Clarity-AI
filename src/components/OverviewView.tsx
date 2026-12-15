import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, Download, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { PersistedIncident, PersistedScan, QnxNodeEntry } from '../lib/types.ts';
import { formatTimestamp } from '../lib/types.ts';
import { exportScanPdfReport } from '../lib/pdfReport.ts';

interface OverviewViewProps {
  workspaceMode: 'personal' | 'enterprise';
  offlineMode: boolean;
  scans: PersistedScan[];
  incidents: PersistedIncident[];
  quarantinedCount: number;
  blockedUrlCount: number;
  qnxNodes: QnxNodeEntry[];
  onNavigate: (tab: string) => void;
  onAskAiAboutScan: (scan: PersistedScan) => void;
  onRefresh: () => void;
  isRefreshing: boolean;
}

function severityTextClass(severity: string): string {
  if (severity === 'critical' || severity === 'high') return 'text-red-700 font-semibold';
  if (severity === 'medium') return 'text-amber-700 font-semibold';
  return 'text-emerald-700 font-semibold';
}

export function OverviewView({
  workspaceMode,
  offlineMode,
  scans,
  incidents,
  quarantinedCount,
  blockedUrlCount,
  qnxNodes,
  onNavigate,
  onAskAiAboutScan,
  onRefresh,
  isRefreshing,
}: OverviewViewProps) {
  const threatCount = scans.filter((s) => s.verdict !== 'safe').length;
  const openIncidents = incidents.filter((i) => i.status !== 'resolved').length;
  const highSeverityCount = scans.filter((s) => s.severity === 'high' || s.severity === 'critical').length;

  const channelCounts = ['email', 'sms', 'url', 'attachment', 'qnx_event'].map((ch) => {
    const channelScans = scans.filter((s) => s.channel === ch);
    return {
      channel: ch === 'qnx_event' ? 'QNX 8.0' : ch.toUpperCase(),
      threats: channelScans.filter((s) => s.verdict !== 'safe').length,
      safe: channelScans.filter((s) => s.verdict === 'safe').length,
    };
  });

  const severityCounts = [
    { name: 'Low', count: scans.filter((s) => s.severity === 'low').length, color: '#16A34A' },
    { name: 'Medium', count: scans.filter((s) => s.severity === 'medium').length, color: '#D97706' },
    { name: 'High', count: scans.filter((s) => s.severity === 'high').length, color: '#EA580C' },
    { name: 'Critical', count: scans.filter((s) => s.severity === 'critical').length, color: '#DC2626' },
  ];

  return (
    <div className="space-y-8">
      {/* Header & Monitoring Controls */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-6">
        <div>
          <p className="text-xs font-medium text-slate-500">
            {workspaceMode === 'enterprise' ? 'Enterprise Security Operations' : 'Personal Protection Workspace'}
            {' · '}
            {offlineMode ? 'Local Offline Engine Active' : 'Cloud & Gemini Monitoring Active'}
          </p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
            Security Posture &amp; Continuous Monitoring
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-2xl">
            Monitor suspicious emails, text messages, links, attachments, and QNX 8.0 embedded alerts in plain English with controlled automated containment.
          </p>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          {!offlineMode && (
            <button
              type="button"
              onClick={onRefresh}
              disabled={isRefreshing}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`h-4 w-4 ${isRefreshing ? 'animate-spin' : ''}`} />
              Refresh Feed
            </button>
          )}
          <button
            type="button"
            onClick={() => onNavigate('scanner')}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Analyze a Threat
            <ArrowRight className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* KPI Strip — single clean surface divided by hairlines */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 rounded-xl border border-slate-200 bg-white divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Total Scans Inspected</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">{scans.length}</p>
          <p className="mt-1 text-xs text-slate-500">
            {scans.length - threatCount} cleared · {threatCount} flagged
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">High &amp; Critical Detections</p>
          <p className={`mt-2 font-mono text-3xl font-semibold tabular-nums ${highSeverityCount > 0 ? 'text-red-700' : 'text-slate-900'}`}>
            {highSeverityCount}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {threatCount > 0 ? `${Math.round((threatCount / Math.max(1, scans.length)) * 100)}% detection rate` : 'No active threats logged'}
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Open Security Incidents</p>
          <p className={`mt-2 font-mono text-3xl font-semibold tabular-nums ${openIncidents > 0 ? 'text-amber-700' : 'text-slate-900'}`}>
            {openIncidents}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {incidents.length} total recorded reports
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Active Containment Controls</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
            {quarantinedCount + blockedUrlCount + qnxNodes.length}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {quarantinedCount} quarantined · {blockedUrlCount} blocked · {qnxNodes.length} QNX nodes
          </p>
        </div>
      </div>

      {/* Analytics Row (Recharts) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 rounded-xl border border-slate-200 bg-white p-6">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Detections by Channel</h2>
              <p className="text-xs text-slate-500">Flagged threats compared against verified safe inspections</p>
            </div>
            <div className="flex items-center gap-4 text-xs text-slate-600">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-red-600" /> Threats
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-slate-300" /> Safe
              </span>
            </div>
          </div>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={channelCounts} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                <XAxis dataKey="channel" tick={{ fontSize: 12, fill: '#475569' }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#64748B' }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    borderRadius: '8px',
                    border: '1px solid #CBD5E1',
                    fontSize: '12px',
                    backgroundColor: '#FFFFFF',
                  }}
                />
                <Bar dataKey="threats" name="Threats Flagged" fill="#DC2626" radius={[4, 4, 0, 0]} maxBarSize={36} />
                <Bar dataKey="safe" name="Safe Verified" fill="#CBD5E1" radius={[4, 4, 0, 0]} maxBarSize={36} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-5 rounded-xl border border-slate-200 bg-white p-6">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-slate-900">Severity Distribution</h2>
            <p className="text-xs text-slate-500">Breakdown across Low, Medium, High, and Critical findings</p>
          </div>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityCounts} layout="vertical" margin={{ top: 8, right: 20, left: 0, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fontSize: 12, fill: '#64748B' }} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="name" tick={{ fontSize: 12, fill: '#334155' }} axisLine={false} tickLine={false} width={60} />
                <Tooltip
                  contentStyle={{
                    borderRadius: '8px',
                    border: '1px solid #CBD5E1',
                    fontSize: '12px',
                    backgroundColor: '#FFFFFF',
                  }}
                />
                <Bar dataKey="count" name="Scans" radius={[0, 4, 4, 0]} maxBarSize={24}>
                  {severityCounts.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recent Threat Scans Table */}
      <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Recent Multi-Channel Threat Activity</h2>
            <p className="text-xs text-slate-500">
              {scans.length === 0
                ? 'Run your first email, SMS, URL, or file inspection to populate live monitoring history.'
                : 'Click any entry to ask the AI assistant for guidance or export a formal PDF report.'}
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('incidents')}
            className="text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            View All Incidents
          </button>
        </div>

        {scans.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <ShieldCheck className="mx-auto h-10 w-10 text-slate-300" />
            <h3 className="mt-3 text-sm font-semibold text-slate-900">No threat inspections recorded yet</h3>
            <p className="mt-1 text-sm text-slate-500 max-w-md mx-auto">
              Test a suspicious email, SMS message, URL, or file attachment in the Threat Scanner to see real-time risk classification, plain-language guidance, and automatic incident creation.
            </p>
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="mt-4 inline-flex items-center gap-2 rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 transition-colors cursor-pointer"
            >
              Open Threat Scanner
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-3 pl-6 pr-3">Target</th>
                  <th className="py-3 px-3">Channel</th>
                  <th className="py-3 px-3">Verdict &amp; Severity</th>
                  <th className="py-3 px-3 text-right">Risk Score</th>
                  <th className="py-3 px-3">Inspected</th>
                  <th className="py-3 pl-3 pr-6 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {scans.slice(0, 10).map((scan) => (
                  <tr key={scan.id} className="hover:bg-slate-50 transition-colors">
                    <td className="py-3 pl-6 pr-3 max-w-xs">
                      <p className="font-medium text-slate-900 truncate">{scan.targetLabel}</p>
                      <p className="text-xs text-slate-500 truncate">
                        {scan.analysisMode === 'hybrid_gemini' ? 'Local Engine + Gemini AI' : 'Offline Local Engine'}
                        {scan.quarantined ? ' · Quarantined' : ''}
                      </p>
                    </td>
                    <td className="py-3 px-3 text-xs font-medium text-slate-600 uppercase whitespace-nowrap">
                      {scan.channel}
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      <span className={`inline-flex items-center gap-1.5 text-xs ${severityTextClass(scan.severity)}`}>
                        {scan.verdict === 'safe' ? (
                          <ShieldCheck className="h-3.5 w-3.5" />
                        ) : (
                          <ShieldAlert className="h-3.5 w-3.5" />
                        )}
                        {scan.verdict.charAt(0).toUpperCase() + scan.verdict.slice(1)} · {scan.severity}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-right font-mono text-xs font-semibold text-slate-900 tabular-nums whitespace-nowrap">
                      {scan.riskScore}/100
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      {formatTimestamp(scan.createdAt)}
                    </td>
                    <td className="py-3 pl-3 pr-6 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onAskAiAboutScan(scan)}
                          className="text-xs font-medium text-blue-700 hover:text-blue-900 cursor-pointer"
                        >
                          Ask AI
                        </button>
                        <button
                          type="button"
                          onClick={() => exportScanPdfReport(scan)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
                          title="Export PDF Report"
                        >
                          <Download className="h-3.5 w-3.5" />
                          PDF
                        </button>
                      </div>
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
