import { useMemo, useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { CheckCircle2, Play, XCircle } from 'lucide-react';
import { runEvaluationSuite, type EvaluationReport } from '../shared/evaluationDataset.ts';

export function EvaluationView() {
  const [report, setReport] = useState<EvaluationReport>(() => runEvaluationSuite());
  const [channelFilter, setChannelFilter] = useState<string>('all');

  const rerun = () => {
    setReport(runEvaluationSuite());
  };

  const filteredOutcomes = useMemo(
    () =>
      channelFilter === 'all'
        ? report.outcomes
        : report.outcomes.filter((o) => o.channel === channelFilter),
    [report, channelFilter],
  );

  const chartData = report.perChannel.map((ch) => ({
    channel: ch.channel.toUpperCase(),
    Accuracy: ch.accuracy,
    Precision: ch.precision,
    Recall: ch.recall,
    F1: ch.f1Score,
  }));

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-6">
        <div>
          <p className="text-xs font-medium text-slate-500">
            Reproducible Live Benchmark · {report.datasetVersion}
          </p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
            Detection Evaluation &amp; Measured Metrics
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-2xl">
            Every metric below is calculated live by running the deterministic detection engine across 60 documented Email, SMS, URL, and Attachment test cases — no simulated or fabricated numbers.
          </p>
        </div>

        <button
          type="button"
          onClick={rerun}
          className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Play className="h-4 w-4" />
          Re-Run 60-Case Suite
        </button>
      </div>

      {/* Measured Metrics Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 rounded-xl border border-slate-200 bg-white divide-y lg:divide-y-0 sm:divide-x divide-slate-200">
        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Accuracy</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
            {report.accuracy.toFixed(2)}%
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {report.tp + report.tn} / {report.totalSamples} correct classifications
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Precision</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
            {report.precision.toFixed(2)}%
          </p>
          <p className="mt-1 text-xs text-slate-500">TP / (TP + FP) = {report.tp} / {report.tp + report.fp}</p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Recall (Sensitivity)</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
            {report.recall.toFixed(2)}%
          </p>
          <p className="mt-1 text-xs text-slate-500">TP / (TP + FN) = {report.tp} / {report.tp + report.fn}</p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">F1-Score</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-blue-700 tabular-nums">
            {report.f1Score.toFixed(2)}%
          </p>
          <p className="mt-1 text-xs text-slate-500">Harmonic mean of precision &amp; recall</p>
        </div>
      </div>

      {/* Confusion Matrix + Per-Channel Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 rounded-xl border border-slate-200 bg-white p-6 space-y-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">2×2 Confusion Matrix</h2>
            <p className="text-xs text-slate-500">Actual ground truth vs. engine prediction (N = {report.totalSamples})</p>
          </div>

          <div className="overflow-hidden rounded-lg border border-slate-200">
            <table className="w-full text-center border-collapse text-xs">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 text-slate-500">
                  <th className="py-3 px-3 text-left font-medium">Ground Truth \ Predicted</th>
                  <th className="py-3 px-3 font-medium">Predicted Threat</th>
                  <th className="py-3 px-3 font-medium">Predicted Benign</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                <tr>
                  <td className="py-4 px-3 text-left font-semibold text-slate-800 bg-slate-50/50">
                    Actual Threat ({report.tp + report.fn})
                  </td>
                  <td className="py-4 px-3 bg-emerald-50/60">
                    <p className="font-mono text-xl font-bold text-emerald-800 tabular-nums">{report.tp}</p>
                    <p className="text-[11px] text-emerald-700">True Positive (TP)</p>
                  </td>
                  <td className="py-4 px-3 bg-red-50/40">
                    <p className="font-mono text-xl font-bold text-red-700 tabular-nums">{report.fn}</p>
                    <p className="text-[11px] text-red-600">False Negative (FN)</p>
                  </td>
                </tr>
                <tr>
                  <td className="py-4 px-3 text-left font-semibold text-slate-800 bg-slate-50/50">
                    Actual Benign ({report.tn + report.fp})
                  </td>
                  <td className="py-4 px-3 bg-amber-50/50">
                    <p className="font-mono text-xl font-bold text-amber-800 tabular-nums">{report.fp}</p>
                    <p className="text-[11px] text-amber-700">False Positive (FP)</p>
                  </td>
                  <td className="py-4 px-3 bg-emerald-50/60">
                    <p className="font-mono text-xl font-bold text-emerald-800 tabular-nums">{report.tn}</p>
                    <p className="text-[11px] text-emerald-700">True Negative (TN)</p>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <p className="text-xs text-slate-500">
            Reproduce from CLI anytime via <code className="font-mono text-slate-700">npm run evaluate</code>.
          </p>
        </div>

        <div className="lg:col-span-7 rounded-xl border border-slate-200 bg-white p-6">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-slate-900">Per-Channel Precision, Recall &amp; F1-Score (%)</h2>
            <p className="text-xs text-slate-500">15 labeled samples per channel (8 threat, 7 benign including realistic edge cases)</p>
          </div>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                <XAxis dataKey="channel" tick={{ fontSize: 12, fill: '#475569' }} axisLine={false} tickLine={false} />
                <YAxis domain={[0, 100]} tick={{ fontSize: 12, fill: '#64748B' }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    borderRadius: '8px',
                    border: '1px solid #CBD5E1',
                    fontSize: '12px',
                    backgroundColor: '#FFFFFF',
                  }}
                />
                <Bar dataKey="Precision" fill="#1D4ED8" radius={[4, 4, 0, 0]} maxBarSize={24} />
                <Bar dataKey="Recall" fill="#16A34A" radius={[4, 4, 0, 0]} maxBarSize={24} />
                <Bar dataKey="F1" fill="#0F172A" radius={[4, 4, 0, 0]} maxBarSize={24} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Inspectable 60-Case Audit Table */}
      <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between px-6 py-4 border-b border-slate-200">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Complete Test Dataset Inspection ({filteredOutcomes.length} cases)</h2>
            <p className="text-xs text-slate-500">Transparent per-case ground truth, engine risk score, and verdict</p>
          </div>
          <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-1">
            {(['all', 'email', 'sms', 'url', 'attachment'] as const).map((ch) => (
              <button
                key={ch}
                type="button"
                onClick={() => setChannelFilter(ch)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer whitespace-nowrap ${
                  channelFilter === ch ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {ch.toUpperCase()}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th className="py-3 pl-6 pr-3">ID</th>
                <th className="py-3 px-3">Channel</th>
                <th className="py-3 px-3">Test Case Description</th>
                <th className="py-3 px-3">Truth</th>
                <th className="py-3 px-3">Predicted</th>
                <th className="py-3 px-3 text-right">Score</th>
                <th className="py-3 pl-3 pr-6 text-right">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {filteredOutcomes.map((row) => (
                <tr key={row.id} className="hover:bg-slate-50">
                  <td className="py-2.5 pl-6 pr-3 font-mono font-medium text-slate-700 whitespace-nowrap">{row.id}</td>
                  <td className="py-2.5 px-3 uppercase text-slate-600 whitespace-nowrap">{row.channel}</td>
                  <td className="py-2.5 px-3 text-slate-800">{row.description}</td>
                  <td className="py-2.5 px-3 font-medium uppercase text-slate-700 whitespace-nowrap">{row.groundTruth}</td>
                  <td className="py-2.5 px-3 font-medium uppercase text-slate-700 whitespace-nowrap">
                    {row.predicted} ({row.verdict})
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-900 whitespace-nowrap">
                    {row.riskScore}/100
                  </td>
                  <td className="py-2.5 pl-3 pr-6 text-right whitespace-nowrap">
                    <span
                      className={`inline-flex items-center gap-1 font-mono font-semibold ${
                        row.correct ? 'text-emerald-700' : 'text-red-700'
                      }`}
                    >
                      {row.correct ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
                      {row.classification}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
