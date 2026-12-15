import { useState, type ChangeEvent, type FormEvent } from 'react';
import {
  Download,
  FileWarning,
  Globe,
  Mail,
  MessageSquareText,
  MessageSquareWarning,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import {
  analyzeAttachment,
  analyzeEmail,
  analyzeSms,
  analyzeUrl,
  type OfflineExplanation,
  type ThreatAnalysisResult,
} from '../shared/detectionEngine.ts';
import { authFetch } from '../lib/firebase.ts';
import { saveOfflineScan, sha256BytesBrowser } from '../lib/offlineStore.ts';
import { exportScanPdfReport } from '../lib/pdfReport.ts';
import type { PersistedScan } from '../lib/types.ts';

interface ThreatScannerViewProps {
  workspaceMode: 'personal' | 'enterprise';
  offlineMode: boolean;
  isSignedIn: boolean;
  geminiConfigured: boolean;
  blockedUrlPatterns: string[];
  onScanSaved: (scan: PersistedScan) => void;
  onAskAiAboutScan: (scan: PersistedScan) => void;
}

type ChannelTab = 'email' | 'sms' | 'url' | 'attachment';

export function ThreatScannerView({
  workspaceMode,
  offlineMode,
  isSignedIn,
  geminiConfigured,
  blockedUrlPatterns,
  onScanSaved,
  onAskAiAboutScan,
}: ThreatScannerViewProps) {
  const [channel, setChannel] = useState<ChannelTab>('email');
  const [useGemini, setUseGemini] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [warning, setWarning] = useState<string | null>(null);

  // Email fields
  const [emailSender, setEmailSender] = useState('');
  const [emailReplyTo, setEmailReplyTo] = useState('');
  const [emailSubject, setEmailSubject] = useState('');
  const [emailBody, setEmailBody] = useState('');

  // SMS fields
  const [smsSender, setSmsSender] = useState('');
  const [smsMessage, setSmsMessage] = useState('');

  // URL fields
  const [urlInput, setUrlInput] = useState('');

  // Attachment fields
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [syntheticSample, setSyntheticSample] = useState<{ filename: string; mimeType: string; bytes: Uint8Array } | null>(null);

  // Result state
  const [result, setResult] = useState<{
    analysis: ThreatAnalysisResult;
    explanation: OfflineExplanation;
    automatedActions: string[];
    persistedScan: PersistedScan;
    incidentId?: number | null;
  } | null>(null);

  const runCloud = !offlineMode && isSignedIn;

  const loadSample = (kind: 'phish_email' | 'smish_sms' | 'spoof_url' | 'macro_file') => {
    setError(null);
    setWarning(null);
    if (kind === 'phish_email') {
      setChannel('email');
      setEmailSender('PayPal Security Desk <alerts@paypa1-account-verify.xyz>');
      setEmailReplyTo('collector@external-mail.top');
      setEmailSubject('Urgent Action Required: Your PayPal Account Has Been Restricted');
      setEmailBody(
        'Dear Customer,\n\nWe detected an unauthorized login to your PayPal account. Failure to verify your identity within 24 hours will result in permanent suspension.\n\nClick here to verify your account immediately: https://paypal-secure-verify.xyz/login?verify=true\n\nThank you,\nAccount Security Team',
      );
    } else if (kind === 'smish_sms') {
      setChannel('sms');
      setSmsSender('+1-415-555-0192');
      setSmsMessage(
        'USPS Alert: Your parcel cannot be delivered due to an unpaid $2.95 customs fee. Pay within 12 hours to avoid return: https://bit.ly/usps-fee-992',
      );
    } else if (kind === 'spoof_url') {
      setChannel('url');
      setUrlInput('https://login.microsoft.security.auth-check.top/mfa-check?session=verify');
    } else {
      setChannel('attachment');
      const header = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x06, 0x00]);
      const body = new TextEncoder().encode(
        'VBAProject.bin Sub AutoOpen() CreateObject("WScript.Shell").Run "powershell.exe -nop -w hidden -encodedcommand SQBFAFgA" End Sub',
      );
      const merged = new Uint8Array(header.length + body.length);
      merged.set(header, 0);
      merged.set(body, header.length);
      setSelectedFile(null);
      setSyntheticSample({
        filename: 'Q4_Vendor_Invoice.docm',
        mimeType: 'application/vnd.ms-word.document.macroEnabled.12',
        bytes: merged,
      });
    }
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] ?? null;
    setSelectedFile(file);
    setSyntheticSample(null);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setWarning(null);
    setSubmitting(true);

    try {
      if (runCloud) {
        if (channel === 'email') {
          const res = await authFetch('/api/scans/email', {
            method: 'POST',
            body: JSON.stringify({
              sender: emailSender,
              replyTo: emailReplyTo || undefined,
              subject: emailSubject,
              body: emailBody,
              workspaceType: workspaceMode,
              useGemini: useGemini && geminiConfigured,
            }),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Email scan failed');
          setWarning(data.aiWarning ?? null);
          setResult({
            analysis: data.analysis,
            explanation: data.explanation,
            automatedActions: data.automatedActions ?? [],
            persistedScan: data.scan,
            incidentId: data.incident?.id ?? null,
          });
          onScanSaved(data.scan);
        } else if (channel === 'sms') {
          const res = await authFetch('/api/scans/sms', {
            method: 'POST',
            body: JSON.stringify({
              sender: smsSender,
              message: smsMessage,
              workspaceType: workspaceMode,
              useGemini: useGemini && geminiConfigured,
            }),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'SMS scan failed');
          setWarning(data.aiWarning ?? null);
          setResult({
            analysis: data.analysis,
            explanation: data.explanation,
            automatedActions: data.automatedActions ?? [],
            persistedScan: data.scan,
            incidentId: data.incident?.id ?? null,
          });
          onScanSaved(data.scan);
        } else if (channel === 'url') {
          const res = await authFetch('/api/scans/url', {
            method: 'POST',
            body: JSON.stringify({
              url: urlInput,
              workspaceType: workspaceMode,
              useGemini: useGemini && geminiConfigured,
            }),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'URL scan failed');
          setWarning(data.aiWarning ?? null);
          setResult({
            analysis: data.analysis,
            explanation: data.explanation,
            automatedActions: data.automatedActions ?? [],
            persistedScan: data.scan,
            incidentId: data.incident?.id ?? null,
          });
          onScanSaved(data.scan);
        } else {
          const formData = new FormData();
          if (selectedFile) {
            formData.append('file', selectedFile);
          } else if (syntheticSample) {
            const copy = new Uint8Array(syntheticSample.bytes.length);
            copy.set(syntheticSample.bytes);
            const blob = new Blob([copy.buffer], { type: syntheticSample.mimeType });
            formData.append('file', blob, syntheticSample.filename);
          } else {
            throw new Error('Select a file or load the sample suspicious attachment first.');
          }
          formData.append('workspaceType', workspaceMode);
          formData.append('useGemini', String(useGemini && geminiConfigured));

          const res = await authFetch('/api/scans/attachment', {
            method: 'POST',
            body: formData,
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Attachment inspection failed');
          setWarning(data.aiWarning ?? null);
          setResult({
            analysis: data.analysis,
            explanation: data.explanation,
            automatedActions: data.automatedActions ?? [],
            persistedScan: data.scan,
            incidentId: data.incident?.id ?? null,
          });
          onScanSaved(data.scan);
        }
      } else {
        // 100% Local Offline Engine execution in browser — zero network calls!
        let analysis: ThreatAnalysisResult;
        if (channel === 'email') {
          if (!emailSender.trim() || !emailSubject.trim() || !emailBody.trim()) {
            throw new Error('Please fill in sender, subject, and message body.');
          }
          analysis = analyzeEmail({
            sender: emailSender,
            replyTo: emailReplyTo,
            subject: emailSubject,
            body: emailBody,
            blockedUrlPatterns,
          });
        } else if (channel === 'sms') {
          if (!smsSender.trim() || !smsMessage.trim()) {
            throw new Error('Please fill in sender and SMS message text.');
          }
          analysis = analyzeSms({
            sender: smsSender,
            message: smsMessage,
            blockedUrlPatterns,
          });
        } else if (channel === 'url') {
          if (!urlInput.trim()) {
            throw new Error('Please enter a URL to inspect.');
          }
          analysis = analyzeUrl({ url: urlInput, blockedUrlPatterns });
        } else {
          let bytes: Uint8Array;
          let filename: string;
          let mimeType: string;
          if (selectedFile) {
            const buf = await selectedFile.arrayBuffer();
            bytes = new Uint8Array(buf);
            filename = selectedFile.name;
            mimeType = selectedFile.type || 'application/octet-stream';
          } else if (syntheticSample) {
            bytes = syntheticSample.bytes;
            filename = syntheticSample.filename;
            mimeType = syntheticSample.mimeType;
          } else {
            throw new Error('Select a file or load the sample suspicious attachment first.');
          }
          const sha256 = await sha256BytesBrowser(bytes);
          analysis = analyzeAttachment({ filename, mimeType, bytes, sha256 });
        }

        const { scan } = saveOfflineScan(analysis, workspaceMode);
        setResult({
          analysis,
          explanation: analysis.offlineExplanation,
          automatedActions: analysis.recommendedAutomatedActions.map((a) => `[Local Offline Queue] ${a}`),
          persistedScan: scan,
          incidentId: null,
        });
        onScanSaved(scan);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-6">
        <div>
          <p className="text-xs font-medium text-slate-500">
            Static &amp; Behavioral Inspection · {runCloud ? 'PostgreSQL + Gemini AI Connected' : 'Local Offline Mode (No Internet Required)'}
          </p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
            Multi-Channel Threat Scanner
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-2xl">
            Paste a suspicious email, SMS text, web link, or upload an attachment. Cyber Clarity never visits untrusted links or executes uploaded files.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <span className="text-xs text-slate-500 mr-1">Test samples:</span>
          <button
            type="button"
            onClick={() => loadSample('phish_email')}
            className="rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer whitespace-nowrap"
          >
            Phishing Email
          </button>
          <button
            type="button"
            onClick={() => loadSample('smish_sms')}
            className="rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer whitespace-nowrap"
          >
            Smishing SMS
          </button>
          <button
            type="button"
            onClick={() => loadSample('spoof_url')}
            className="rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer whitespace-nowrap"
          >
            Lookalike URL
          </button>
          <button
            type="button"
            onClick={() => loadSample('macro_file')}
            className="rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer whitespace-nowrap"
          >
            Macro File
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Input Form Column */}
        <div className="lg:col-span-6 rounded-xl border border-slate-200 bg-white p-6 space-y-6">
          {/* Segmented Channel Selector */}
          <div className="grid grid-cols-4 gap-1 rounded-lg bg-slate-100 p-1">
            {(
              [
                { id: 'email', label: 'Email', Icon: Mail },
                { id: 'sms', label: 'SMS', Icon: MessageSquareText },
                { id: 'url', label: 'URL', Icon: Globe },
                { id: 'attachment', label: 'File', Icon: FileWarning },
              ] as const
            ).map(({ id, label, Icon }) => (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setChannel(id);
                  setError(null);
                }}
                className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-2 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  channel === id
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Icon className="h-3.5 w-3.5 shrink-0" />
                {label}
              </button>
            ))}
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {channel === 'email' && (
              <>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1.5">
                      Sender Address
                    </label>
                    <input
                      type="text"
                      required
                      value={emailSender}
                      onChange={(e) => setEmailSender(e.target.value)}
                      placeholder="e.g. Support <alerts@example.com>"
                      className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1.5">
                      Reply-To (Optional)
                    </label>
                    <input
                      type="text"
                      value={emailReplyTo}
                      onChange={(e) => setEmailReplyTo(e.target.value)}
                      placeholder="e.g. reply@different-domain.xyz"
                      className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    Subject Line
                  </label>
                  <input
                    type="text"
                    required
                    value={emailSubject}
                    onChange={(e) => setEmailSubject(e.target.value)}
                    placeholder="Paste the email subject line"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    Email Body Text
                  </label>
                  <textarea
                    required
                    rows={6}
                    value={emailBody}
                    onChange={(e) => setEmailBody(e.target.value)}
                    placeholder="Paste the full email text including any links..."
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
                  />
                </div>
              </>
            )}

            {channel === 'sms' && (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    Sender Number or Short Code
                  </label>
                  <input
                    type="text"
                    required
                    value={smsSender}
                    onChange={(e) => setSmsSender(e.target.value)}
                    placeholder="e.g. +1-415-555-0192 or 22000"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    Text Message Content
                  </label>
                  <textarea
                    required
                    rows={5}
                    value={smsMessage}
                    onChange={(e) => setSmsMessage(e.target.value)}
                    placeholder="Paste the suspicious SMS or messaging app text..."
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
                  />
                </div>
              </>
            )}

            {channel === 'url' && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Suspicious Web Link (Inspected Statically — Never Visited)
                </label>
                <input
                  type="text"
                  required
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example-login-verify.xyz/signin"
                  className="w-full font-mono rounded-lg border border-slate-300 px-3 py-2.5 text-sm text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
                />
                <p className="mt-2 text-xs text-slate-500">
                  Checks Punycode homographs, brand lookalike Levenshtein distance, IP literals, credential masking, risky TLDs, and your organization blocklist without making outbound HTTP requests.
                </p>
              </div>
            )}

            {channel === 'attachment' && (
              <div className="space-y-3">
                <label className="block text-xs font-medium text-slate-700">
                  Upload Attachment for Static Header, Entropy &amp; Macro Inspection (Max 10 MB)
                </label>
                <label className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-300 bg-slate-50 px-6 py-8 text-center hover:bg-slate-100/70 transition-colors cursor-pointer">
                  <Upload className="h-6 w-6 text-slate-400" />
                  <span className="mt-2 text-sm font-medium text-slate-700">
                    {selectedFile
                      ? `${selectedFile.name} (${(selectedFile.size / 1024).toFixed(1)} KB)`
                      : syntheticSample
                        ? `Sample loaded: ${syntheticSample.filename} (${syntheticSample.bytes.length} bytes)`
                        : 'Click to choose a file for safe static analysis'}
                  </span>
                  <span className="mt-1 text-xs text-slate-500">
                    Files are inspected strictly in memory using SHA-256, magic bytes, Shannon entropy, and script patterns — never executed.
                  </span>
                  <input type="file" onChange={handleFileChange} className="hidden" />
                </label>
              </div>
            )}

            {/* Cloud Gemini Option */}
            <div className="flex items-start justify-between gap-4 border-t border-slate-200 pt-4">
              <div>
                <label className="inline-flex items-center gap-2 text-sm font-medium text-slate-800 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={runCloud && useGemini && geminiConfigured}
                    disabled={!runCloud || !geminiConfigured}
                    onChange={(e) => setUseGemini(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                  />
                  Enhance with Gemini AI plain-English explanation
                </label>
                <p className="mt-0.5 text-xs text-slate-500">
                  {offlineMode
                    ? 'Offline Mode active: Using 100% local deterministic rules (Gemini requires internet access).'
                    : !isSignedIn
                      ? 'Sign in with Google to persist scans to PostgreSQL and enable Gemini AI explanations.'
                      : 'Requires internet access; local deterministic rules always run first.'}
                </p>
              </div>
            </div>

            {error && (
              <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 transition-colors disabled:opacity-50 cursor-pointer"
            >
              {submitting ? 'Inspecting Threat Signals...' : `Run ${channel.toUpperCase()} Threat Analysis`}
            </button>
          </form>
        </div>

        {/* Analysis Result Column */}
        <div className="lg:col-span-6 rounded-xl border border-slate-200 bg-white p-6">
          {!result ? (
            <div className="py-12 text-center">
              <ShieldCheck className="mx-auto h-10 w-10 text-slate-300" />
              <h2 className="mt-3 text-base font-semibold text-slate-900">Inspection Results Appear Here</h2>
              <p className="mt-1 text-sm text-slate-500 max-w-md mx-auto">
                Submit an item on the left or click one of the test samples above to see risk scoring, plain-English explanations, protection steps, and automatic containment actions.
              </p>
            </div>
          ) : (
            <div className="space-y-6">
              {/* Verdict Header */}
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-5">
                <div>
                  <div className="flex items-center gap-2">
                    {result.analysis.verdict === 'safe' ? (
                      <ShieldCheck className="h-5 w-5 text-emerald-600" />
                    ) : (
                      <ShieldAlert
                        className={`h-5 w-5 ${
                          result.analysis.verdict === 'malicious' ? 'text-red-600' : 'text-amber-600'
                        }`}
                      />
                    )}
                    <h2 className="text-lg font-bold text-slate-900">
                      {result.analysis.verdict === 'malicious'
                        ? 'Malicious Threat Detected'
                        : result.analysis.verdict === 'suspicious'
                          ? 'Suspicious Activity Flagged'
                          : 'No High-Risk Threats Found'}
                    </h2>
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    Severity: <span className="font-semibold uppercase text-slate-800">{result.analysis.severity}</span>
                    {' · '}
                    Source:{' '}
                    <span className="font-medium text-slate-700">
                      {result.explanation.source === 'gemini_ai' ? 'Gemini AI + Local Engine' : 'Local Offline Engine'}
                    </span>
                    {result.incidentId ? ` · Incident #INC-${result.incidentId} created` : ''}
                  </p>
                </div>

                <div className="text-right">
                  <p className="text-xs text-slate-500">Risk Score</p>
                  <p className="font-mono text-2xl font-bold text-slate-900 tabular-nums">
                    {result.analysis.riskScore}/100
                  </p>
                </div>
              </div>

              {/* Risk Meter Bar */}
              <div className="h-2 w-full rounded-full bg-slate-100 overflow-hidden">
                <div
                  className={`h-full transition-all duration-300 ${
                    result.analysis.riskScore >= 70
                      ? 'bg-red-600'
                      : result.analysis.riskScore >= 35
                        ? 'bg-amber-500'
                        : 'bg-emerald-600'
                  }`}
                  style={{ width: `${Math.max(4, result.analysis.riskScore)}%` }}
                />
              </div>

              {warning && (
                <div className="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900">
                  {warning}
                </div>
              )}

              {/* Plain-English Summary */}
              <div className="space-y-4">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-1.5">
                    {result.explanation.source === 'gemini_ai' && <Sparkles className="h-4 w-4 text-blue-700" />}
                    What This Means in Plain English
                  </h3>
                  <p className="mt-1.5 text-sm text-slate-700 leading-relaxed">
                    {result.explanation.plainEnglishSummary}
                  </p>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6 border-t border-slate-200 pt-4">
                  <div>
                    <h4 className="text-xs font-semibold text-slate-900">Why It Was Flagged</h4>
                    <ul className="mt-2 space-y-1.5 text-xs text-slate-700 list-disc pl-4">
                      {result.explanation.whySuspicious.map((item, i) => (
                        <li key={i}>{item}</li>
                      ))}
                    </ul>
                  </div>

                  <div>
                    <h4 className="text-xs font-semibold text-slate-900">Possible Consequences</h4>
                    <ul className="mt-2 space-y-1.5 text-xs text-slate-700 list-disc pl-4">
                      {result.explanation.potentialConsequences.map((item, i) => (
                        <li key={i}>{item}</li>
                      ))}
                    </ul>
                  </div>
                </div>

                <div className="border-t border-slate-200 pt-4">
                  <h4 className="text-xs font-semibold text-slate-900">Recommended Protection Steps</h4>
                  <ol className="mt-2 space-y-1.5 text-xs text-slate-700 list-decimal pl-4">
                    {result.explanation.protectionSteps.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ol>
                </div>

                {/* File Forensic Metadata (for Attachments) */}
                {result.analysis.fileMetadata && (
                  <div className="border-t border-slate-200 pt-4">
                    <h4 className="text-xs font-semibold text-slate-900">Static Attachment Forensics</h4>
                    <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
                      <div>
                        <dt className="text-slate-500">Detected Header</dt>
                        <dd className="font-medium text-slate-900">{result.analysis.fileMetadata.detectedFileType}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Shannon Entropy</dt>
                        <dd className="font-mono text-slate-900 tabular-nums">
                          {result.analysis.fileMetadata.entropy} bits/byte
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Magic Bytes (Hex)</dt>
                        <dd className="font-mono text-slate-900">{result.analysis.fileMetadata.magicBytesHex || 'N/A'}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Size</dt>
                        <dd className="font-mono text-slate-900 tabular-nums">
                          {result.analysis.fileMetadata.sizeBytes.toLocaleString()} bytes
                        </dd>
                      </div>
                      <div className="col-span-2">
                        <dt className="text-slate-500">SHA-256 Digest</dt>
                        <dd className="font-mono text-slate-800 break-all">{result.analysis.fileMetadata.sha256}</dd>
                      </div>
                    </dl>
                  </div>
                )}

                {/* Controlled Automated Actions */}
                {result.automatedActions.length > 0 && (
                  <div className="border-t border-slate-200 pt-4">
                    <h4 className="text-xs font-semibold text-slate-900">Safe Automated Responses Executed</h4>
                    <ul className="mt-2 space-y-1 text-xs text-slate-700 list-disc pl-4">
                      {result.automatedActions.map((act, i) => (
                        <li key={i}>{act}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Action Footer */}
                <div className="flex flex-wrap items-center gap-3 border-t border-slate-200 pt-4">
                  <button
                    type="button"
                    onClick={() => onAskAiAboutScan(result.persistedScan)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 transition-colors cursor-pointer"
                  >
                    <MessageSquareWarning className="h-3.5 w-3.5" />
                    Ask AI Assistant About This
                  </button>
                  <button
                    type="button"
                    onClick={() => exportScanPdfReport(result.persistedScan)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export PDF Report
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
