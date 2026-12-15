import { useState, type FormEvent } from 'react';
import { Send, ShieldAlert, Sparkles } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { PersistedScan } from '../lib/types.ts';

interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

interface AiAssistantViewProps {
  workspaceMode: 'personal' | 'enterprise';
  offlineMode: boolean;
  isSignedIn: boolean;
  geminiConfigured: boolean;
  focusedScan: PersistedScan | null;
  onClearFocusedScan: () => void;
}

const STARTER_PROMPTS = [
  'Why was this message detected as suspicious?',
  'What should I do immediately if I already clicked a suspicious link?',
  'How can I protect my work and personal accounts from phishing?',
  'How should I report a security incident to my administrator?',
  'What steps prevent similar social engineering attacks in the future?',
];

export function AiAssistantView({
  workspaceMode,
  offlineMode,
  isSignedIn,
  geminiConfigured,
  focusedScan,
  onClearFocusedScan,
}: AiAssistantViewProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      role: 'assistant',
      content:
        'Hello. I am the Cyber Clarity AI Cybersecurity Assistant. Ask me why a message, link, file, or QNX alert was flagged, what steps to take if you clicked something suspicious, or how to lock down your accounts.',
    },
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canChat = !offlineMode && isSignedIn && geminiConfigured;

  const sendMessage = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed || loading || !canChat) return;

    setError(null);
    const nextHistory: ChatMessage[] = [...messages, { role: 'user', content: trimmed }];
    setMessages(nextHistory);
    setInput('');
    setLoading(true);

    try {
      const recentContextSummary = focusedScan
        ? `Attached Scan #${Math.abs(focusedScan.id)} (${focusedScan.channel}): target="${focusedScan.targetLabel}", verdict="${focusedScan.verdict}", severity="${focusedScan.severity}", score=${focusedScan.riskScore}/100, indicators=${focusedScan.indicatorsJson}`
        : undefined;

      const res = await authFetch('/api/ai/chat', {
        method: 'POST',
        body: JSON.stringify({
          message: trimmed,
          workspaceMode,
          history: messages.slice(-8),
          recentContextSummary,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Could not reach AI Assistant');
      }
      setMessages([...nextHistory, { role: 'assistant', content: data.reply }]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Assistant request failed');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void sendMessage(input);
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 pb-5">
        <p className="text-xs font-medium text-slate-500">
          Plain-Language Guidance · Cloud Gemini Feature (Requires Internet &amp; Sign-In)
        </p>
        <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
          AI Cybersecurity Assistant
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Get step-by-step recovery guidance, account hardening advice, and clear explanations for flagged threats.
        </p>
      </div>

      {!canChat && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900">
          {offlineMode
            ? 'Offline Mode is currently enabled. Cloud Gemini Assistant requires an internet connection — switch Offline Mode off in the sidebar to chat, or continue using the offline Threat Scanner.'
            : !isSignedIn
              ? 'Sign in with your Google account in the top bar to use the authenticated Gemini AI Cybersecurity Assistant.'
              : 'Gemini API credentials are not configured on the server yet.'}
        </div>
      )}

      {focusedScan && (
        <div className="flex items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white px-4 py-3 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            <ShieldAlert className="h-4 w-4 text-blue-700 shrink-0" />
            <span className="font-medium text-slate-900 truncate">
              Context attached: [{focusedScan.channel.toUpperCase()}] {focusedScan.targetLabel} (Score {focusedScan.riskScore}/100, {focusedScan.verdict})
            </span>
          </div>
          <button
            type="button"
            onClick={onClearFocusedScan}
            className="text-slate-500 hover:text-slate-900 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Detach
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Chat Thread */}
        <div className="lg:col-span-8 flex flex-col rounded-xl border border-slate-200 bg-white overflow-hidden">
          <div className="h-[460px] overflow-y-auto p-6 space-y-5">
            {messages.map((msg, idx) => (
              <div
                key={idx}
                className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                <div
                  className={`max-w-[85%] rounded-xl px-4 py-3 text-sm leading-relaxed whitespace-pre-wrap ${
                    msg.role === 'user'
                      ? 'bg-blue-700 text-white'
                      : 'bg-slate-100 text-slate-900'
                  }`}
                >
                  {msg.role === 'assistant' && (
                    <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-slate-600">
                      <Sparkles className="h-3.5 w-3.5 text-blue-700" />
                      Cyber Clarity AI
                    </div>
                  )}
                  {msg.content}
                </div>
              </div>
            ))}
            {loading && (
              <div className="flex justify-start">
                <div className="rounded-xl bg-slate-100 px-4 py-3 text-xs text-slate-600">
                  Analyzing security question...
                </div>
              </div>
            )}
          </div>

          {error && (
            <div className="border-t border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-800">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="flex items-center gap-3 border-t border-slate-200 bg-slate-50 p-4">
            <input
              type="text"
              value={input}
              disabled={!canChat || loading}
              onChange={(e) => setInput(e.target.value)}
              placeholder={
                canChat
                  ? 'Ask a cybersecurity question in plain language...'
                  : 'Connect online & sign in to ask the AI Assistant'
              }
              className="flex-1 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20 disabled:bg-slate-100"
            />
            <button
              type="submit"
              disabled={!canChat || loading || !input.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Send className="h-4 w-4" />
              Send
            </button>
          </form>
        </div>

        {/* Suggested Questions */}
        <div className="lg:col-span-4 rounded-xl border border-slate-200 bg-white p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-900">Common Security Questions</h2>
          <p className="text-xs text-slate-500">
            Select a prompt to ask immediately:
          </p>
          <div className="divide-y divide-slate-200">
            {STARTER_PROMPTS.map((q) => (
              <button
                key={q}
                type="button"
                disabled={!canChat || loading}
                onClick={() => void sendMessage(q)}
                className="w-full py-3 text-left text-xs font-medium text-slate-700 hover:text-blue-700 transition-colors disabled:opacity-50 cursor-pointer"
              >
                {q}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
