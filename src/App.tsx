import { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, type User as FirebaseUser } from 'firebase/auth';
import {
  Activity,
  BarChart3,
  Cpu,
  FileSearch,
  LayoutDashboard,
  LogIn,
  LogOut,
  Menu,
  MessageSquare,
  ScrollText,
  Shield,
  ShieldAlert,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import { auth, authFetch, logOut, signInWithGoogle } from './lib/firebase.ts';
import {
  clearOfflineHistory,
  loadOfflineAuditLogs,
  loadOfflineScans,
} from './lib/offlineStore.ts';
import type { AuditLogEntry, DashboardPayload, PersistedScan } from './lib/types.ts';
import { OverviewView } from './components/OverviewView.tsx';
import { ThreatScannerView } from './components/ThreatScannerView.tsx';
import { AiAssistantView } from './components/AiAssistantView.tsx';
import { IncidentsView } from './components/IncidentsView.tsx';
import { QnxIntegrationView } from './components/QnxIntegrationView.tsx';
import { AuditAndAdminView } from './components/AuditAndAdminView.tsx';
import { EvaluationView } from './components/EvaluationView.tsx';

type NavTab =
  | 'overview'
  | 'scanner'
  | 'assistant'
  | 'incidents'
  | 'qnx'
  | 'audit'
  | 'evaluation';

const NAV_ITEMS: Array<{ id: NavTab; label: string; Icon: typeof LayoutDashboard; enterpriseHint?: boolean }> = [
  { id: 'overview', label: 'Overview', Icon: LayoutDashboard },
  { id: 'scanner', label: 'Threat Scanner', Icon: FileSearch },
  { id: 'assistant', label: 'AI Assistant', Icon: MessageSquare },
  { id: 'incidents', label: 'Incidents & Response', Icon: ShieldAlert },
  { id: 'qnx', label: 'QNX 8.0 Embedded', Icon: Cpu, enterpriseHint: true },
  { id: 'audit', label: 'Audit & Admin', Icon: ScrollText },
  { id: 'evaluation', label: 'Evaluation Suite', Icon: BarChart3 },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [fbUser, setFbUser] = useState<FirebaseUser | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [workspaceMode, setWorkspaceMode] = useState<'personal' | 'enterprise'>('enterprise');
  const [offlineMode, setOfflineMode] = useState<boolean>(() => !navigator.onLine);
  const [dashboard, setDashboard] = useState<DashboardPayload | null>(null);
  const [loadingDashboard, setLoadingDashboard] = useState(false);
  const [dashboardError, setDashboardError] = useState<string | null>(null);

  const [offlineScans, setOfflineScans] = useState<PersistedScan[]>(() => loadOfflineScans());
  const [offlineAuditLogs, setOfflineAuditLogs] = useState<AuditLogEntry[]>(() => loadOfflineAuditLogs());
  const [focusedScan, setFocusedScan] = useState<PersistedScan | null>(null);

  // Sync browser online/offline connectivity events
  useEffect(() => {
    const handleOffline = () => setOfflineMode(true);
    const handleOnline = () => setOfflineMode(false);
    window.addEventListener('offline', handleOffline);
    window.addEventListener('online', handleOnline);
    return () => {
      window.removeEventListener('offline', handleOffline);
      window.removeEventListener('online', handleOnline);
    };
  }, []);

  // Listen to Firebase Auth state
  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (u) => {
      setFbUser(u);
      setAuthReady(true);
    });
    return unsub;
  }, []);

  const fetchDashboard = useCallback(
    async (modeOverride?: 'personal' | 'enterprise') => {
      if (!fbUser || offlineMode) return;
      setLoadingDashboard(true);
      setDashboardError(null);
      try {
        const targetMode = modeOverride ?? workspaceMode;
        const res = await authFetch(`/api/dashboard?mode=${targetMode}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Failed to load workspace data');
        setDashboard(data as DashboardPayload);
      } catch (err) {
        setDashboardError(err instanceof Error ? err.message : 'Unable to reach server');
      } finally {
        setLoadingDashboard(false);
      }
    },
    [fbUser, offlineMode, workspaceMode],
  );

  useEffect(() => {
    if (fbUser && !offlineMode) {
      void fetchDashboard();
    } else if (!fbUser) {
      setDashboard(null);
    }
  }, [fbUser, offlineMode, workspaceMode, fetchDashboard]);

  const handleSignIn = async () => {
    setAuthError(null);
    try {
      await signInWithGoogle();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Google Sign-In failed');
    }
  };

  const handleSignOut = async () => {
    await logOut();
    setDashboard(null);
  };

  const handleWorkspaceSwitch = async (next: 'personal' | 'enterprise') => {
    setWorkspaceMode(next);
    if (fbUser && !offlineMode) {
      try {
        await authFetch('/api/me/workspace', {
          method: 'PATCH',
          body: JSON.stringify({ workspaceMode: next }),
        });
      } catch {
        // Non-blocking preference sync
      }
    }
  };

  const handleScanSaved = (scan: PersistedScan) => {
    if (scan.isLocalOnly || offlineMode || !fbUser) {
      setOfflineScans(loadOfflineScans());
      setOfflineAuditLogs(loadOfflineAuditLogs());
    } else {
      void fetchDashboard();
    }
  };

  const handleAskAiAboutScan = (scan: PersistedScan) => {
    setFocusedScan(scan);
    setActiveTab('assistant');
  };

  const handleClearOffline = () => {
    clearOfflineHistory();
    setOfflineScans([]);
    setOfflineAuditLogs([]);
  };

  const effectiveScans = !offlineMode && dashboard ? dashboard.scans : offlineScans;
  const effectiveIncidents = !offlineMode && dashboard ? dashboard.incidents : [];
  const effectiveAudit = !offlineMode && dashboard ? dashboard.auditLogs : offlineAuditLogs;
  const effectiveBlocked = !offlineMode && dashboard ? dashboard.blockedUrls : [];
  const effectiveQuarantine = !offlineMode && dashboard ? dashboard.quarantinedFiles : [];
  const effectiveQnxNodes = !offlineMode && dashboard ? dashboard.qnxNodes : [];
  const effectiveQnxEvents = !offlineMode && dashboard ? dashboard.qnxEvents : [];
  const effectiveMembers = !offlineMode && dashboard ? dashboard.members : [];
  const currentRole = dashboard?.user.role ?? 'member';

  const currentNavLabel = NAV_ITEMS.find((i) => i.id === activeTab)?.label ?? 'Overview';

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Desktop Sidebar (256px) */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 bg-slate-900 text-slate-100 border-r border-slate-800">
        <div className="flex items-center gap-2.5 px-5 h-16 border-b border-slate-800 shrink-0">
          <Shield className="h-5 w-5 text-blue-400 shrink-0" />
          <span className="font-display text-base font-bold tracking-tight text-white whitespace-nowrap">
            Cyber Clarity AI
          </span>
        </div>

        {/* Workspace Mode Switcher */}
        <div className="px-4 pt-4 pb-3 border-b border-slate-800">
          <p className="text-[11px] font-medium text-slate-400 mb-2">Workspace Environment</p>
          <div className="grid grid-cols-2 gap-1 rounded-lg bg-slate-800 p-1">
            <button
              type="button"
              onClick={() => void handleWorkspaceSwitch('personal')}
              className={`rounded-md py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                workspaceMode === 'personal'
                  ? 'bg-blue-700 text-white'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              Personal
            </button>
            <button
              type="button"
              onClick={() => void handleWorkspaceSwitch('enterprise')}
              className={`rounded-md py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                workspaceMode === 'enterprise'
                  ? 'bg-blue-700 text-white'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              Enterprise
            </button>
          </div>
        </div>

        {/* Primary Navigation */}
        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map(({ id, label, Icon }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setActiveTab(id)}
                className={`w-full flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-blue-700 text-white'
                    : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{label}</span>
              </button>
            );
          })}
        </nav>

        {/* Offline Mode Control */}
        <div className="p-4 border-t border-slate-800 space-y-3">
          <button
            type="button"
            onClick={() => setOfflineMode((prev) => !prev)}
            className={`w-full flex items-center justify-between rounded-lg px-3 py-2 text-xs font-medium border transition-colors cursor-pointer ${
              offlineMode
                ? 'border-amber-500/40 bg-amber-950/50 text-amber-200'
                : 'border-slate-700 bg-slate-800/70 text-slate-200 hover:bg-slate-800'
            }`}
          >
            <span className="inline-flex items-center gap-2 whitespace-nowrap">
              {offlineMode ? <WifiOff className="h-3.5 w-3.5" /> : <Wifi className="h-3.5 w-3.5" />}
              {offlineMode ? 'Offline Local Mode' : 'Cloud Connected'}
            </span>
            <span className="text-[11px] underline">{offlineMode ? 'Go Online' : 'Test Offline'}</span>
          </button>

          <p className="text-[11px] text-slate-400 leading-snug">
            {offlineMode
              ? 'Local threat engine active without internet. Cloud Gemini & PostgreSQL paused.'
              : 'PostgreSQL persistence & Gemini explanations enabled when signed in.'}
          </p>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/60"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative z-10 flex w-72 flex-col bg-slate-900 text-slate-100 p-4">
            <div className="flex items-center justify-between pb-4 border-b border-slate-800">
              <span className="font-display text-base font-bold text-white">Cyber Clarity AI</span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1 text-slate-300 hover:text-white cursor-pointer"
                aria-label="Close navigation"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-1 rounded-lg bg-slate-800 p-1 my-3">
              <button
                type="button"
                onClick={() => void handleWorkspaceSwitch('personal')}
                className={`rounded py-1.5 text-xs font-medium ${
                  workspaceMode === 'personal' ? 'bg-blue-700 text-white' : 'text-slate-300'
                }`}
              >
                Personal
              </button>
              <button
                type="button"
                onClick={() => void handleWorkspaceSwitch('enterprise')}
                className={`rounded py-1.5 text-xs font-medium ${
                  workspaceMode === 'enterprise' ? 'bg-blue-700 text-white' : 'text-slate-300'
                }`}
              >
                Enterprise
              </button>
            </div>
            <nav className="flex-1 space-y-1">
              {NAV_ITEMS.map(({ id, label, Icon }) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => {
                    setActiveTab(id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium ${
                    activeTab === id ? 'bg-blue-700 text-white' : 'text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  {label}
                </button>
              ))}
            </nav>
            <button
              type="button"
              onClick={() => setOfflineMode((p) => !p)}
              className="mt-4 w-full rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200"
            >
              {offlineMode ? 'Switch to Cloud Mode' : 'Switch to Offline Local Mode'}
            </button>
          </div>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        {/* Contextual Top Bar */}
        <header className="sticky top-0 z-30 h-16 bg-white border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden rounded-lg p-2 text-slate-600 hover:bg-slate-100 cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm text-slate-500 min-w-0">
              <span className="truncate font-medium text-slate-700">
                {workspaceMode === 'enterprise'
                  ? dashboard?.organization.name || 'Enterprise Workspace'
                  : 'Personal Workspace'}
              </span>
              <span aria-hidden="true">/</span>
              <span className="font-semibold text-slate-900 whitespace-nowrap">{currentNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            {authReady && fbUser ? (
              <div className="flex items-center gap-3">
                <div className="hidden sm:block text-right">
                  <p className="text-xs font-semibold text-slate-900 leading-tight">
                    {dashboard?.user.displayName || fbUser.displayName || fbUser.email}
                  </p>
                  <p className="text-[11px] text-slate-500 leading-tight">
                    {currentRole.charAt(0).toUpperCase() + currentRole.slice(1)} · {fbUser.email}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void handleSignOut()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Sign Out
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => void handleSignIn()}
                disabled={!authReady}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
              >
                <LogIn className="h-3.5 w-3.5" />
                Sign In with Google
              </button>
            )}
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-8 py-8 space-y-6">
          {authError && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
              {authError}
            </div>
          )}

          {dashboardError && !offlineMode && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
              {dashboardError}
            </div>
          )}

          {!fbUser && authReady && !offlineMode && (
            <div className="rounded-xl border border-slate-200 bg-white px-5 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
              <div className="flex items-start gap-3">
                <Activity className="h-5 w-5 text-blue-700 mt-0.5 shrink-0" />
                <div>
                  <p className="text-sm font-semibold text-slate-900">
                    Local Offline Engine Ready — Sign In for Cloud Sync, Enterprise Controls &amp; Gemini AI
                  </p>
                  <p className="text-xs text-slate-600 mt-0.5">
                    You can run multi-channel threat analysis and the 60-case evaluation benchmark immediately without signing in. Sign in with Google to save scans to PostgreSQL, automate incident reports, manage QNX 8.0 nodes, and use Gemini AI explanations.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => void handleSignIn()}
                className="rounded-lg bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 whitespace-nowrap shrink-0 cursor-pointer"
              >
                Sign In with Google
              </button>
            </div>
          )}

          {activeTab === 'overview' && (
            <OverviewView
              workspaceMode={workspaceMode}
              offlineMode={offlineMode}
              scans={effectiveScans}
              incidents={effectiveIncidents}
              quarantinedCount={effectiveQuarantine.filter((q) => q.status === 'quarantined').length}
              blockedUrlCount={effectiveBlocked.filter((b) => b.active).length}
              qnxNodes={effectiveQnxNodes}
              onNavigate={(tab) => setActiveTab(tab as NavTab)}
              onAskAiAboutScan={handleAskAiAboutScan}
              onRefresh={() => void fetchDashboard()}
              isRefreshing={loadingDashboard}
            />
          )}

          {activeTab === 'scanner' && (
            <ThreatScannerView
              workspaceMode={workspaceMode}
              offlineMode={offlineMode}
              isSignedIn={Boolean(fbUser)}
              geminiConfigured={dashboard?.geminiConfigured ?? true}
              blockedUrlPatterns={effectiveBlocked.filter((b) => b.active).map((b) => b.urlPattern)}
              onScanSaved={handleScanSaved}
              onAskAiAboutScan={handleAskAiAboutScan}
            />
          )}

          {activeTab === 'assistant' && (
            <AiAssistantView
              workspaceMode={workspaceMode}
              offlineMode={offlineMode}
              isSignedIn={Boolean(fbUser)}
              geminiConfigured={dashboard?.geminiConfigured ?? true}
              focusedScan={focusedScan}
              onClearFocusedScan={() => setFocusedScan(null)}
            />
          )}

          {activeTab === 'incidents' && (
            <IncidentsView
              incidents={effectiveIncidents}
              quarantinedFiles={effectiveQuarantine}
              blockedUrls={effectiveBlocked}
              userRole={currentRole}
              isSignedIn={Boolean(fbUser)}
              offlineMode={offlineMode}
              onRefresh={() => void fetchDashboard()}
            />
          )}

          {activeTab === 'qnx' && (
            <QnxIntegrationView
              nodes={effectiveQnxNodes}
              events={effectiveQnxEvents}
              userRole={currentRole}
              isSignedIn={Boolean(fbUser)}
              offlineMode={offlineMode}
              onRefresh={() => void fetchDashboard()}
            />
          )}

          {activeTab === 'audit' && (
            <AuditAndAdminView
              workspaceMode={workspaceMode}
              auditLogs={effectiveAudit}
              members={effectiveMembers}
              currentUserId={dashboard?.user.id ?? null}
              userRole={currentRole}
              offlineMode={offlineMode}
              onRefresh={() => void fetchDashboard()}
              onClearOfflineLogs={handleClearOffline}
            />
          )}

          {activeTab === 'evaluation' && <EvaluationView />}
        </main>
      </div>
    </div>
  );
}
