import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  CheckCircle2,
  CreditCard,
  Database,
  Download,
  FileCheck2,
  HardDrive,
  HelpCircle,
  Info,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Megaphone,
  Menu,
  Moon,
  RefreshCw,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  Users,
  Wallet,
  X,
} from 'lucide-react';
import { formatBdt, formatBytes, formatDate } from '../lib/format';

type AdminTab =
  | 'overview'
  | 'users'
  | 'storage'
  | 'subscriptions'
  | 'payments'
  | 'finance'
  | 'database'
  | 'security'
  | 'admins'
  | 'announcements'
  | 'support'
  | 'audit'
  | 'backups'
  | 'settings'
  | 'about';

interface AdminPortalProps {
  darkMode: boolean;
  onToggleDarkMode: () => void;
  onBackToDrive: () => void;
  initialToken?: string | null;
  initialAdmin?: {
    id: string;
    fullName: string;
    phoneNumber: string;
    roleName: string;
    mfaEnabled: boolean;
  } | null;
  onSignedOut?: () => void;
}

export const AdminPortal: React.FC<AdminPortalProps> = ({
  darkMode,
  onToggleDarkMode,
  onBackToDrive,
  initialToken = null,
  initialAdmin = null,
  onSignedOut,
}) => {
  const [adminToken, setAdminToken] = useState<string | null>(initialToken);
  const [adminUser, setAdminUser] = useState<{
    id: string;
    fullName: string;
    phoneNumber: string;
    roleName: string;
    mfaEnabled: boolean;
  } | null>(initialAdmin);
  const [environment, setEnvironment] = useState<'Production' | 'Development'>('Development');
  const [authStatus, setAuthStatus] = useState<{
    hasSuperAdmin: boolean;
    envConfigured: boolean;
    requireBootstrap: boolean;
  } | null>(null);

  // Login / Bootstrap state
  const [phoneInput, setPhoneInput] = useState('');
  const [passcodeInput, setPasscodeInput] = useState('');
  const [fullNameInput, setFullNameInput] = useState('ROCANUL HASSAN');
  const [totpInput, setTotpInput] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);

  // Portal Navigation & UI
  const [tab, setTab] = useState<AdminTab>('overview');
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [loadingTab, setLoadingTab] = useState(false);
  const [actionBanner, setActionBanner] = useState<{ ok: boolean; msg: string } | null>(null);

  // Reauth Modal state
  const [reauthOpen, setReauthOpen] = useState(false);
  const [reauthPasscode, setReauthPasscode] = useState('');
  const [reauthErr, setReauthErr] = useState<string | null>(null);

  // Tab Data States
  const [overview, setOverview] = useState<any>(null);
  const [usersList, setUsersList] = useState<any[]>([]);
  const [userSearch, setUserSearch] = useState('');
  const [userStatusFilter, setUserStatusFilter] = useState('');
  const [newUserForm, setNewUserForm] = useState({ fullName: '', email: '', phoneNumber: '', storageGb: '10' });
  const [selectedUserDetail, setSelectedUserDetail] = useState<any>(null);
  const [noteDraft, setNoteDraft] = useState('');

  const [storageData, setStorageData] = useState<any>(null);
  const [quotaAdjustForm, setQuotaAdjustForm] = useState({ userId: '', gbDelta: '10', reason: '' });

  const [plansData, setPlansData] = useState<{ plans: any[]; subscriptions: any[] }>({
    plans: [],
    subscriptions: [],
  });
  const [newPlanForm, setNewPlanForm] = useState({
    name: '',
    tagline: '',
    storageGb: '50',
    priceBdt: '499',
    promoPriceBdt: '',
    billingDurationDays: '30',
    features: 'Resumable multipart uploads, Secure Vault access',
  });

  const [paymentsData, setPaymentsData] = useState<{ applications: any[]; methods: any[]; transactions: any[] }>({
    applications: [],
    methods: [],
    transactions: [],
  });
  const [rejectReasons, setRejectReasons] = useState<Record<string, string>>({});
  const [editingMethod, setEditingMethod] = useState<Record<string, { receivingNumber: string; isActive: boolean }>>({});

  const [dbHealth, setDbHealth] = useState<any>(null);
  const [securityData, setSecurityData] = useState<any>(null);
  const [adminsData, setAdminsData] = useState<{ admins: any[]; roles: any[] }>({ admins: [], roles: [] });
  const [newAdminForm, setNewAdminForm] = useState({
    fullName: '',
    phoneNumber: '',
    passcode: '',
    roleName: 'Administrator',
  });

  const [announcements, setAnnouncements] = useState<any[]>([]);
  const [newAnnouncement, setNewAnnouncement] = useState({
    title: '',
    body: '',
    noticeType: 'announcement',
    targetGroup: 'all',
  });

  const [supportTickets, setSupportTickets] = useState<any[]>([]);
  const [ticketReplies, setTicketReplies] = useState<Record<string, string>>({});
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [backupsData, setBackupsData] = useState<any>(null);
  const [settingsList, setSettingsList] = useState<any[]>([]);
  const [settingsEdits, setSettingsEdits] = useState<Record<string, string>>({});

  // MFA Setup & Passcode Rotation
  const [mfaSetupSecret, setMfaSetupSecret] = useState<{ secret: string; otpauthUri: string } | null>(null);
  const [mfaVerifyCode, setMfaVerifyCode] = useState('');
  const [rotatePasscodeInput, setRotatePasscodeInput] = useState('');

  const adminFetch = useCallback(
    async (url: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      if (adminToken) headers.set('X-Admin-Token', adminToken);
      if (typeof init.body === 'string' && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      const res = await fetch(url, { ...init, headers });
      if (res.status === 428) {
        setReauthOpen(true);
      }
      if (res.status === 401 && adminToken) {
        setAdminToken(null);
        setAdminUser(null);
      }
      return res;
    },
    [adminToken],
  );

  const checkAuthStatus = useCallback(async () => {
    const res = await fetch('/api/admin/auth/status');
    if (res.ok) {
      const data = await res.json();
      setAuthStatus(data);
      if (data.environment) setEnvironment(data.environment);
    }
  }, []);

  useEffect(() => {
    void checkAuthStatus();
  }, [checkAuthStatus]);

  const loadTabData = useCallback(async () => {
    if (!adminToken) return;
    setLoadingTab(true);
    try {
      if (tab === 'overview') {
        const res = await adminFetch('/api/admin/overview');
        if (res.ok) setOverview(await res.json());
      } else if (tab === 'users') {
        const params = new URLSearchParams();
        if (userSearch.trim()) params.set('search', userSearch.trim());
        if (userStatusFilter) params.set('status', userStatusFilter);
        const res = await adminFetch(`/api/admin/users?${params.toString()}`);
        if (res.ok) setUsersList((await res.json()).users || []);
      } else if (tab === 'storage') {
        const res = await adminFetch('/api/admin/storage');
        if (res.ok) setStorageData(await res.json());
      } else if (tab === 'subscriptions') {
        const res = await adminFetch('/api/admin/plans');
        if (res.ok) setPlansData(await res.json());
      } else if (tab === 'payments' || tab === 'finance') {
        const res = await adminFetch('/api/admin/payments');
        if (res.ok) {
          const data = await res.json();
          setPaymentsData(data);
          const initEdit: Record<string, { receivingNumber: string; isActive: boolean }> = {};
          for (const m of data.methods || []) {
            initEdit[m.code] = { receivingNumber: m.receivingNumber, isActive: m.isActive };
          }
          setEditingMethod(initEdit);
        }
      } else if (tab === 'database') {
        const res = await adminFetch('/api/admin/database-health');
        if (res.ok) setDbHealth(await res.json());
      } else if (tab === 'security') {
        const res = await adminFetch('/api/admin/security');
        if (res.ok) setSecurityData(await res.json());
      } else if (tab === 'admins') {
        const res = await adminFetch('/api/admin/admins');
        if (res.ok) setAdminsData(await res.json());
      } else if (tab === 'announcements') {
        const res = await adminFetch('/api/admin/announcements');
        if (res.ok) setAnnouncements((await res.json()).announcements || []);
      } else if (tab === 'support') {
        const res = await adminFetch('/api/admin/support');
        if (res.ok) setSupportTickets((await res.json()).tickets || []);
      } else if (tab === 'audit') {
        const res = await adminFetch('/api/admin/audit-logs');
        if (res.ok) setAuditLogs((await res.json()).logs || []);
      } else if (tab === 'backups') {
        const res = await adminFetch('/api/admin/backups');
        if (res.ok) setBackupsData(await res.json());
      } else if (tab === 'settings') {
        const res = await adminFetch('/api/admin/settings');
        if (res.ok) {
          const data = await res.json();
          setSettingsList(data.settings || []);
          const map: Record<string, string> = {};
          for (const s of data.settings || []) map[s.settingKey] = s.settingValue;
          setSettingsEdits(map);
        }
      }
    } finally {
      setLoadingTab(false);
    }
  }, [adminToken, tab, userSearch, userStatusFilter, adminFetch]);

  useEffect(() => {
    void loadTabData();
  }, [loadTabData]);

  const showNotice = (ok: boolean, msg: string) => {
    setActionBanner({ ok, msg });
    setTimeout(() => setActionBanner(null), 5000);
  };

  const handleAdminLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthBusy(true);
    setAuthError(null);
    try {
      const res = await fetch('/api/admin/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          phoneNumber: phoneInput,
          passcode: passcodeInput,
          totpCode: totpInput || undefined,
        }),
      });
      const data = await res.json();
      if (data.mfaRequired) {
        setMfaRequired(true);
        setAuthBusy(false);
        return;
      }
      if (!res.ok) {
        setAuthError(data.error || 'Authentication failed.');
        setAuthBusy(false);
        return;
      }
      setAdminToken(data.token);
      setAdminUser(data.admin);
      setPasscodeInput('');
      setTotpInput('');
      setMfaRequired(false);
    } catch {
      setAuthError('Network error while verifying administrator credentials.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleBootstrapClaim = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthBusy(true);
    setAuthError(null);
    try {
      const res = await fetch('/api/admin/auth/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          phoneNumber: phoneInput,
          fullName: fullNameInput,
          passcode: passcodeInput,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setAuthError(data.error || 'Bootstrap failed.');
        setAuthBusy(false);
        return;
      }
      await checkAuthStatus();
      setAuthError(null);
      showNotice(true, 'Super Admin account claimed. Sign in below.');
    } catch {
      setAuthError('Failed to claim Super Admin account.');
    } finally {
      setAuthBusy(false);
    }
  };

  // ============================================================================
  // ADMIN LOGIN / BOOTSTRAP PORTAL
  // ============================================================================

  if (!adminToken || !adminUser) {
    return (
      <div className="min-h-screen flex flex-col justify-between bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 p-6">
        <header className="max-w-5xl w-full mx-auto flex items-center justify-between">
          <div className="flex items-center gap-3">
            <span className="font-display text-lg font-bold tracking-tight">CribeBase Super Admin</span>
            <span className="text-xs font-mono text-slate-500">· {environment}</span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onToggleDarkMode}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <button
              type="button"
              onClick={onBackToDrive}
              className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Return to User Drive
            </button>
          </div>
        </header>

        <main className="max-w-md w-full mx-auto my-10 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-lg bg-blue-50 dark:bg-blue-950/40 text-blue-600 dark:text-blue-400">
              <KeyRound className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-bold">
                {authStatus?.requireBootstrap ? 'First-Run Super Admin Claim' : 'Administrator Portal Login'}
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {authStatus?.requireBootstrap
                  ? 'No environment passcode configured yet. Claim initial Super Admin credentials privately.'
                  : 'Verified server-side phone number & numeric passcode authentication.'}
              </p>
            </div>
          </div>

          {authStatus?.requireBootstrap ? (
            <form onSubmit={handleBootstrapClaim} className="space-y-3">
              <div>
                <label className="text-xs font-medium">Administrator Full Name</label>
                <input
                  type="text"
                  required
                  value={fullNameInput}
                  onChange={(e) => setFullNameInput(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="text-xs font-medium">Admin Phone Number</label>
                <input
                  type="tel"
                  required
                  value={phoneInput}
                  onChange={(e) => setPhoneInput(e.target.value)}
                  placeholder="+8801XXXXXXXXX"
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
              <div>
                <label className="text-xs font-medium">Numeric Passcode (5+ digits)</label>
                <input
                  type="password"
                  inputMode="numeric"
                  required
                  value={passcodeInput}
                  onChange={(e) => setPasscodeInput(e.target.value)}
                  placeholder="Enter 5+ digit numeric passcode"
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
              {authError && <p className="text-xs text-rose-600 dark:text-rose-400">{authError}</p>}
              <button
                type="submit"
                disabled={authBusy}
                className="w-full rounded-lg bg-blue-600 py-2.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
              >
                {authBusy ? 'Provisioning…' : 'Claim Super Admin Access'}
              </button>
            </form>
          ) : (
            <form onSubmit={handleAdminLogin} className="space-y-3">
              <div>
                <label className="text-xs font-medium">Admin Phone Number</label>
                <input
                  type="tel"
                  required
                  value={phoneInput}
                  onChange={(e) => setPhoneInput(e.target.value)}
                  placeholder="Configured admin phone number"
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
              <div>
                <label className="text-xs font-medium">Numeric Passcode</label>
                <input
                  type="password"
                  inputMode="numeric"
                  required
                  value={passcodeInput}
                  onChange={(e) => setPasscodeInput(e.target.value)}
                  placeholder="•••••"
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
              {mfaRequired && (
                <div>
                  <label className="text-xs font-medium">Authenticator 6-Digit MFA Code</label>
                  <input
                    type="text"
                    inputMode="numeric"
                    required
                    value={totpInput}
                    onChange={(e) => setTotpInput(e.target.value)}
                    placeholder="123456"
                    className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
              )}
              {authError && <p className="text-xs text-rose-600 dark:text-rose-400">{authError}</p>}
              <button
                type="submit"
                disabled={authBusy}
                className="w-full rounded-lg bg-blue-600 py-2.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
              >
                {authBusy ? 'Verifying…' : 'Sign In to Admin Control Center'}
              </button>
            </form>
          )}
        </main>

        <footer className="text-center text-xs text-slate-500 space-y-1">
          <div className="font-semibold text-slate-700 dark:text-slate-300">CribeBase</div>
          <div>Owned, Founded &amp; Managed By: ROCANUL HASSAN · Developed &amp; Designed By: ROCANUL HASSAN</div>
          <div>© 2026 CribeBase. All Rights Reserved.</div>
        </footer>
      </div>
    );
  }

  // ============================================================================
  // AUTHENTICATED ADMIN DASHBOARD
  // ============================================================================

  const sidebarTabs: Array<{ id: AdminTab; label: string; icon: React.ReactNode }> = [
    { id: 'overview', label: 'Overview', icon: <LayoutDashboard className="h-4 w-4" /> },
    { id: 'users', label: 'Users', icon: <Users className="h-4 w-4" /> },
    { id: 'storage', label: 'Storage', icon: <HardDrive className="h-4 w-4" /> },
    { id: 'subscriptions', label: 'Subscriptions', icon: <CreditCard className="h-4 w-4" /> },
    { id: 'payments', label: 'Payments', icon: <Wallet className="h-4 w-4" /> },
    { id: 'finance', label: 'Finance', icon: <Activity className="h-4 w-4" /> },
    { id: 'database', label: 'Database Health', icon: <Database className="h-4 w-4" /> },
    { id: 'security', label: 'Security Center', icon: <Shield className="h-4 w-4" /> },
    { id: 'admins', label: 'Administrators & Roles', icon: <Lock className="h-4 w-4" /> },
    { id: 'announcements', label: 'Announcements', icon: <Megaphone className="h-4 w-4" /> },
    { id: 'support', label: 'Support', icon: <HelpCircle className="h-4 w-4" /> },
    { id: 'audit', label: 'Audit Logs', icon: <ScrollText className="h-4 w-4" /> },
    { id: 'backups', label: 'Backups', icon: <FileCheck2 className="h-4 w-4" /> },
    { id: 'settings', label: 'System Settings', icon: <Settings className="h-4 w-4" /> },
    { id: 'about', label: 'About CribeBase', icon: <Info className="h-4 w-4" /> },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Top Bar */}
      <header className="sticky top-0 z-30 h-14 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => setSidebarOpen((s) => !s)}
            className="p-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <Menu className="h-4 w-4" />
          </button>
          <span className="font-display text-base font-bold tracking-tight whitespace-nowrap">
            CribeBase Admin
          </span>
          <span className="hidden sm:inline text-xs font-mono text-slate-500">
            · {environment} · {adminUser.roleName}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setReauthOpen(true)}
            className="hidden md:inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            <KeyRound className="h-3.5 w-3.5" />
            Reauthenticate
          </button>
          <button
            type="button"
            onClick={onBackToDrive}
            className="rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            User Drive
          </button>
          <button
            type="button"
            onClick={onToggleDarkMode}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
          <button
            type="button"
            onClick={async () => {
              await adminFetch('/api/admin/auth/logout', { method: 'POST' });
              setAdminToken(null);
              setAdminUser(null);
              onSignedOut?.();
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 dark:bg-slate-100 px-3 py-1.5 text-xs font-medium text-white dark:text-slate-900 whitespace-nowrap"
          >
            <LogOut className="h-3.5 w-3.5" />
            Logout
          </button>
        </div>
      </header>

      <div className="flex-1 flex min-h-0">
        {sidebarOpen && (
          <aside className="w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3 overflow-y-auto">
            <nav className="space-y-0.5">
              {sidebarTabs.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTab(item.id)}
                  className={`w-full flex items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
                    tab === item.id
                      ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                      : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  {item.icon}
                  {item.label}
                </button>
              ))}
            </nav>
          </aside>
        )}

        <main className="flex-1 overflow-y-auto p-6 space-y-6">
          {actionBanner && (
            <div
              className={`rounded-lg border px-4 py-2.5 text-xs flex items-center justify-between ${
                actionBanner.ok
                  ? 'border-emerald-200 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-200'
                  : 'border-rose-200 bg-rose-50 dark:bg-rose-950/30 text-rose-800 dark:text-rose-200'
              }`}
            >
              <span>{actionBanner.msg}</span>
              <button type="button" onClick={() => setActionBanner(null)}>
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {loadingTab && (
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              {[1, 2, 3, 4].map((i) => (
                <div key={i} className="h-24 rounded-xl bg-slate-200/70 dark:bg-slate-800/60 animate-pulse" />
              ))}
            </div>
          )}

          {/* 1. OVERVIEW */}
          {tab === 'overview' && overview && (
            <div className="space-y-6">
              <div className="flex items-center justify-between">
                <h1 className="text-xl font-bold">Platform Overview</h1>
                <button
                  type="button"
                  onClick={() => void loadTabData()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Refresh Live Metrics
                </button>
              </div>

              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                {[
                  { label: 'Total Registered Users', value: overview.metrics.totalUsers, sub: `${overview.metrics.activeUsers} active · ${overview.metrics.suspendedUsers} suspended · +${overview.metrics.newToday} today` },
                  { label: 'Stored Objects & Folders', value: `${overview.metrics.totalFiles} files`, sub: `${overview.metrics.totalFolders} folders · ${overview.metrics.uploadsToday} uploads today` },
                  { label: 'Storage Consumed / Allocated', value: formatBytes(overview.metrics.totalConsumedBytes), sub: `Allocated: ${formatBytes(overview.metrics.totalAllocatedBytes)} · Reserved: ${formatBytes(overview.metrics.totalReservedBytes)}` },
                  { label: 'Verified Revenue (BDT)', value: formatBdt(overview.metrics.verifiedRevenueBdt), sub: `${overview.metrics.pendingPayments} pending · ${overview.metrics.approvedPayments} approved · ${overview.metrics.rejectedPayments} rejected` },
                  { label: 'Active Subscriptions', value: overview.metrics.activeSubscriptions, sub: `${overview.metrics.expiringSubscriptions} expiring in 7d` },
                  { label: 'Active / Failed Uploads', value: `${overview.metrics.activeUploads} active`, sub: `${overview.metrics.failedUploads} failed or aborted` },
                  { label: 'Database & API Health', value: `${overview.health.dbLatencyMs} ms`, sub: `PostgreSQL: ${overview.health.databaseStatus.toUpperCase()} · API: ${overview.health.apiStatus.toUpperCase()}` },
                  { label: 'Security Alerts', value: overview.metrics.openSecurityAlerts, sub: `Backup: ${overview.health.lastBackup?.status?.toUpperCase() || 'NOT VERIFIED YET'}` },
                ].map((k, idx) => (
                  <div
                    key={idx}
                    className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-1"
                  >
                    <div className="text-xs text-slate-500 dark:text-slate-400">{k.label}</div>
                    <div className="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">
                      {k.value}
                    </div>
                    <div className="text-[11px] font-mono tabular-nums text-slate-500">{k.sub}</div>
                  </div>
                ))}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
                  <h2 className="text-sm font-semibold">User Registrations (Last 14 Days)</h2>
                  {(overview.charts.userGrowthDaily || []).length === 0 ? (
                    <p className="text-xs text-slate-500 py-6">No registration events recorded in this window.</p>
                  ) : (
                    <div className="flex items-end gap-2 h-36 pt-4">
                      {overview.charts.userGrowthDaily.map((d: any) => {
                        const max = Math.max(1, ...overview.charts.userGrowthDaily.map((x: any) => Number(x.count)));
                        const h = Math.max(12, Math.round((Number(d.count) / max) * 100));
                        return (
                          <div key={d.day} className="flex-1 flex flex-col items-center gap-1">
                            <div className="text-[10px] font-mono">{d.count}</div>
                            <div className="w-full rounded-t bg-blue-600" style={{ height: `${h}%` }} />
                            <div className="text-[10px] font-mono text-slate-400">{String(d.day).slice(5)}</div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
                  <h2 className="text-sm font-semibold">Payment Method Distribution (BDT)</h2>
                  {(overview.charts.paymentMethodUsage || []).length === 0 ? (
                    <p className="text-xs text-slate-500 py-6">No payment applications submitted yet.</p>
                  ) : (
                    <div className="space-y-2.5">
                      {overview.charts.paymentMethodUsage.map((m: any) => (
                        <div key={m.method} className="flex items-center justify-between text-xs">
                          <span className="font-mono uppercase font-medium">{m.method}</span>
                          <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                            {m.count} apps · {formatBdt(m.totalBdt)}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* 2. USERS MANAGEMENT */}
          {tab === 'users' && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h1 className="text-xl font-bold">User Management Center</h1>
                <a
                  href="/api/admin/users/export.csv"
                  onClick={async (e) => {
                    e.preventDefault();
                    const res = await adminFetch('/api/admin/users/export.csv');
                    if (res.ok) {
                      const blob = await res.blob();
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = 'cribebase-users-report.csv';
                      a.click();
                      URL.revokeObjectURL(url);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export CSV
                </a>
              </div>

              {/* Create User Form */}
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const res = await adminFetch('/api/admin/users', {
                    method: 'POST',
                    body: JSON.stringify({
                      fullName: newUserForm.fullName,
                      email: newUserForm.email,
                      phoneNumber: newUserForm.phoneNumber,
                      storageGb: Number(newUserForm.storageGb),
                    }),
                  });
                  const data = await res.json();
                  showNotice(res.ok, res.ok ? `Created user ${data.user.accountCode}` : data.error);
                  if (res.ok) {
                    setNewUserForm({ fullName: '', email: '', phoneNumber: '', storageGb: '10' });
                    await loadTabData();
                  }
                }}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 sm:grid-cols-5 gap-3"
              >
                <input
                  type="text"
                  required
                  value={newUserForm.fullName}
                  onChange={(e) => setNewUserForm((f) => ({ ...f, fullName: e.target.value }))}
                  placeholder="Full name"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                />
                <input
                  type="email"
                  required
                  value={newUserForm.email}
                  onChange={(e) => setNewUserForm((f) => ({ ...f, email: e.target.value }))}
                  placeholder="Email address"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                />
                <input
                  type="text"
                  value={newUserForm.phoneNumber}
                  onChange={(e) => setNewUserForm((f) => ({ ...f, phoneNumber: e.target.value }))}
                  placeholder="Phone (optional)"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs font-mono"
                />
                <input
                  type="number"
                  min="1"
                  value={newUserForm.storageGb}
                  onChange={(e) => setNewUserForm((f) => ({ ...f, storageGb: e.target.value }))}
                  placeholder="Quota GB"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs font-mono"
                />
                <button type="submit" className="rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white">
                  Create Account
                </button>
              </form>

              <div className="flex flex-wrap gap-3">
                <input
                  type="text"
                  value={userSearch}
                  onChange={(e) => setUserSearch(e.target.value)}
                  placeholder="Search by name, email, phone, or CB-ID…"
                  className="flex-1 min-w-60 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                />
                <select
                  value={userStatusFilter}
                  onChange={(e) => setUserStatusFilter(e.target.value)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                >
                  <option value="">All Statuses</option>
                  <option value="active">Active</option>
                  <option value="suspended">Suspended</option>
                  <option value="pending_recovery">Pending Recovery</option>
                </select>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-3">Account</th>
                      <th className="py-2.5 px-3">Bound IP</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3 text-right">Used / Quota</th>
                      <th className="py-2.5 px-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {usersList.map((u) => (
                      <tr key={u.profile.id}>
                        <td className="py-2.5 px-3">
                          <div className="font-medium">{u.profile.fullName}</div>
                          <div className="font-mono text-[11px] text-slate-500">
                            {u.profile.accountCode} · {u.profile.email}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 font-mono">{u.ipBinding?.normalizedIp || '—'}</td>
                        <td className="py-2.5 px-3 font-mono">{u.profile.accountStatus.toUpperCase()}</td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums">
                          {formatBytes(u.quota?.usedStorageBytes)} / {formatBytes(u.quota?.totalStorageBytes)}
                        </td>
                        <td className="py-2.5 px-3 text-right space-x-2 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={async () => {
                              const res = await adminFetch(`/api/admin/users/${u.profile.id}`);
                              if (res.ok) {
                                const d = await res.json();
                                setSelectedUserDetail(d);
                                setNoteDraft(d.profile.adminNotes || '');
                              }
                            }}
                            className="text-blue-600 hover:underline"
                          >
                            Inspect
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              const next = u.profile.accountStatus === 'active' ? 'suspended' : 'active';
                              const res = await adminFetch(`/api/admin/users/${u.profile.id}/status`, {
                                method: 'PATCH',
                                body: JSON.stringify({ accountStatus: next }),
                              });
                              showNotice(res.ok, res.ok ? `Account ${next}` : 'Action failed');
                              await loadTabData();
                            }}
                            className="text-amber-600 hover:underline"
                          >
                            {u.profile.accountStatus === 'active' ? 'Suspend' : 'Reactivate'}
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              const res = await adminFetch(`/api/admin/users/${u.profile.id}/revoke-sessions`, {
                                method: 'POST',
                              });
                              showNotice(res.ok, res.ok ? 'All user sessions revoked' : 'Failed');
                            }}
                            className="text-slate-600 dark:text-slate-300 hover:underline"
                          >
                            Revoke Sessions
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              const res = await adminFetch(`/api/admin/users/${u.profile.id}`, { method: 'DELETE' });
                              const d = await res.json();
                              showNotice(res.ok, res.ok ? 'User permanently deleted' : d.error);
                              if (res.ok) await loadTabData();
                            }}
                            className="text-rose-600 hover:underline"
                          >
                            Delete
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {selectedUserDetail && (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-bold">
                      {selectedUserDetail.profile.fullName} ({selectedUserDetail.profile.accountCode})
                    </h3>
                    <button type="button" onClick={() => setSelectedUserDetail(null)}>
                      <X className="h-4 w-4" />
                    </button>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                    <div className="space-y-1">
                      <div className="font-semibold">Recent Logins ({selectedUserDetail.loginHistory.length})</div>
                      {selectedUserDetail.loginHistory.slice(0, 5).map((l: any) => (
                        <div key={l.id} className="font-mono text-[11px] text-slate-500">
                          {formatDate(l.createdAt)} · {l.ipAddress} · {l.loginStatus}
                        </div>
                      ))}
                    </div>
                    <div className="space-y-2">
                      <div className="font-semibold">Administrative Notes</div>
                      <textarea
                        rows={3}
                        value={noteDraft}
                        onChange={(e) => setNoteDraft(e.target.value)}
                        className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-2 text-xs"
                      />
                      <button
                        type="button"
                        onClick={async () => {
                          const res = await adminFetch(`/api/admin/users/${selectedUserDetail.profile.id}/notes`, {
                            method: 'PATCH',
                            body: JSON.stringify({ adminNotes: noteDraft }),
                          });
                          showNotice(res.ok, res.ok ? 'Administrative notes saved' : 'Failed');
                        }}
                        className="rounded-lg bg-blue-600 px-3 py-1.5 text-xs text-white"
                      >
                        Save Notes
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* 3. STORAGE MANAGEMENT */}
          {tab === 'storage' && storageData && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h1 className="text-xl font-bold">Storage Management Center</h1>
                <button
                  type="button"
                  onClick={async () => {
                    const res = await adminFetch('/api/admin/storage/reconcile', { method: 'POST' });
                    const d = await res.json();
                    showNotice(res.ok, res.ok ? `Reconciled ${d.reconciledAccounts} account(s)` : d.error);
                    await loadTabData();
                  }}
                  className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700"
                >
                  Run Quota Consistency Reconciliation
                </button>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 text-xs space-y-1">
                <div className="font-semibold text-sm">Active Provider: {storageData.capabilities.displayLabel}</div>
                <div className="text-slate-600 dark:text-slate-400">{storageData.capabilities.configurationNote}</div>
                <div className="font-mono text-slate-500">
                  Single-Object Max: {formatBytes(storageData.capabilities.maxSingleObjectBytes)} · 600 GB+ Ready:{' '}
                  {storageData.capabilities.isConfiguredFor600GbPlus ? 'YES' : 'NO (Configure S3_* env vars)'}
                </div>
              </div>

              {/* Grant / Remove Storage Quota */}
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const deltaBytes = Math.round(Number(quotaAdjustForm.gbDelta) * 1024 * 1024 * 1024);
                  const res = await adminFetch('/api/admin/storage/adjust', {
                    method: 'POST',
                    body: JSON.stringify({
                      userId: quotaAdjustForm.userId,
                      deltaBytes,
                      reason: quotaAdjustForm.reason,
                    }),
                  });
                  const d = await res.json();
                  showNotice(res.ok, res.ok ? 'Storage quota updated with audit ledger entry' : d.error);
                  if (res.ok) await loadTabData();
                }}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 md:grid-cols-4 gap-3"
              >
                <select
                  required
                  value={quotaAdjustForm.userId}
                  onChange={(e) => setQuotaAdjustForm((f) => ({ ...f, userId: e.target.value }))}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                >
                  <option value="">Select User Account…</option>
                  {storageData.consumers.map((c: any) => (
                    <option key={c.userId} value={c.userId}>
                      {c.accountCode} · {c.email}
                    </option>
                  ))}
                </select>
                <input
                  type="number"
                  required
                  value={quotaAdjustForm.gbDelta}
                  onChange={(e) => setQuotaAdjustForm((f) => ({ ...f, gbDelta: e.target.value }))}
                  placeholder="Delta GiB (+ or -)"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs font-mono"
                />
                <input
                  type="text"
                  required
                  value={quotaAdjustForm.reason}
                  onChange={(e) => setQuotaAdjustForm((f) => ({ ...f, reason: e.target.value }))}
                  placeholder="Audit reason"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                />
                <button type="submit" className="rounded-lg bg-slate-900 dark:bg-slate-100 px-3 py-1.5 text-xs font-medium text-white dark:text-slate-900">
                  Apply Quota Change
                </button>
              </form>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-3">Upload File</th>
                      <th className="py-2.5 px-3">User</th>
                      <th className="py-2.5 px-3">Size</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {storageData.recentUploads.map((u: any) => (
                      <tr key={u.session.id}>
                        <td className="py-2.5 px-3 font-medium">{u.session.originalFileName}</td>
                        <td className="py-2.5 px-3 font-mono">{u.userCode}</td>
                        <td className="py-2.5 px-3 font-mono tabular-nums">
                          {formatBytes(u.session.expectedSizeBytes)}
                        </td>
                        <td className="py-2.5 px-3 font-mono">{u.session.uploadStatus.toUpperCase()}</td>
                        <td className="py-2.5 px-3 text-right">
                          {['initiated', 'uploading', 'paused'].includes(u.session.uploadStatus) && (
                            <button
                              type="button"
                              onClick={async () => {
                                const res = await adminFetch(`/api/admin/storage/uploads/${u.session.id}/cancel`, {
                                  method: 'POST',
                                });
                                showNotice(res.ok, res.ok ? 'Reservation cancelled' : 'Failed');
                                await loadTabData();
                              }}
                              className="text-rose-600 hover:underline"
                            >
                              Cancel &amp; Free Reservation
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 4. SUBSCRIPTIONS & PLANS */}
          {tab === 'subscriptions' && (
            <div className="space-y-6">
              <h1 className="text-xl font-bold">Dynamic Subscription &amp; Plan Manager</h1>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const res = await adminFetch('/api/admin/plans', {
                    method: 'POST',
                    body: JSON.stringify({
                      ...newPlanForm,
                      storageGb: Number(newPlanForm.storageGb),
                      priceBdt: Number(newPlanForm.priceBdt),
                      promoPriceBdt: newPlanForm.promoPriceBdt ? Number(newPlanForm.promoPriceBdt) : null,
                      billingDurationDays: Number(newPlanForm.billingDurationDays),
                      features: newPlanForm.features.split(',').map((s) => s.trim()).filter(Boolean),
                    }),
                  });
                  const d = await res.json();
                  showNotice(res.ok, res.ok ? `Created plan "${d.plan.name}"` : d.error);
                  if (res.ok) {
                    setNewPlanForm({
                      name: '',
                      tagline: '',
                      storageGb: '50',
                      priceBdt: '499',
                      promoPriceBdt: '',
                      billingDurationDays: '30',
                      features: 'Resumable multipart uploads, Secure Vault access',
                    });
                    await loadTabData();
                  }
                }}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 md:grid-cols-3 gap-3"
              >
                <input
                  type="text"
                  required
                  value={newPlanForm.name}
                  onChange={(e) => setNewPlanForm((f) => ({ ...f, name: e.target.value }))}
                  placeholder="Plan name (e.g., Enterprise 2 TB)"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                />
                <input
                  type="number"
                  required
                  value={newPlanForm.storageGb}
                  onChange={(e) => setNewPlanForm((f) => ({ ...f, storageGb: e.target.value }))}
                  placeholder="Storage GiB"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs font-mono"
                />
                <input
                  type="number"
                  required
                  value={newPlanForm.priceBdt}
                  onChange={(e) => setNewPlanForm((f) => ({ ...f, priceBdt: e.target.value }))}
                  placeholder="Price BDT"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs font-mono"
                />
                <input
                  type="text"
                  value={newPlanForm.tagline}
                  onChange={(e) => setNewPlanForm((f) => ({ ...f, tagline: e.target.value }))}
                  placeholder="Tagline"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                />
                <input
                  type="text"
                  value={newPlanForm.features}
                  onChange={(e) => setNewPlanForm((f) => ({ ...f, features: e.target.value }))}
                  placeholder="Comma-separated features"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                />
                <button type="submit" className="rounded-lg bg-blue-600 px-4 py-1.5 text-xs font-medium text-white">
                  Create &amp; Publish Plan
                </button>
              </form>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-3">Plan</th>
                      <th className="py-2.5 px-3">Storage</th>
                      <th className="py-2.5 px-3">Price (BDT)</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3 text-right">Controls</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {plansData.plans.map((p) => (
                      <tr key={p.id}>
                        <td className="py-2.5 px-3 font-medium">{p.name}</td>
                        <td className="py-2.5 px-3 font-mono tabular-nums">{formatBytes(p.storageBytes)}</td>
                        <td className="py-2.5 px-3 font-mono tabular-nums">{formatBdt(p.priceBdt)}</td>
                        <td className="py-2.5 px-3 font-mono">
                          {p.status.toUpperCase()} · {p.isActive ? 'ACTIVE' : 'INACTIVE'}
                        </td>
                        <td className="py-2.5 px-3 text-right space-x-2">
                          <button
                            type="button"
                            onClick={async () => {
                              await adminFetch(`/api/admin/plans/${p.id}`, {
                                method: 'PATCH',
                                body: JSON.stringify({ status: p.status === 'published' ? 'draft' : 'published' }),
                              });
                              await loadTabData();
                            }}
                            className="text-blue-600 hover:underline"
                          >
                            {p.status === 'published' ? 'Unpublish' : 'Publish'}
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              await adminFetch(`/api/admin/plans/${p.id}`, {
                                method: 'PATCH',
                                body: JSON.stringify({ isActive: !p.isActive }),
                              });
                              await loadTabData();
                            }}
                            className="text-amber-600 hover:underline"
                          >
                            {p.isActive ? 'Deactivate' : 'Activate'}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 5. PAYMENTS & 6. FINANCE */}
          {(tab === 'payments' || tab === 'finance') && (
            <div className="space-y-6">
              <h1 className="text-xl font-bold">
                {tab === 'payments' ? 'Manual Payment Verification Center' : 'Finance & Verified Ledger'}
              </h1>

              {tab === 'payments' && (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
                  <h2 className="text-sm font-semibold">Configurable Payment Receiving Numbers (BDT)</h2>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                    {paymentsData.methods.map((m) => (
                      <div key={m.code} className="rounded-lg border border-slate-200 dark:border-slate-800 p-3 space-y-2 text-xs">
                        <div className="flex items-center justify-between font-semibold">
                          <span>{m.displayName}</span>
                          <label className="flex items-center gap-1 font-normal">
                            <input
                              type="checkbox"
                              checked={editingMethod[m.code]?.isActive ?? m.isActive}
                              onChange={(e) =>
                                setEditingMethod((prev) => ({
                                  ...prev,
                                  [m.code]: {
                                    receivingNumber: prev[m.code]?.receivingNumber ?? m.receivingNumber,
                                    isActive: e.target.checked,
                                  },
                                }))
                              }
                            />
                            Active
                          </label>
                        </div>
                        <input
                          type="text"
                          value={editingMethod[m.code]?.receivingNumber ?? m.receivingNumber}
                          onChange={(e) =>
                            setEditingMethod((prev) => ({
                              ...prev,
                              [m.code]: {
                                receivingNumber: e.target.value,
                                isActive: prev[m.code]?.isActive ?? m.isActive,
                              },
                            }))
                          }
                          className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1 font-mono"
                        />
                        <button
                          type="button"
                          onClick={async () => {
                            const cfg = editingMethod[m.code];
                            const res = await adminFetch(`/api/admin/payment-methods/${m.code}`, {
                              method: 'PATCH',
                              body: JSON.stringify({
                                receivingNumber: cfg.receivingNumber,
                                instructions: m.instructions,
                                isActive: cfg.isActive,
                              }),
                            });
                            showNotice(res.ok, res.ok ? `Updated ${m.displayName}` : 'Reauthentication required or error');
                          }}
                          className="rounded bg-slate-900 dark:bg-slate-100 px-2.5 py-1 text-white dark:text-slate-900"
                        >
                          Save Number
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-3">Applicant</th>
                      <th className="py-2.5 px-3">Plan</th>
                      <th className="py-2.5 px-3">Method &amp; TrxID</th>
                      <th className="py-2.5 px-3">Amount</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3 text-right">Verification</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {paymentsData.applications.map((item) => (
                      <tr key={item.app.id}>
                        <td className="py-2.5 px-3">
                          <div className="font-medium">{item.userName}</div>
                          <div className="font-mono text-[11px] text-slate-500">{item.userCode} · {item.app.senderNumber}</div>
                        </td>
                        <td className="py-2.5 px-3">{item.planName}</td>
                        <td className="py-2.5 px-3 font-mono">
                          {item.app.paymentMethodCode.toUpperCase()} · {item.app.transactionId}
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums">{formatBdt(item.app.submittedAmountBdt)}</td>
                        <td className="py-2.5 px-3 font-mono">{item.app.status.toUpperCase()}</td>
                        <td className="py-2.5 px-3 text-right">
                          {item.app.status === 'pending' ? (
                            <div className="inline-flex items-center gap-2">
                              <button
                                type="button"
                                onClick={async () => {
                                  const res = await adminFetch(`/api/admin/payments/${item.app.id}/approve`, {
                                    method: 'POST',
                                  });
                                  const d = await res.json();
                                  showNotice(res.ok, res.ok ? `Approved & upgraded ${d.planName}` : d.error);
                                  await loadTabData();
                                }}
                                className="rounded bg-emerald-600 px-2.5 py-1 text-white hover:bg-emerald-700"
                              >
                                Approve
                              </button>
                              <input
                                type="text"
                                value={rejectReasons[item.app.id] || ''}
                                onChange={(e) => setRejectReasons((r) => ({ ...r, [item.app.id]: e.target.value }))}
                                placeholder="Reject reason"
                                className="w-28 rounded border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px]"
                              />
                              <button
                                type="button"
                                onClick={async () => {
                                  const reason = rejectReasons[item.app.id] || 'Unverified transaction ID';
                                  const res = await adminFetch(`/api/admin/payments/${item.app.id}/reject`, {
                                    method: 'POST',
                                    body: JSON.stringify({ reason }),
                                  });
                                  showNotice(res.ok, res.ok ? 'Application rejected' : 'Failed');
                                  await loadTabData();
                                }}
                                className="rounded border border-rose-300 text-rose-600 px-2.5 py-1"
                              >
                                Reject
                              </button>
                            </div>
                          ) : (
                            <span className="text-slate-400 font-mono">{formatDate(item.app.reviewedAt)}</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 7. DATABASE HEALTH */}
          {tab === 'database' && dbHealth && (
            <div className="space-y-6">
              <h1 className="text-xl font-bold">Database Administration &amp; RLS Health</h1>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                  <div className="text-xs text-slate-500">Status</div>
                  <div className="text-xl font-bold font-mono text-emerald-600">{dbHealth.status.toUpperCase()}</div>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                  <div className="text-xs text-slate-500">Query Latency</div>
                  <div className="text-xl font-bold font-mono tabular-nums">{dbHealth.latencyMs} ms</div>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                  <div className="text-xs text-slate-500">Database Size</div>
                  <div className="text-xl font-bold font-mono tabular-nums">{formatBytes(dbHealth.databaseSizeBytes)}</div>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                  <div className="text-xs text-slate-500">Active Connections / Indexes</div>
                  <div className="text-xl font-bold font-mono tabular-nums">
                    {dbHealth.activeConnections} / {dbHealth.totalIndexes}
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2 px-3">PostgreSQL Table</th>
                      <th className="py-2 px-3">Row-Level Security (RLS)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {dbHealth.rlsTables.map((t: any) => (
                      <tr key={t.tablename}>
                        <td className="py-2 px-3 font-mono">{t.tablename}</td>
                        <td className="py-2 px-3 font-mono">
                          {t.rowsecurity ? (
                            <span className="text-emerald-600">ENABLED</span>
                          ) : (
                            <span className="text-slate-400">SYSTEM / ADMIN TABLE</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 8. SECURITY & IP ENFORCEMENT */}
          {tab === 'security' && securityData && (
            <div className="space-y-6">
              <h1 className="text-xl font-bold">Security &amp; Strict IP Enforcement Center</h1>

              {/* Policy Warning & Toggles */}
              <div className="rounded-xl border border-amber-200 dark:border-amber-900/60 bg-amber-50/40 dark:bg-amber-950/20 p-4 space-y-3">
                <div className="flex items-start gap-2.5 text-xs">
                  <AlertTriangle className="h-4 w-4 text-amber-600 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-white">
                      One-IP-One-Account Policy Notice (Shared Wi-Fi / Mobile NAT)
                    </div>
                    <p className="mt-0.5 text-slate-600 dark:text-slate-400">
                      Mobile carrier NAT, offices, and shared Wi-Fi can place multiple legitimate users behind one public IP. Use the IP Recovery Queue below to approve verified IP reassignments without locking out genuine customers.
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap gap-3">
                  <button
                    type="button"
                    onClick={async () => {
                      const res = await adminFetch('/api/admin/security/ip-policy', {
                        method: 'POST',
                        body: JSON.stringify({
                          oneIpPerAccount: !securityData.policies.oneIpPerAccount,
                          strictIpPolicy: securityData.policies.strictIpPolicy,
                        }),
                      });
                      showNotice(res.ok, res.ok ? 'Updated One-IP-One-Account policy' : 'Reauthentication required');
                      await loadTabData();
                    }}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium"
                  >
                    One IP Per Account: {securityData.policies.oneIpPerAccount ? 'ON' : 'OFF'}
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      const res = await adminFetch('/api/admin/security/ip-policy', {
                        method: 'POST',
                        body: JSON.stringify({
                          oneIpPerAccount: securityData.policies.oneIpPerAccount,
                          strictIpPolicy: !securityData.policies.strictIpPolicy,
                        }),
                      });
                      showNotice(res.ok, res.ok ? 'Updated Strict Login IP Check' : 'Reauthentication required');
                      await loadTabData();
                    }}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium"
                  >
                    Strict Login IP Verification: {securityData.policies.strictIpPolicy ? 'ON' : 'OFF'}
                  </button>
                </div>
              </div>

              {/* IP Recovery Requests */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
                <h2 className="text-sm font-semibold">IP Change Recovery Requests</h2>
                {securityData.recoveryRequests.length === 0 ? (
                  <p className="text-xs text-slate-500">No IP recovery requests submitted.</p>
                ) : (
                  securityData.recoveryRequests.map((r: any) => (
                    <div key={r.request.id} className="flex flex-wrap items-center justify-between gap-2 text-xs py-2 border-b border-slate-100 dark:border-slate-800 last:border-0">
                      <div>
                        <div className="font-medium">
                          {r.userName} ({r.userCode}) · {r.request.currentBoundIp || 'unbound'} →{' '}
                          <span className="font-mono font-semibold">{r.request.requestedIp}</span>
                        </div>
                        <div className="text-slate-500">Reason: {r.request.reason} · Status: {r.request.status}</div>
                      </div>
                      {r.request.status === 'pending' && (
                        <div className="space-x-2">
                          <button
                            type="button"
                            onClick={async () => {
                              await adminFetch(`/api/admin/security/ip-recovery/${r.request.id}/decide`, {
                                method: 'POST',
                                body: JSON.stringify({ approve: true, reviewNote: 'Verified by Admin' }),
                              });
                              await loadTabData();
                            }}
                            className="rounded bg-emerald-600 px-2.5 py-1 text-white"
                          >
                            Approve Reassignment
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              await adminFetch(`/api/admin/security/ip-recovery/${r.request.id}/decide`, {
                                method: 'POST',
                                body: JSON.stringify({ approve: false, reviewNote: 'Denied' }),
                              });
                              await loadTabData();
                            }}
                            className="rounded border border-rose-300 text-rose-600 px-2.5 py-1"
                          >
                            Reject
                          </button>
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>

              {/* Active IP Bindings & Security Alerts */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2">
                  <h2 className="text-sm font-semibold">Active Public IP Bindings</h2>
                  {securityData.bindings.slice(0, 15).map((b: any) => (
                    <div key={b.binding.id} className="flex items-center justify-between text-xs py-1.5 border-b border-slate-100 dark:border-slate-800 last:border-0">
                      <div>
                        <span className="font-mono font-medium">{b.binding.normalizedIp}</span> · {b.userCode} ({b.binding.bindingStatus})
                      </div>
                      {b.binding.bindingStatus === 'active' && (
                        <button
                          type="button"
                          onClick={async () => {
                            await adminFetch(`/api/admin/security/ip-bindings/${b.binding.id}/release`, {
                              method: 'POST',
                              body: JSON.stringify({ reason: 'Admin manual release' }),
                            });
                            await loadTabData();
                          }}
                          className="text-rose-600 hover:underline"
                        >
                          Release IP
                        </button>
                      )}
                    </div>
                  ))}
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2">
                  <h2 className="text-sm font-semibold">Security Alerts</h2>
                  {securityData.alerts.slice(0, 15).map((a: any) => (
                    <div key={a.id} className="flex items-start justify-between gap-2 text-xs py-1.5 border-b border-slate-100 dark:border-slate-800 last:border-0">
                      <div>
                        <div className="font-semibold flex items-center gap-1.5">
                          <ShieldAlert className="h-3.5 w-3.5 text-rose-500" />
                          {a.title}
                        </div>
                        <div className="text-slate-500">{a.description}</div>
                      </div>
                      {a.status === 'open' && (
                        <button
                          type="button"
                          onClick={async () => {
                            await adminFetch(`/api/admin/security/alerts/${a.id}/resolve`, { method: 'POST' });
                            await loadTabData();
                          }}
                          className="text-emerald-600 hover:underline shrink-0"
                        >
                          Resolve
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* 9. ADMINISTRATORS & ROLES */}
          {tab === 'admins' && (
            <div className="space-y-5">
              <h1 className="text-xl font-bold">Administrators &amp; Role-Based Access Control</h1>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const res = await adminFetch('/api/admin/admins', {
                    method: 'POST',
                    body: JSON.stringify(newAdminForm),
                  });
                  const d = await res.json();
                  showNotice(res.ok, res.ok ? `Created ${d.admin.roleName} account` : d.error);
                  if (res.ok) {
                    setNewAdminForm({ fullName: '', phoneNumber: '', passcode: '', roleName: 'Administrator' });
                    await loadTabData();
                  }
                }}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 md:grid-cols-5 gap-3"
              >
                <input
                  type="text"
                  required
                  value={newAdminForm.fullName}
                  onChange={(e) => setNewAdminForm((f) => ({ ...f, fullName: e.target.value }))}
                  placeholder="Full name"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                />
                <input
                  type="tel"
                  required
                  value={newAdminForm.phoneNumber}
                  onChange={(e) => setNewAdminForm((f) => ({ ...f, phoneNumber: e.target.value }))}
                  placeholder="Admin phone"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs font-mono"
                />
                <input
                  type="password"
                  inputMode="numeric"
                  required
                  value={newAdminForm.passcode}
                  onChange={(e) => setNewAdminForm((f) => ({ ...f, passcode: e.target.value }))}
                  placeholder="5+ digit passcode"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs font-mono"
                />
                <select
                  value={newAdminForm.roleName}
                  onChange={(e) => setNewAdminForm((f) => ({ ...f, roleName: e.target.value }))}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                >
                  {adminsData.roles.map((r) => (
                    <option key={r.id} value={r.roleName}>
                      {r.roleName}
                    </option>
                  ))}
                </select>
                <button type="submit" className="rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white">
                  Add Administrator
                </button>
              </form>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-3">Administrator</th>
                      <th className="py-2.5 px-3">Phone</th>
                      <th className="py-2.5 px-3">Role</th>
                      <th className="py-2.5 px-3">MFA</th>
                      <th className="py-2.5 px-3 text-right">Session Control</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {adminsData.admins.map((a) => (
                      <tr key={a.id}>
                        <td className="py-2.5 px-3 font-medium">{a.fullName}</td>
                        <td className="py-2.5 px-3 font-mono">{a.phoneNumber}</td>
                        <td className="py-2.5 px-3 font-mono">{a.roleName}</td>
                        <td className="py-2.5 px-3 font-mono">{a.mfaEnabled ? 'ENABLED' : 'OFF'}</td>
                        <td className="py-2.5 px-3 text-right">
                          <button
                            type="button"
                            onClick={async () => {
                              const res = await adminFetch(`/api/admin/admins/${a.id}/revoke-sessions`, { method: 'POST' });
                              showNotice(res.ok, res.ok ? 'Admin sessions revoked' : 'Failed');
                            }}
                            className="text-rose-600 hover:underline"
                          >
                            Revoke Sessions
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 10. ANNOUNCEMENTS */}
          {tab === 'announcements' && (
            <div className="space-y-5">
              <h1 className="text-xl font-bold">Announcements &amp; Platform Notices</h1>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const res = await adminFetch('/api/admin/announcements', {
                    method: 'POST',
                    body: JSON.stringify(newAnnouncement),
                  });
                  showNotice(res.ok, res.ok ? 'Announcement published' : 'Failed');
                  if (res.ok) {
                    setNewAnnouncement({ title: '', body: '', noticeType: 'announcement', targetGroup: 'all' });
                    await loadTabData();
                  }
                }}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3"
              >
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <input
                    type="text"
                    required
                    value={newAnnouncement.title}
                    onChange={(e) => setNewAnnouncement((a) => ({ ...a, title: e.target.value }))}
                    placeholder="Notice title"
                    className="md:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                  />
                  <select
                    value={newAnnouncement.noticeType}
                    onChange={(e) => setNewAnnouncement((a) => ({ ...a, noticeType: e.target.value }))}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                  >
                    <option value="announcement">Announcement</option>
                    <option value="maintenance">Maintenance Notice</option>
                    <option value="security">Security Advisory</option>
                    <option value="interruption">Service Interruption</option>
                  </select>
                </div>
                <textarea
                  rows={2}
                  required
                  value={newAnnouncement.body}
                  onChange={(e) => setNewAnnouncement((a) => ({ ...a, body: e.target.value }))}
                  placeholder="Announcement message…"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                />
                <button type="submit" className="rounded-lg bg-blue-600 px-4 py-1.5 text-xs font-medium text-white">
                  Publish Notice
                </button>
              </form>

              <div className="space-y-2">
                {announcements.map((a) => (
                  <div key={a.id} className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-center justify-between text-xs">
                    <div>
                      <div className="font-semibold">{a.title} · {a.noticeType.toUpperCase()}</div>
                      <div className="text-slate-500 mt-0.5">{a.body}</div>
                    </div>
                    <button
                      type="button"
                      onClick={async () => {
                        await adminFetch(`/api/admin/announcements/${a.id}`, {
                          method: 'PATCH',
                          body: JSON.stringify({ isActive: !a.isActive }),
                        });
                        await loadTabData();
                      }}
                      className="font-mono text-blue-600 hover:underline"
                    >
                      {a.isActive ? 'ACTIVE (Disable)' : 'INACTIVE (Enable)'}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* 11. SUPPORT */}
          {tab === 'support' && (
            <div className="space-y-4">
              <h1 className="text-xl font-bold">Support &amp; Customer Service Center</h1>
              {supportTickets.length === 0 ? (
                <p className="text-xs text-slate-500">No support tickets submitted yet.</p>
              ) : (
                supportTickets.map((item) => (
                  <div key={item.ticket.id} className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-mono text-slate-500">{item.ticket.ticketCode}</span> ·{' '}
                        <span className="font-semibold">{item.ticket.subject}</span> · {item.userName} ({item.userCode})
                      </div>
                      <select
                        value={item.ticket.status}
                        onChange={async (e) => {
                          await adminFetch(`/api/admin/support/${item.ticket.id}`, {
                            method: 'PATCH',
                            body: JSON.stringify({ status: e.target.value, assignToMe: true }),
                          });
                          await loadTabData();
                        }}
                        className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1"
                      >
                        <option value="open">Open</option>
                        <option value="in_progress">In Progress</option>
                        <option value="waiting_user">Waiting User</option>
                        <option value="resolved">Resolved</option>
                        <option value="closed">Closed</option>
                      </select>
                    </div>
                    <div className="space-y-1 border-t border-slate-100 dark:border-slate-800 pt-2">
                      {(item.messages || []).map((m: any) => (
                        <div key={m.id}>
                          <span className="font-semibold">{m.senderName}:</span> {m.messageText}
                        </div>
                      ))}
                    </div>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={ticketReplies[item.ticket.id] || ''}
                        onChange={(e) => setTicketReplies((p) => ({ ...p, [item.ticket.id]: e.target.value }))}
                        placeholder="Reply to customer…"
                        className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5"
                      />
                      <button
                        type="button"
                        onClick={async () => {
                          const msg = ticketReplies[item.ticket.id] || '';
                          if (!msg.trim()) return;
                          await adminFetch(`/api/admin/support/${item.ticket.id}/reply`, {
                            method: 'POST',
                            body: JSON.stringify({ message: msg }),
                          });
                          setTicketReplies((p) => ({ ...p, [item.ticket.id]: '' }));
                          await loadTabData();
                        }}
                        className="rounded-lg bg-blue-600 px-3 py-1.5 text-white"
                      >
                        Reply
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {/* 12. AUDIT LOGS */}
          {tab === 'audit' && (
            <div className="space-y-4">
              <h1 className="text-xl font-bold">Immutable Administrative Audit Logs</h1>
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-3">Timestamp</th>
                      <th className="py-2.5 px-3">Role</th>
                      <th className="py-2.5 px-3">Action</th>
                      <th className="py-2.5 px-3">Target</th>
                      <th className="py-2.5 px-3">IP Address</th>
                      <th className="py-2.5 px-3">Result</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {auditLogs.map((l) => (
                      <tr key={l.id}>
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-500">{formatDate(l.createdAt)}</td>
                        <td className="py-2 px-3 font-mono">{l.adminRole}</td>
                        <td className="py-2 px-3 font-medium">{l.actionPerformed}</td>
                        <td className="py-2 px-3 font-mono text-slate-500">{l.targetTable}:{l.targetRecordId.slice(0, 8)}</td>
                        <td className="py-2 px-3 font-mono">{l.requestIp}</td>
                        <td className="py-2 px-3 font-mono">{l.resultStatus.toUpperCase()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 13. BACKUPS */}
          {tab === 'backups' && backupsData && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h1 className="text-xl font-bold">Backup &amp; Disaster Recovery Center</h1>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={async () => {
                      await adminFetch('/api/admin/backups/verify', {
                        method: 'POST',
                        body: JSON.stringify({ target: 'database', backupType: 'manual' }),
                      });
                      await loadTabData();
                    }}
                    className="rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white"
                  >
                    Verify Database Backup
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await adminFetch('/api/admin/backups/verify', {
                        method: 'POST',
                        body: JSON.stringify({ target: 'object_storage', backupType: 'manual' }),
                      });
                      await loadTabData();
                    }}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium"
                  >
                    Verify Object Storage Backup
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-1">
                  <div className="font-semibold text-sm">Database Backup Plane</div>
                  <div className="text-slate-500">{backupsData.databaseBackupInfo.provider}</div>
                  <div>{backupsData.databaseBackupInfo.note}</div>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-1">
                  <div className="font-semibold text-sm">Object Storage Backup Plane</div>
                  <div className="text-slate-500">{backupsData.objectStorageBackupInfo.provider}</div>
                  <div>
                    Cross-Region / Bucket Versioning:{' '}
                    {backupsData.objectStorageBackupInfo.supportsVersioning ? 'S3 Versioning Capable' : 'Requires S3 Replication Setup'}
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-3">Target System</th>
                      <th className="py-2.5 px-3">Type</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3">Size</th>
                      <th className="py-2.5 px-3">Notes</th>
                      <th className="py-2.5 px-3">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {backupsData.history.map((b: any) => (
                      <tr key={b.id}>
                        <td className="py-2 px-3 font-mono">{b.backupTarget}</td>
                        <td className="py-2 px-3 font-mono">{b.backupType}</td>
                        <td className="py-2 px-3 font-mono">{b.status.toUpperCase()}</td>
                        <td className="py-2 px-3 font-mono tabular-nums">{formatBytes(b.sizeBytes)}</td>
                        <td className="py-2 px-3 text-slate-500">{b.notes}</td>
                        <td className="py-2 px-3 font-mono tabular-nums">{formatDate(b.startedAt)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 14. SYSTEM SETTINGS + MFA + PASSCODE ROTATION */}
          {tab === 'settings' && (
            <div className="space-y-6">
              <h1 className="text-xl font-bold">System Settings &amp; Administrator Security</h1>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3 text-xs">
                  <div className="font-semibold text-sm">Authenticator TOTP MFA</div>
                  {adminUser.mfaEnabled ? (
                    <div className="text-emerald-600 flex items-center gap-1.5">
                      <CheckCircle2 className="h-4 w-4" />
                      TOTP MFA is enabled on your administrator account.
                    </div>
                  ) : (
                    <>
                      <button
                        type="button"
                        onClick={async () => {
                          const res = await adminFetch('/api/admin/auth/mfa/setup', { method: 'POST' });
                          if (res.ok) setMfaSetupSecret(await res.json());
                        }}
                        className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 font-medium"
                      >
                        Generate TOTP Authenticator Secret
                      </button>
                      {mfaSetupSecret && (
                        <div className="space-y-2 pt-2">
                          <div className="font-mono break-all bg-slate-100 dark:bg-slate-950 p-2 rounded">
                            Secret: {mfaSetupSecret.secret}
                          </div>
                          <div className="flex gap-2">
                            <input
                              type="text"
                              value={mfaVerifyCode}
                              onChange={(e) => setMfaVerifyCode(e.target.value)}
                              placeholder="Enter 6-digit code"
                              className="flex-1 rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 font-mono"
                            />
                            <button
                              type="button"
                              onClick={async () => {
                                const res = await adminFetch('/api/admin/auth/mfa/enable', {
                                  method: 'POST',
                                  body: JSON.stringify({ code: mfaVerifyCode }),
                                });
                                if (res.ok) {
                                  setAdminUser((u) => (u ? { ...u, mfaEnabled: true } : u));
                                  setMfaSetupSecret(null);
                                  showNotice(true, 'TOTP MFA activated');
                                } else {
                                  showNotice(false, 'Invalid MFA code');
                                }
                              }}
                              className="rounded bg-blue-600 px-3 py-1.5 text-white"
                            >
                              Verify &amp; Enable
                            </button>
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </div>

                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const res = await adminFetch('/api/admin/auth/rotate-passcode', {
                      method: 'POST',
                      body: JSON.stringify({ newPasscode: rotatePasscodeInput }),
                    });
                    const d = await res.json();
                    showNotice(res.ok, res.ok ? 'Passcode rotated securely' : d.error);
                    if (res.ok) setRotatePasscodeInput('');
                  }}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3 text-xs"
                >
                  <div className="font-semibold text-sm">Rotate Administrator Numeric Passcode</div>
                  <input
                    type="password"
                    inputMode="numeric"
                    required
                    value={rotatePasscodeInput}
                    onChange={(e) => setRotatePasscodeInput(e.target.value)}
                    placeholder="New 5+ digit numeric passcode"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 font-mono"
                  />
                  <button type="submit" className="rounded-lg bg-slate-900 dark:bg-slate-100 px-3 py-1.5 text-white dark:text-slate-900">
                    Rotate Passcode
                  </button>
                </form>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold">Global Platform Configuration</h2>
                  <button
                    type="button"
                    onClick={async () => {
                      const res = await adminFetch('/api/admin/settings', {
                        method: 'PATCH',
                        body: JSON.stringify({ updates: settingsEdits }),
                      });
                      const d = await res.json();
                      showNotice(res.ok, res.ok ? 'Global settings saved' : d.error);
                      if (res.ok) setSettingsList(d.settings || []);
                    }}
                    className="rounded-lg bg-blue-600 px-4 py-1.5 text-xs font-medium text-white"
                  >
                    Save Global Settings
                  </button>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  {settingsList.map((s) => (
                    <div key={s.settingKey} className="space-y-1">
                      <label className="font-mono font-medium text-slate-700 dark:text-slate-300">
                        {s.settingKey}
                      </label>
                      <input
                        type="text"
                        value={settingsEdits[s.settingKey] ?? s.settingValue}
                        onChange={(e) => setSettingsEdits((prev) => ({ ...prev, [s.settingKey]: e.target.value }))}
                        className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 font-mono"
                      />
                      <div className="text-[11px] text-slate-500">{s.description}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* 15. ABOUT CRIBEBASE */}
          {tab === 'about' && (
            <div className="max-w-3xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
              <h1 className="text-xl font-bold">About CribeBase</h1>
              <div className="space-y-1 text-sm">
                <div className="font-semibold">CribeBase Enterprise Cloud Storage Platform</div>
                <div>Owned, Founded &amp; Managed By: ROCANUL HASSAN</div>
                <div>Developed &amp; Designed By: ROCANUL HASSAN</div>
                <div className="text-xs text-slate-500 pt-1">© 2026 CribeBase. All Rights Reserved.</div>
              </div>
              <div className="border-t border-slate-200 dark:border-slate-800 pt-4 text-xs text-slate-600 dark:text-slate-400 space-y-2">
                <div>
                  <strong>Active Environment:</strong> {environment}
                </div>
                <div>
                  <strong>Database &amp; Security:</strong> Cloud SQL PostgreSQL with Row-Level Security (RLS), atomic storage ledger transactions, and unique active public IP binding enforcement.
                </div>
                <div>
                  <strong>Massive File Architecture:</strong> Pluggable storage adapter supporting S3-compatible presigned multipart transfers (50 GB+ PDFs &amp; 600 GB+ videos up to 5 TiB/object) alongside a streaming chunked local volume fallback.
                </div>
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Footer Attribution */}
      <footer className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-6 py-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
        <div>
          CribeBase · Owned, Founded &amp; Managed By: <span className="font-medium text-slate-700 dark:text-slate-300">ROCANUL HASSAN</span> · Developed &amp; Designed By: <span className="font-medium text-slate-700 dark:text-slate-300">ROCANUL HASSAN</span>
        </div>
        <div>© 2026 CribeBase. All Rights Reserved.</div>
      </footer>

      {/* Reauthentication Modal */}
      {reauthOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              setReauthErr(null);
              const res = await adminFetch('/api/admin/auth/reauth', {
                method: 'POST',
                body: JSON.stringify({ passcode: reauthPasscode }),
              });
              const d = await res.json();
              if (!res.ok) {
                setReauthErr(d.error || 'Incorrect passcode.');
                return;
              }
              setReauthPasscode('');
              setReauthOpen(false);
              showNotice(true, 'Reauthenticated for 15 minutes. Retry your operation.');
            }}
            className="w-full max-w-sm rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
          >
            <h3 className="text-sm font-bold">Passcode Reauthentication Required</h3>
            <p className="text-xs text-slate-500">
              Confirm your administrator numeric passcode to execute critical platform operations.
            </p>
            <input
              type="password"
              inputMode="numeric"
              required
              autoFocus
              value={reauthPasscode}
              onChange={(e) => setReauthPasscode(e.target.value)}
              placeholder="Numeric passcode"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-sm font-mono"
            />
            {reauthErr && <p className="text-xs text-rose-600">{reauthErr}</p>}
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setReauthOpen(false)}
                className="rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs"
              >
                Cancel
              </button>
              <button type="submit" className="rounded-lg bg-blue-600 px-4 py-1.5 text-xs font-medium text-white">
                Verify Passcode
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
