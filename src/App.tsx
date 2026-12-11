import React, { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cloud,
  Database,
  HardDrive,
  LogOut,
  Moon,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { AdminPortal } from './components/AdminPortal';
import { DriveWorkspace } from './components/DriveWorkspace';
import { PublicShareView } from './components/PublicShareView';
import {
  auth,
  authFetch,
  getUserSessionToken,
  logOut,
  setUserSessionToken,
  signInWithGoogle,
} from './lib/firebase';
import { formatBdt, formatBytes } from './lib/format';
import type {
  PaymentMethod,
  StorageCapabilities,
  StorageQuota,
  SubscriptionPlan,
  SystemAnnouncement,
  UserProfile,
} from './types/cribebase';

interface PublicBootstrapData {
  platformName: string;
  supportEmail: string;
  supportPhone: string;
  maintenanceMode: boolean;
  registrationsEnabled: boolean;
  uploadsEnabled: boolean;
  paymentsEnabled: boolean;
  oneIpPerAccount: boolean;
  strictIpPolicy: boolean;
  storageDisplayUnit: 'GiB' | 'GB';
  environment: string;
  storageCapabilities: StorageCapabilities | null;
  plans: SubscriptionPlan[];
  paymentMethods: PaymentMethod[];
  announcements: SystemAnnouncement[];
}

interface SyncedUserState {
  profile: UserProfile;
  observedIp: string;
  ipBinding: { normalizedIp: string; bindingStatus: string; firstRegisteredAt: string } | null;
  vaultConfigured: boolean;
  quota: StorageQuota;
  subscriptions: Array<{
    id: string;
    planNameSnapshot: string;
    priceBdtSnapshot: number;
    storageBytesSnapshot: number;
    status: string;
    expiresAt: string;
  }>;
  paymentApplications: Array<{
    id: string;
    paymentMethodCode: string;
    submittedAmountBdt: number;
    transactionId: string;
    status: string;
    rejectionReason: string | null;
    createdAt: string;
  }>;
  notifications: Array<{
    id: string;
    title: string;
    message: string;
    category: string;
    isRead: boolean;
    createdAt: string;
  }>;
}

interface AuthenticatedAdminSession {
  token: string;
  admin: {
    id: string;
    fullName: string;
    phoneNumber: string;
    roleName: string;
    mfaEnabled: boolean;
  };
}

type AccessGateBlock =
  | {
      kind: 'ip_already_bound';
      message: string;
      observedIp: string;
    }
  | {
      kind: 'ip_mismatch';
      message: string;
      boundIp: string;
      observedIp: string;
      recoveryToken?: string;
    }
  | {
      kind: 'blocked';
      message: string;
    };

function getInitialQueryParams() {
  if (typeof window === 'undefined') {
    return { shareToken: null as string | null, initialPortal: 'drive' as 'drive' | 'admin' };
  }
  const params = new URLSearchParams(window.location.search);
  const shareToken = params.get('share');
  const portalParam = params.get('portal');
  return {
    shareToken: shareToken && shareToken.trim().length > 0 ? shareToken.trim() : null,
    initialPortal: portalParam === 'admin' ? ('admin' as const) : ('drive' as const),
  };
}

export default function App() {
  const initialParams = getInitialQueryParams();
  const [shareToken, setShareToken] = useState<string | null>(initialParams.shareToken);
  const [portal, setPortal] = useState<'drive' | 'admin'>(initialParams.initialPortal);
  const [adminSession, setAdminSession] = useState<AuthenticatedAdminSession | null>(null);

  const [darkMode, setDarkMode] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    return localStorage.getItem('cribebase_theme') === 'dark';
  });

  const [bootstrap, setBootstrap] = useState<PublicBootstrapData | null>(null);
  const [bootstrapError, setBootstrapError] = useState<string | null>(null);

  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [hasDirectSession, setHasDirectSession] = useState<boolean>(() => Boolean(getUserSessionToken()));
  const [authReady, setAuthReady] = useState(false);
  const [syncingUser, setSyncingUser] = useState(false);
  const [userState, setUserState] = useState<SyncedUserState | null>(null);
  const [gateBlock, setGateBlock] = useState<AccessGateBlock | null>(null);

  // Unified Sign-In / Create Account Form State
  const [authTab, setAuthTab] = useState<'signin' | 'register'>('signin');
  const [identifierInput, setIdentifierInput] = useState('');
  const [passwordInput, setPasswordInput] = useState('');
  const [totpInput, setTotpInput] = useState('');
  const [mfaPrompted, setMfaPrompted] = useState(false);

  const [regFullName, setRegFullName] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [regPhone, setRegPhone] = useState('');
  const [regPassword, setRegPassword] = useState('');

  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  // IP Recovery Request state when blocked by strict IP mismatch
  const [recoveryReason, setRecoveryReason] = useState('');
  const [recoveryBusy, setRecoveryBusy] = useState(false);
  const [recoveryNotice, setRecoveryNotice] = useState<{ ok: boolean; msg: string } | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    try {
      localStorage.setItem('cribebase_theme', darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage errors
    }
  }, [darkMode]);

  const toggleDarkMode = useCallback(() => {
    setDarkMode((prev) => !prev);
  }, []);

  const loadBootstrap = useCallback(async () => {
    setBootstrapError(null);
    try {
      const res = await fetch('/api/public/bootstrap');
      const data = await res.json();
      if (!res.ok) {
        setBootstrapError(data.error || 'Unable to load platform configuration.');
      } else {
        setBootstrap(data);
      }
    } catch {
      setBootstrapError('Unable to reach CribeBase server.');
    }
  }, []);

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  const syncAuthenticatedUser = useCallback(
    async (endpoint: '/api/auth/sync' | '/api/user/me' = '/api/auth/sync') => {
      setSyncingUser(true);
      setGateBlock(null);
      setRecoveryNotice(null);
      try {
        const res = await authFetch(endpoint, {
          method: endpoint === '/api/auth/sync' ? 'POST' : 'GET',
        });
        const data = await res.json();

        if (res.status === 401) {
          setUserSessionToken(null);
          setHasDirectSession(false);
          setUserState(null);
          return;
        }

        if (res.status === 409 && data.code === 'IP_ALREADY_BOUND') {
          setUserState(null);
          setGateBlock({
            kind: 'ip_already_bound',
            message: data.error,
            observedIp: data.observedIp || 'Unknown',
          });
          return;
        }

        if (res.status === 403 && data.code === 'IP_MISMATCH') {
          setUserState(null);
          setGateBlock({
            kind: 'ip_mismatch',
            message: data.error,
            boundIp: data.boundIp || 'Registered IP',
            observedIp: data.observedIp || 'Current IP',
          });
          return;
        }

        if (!res.ok) {
          setUserState(null);
          setGateBlock({
            kind: 'blocked',
            message: data.error || 'Account access unavailable right now.',
          });
          return;
        }

        setUserState(data);
        setGateBlock(null);
      } catch (err) {
        setUserState(null);
        setGateBlock({
          kind: 'blocked',
          message: err instanceof Error ? err.message : 'Synchronization failed.',
        });
      } finally {
        setSyncingUser(false);
      }
    },
    [],
  );

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (user) => {
      setFirebaseUser(user);
      setAuthReady(true);
      if (user) {
        void syncAuthenticatedUser('/api/auth/sync');
      } else if (getUserSessionToken()) {
        setHasDirectSession(true);
        void syncAuthenticatedUser('/api/user/me');
      } else {
        setHasDirectSession(false);
        setUserState(null);
        setGateBlock(null);
      }
    });
    return () => unsub();
  }, [syncAuthenticatedUser]);

  const handleUnifiedSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthBusy(true);
    setAuthError(null);
    setGateBlock(null);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          identifier: identifierInput,
          password: passwordInput,
          totpCode: totpInput || undefined,
        }),
      });
      const data = await res.json();

      if (data.accountType === 'admin' && data.mfaRequired) {
        setMfaPrompted(true);
        setAuthBusy(false);
        return;
      }

      if (data.accountType === 'admin' && res.ok && data.token && data.admin) {
        setAdminSession({ token: data.token, admin: data.admin });
        setPortal('admin');
        setPasswordInput('');
        setTotpInput('');
        setMfaPrompted(false);
        return;
      }

      if (res.status === 403 && data.code === 'IP_MISMATCH') {
        setGateBlock({
          kind: 'ip_mismatch',
          message: data.error,
          boundIp: data.boundIp || 'Registered IP',
          observedIp: data.observedIp || 'Current IP',
          recoveryToken: data.recoveryToken,
        });
        return;
      }

      if (!res.ok) {
        setAuthError(data.error || 'Sign-in failed. Please verify your credentials.');
        return;
      }

      if (data.token && data.userState) {
        setUserSessionToken(data.token);
        setHasDirectSession(true);
        setUserState(data.userState);
        setPasswordInput('');
      }
    } catch {
      setAuthError('Network error while connecting to CribeBase server.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleCreateAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthBusy(true);
    setAuthError(null);
    setGateBlock(null);
    try {
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullName: regFullName,
          email: regEmail,
          phoneNumber: regPhone || undefined,
          password: regPassword,
        }),
      });
      const data = await res.json();

      if (res.status === 409 && data.code === 'IP_ALREADY_BOUND') {
        setGateBlock({
          kind: 'ip_already_bound',
          message: data.error,
          observedIp: data.observedIp || 'Unknown',
        });
        return;
      }

      if (!res.ok) {
        setAuthError(data.error || 'Account creation failed.');
        return;
      }

      if (data.token && data.userState) {
        setUserSessionToken(data.token);
        setHasDirectSession(true);
        setUserState(data.userState);
        setRegPassword('');
      }
    } catch {
      setAuthError('Network error while creating your CribeBase account.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setAuthBusy(true);
    setAuthError(null);
    try {
      await signInWithGoogle();
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.includes('unauthorized-domain') || msg.includes('popup')) {
        setAuthError(
          'Google popup sign-in is blocked on this domain. Please use Email & Password Sign In or Create Account above.',
        );
      } else {
        setAuthError(msg || 'Google Sign-In was cancelled or failed. You can create an account or sign in above.');
      }
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOut = async () => {
    try {
      if (getUserSessionToken()) {
        await authFetch('/api/auth/logout', { method: 'POST' });
      }
    } catch {
      // Ignore logout network error
    }
    await logOut();
    setHasDirectSession(false);
    setUserState(null);
    setGateBlock(null);
  };

  const handleSubmitIpRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setRecoveryBusy(true);
    setRecoveryNotice(null);
    try {
      let res: Response;
      if (gateBlock?.kind === 'ip_mismatch' && gateBlock.recoveryToken) {
        res = await fetch('/api/auth/ip-recovery-request', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            reason: recoveryReason,
            recoveryToken: gateBlock.recoveryToken,
          }),
        });
      } else {
        res = await authFetch('/api/auth/ip-recovery-request', {
          method: 'POST',
          body: JSON.stringify({ reason: recoveryReason }),
        });
      }
      const data = await res.json();
      if (!res.ok) {
        setRecoveryNotice({ ok: false, msg: data.error || 'Unable to submit recovery request.' });
      } else {
        setRecoveryNotice({
          ok: true,
          msg: 'IP Change Recovery Request submitted to CribeBase Security Admins for review.',
        });
        setRecoveryReason('');
      }
    } catch {
      setRecoveryNotice({ ok: false, msg: 'Network error while submitting recovery request.' });
    } finally {
      setRecoveryBusy(false);
    }
  };

  const exitShareView = () => {
    setShareToken(null);
    if (typeof window !== 'undefined') {
      const url = new URL(window.location.href);
      url.searchParams.delete('share');
      window.history.replaceState({}, '', url.toString());
    }
  };

  if (shareToken) {
    return <PublicShareView token={shareToken} onExit={exitShareView} />;
  }

  if (portal === 'admin') {
    return (
      <AdminPortal
        darkMode={darkMode}
        onToggleDarkMode={toggleDarkMode}
        initialToken={adminSession?.token ?? null}
        initialAdmin={adminSession?.admin ?? null}
        onBackToDrive={() => {
          setPortal('drive');
          if (typeof window !== 'undefined') {
            const url = new URL(window.location.href);
            url.searchParams.delete('portal');
            window.history.replaceState({}, '', url.toString());
          }
        }}
        onSignedOut={() => {
          setAdminSession(null);
          setPortal('drive');
          if (typeof window !== 'undefined') {
            const url = new URL(window.location.href);
            url.searchParams.delete('portal');
            window.history.replaceState({}, '', url.toString());
          }
        }}
      />
    );
  }

  // IP Restriction / Security Gate (handles both Firebase users and direct-login blocks)
  if (gateBlock) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex flex-col justify-between p-6">
        <header className="max-w-3xl w-full mx-auto flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="h-9 w-9 rounded-xl bg-blue-600 text-white flex items-center justify-center font-display font-bold">
              CB
            </div>
            <span className="font-display text-lg font-bold text-slate-900 dark:text-white">
              CribeBase Security Gate
            </span>
          </div>
          <button
            type="button"
            onClick={toggleDarkMode}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300"
            title="Toggle theme"
          >
            {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
        </header>

        <main className="max-w-xl w-full mx-auto bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-sm p-8 space-y-5 my-8">
          <div className="flex items-start gap-3">
            <div className="h-11 w-11 rounded-xl bg-amber-100 dark:bg-amber-950/60 text-amber-700 dark:text-amber-300 flex items-center justify-center shrink-0">
              <ShieldAlert className="h-6 w-6" />
            </div>
            <div>
              <h1 className="font-display text-xl font-bold text-slate-900 dark:text-white">
                {gateBlock.kind === 'ip_already_bound'
                  ? 'One IP = One Account Policy Enforced'
                  : gateBlock.kind === 'ip_mismatch'
                    ? 'Public IP Verification Required'
                    : 'Account Access Restricted'}
              </h1>
              <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">{gateBlock.message}</p>
            </div>
          </div>

          {gateBlock.kind === 'ip_already_bound' && (
            <div className="rounded-xl bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 p-4 text-xs space-y-1.5 text-slate-700 dark:text-slate-300">
              <div>
                Observed Public IP:{' '}
                <span className="font-mono font-semibold text-slate-900 dark:text-white">
                  {gateBlock.observedIp}
                </span>
              </div>
              <p className="text-slate-500 dark:text-slate-400">
                Notice: Shared ISP NAT, mobile carrier, or shared Wi-Fi networks share a public IP.
                Only one active CribeBase account is allowed per public IP while this policy is enabled.
              </p>
            </div>
          )}

          {gateBlock.kind === 'ip_mismatch' && (
            <>
              <div className="rounded-xl bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 p-4 grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Registered Bound IP</div>
                  <div className="font-mono font-semibold text-slate-900 dark:text-white mt-0.5">
                    {gateBlock.boundIp}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Current Observed IP</div>
                  <div className="font-mono font-semibold text-amber-700 dark:text-amber-300 mt-0.5">
                    {gateBlock.observedIp}
                  </div>
                </div>
              </div>

              <form
                onSubmit={handleSubmitIpRecovery}
                className="space-y-3 pt-2 border-t border-slate-100 dark:border-slate-800"
              >
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-200">
                  Request Verified IP Reassignment
                </label>
                <textarea
                  rows={3}
                  required
                  minLength={6}
                  value={recoveryReason}
                  onChange={(e) => setRecoveryReason(e.target.value)}
                  placeholder="Explain why your public IP changed (e.g., ISP router reset, new broadband connection, mobile carrier swap)..."
                  className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
                {recoveryNotice && (
                  <div
                    className={`text-xs rounded-lg px-3 py-2 flex items-center gap-2 ${
                      recoveryNotice.ok
                        ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300'
                        : 'bg-rose-50 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300'
                    }`}
                  >
                    {recoveryNotice.ok ? (
                      <CheckCircle2 className="h-4 w-4 shrink-0" />
                    ) : (
                      <AlertTriangle className="h-4 w-4 shrink-0" />
                    )}
                    <span>{recoveryNotice.msg}</span>
                  </div>
                )}
                <button
                  type="submit"
                  disabled={recoveryBusy}
                  className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-sm font-semibold disabled:opacity-50"
                >
                  {recoveryBusy ? 'Submitting Request...' : 'Submit IP Change Recovery Request'}
                </button>
              </form>
            </>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-100 dark:border-slate-800">
            {(firebaseUser || hasDirectSession) && (
              <button
                type="button"
                onClick={() => void syncAuthenticatedUser(firebaseUser ? '/api/auth/sync' : '/api/user/me')}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                <RefreshCw className="h-3.5 w-3.5" /> Re-check IP Binding
              </button>
            )}
            <button
              type="button"
              onClick={() => void handleSignOut()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-900 dark:bg-slate-800 text-white text-xs font-semibold hover:bg-slate-800"
            >
              <LogOut className="h-3.5 w-3.5" /> Back to Sign In
            </button>
          </div>
        </main>

        <footer className="max-w-3xl w-full mx-auto text-center text-xs text-slate-500 dark:text-slate-400 space-y-0.5">
          <div className="font-semibold text-slate-700 dark:text-slate-300">
            CribeBase · Owned, Founded &amp; Managed By: ROCANUL HASSAN · Developed &amp; Designed By: ROCANUL HASSAN
          </div>
          <div>© 2026 CribeBase. All Rights Reserved.</div>
        </footer>
      </div>
    );
  }

  // Signed-in workspace loading or active workspace
  if (authReady && (firebaseUser || hasDirectSession)) {
    if (syncingUser && !userState) {
      return (
        <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex flex-col items-center justify-center p-6 text-center">
          <div className="h-12 w-12 rounded-2xl bg-blue-600 text-white flex items-center justify-center mb-4 shadow-lg shadow-blue-600/20">
            <Cloud className="h-6 w-6 animate-pulse" />
          </div>
          <h1 className="font-display text-lg font-bold text-slate-900 dark:text-white">
            Verifying CribeBase Session &amp; IP Binding
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Loading encrypted storage quotas and workspace folders...
          </p>
        </div>
      );
    }

    if (userState) {
      return (
        <DriveWorkspace
          profile={userState.profile}
          quota={userState.quota}
          observedIp={userState.observedIp}
          ipBinding={userState.ipBinding}
          vaultConfigured={userState.vaultConfigured}
          subscriptions={userState.subscriptions}
          paymentApplications={userState.paymentApplications}
          notifications={userState.notifications}
          plans={bootstrap?.plans ?? []}
          paymentMethods={bootstrap?.paymentMethods ?? []}
          announcements={bootstrap?.announcements ?? []}
          capabilities={bootstrap?.storageCapabilities ?? null}
          uploadsEnabled={bootstrap?.uploadsEnabled ?? true}
          paymentsEnabled={bootstrap?.paymentsEnabled ?? true}
          displayUnit={bootstrap?.storageDisplayUnit ?? 'GiB'}
          darkMode={darkMode}
          onToggleDarkMode={toggleDarkMode}
          onRefreshUser={async () => {
            await syncAuthenticatedUser('/api/user/me');
            await loadBootstrap();
          }}
          onSignOut={() => void handleSignOut()}
        />
      );
    }
  }

  // Signed-out CribeBase Enterprise Portal (Zero Super Admin buttons visible; unified Sign In & Create Account)
  const displayUnit = bootstrap?.storageDisplayUnit ?? 'GiB';
  const cap = bootstrap?.storageCapabilities;

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col justify-between">
      {/* Top Bar */}
      <header className="border-b border-slate-200 dark:border-slate-800 bg-white/85 dark:bg-slate-900/85 backdrop-blur sticky top-0 z-20">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="h-9 w-9 rounded-xl bg-blue-600 text-white flex items-center justify-center font-display font-bold shadow-sm">
              CB
            </div>
            <div>
              <div className="font-display font-bold text-base tracking-tight text-slate-900 dark:text-white leading-none">
                CribeBase
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                Enterprise Cloud Storage
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={toggleDarkMode}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-700"
              aria-label="Toggle dark mode"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl w-full mx-auto px-4 sm:px-6 py-10 space-y-12 flex-1">
        {bootstrap?.maintenanceMode && (
          <div className="rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/50 px-4 py-3 text-sm text-amber-900 dark:text-amber-200 flex items-center gap-2.5">
            <AlertTriangle className="h-5 w-5 shrink-0" />
            <span>
              CribeBase is currently in scheduled maintenance mode. Only authorized administrators may sign in.
            </span>
          </div>
        )}

        {bootstrapError && (
          <div className="rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/50 px-4 py-3 text-sm text-rose-800 dark:text-rose-200 flex items-center justify-between gap-3">
            <span>{bootstrapError}</span>
            <button
              type="button"
              onClick={() => void loadBootstrap()}
              className="text-xs font-semibold underline shrink-0"
            >
              Retry
            </button>
          </div>
        )}

        {bootstrap && bootstrap.announcements.length > 0 && (
          <div className="space-y-2">
            {bootstrap.announcements.slice(0, 2).map((a) => (
              <div
                key={a.id}
                className="rounded-xl border border-blue-200 dark:border-blue-900/70 bg-blue-50/70 dark:bg-blue-950/30 px-4 py-2.5 text-xs text-blue-900 dark:text-blue-200 flex items-center justify-between gap-4"
              >
                <div>
                  <span className="font-semibold mr-2">{a.title}:</span>
                  <span>{a.body}</span>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Hero & Unified Auth Card */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          <div className="lg:col-span-7 space-y-6 lg:pt-4">
            <div className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-blue-700 dark:text-blue-400">
              <ShieldCheck className="h-4 w-4" />
              One IP · One Account · Atomic Quota Accounting
            </div>
            <h1 className="font-display text-3xl sm:text-5xl font-bold tracking-tight text-slate-900 dark:text-white leading-[1.1]">
              Cloud storage engineered for 50 GB+ PDFs, 600 GB+ media &amp; zero-trust governance.
            </h1>
            <p className="text-base text-slate-600 dark:text-slate-300 max-w-2xl leading-relaxed">
              Organize folders, stream massive files via resumable multipart uploads, protect private files inside a PIN-locked Secure Vault, and upgrade storage via verified local Bangladesh mobile wallets.
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2">
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                <HardDrive className="h-5 w-5 text-blue-600 dark:text-blue-400 mb-2" />
                <div className="text-sm font-semibold text-slate-900 dark:text-white">Resumable Engine</div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  {cap
                    ? `${cap.displayLabel} · Up to ${formatBytes(cap.effectiveMaxObjectBytes ?? cap.maxSingleObjectBytes, displayUnit)}/file`
                    : 'Chunked & S3 Multipart ready'}
                </div>
              </div>
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                <Shield className="h-5 w-5 text-emerald-600 dark:text-emerald-400 mb-2" />
                <div className="text-sm font-semibold text-slate-900 dark:text-white">Strict IP Binding</div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  {bootstrap?.oneIpPerAccount !== false
                    ? 'Active: 1 public IP = 1 account with admin recovery review'
                    : 'IP enforcement configurable by Security Admins'}
                </div>
              </div>
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                <Database className="h-5 w-5 text-indigo-600 dark:text-indigo-400 mb-2" />
                <div className="text-sm font-semibold text-slate-900 dark:text-white">PostgreSQL Ledger</div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Row-level authorization &amp; atomic quota accounting
                </div>
              </div>
            </div>
          </div>

          <div className="lg:col-span-5">
            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-7 shadow-sm space-y-5">
              {/* Segmented Tabs: Sign In | Create Account */}
              <div className="grid grid-cols-2 rounded-xl bg-slate-100 dark:bg-slate-800 p-1">
                <button
                  type="button"
                  onClick={() => {
                    setAuthTab('signin');
                    setAuthError(null);
                  }}
                  className={`py-2 text-xs font-semibold rounded-lg transition-colors ${
                    authTab === 'signin'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAuthTab('register');
                    setAuthError(null);
                  }}
                  className={`py-2 text-xs font-semibold rounded-lg transition-colors ${
                    authTab === 'register'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  Create Account
                </button>
              </div>

              {authError && (
                <div className="rounded-xl bg-rose-50 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-800 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300">
                  {authError}
                </div>
              )}

              {authTab === 'signin' ? (
                <form onSubmit={handleUnifiedSignIn} className="space-y-3.5">
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                      Email or Phone Number
                    </label>
                    <input
                      type="text"
                      required
                      value={identifierInput}
                      onChange={(e) => setIdentifierInput(e.target.value)}
                      placeholder="name@example.com or 017XXXXXXXX"
                      className="mt-1 w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                      Password
                    </label>
                    <input
                      type="password"
                      required
                      value={passwordInput}
                      onChange={(e) => setPasswordInput(e.target.value)}
                      placeholder="Enter your password"
                      className="mt-1 w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>

                  {mfaPrompted && (
                    <div>
                      <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                        6-Digit Authenticator Code
                      </label>
                      <input
                        type="text"
                        inputMode="numeric"
                        required
                        value={totpInput}
                        onChange={(e) => setTotpInput(e.target.value)}
                        placeholder="123456"
                        className="mt-1 w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 text-sm font-mono text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={authBusy}
                    className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-xl bg-blue-600 hover:bg-blue-700 text-white font-semibold text-sm shadow-sm transition-colors disabled:opacity-50"
                  >
                    <span>{authBusy ? 'Signing In...' : 'Sign In'}</span>
                    <ArrowRight className="h-4 w-4" />
                  </button>
                </form>
              ) : (
                <form onSubmit={handleCreateAccount} className="space-y-3">
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                      Full Name
                    </label>
                    <input
                      type="text"
                      required
                      minLength={2}
                      value={regFullName}
                      onChange={(e) => setRegFullName(e.target.value)}
                      placeholder="Your full name"
                      className="mt-1 w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                      Email Address
                    </label>
                    <input
                      type="email"
                      required
                      value={regEmail}
                      onChange={(e) => setRegEmail(e.target.value)}
                      placeholder="you@example.com"
                      className="mt-1 w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                      Phone Number (Optional)
                    </label>
                    <input
                      type="tel"
                      value={regPhone}
                      onChange={(e) => setRegPhone(e.target.value)}
                      placeholder="017XXXXXXXX"
                      className="mt-1 w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2 text-sm font-mono text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                      Password (Min 6 Characters)
                    </label>
                    <input
                      type="password"
                      required
                      minLength={6}
                      value={regPassword}
                      onChange={(e) => setRegPassword(e.target.value)}
                      placeholder="Create a strong password"
                      className="mt-1 w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={authBusy || bootstrap?.registrationsEnabled === false}
                    className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-xl bg-blue-600 hover:bg-blue-700 text-white font-semibold text-sm shadow-sm transition-colors disabled:opacity-50"
                  >
                    <span>
                      {bootstrap?.registrationsEnabled === false
                        ? 'Registrations Paused'
                        : authBusy
                          ? 'Creating Account...'
                          : 'Create CribeBase Account'}
                    </span>
                    <ArrowRight className="h-4 w-4" />
                  </button>
                </form>
              )}

              <div className="relative flex items-center py-1">
                <div className="flex-grow border-t border-slate-200 dark:border-slate-800" />
                <span className="shrink mx-3 text-[11px] font-medium text-slate-400 uppercase">or</span>
                <div className="flex-grow border-t border-slate-200 dark:border-slate-800" />
              </div>

              <button
                type="button"
                disabled={authBusy || !authReady}
                onClick={() => void handleGoogleSignIn()}
                className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-800 dark:text-slate-100 font-semibold text-xs transition-colors disabled:opacity-50"
              >
                <span>Continue with Google</span>
              </button>

              <div className="rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/80 p-3.5 text-xs text-slate-600 dark:text-slate-300 space-y-1">
                <div className="font-semibold text-slate-800 dark:text-slate-100">
                  Network &amp; IP Registration Notice
                </div>
                <p>
                  To prevent abuse, CribeBase binds new accounts to your observed public IP. Users behind shared carrier NAT or shared Wi-Fi may use a dedicated network or submit an IP recovery request if their ISP rotates IP addresses.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Storage Plans Preview */}
        {bootstrap && bootstrap.plans.length > 0 && (
          <section className="space-y-5">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <h2 className="font-display text-2xl font-bold text-slate-900 dark:text-white">
                  Transparent BDT Storage Plans
                </h2>
                <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
                  Pay via {bootstrap.paymentMethods.map((m) => m.displayName).join(', ')} with verified TrxID approval.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
              {bootstrap.plans.map((plan) => (
                <div
                  key={plan.id}
                  className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 flex flex-col justify-between"
                >
                  <div>
                    <div className="text-xs font-semibold uppercase tracking-wider text-blue-600 dark:text-blue-400">
                      {formatBytes(plan.storageBytes, displayUnit)} Dedicated
                    </div>
                    <h3 className="font-display text-xl font-bold text-slate-900 dark:text-white mt-1">
                      {plan.name}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{plan.tagline}</p>

                    <div className="mt-4 flex items-baseline gap-2">
                      <span className="font-mono text-2xl font-bold text-slate-900 dark:text-white">
                        {formatBdt(plan.promoPriceBdt ?? plan.priceBdt)}
                      </span>
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        / {plan.billingDurationDays} days
                      </span>
                    </div>

                    <ul className="mt-4 space-y-2 text-xs text-slate-600 dark:text-slate-300">
                      {plan.features.map((feat, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                          <span>{feat}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <button
                    type="button"
                    onClick={() => {
                      setAuthTab('register');
                      window.scrollTo({ top: 0, behavior: 'smooth' });
                    }}
                    className="mt-6 w-full py-2.5 rounded-xl border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    Create Account to Apply
                  </button>
                </div>
              ))}
            </div>
          </section>
        )}
      </main>

      {/* Attribution Footer */}
      <footer className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 py-6 px-4">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
          <div className="text-center sm:text-left">
            <span className="font-semibold text-slate-800 dark:text-slate-200">CribeBase</span>
            <span className="mx-2">·</span>
            <span>Owned, Founded &amp; Managed By: ROCANUL HASSAN</span>
            <span className="mx-2">·</span>
            <span>Developed &amp; Designed By: ROCANUL HASSAN</span>
          </div>
          <div>© 2026 CribeBase. All Rights Reserved.</div>
        </div>
      </footer>
    </div>
  );
}
