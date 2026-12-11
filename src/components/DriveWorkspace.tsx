import React, { useCallback, useEffect, useState } from 'react';
import {
  Archive,
  Bell,
  CheckSquare,
  ChevronRight,
  Copy,
  CreditCard,
  Download,
  Edit3,
  Eye,
  File as FileIcon,
  FileText,
  Film,
  Folder,
  FolderPlus,
  HardDrive,
  HelpCircle,
  Image as ImageIcon,
  LayoutGrid,
  Link2,
  Lock,
  LogOut,
  Menu,
  Moon,
  Music,
  RefreshCw,
  Search,
  Share2,
  Shield,
  ShieldCheck,
  Star,
  Sun,
  Trash2,
  Upload,
  Users,
  X,
} from 'lucide-react';
import { authFetch } from '../lib/firebase';
import { formatBdt, formatBytes, formatDate } from '../lib/format';
import type {
  DriveFile,
  DriveFolder,
  PaymentMethod,
  StorageCapabilities,
  StorageQuota,
  SubscriptionPlan,
  SystemAnnouncement,
  UserProfile,
} from '../types/cribebase';
import { UploadManager } from './UploadManager';

type DriveSection =
  | 'my_drive'
  | 'shared_with_me'
  | 'shared_by_me'
  | 'shared_links'
  | 'recent'
  | 'starred'
  | 'trash'
  | 'vault'
  | 'uploads'
  | 'plans'
  | 'support'
  | 'security';

interface DriveWorkspaceProps {
  profile: UserProfile;
  quota: StorageQuota;
  observedIp: string;
  ipBinding: { normalizedIp: string; bindingStatus: string; firstRegisteredAt: string } | null;
  vaultConfigured: boolean;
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
  plans: SubscriptionPlan[];
  paymentMethods: PaymentMethod[];
  announcements: SystemAnnouncement[];
  capabilities: StorageCapabilities | null;
  uploadsEnabled: boolean;
  paymentsEnabled: boolean;
  displayUnit: 'GiB' | 'GB';
  darkMode: boolean;
  onToggleDarkMode: () => void;
  onRefreshUser: () => Promise<void>;
  onSignOut: () => void;
}

function fileCategoryIcon(cat: string) {
  switch (cat) {
    case 'video':
      return <Film className="h-5 w-5 text-blue-600 dark:text-blue-400" />;
    case 'pdf':
      return <FileText className="h-5 w-5 text-rose-600 dark:text-rose-400" />;
    case 'image':
      return <ImageIcon className="h-5 w-5 text-emerald-600 dark:text-emerald-400" />;
    case 'audio':
      return <Music className="h-5 w-5 text-amber-600 dark:text-amber-400" />;
    case 'archive':
      return <Archive className="h-5 w-5 text-slate-600 dark:text-slate-400" />;
    default:
      return <FileIcon className="h-5 w-5 text-slate-500 dark:text-slate-400" />;
  }
}

export const DriveWorkspace: React.FC<DriveWorkspaceProps> = ({
  profile,
  quota,
  observedIp,
  ipBinding,
  vaultConfigured,
  subscriptions,
  paymentApplications,
  notifications,
  plans,
  paymentMethods,
  announcements,
  capabilities,
  uploadsEnabled,
  paymentsEnabled,
  displayUnit,
  darkMode,
  onToggleDarkMode,
  onRefreshUser,
  onSignOut,
}) => {
  const [section, setSection] = useState<DriveSection>('my_drive');
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [viewMode, setViewMode] = useState<'list' | 'grid'>('list');
  const [currentFolderId, setCurrentFolderId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [sortBy, setSortBy] = useState('updated_desc');

  const [folders, setFolders] = useState<DriveFolder[]>([]);
  const [files, setFiles] = useState<DriveFile[]>([]);
  const [breadcrumbs, setBreadcrumbs] = useState<Array<{ id: string; name: string }>>([]);
  const [categoryStats, setCategoryStats] = useState<Array<{ category: string; totalBytes: number; count: number }>>([]);
  const [loadingDrive, setLoadingDrive] = useState(false);
  const [driveError, setDriveError] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  // Sharing state
  const [sharedWithMe, setSharedWithMe] = useState<{ files: any[]; folders: any[] }>({ files: [], folders: [] });
  const [sharedByMe, setSharedByMe] = useState<{
    fileShares: any[];
    folderShares: any[];
    shareLinks: any[];
    accessRequests: any[];
  }>({ fileShares: [], folderShares: [], shareLinks: [], accessRequests: [] });

  // Vault state
  const [vaultUnlocked, setVaultUnlocked] = useState(false);
  const [vaultPinInput, setVaultPinInput] = useState('');
  const [vaultError, setVaultError] = useState<string | null>(null);

  // Modals
  const [showNotifDrawer, setShowNotifDrawer] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [showNewFolderModal, setShowNewFolderModal] = useState(false);
  const [shareTarget, setShareTarget] = useState<{ type: 'file' | 'folder'; id: string; name: string } | null>(null);
  const [shareRecipient, setShareRecipient] = useState('');
  const [sharePermission, setSharePermission] = useState<'viewer' | 'commenter' | 'editor'>('viewer');
  const [shareAllowDownload, setShareAllowDownload] = useState(true);
  const [linkPassword, setLinkPassword] = useState('');
  const [linkDownloadLimit, setLinkDownloadLimit] = useState('');
  const [linkAllowDownload, setLinkAllowDownload] = useState(true);
  const [createdLinkUrl, setCreatedLinkUrl] = useState<string | null>(null);
  const [shareFeedback, setShareFeedback] = useState<string | null>(null);

  const [previewFile, setPreviewFile] = useState<DriveFile | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [previewComments, setPreviewComments] = useState<any[]>([]);
  const [newComment, setNewComment] = useState('');
  const [previewVersions, setPreviewVersions] = useState<any[]>([]);

  const [renameTarget, setRenameTarget] = useState<{ id: string; name: string; type: 'file' | 'folder' } | null>(null);
  const [renameValue, setRenameValue] = useState('');

  // Payment application state
  const [selectedPlan, setSelectedPlan] = useState<SubscriptionPlan | null>(null);
  const [payMethodCode, setPayMethodCode] = useState(paymentMethods[0]?.code || 'bkash');
  const [payTxId, setPayTxId] = useState('');
  const [paySenderNumber, setPaySenderNumber] = useState('');
  const [payNotes, setPayNotes] = useState('');
  const [payFeedback, setPayFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  // Support state
  const [tickets, setTickets] = useState<any[]>([]);
  const [ticketSubject, setTicketSubject] = useState('');
  const [ticketCategory, setTicketCategory] = useState('general');
  const [ticketMessage, setTicketMessage] = useState('');
  const [replyTextByTicket, setReplyTextByTicket] = useState<Record<string, string>>({});

  // Security & Sessions state
  const [sessionsData, setSessionsData] = useState<{ sessions: any[]; loginHistory: any[] }>({
    sessions: [],
    loginHistory: [],
  });
  const [externalFilesToQueue, setExternalFilesToQueue] = useState<File[] | null>(null);

  const unreadCount = notifications.filter((n) => !n.isRead).length;

  const loadDriveItems = useCallback(async () => {
    if (!['my_drive', 'recent', 'starred', 'trash', 'vault'].includes(section)) return;
    if (section === 'vault' && !vaultUnlocked) return;

    setLoadingDrive(true);
    setDriveError(null);
    try {
      const params = new URLSearchParams({
        view: section,
        sort: sortBy,
      });
      if (currentFolderId && (section === 'my_drive' || section === 'vault')) {
        params.set('folderId', currentFolderId);
      }
      if (searchQuery.trim()) params.set('search', searchQuery.trim());
      if (categoryFilter) params.set('category', categoryFilter);

      const res = await authFetch(`/api/drive/items?${params.toString()}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load files.');
      setFolders(data.folders || []);
      setFiles(data.files || []);
      setBreadcrumbs(data.breadcrumbs || []);
      setCategoryStats(data.categoryStats || []);
      setSelectedIds(new Set());
    } catch (err) {
      setDriveError(err instanceof Error ? err.message : 'Unable to load files.');
    } finally {
      setLoadingDrive(false);
    }
  }, [section, currentFolderId, searchQuery, categoryFilter, sortBy, vaultUnlocked]);

  const loadSharingData = useCallback(async () => {
    if (section === 'shared_with_me') {
      const res = await authFetch('/api/sharing/shared-with-me');
      if (res.ok) setSharedWithMe(await res.json());
    } else if (section === 'shared_by_me' || section === 'shared_links') {
      const res = await authFetch('/api/sharing/shared-by-me');
      if (res.ok) setSharedByMe(await res.json());
    }
  }, [section]);

  const loadTickets = useCallback(async () => {
    if (section !== 'support') return;
    const res = await authFetch('/api/user/tickets');
    if (res.ok) {
      const data = await res.json();
      setTickets(data.tickets || []);
    }
  }, [section]);

  const loadSessions = useCallback(async () => {
    if (section !== 'security') return;
    const res = await authFetch('/api/user/sessions');
    if (res.ok) setSessionsData(await res.json());
  }, [section]);

  useEffect(() => {
    void loadDriveItems();
    void loadSharingData();
    void loadTickets();
    void loadSessions();
  }, [loadDriveItems, loadSharingData, loadTickets, loadSessions]);

  const openFilePreview = async (file: DriveFile) => {
    setPreviewFile(file);
    setPreviewUrl(null);
    try {
      const [contentRes, commRes, verRes] = await Promise.all([
        authFetch(`/api/drive/files/${file.id}/content?mode=preview`),
        authFetch(`/api/sharing/files/${file.id}/comments`),
        authFetch(`/api/drive/files/${file.id}/versions`),
      ]);
      if (contentRes.ok && (file.fileCategory === 'image' || file.fileCategory === 'pdf' || file.fileCategory === 'video' || file.fileCategory === 'audio' || file.fileCategory === 'document')) {
        const blob = await contentRes.blob();
        setPreviewUrl(URL.createObjectURL(blob));
      }
      if (commRes.ok) setPreviewComments((await commRes.json()).comments || []);
      if (verRes.ok) setPreviewVersions((await verRes.json()).versions || []);
    } catch {
      // Ignore preview blob error
    }
  };

  const downloadFile = async (file: DriveFile) => {
    const res = await authFetch(`/api/drive/files/${file.id}/content?mode=download`);
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.originalName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  };

  const handleCreateFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newFolderName.trim()) return;
    const res = await authFetch('/api/drive/folders', {
      method: 'POST',
      body: JSON.stringify({
        folderName: newFolderName.trim(),
        parentFolderId: currentFolderId,
        isVault: section === 'vault',
      }),
    });
    if (res.ok) {
      setNewFolderName('');
      setShowNewFolderModal(false);
      await loadDriveItems();
    }
  };

  const handleVaultAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setVaultError(null);
    const endpoint = vaultConfigured ? '/api/user/vault/verify' : '/api/user/vault/setup';
    const res = await authFetch(endpoint, {
      method: 'POST',
      body: JSON.stringify({ pin: vaultPinInput }),
    });
    const data = await res.json();
    if (!res.ok) {
      setVaultError(data.error || 'Vault verification failed.');
      return;
    }
    setVaultPinInput('');
    setVaultUnlocked(true);
    await onRefreshUser();
  };

  const usedPercent =
    quota.totalStorageBytes > 0
      ? Math.min(100, Math.round(((quota.usedStorageBytes + quota.reservedStorageBytes) / quota.totalStorageBytes) * 100))
      : 0;

  const navItems: Array<{ id: DriveSection; label: string; icon: React.ReactNode }> = [
    { id: 'my_drive', label: 'My Drive', icon: <HardDrive className="h-4 w-4" /> },
    { id: 'shared_with_me', label: 'Shared with me', icon: <Users className="h-4 w-4" /> },
    { id: 'shared_by_me', label: 'Shared by me', icon: <Share2 className="h-4 w-4" /> },
    { id: 'shared_links', label: 'Shared links', icon: <Link2 className="h-4 w-4" /> },
    { id: 'recent', label: 'Recent', icon: <RefreshCw className="h-4 w-4" /> },
    { id: 'starred', label: 'Starred', icon: <Star className="h-4 w-4" /> },
    { id: 'trash', label: 'Recycle Bin', icon: <Trash2 className="h-4 w-4" /> },
    { id: 'vault', label: 'Secure Vault', icon: <Lock className="h-4 w-4" /> },
    { id: 'uploads', label: 'Uploads', icon: <Upload className="h-4 w-4" /> },
    { id: 'plans', label: 'Plans & Billing', icon: <CreditCard className="h-4 w-4" /> },
    { id: 'support', label: 'Support', icon: <HelpCircle className="h-4 w-4" /> },
    { id: 'security', label: 'IP & Sessions', icon: <Shield className="h-4 w-4" /> },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Top Header */}
      <header className="sticky top-0 z-30 h-14 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => setSidebarOpen((s) => !s)}
            className="p-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
            aria-label="Toggle sidebar"
          >
            <Menu className="h-4 w-4" />
          </button>
          <span className="font-display text-lg font-bold tracking-tight whitespace-nowrap shrink-0">
            CribeBase
          </span>
        </div>

        <div className="flex-1 max-w-xl hidden sm:block">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search files and folders in CribeBase…"
              className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 pl-9 pr-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-blue-600/30"
            />
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onToggleDarkMode}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
            aria-label="Toggle theme"
          >
            {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>

          <div className="relative">
            <button
              type="button"
              onClick={async () => {
                setShowNotifDrawer((v) => !v);
                if (unreadCount > 0) {
                  await authFetch('/api/user/notifications/read-all', { method: 'POST' });
                  await onRefreshUser();
                }
              }}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 relative"
              aria-label="Notifications"
            >
              <Bell className="h-4 w-4" />
              {unreadCount > 0 && (
                <span className="absolute -top-1 -right-1 h-4 min-w-4 px-1 rounded-full bg-blue-600 text-white text-[10px] font-mono flex items-center justify-center">
                  {unreadCount}
                </span>
              )}
            </button>

            {showNotifDrawer && (
              <div className="absolute right-0 mt-2 w-80 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-lg p-3 z-40">
                <div className="flex items-center justify-between pb-2 border-b border-slate-200 dark:border-slate-800">
                  <span className="text-xs font-semibold">Notifications</span>
                  <button type="button" onClick={() => setShowNotifDrawer(false)}>
                    <X className="h-3.5 w-3.5 text-slate-400" />
                  </button>
                </div>
                <div className="max-h-72 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
                  {notifications.length === 0 ? (
                    <p className="py-6 text-center text-xs text-slate-500">No notifications yet.</p>
                  ) : (
                    notifications.map((n) => (
                      <div key={n.id} className="py-2.5 text-xs">
                        <div className="font-medium text-slate-900 dark:text-slate-100">{n.title}</div>
                        <div className="mt-0.5 text-slate-600 dark:text-slate-400">{n.message}</div>
                        <div className="mt-1 text-[11px] text-slate-400">{formatDate(n.createdAt)}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={onSignOut}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </div>
      </header>

      {/* Active Platform Announcements */}
      {announcements.length > 0 && (
        <div className="border-b border-blue-200 dark:border-blue-900/60 bg-blue-50/70 dark:bg-blue-950/30 px-4 py-2 text-xs text-blue-900 dark:text-blue-200 flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="font-semibold">{announcements[0].title}:</span> {announcements[0].body}
          </div>
          <span className="font-mono text-[11px] text-blue-700 dark:text-blue-300">
            {announcements[0].noticeType.toUpperCase()}
          </span>
        </div>
      )}

      <div className="flex-1 flex min-h-0">
        {/* Sidebar */}
        {sidebarOpen && (
          <aside className="w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col justify-between p-3">
            <div className="space-y-4">
              <div className="flex gap-2">
                <label className="flex-1 cursor-pointer inline-flex items-center justify-center gap-1.5 rounded-lg bg-blue-600 px-3 py-2 text-xs font-medium text-white hover:bg-blue-700 transition-colors whitespace-nowrap">
                  <Upload className="h-3.5 w-3.5" />
                  Upload
                  <input
                    type="file"
                    multiple
                    className="hidden"
                    onChange={(e) => {
                      if (e.target.files && e.target.files.length > 0) {
                        setExternalFilesToQueue(Array.from(e.target.files));
                        setSection('uploads');
                      }
                      e.target.value = '';
                    }}
                  />
                </label>
                <button
                  type="button"
                  onClick={() => setShowNewFolderModal(true)}
                  className="inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-2 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800"
                  title="New Folder"
                >
                  <FolderPlus className="h-4 w-4" />
                </button>
              </div>

              <nav className="space-y-0.5">
                {navItems.map((item) => {
                  const active = section === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setSection(item.id);
                        if (item.id === 'my_drive' || item.id === 'vault') setCurrentFolderId(null);
                      }}
                      className={`w-full flex items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
                        active
                          ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                          : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      {item.icon}
                      {item.label}
                    </button>
                  );
                })}
              </nav>
            </div>

            {/* Storage Quota Card */}
            <div className="mt-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">Storage Quota</span>
                <span className="font-mono tabular-nums text-slate-500">{usedPercent}%</span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div className="h-full bg-blue-600" style={{ width: `${usedPercent}%` }} />
              </div>
              <div className="text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-400 space-y-0.5">
                <div>Used: {formatBytes(quota.usedStorageBytes, displayUnit)}</div>
                {quota.reservedStorageBytes > 0 && (
                  <div className="text-amber-600 dark:text-amber-400">
                    Reserved: {formatBytes(quota.reservedStorageBytes, displayUnit)}
                  </div>
                )}
                <div>
                  Free: {formatBytes(quota.availableStorageBytes, displayUnit)} /{' '}
                  {formatBytes(quota.totalStorageBytes, displayUnit)}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSection('plans')}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Upgrade Storage
              </button>
              <div className="pt-1 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 truncate">
                {profile.accountCode} · {profile.email}
              </div>
            </div>
          </aside>
        )}

        {/* Main Content Viewport */}
        <main className="flex-1 overflow-y-auto p-6 space-y-6">
          {/* UPLOADS SECTION */}
          {section === 'uploads' && (
            <div className="max-w-5xl mx-auto space-y-4">
              <div>
                <h1 className="text-xl font-bold text-slate-900 dark:text-white">Large-File Transfer Manager</h1>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Supports streaming multipart uploads, pause/resume, automatic retry, and atomic quota reservation.
                </p>
              </div>
              <UploadManager
                activeFolderId={currentFolderId}
                activeFolderLabel={breadcrumbs.length > 0 ? breadcrumbs[breadcrumbs.length - 1].name : 'My Drive'}
                isVaultMode={false}
                displayUnit={displayUnit}
                capabilities={capabilities}
                uploadsEnabled={uploadsEnabled}
                onUploadCompleted={async () => {
                  await onRefreshUser();
                  await loadDriveItems();
                }}
                externalFilesToQueue={externalFilesToQueue}
                onExternalFilesConsumed={() => setExternalFilesToQueue(null)}
              />
            </div>
          )}

          {/* SECURE VAULT GATE */}
          {section === 'vault' && !vaultUnlocked && (
            <div className="max-w-md mx-auto my-12 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-lg bg-blue-50 dark:bg-blue-950/40 text-blue-600 dark:text-blue-400">
                  <Lock className="h-5 w-5" />
                </div>
                <div>
                  <h2 className="text-base font-bold text-slate-900 dark:text-white">
                    {vaultConfigured ? 'Unlock Secure Vault' : 'Initialize Secure Vault PIN'}
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Owner-only private storage · No public share links · Hidden from general admin browsing
                  </p>
                </div>
              </div>
              <form onSubmit={handleVaultAuth} className="space-y-3">
                <input
                  type="password"
                  inputMode="numeric"
                  value={vaultPinInput}
                  onChange={(e) => setVaultPinInput(e.target.value)}
                  placeholder={vaultConfigured ? 'Enter your Vault PIN' : 'Create a 4-12 digit numeric Vault PIN'}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  required
                />
                {vaultError && <p className="text-xs text-rose-600 dark:text-rose-400">{vaultError}</p>}
                <button
                  type="submit"
                  className="w-full rounded-lg bg-blue-600 py-2 text-xs font-medium text-white hover:bg-blue-700"
                >
                  {vaultConfigured ? 'Verify & Unlock Vault' : 'Set Vault PIN & Enter'}
                </button>
              </form>
            </div>
          )}

          {/* DRIVE / STARRED / RECENT / TRASH / UNLOCKED VAULT */}
          {(['my_drive', 'recent', 'starred', 'trash'].includes(section) || (section === 'vault' && vaultUnlocked)) && (
            <div className="space-y-5">
              {/* Top Controls & Breadcrumbs */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-1.5 text-sm font-semibold">
                  <button
                    type="button"
                    onClick={() => setCurrentFolderId(null)}
                    className="hover:text-blue-600 dark:hover:text-blue-400"
                  >
                    {section === 'my_drive'
                      ? 'My Drive'
                      : section === 'recent'
                        ? 'Recent Files'
                        : section === 'starred'
                          ? 'Starred'
                          : section === 'trash'
                            ? 'Recycle Bin'
                            : 'Secure Vault'}
                  </button>
                  {breadcrumbs.map((b) => (
                    <React.Fragment key={b.id}>
                      <ChevronRight className="h-4 w-4 text-slate-400" />
                      <button
                        type="button"
                        onClick={() => setCurrentFolderId(b.id)}
                        className="hover:text-blue-600 dark:hover:text-blue-400"
                      >
                        {b.name}
                      </button>
                    </React.Fragment>
                  ))}
                  {section === 'vault' && (
                    <button
                      type="button"
                      onClick={() => setVaultUnlocked(false)}
                      className="ml-3 rounded-md border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-300"
                    >
                      Lock Vault
                    </button>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={categoryFilter}
                    onChange={(e) => setCategoryFilter(e.target.value)}
                    className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                  >
                    <option value="">All Categories</option>
                    <option value="video">Videos</option>
                    <option value="pdf">PDFs</option>
                    <option value="image">Images</option>
                    <option value="document">Documents</option>
                    <option value="archive">Archives</option>
                    <option value="audio">Audio</option>
                  </select>

                  <select
                    value={sortBy}
                    onChange={(e) => setSortBy(e.target.value)}
                    className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                  >
                    <option value="updated_desc">Recently Modified</option>
                    <option value="name_asc">Name (A-Z)</option>
                    <option value="size_desc">Largest First</option>
                    <option value="created_desc">Newest Upload</option>
                  </select>

                  <div className="flex items-center rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 p-0.5">
                    <button
                      type="button"
                      onClick={() => setViewMode('list')}
                      className={`px-2.5 py-1 text-xs rounded-md ${viewMode === 'list' ? 'bg-slate-100 dark:bg-slate-800 font-medium' : 'text-slate-500'}`}
                    >
                      List
                    </button>
                    <button
                      type="button"
                      onClick={() => setViewMode('grid')}
                      className={`px-2.5 py-1 text-xs rounded-md ${viewMode === 'grid' ? 'bg-slate-100 dark:bg-slate-800 font-medium' : 'text-slate-500'}`}
                    >
                      <LayoutGrid className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              </div>

              {/* Storage Breakdown Strip */}
              {categoryStats.length > 0 && section === 'my_drive' && !currentFolderId && (
                <div className="flex flex-wrap items-center gap-4 text-xs text-slate-600 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800 pb-3">
                  <span className="font-medium text-slate-800 dark:text-slate-200">Storage by category:</span>
                  {categoryStats.map((c) => (
                    <span key={c.category} className="font-mono tabular-nums">
                      {c.category.toUpperCase()} ({c.count}): {formatBytes(c.totalBytes, displayUnit)}
                    </span>
                  ))}
                </div>
              )}

              {/* Bulk Selection Toolbar */}
              {selectedIds.size > 0 && (
                <div className="rounded-lg border border-blue-200 dark:border-blue-900 bg-blue-50 dark:bg-blue-950/30 px-4 py-2 flex flex-wrap items-center justify-between gap-3">
                  <span className="text-xs font-medium text-blue-900 dark:text-blue-200">
                    {selectedIds.size} item(s) selected
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={async () => {
                        await authFetch('/api/drive/bulk', {
                          method: 'POST',
                          body: JSON.stringify({ fileIds: Array.from(selectedIds), action: 'star' }),
                        });
                        await loadDriveItems();
                      }}
                      className="rounded-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 px-3 py-1 text-xs font-medium"
                    >
                      Star
                    </button>
                    {section === 'trash' ? (
                      <button
                        type="button"
                        onClick={async () => {
                          await authFetch('/api/drive/bulk', {
                            method: 'POST',
                            body: JSON.stringify({ fileIds: Array.from(selectedIds), action: 'restore' }),
                          });
                          await loadDriveItems();
                        }}
                        className="rounded-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 px-3 py-1 text-xs font-medium text-emerald-600"
                      >
                        Restore Selected
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={async () => {
                          await authFetch('/api/drive/bulk', {
                            method: 'POST',
                            body: JSON.stringify({ fileIds: Array.from(selectedIds), action: 'trash' }),
                          });
                          await loadDriveItems();
                        }}
                        className="rounded-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 px-3 py-1 text-xs font-medium text-rose-600"
                      >
                        Move to Recycle Bin
                      </button>
                    )}
                  </div>
                </div>
              )}

              {driveError && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 dark:bg-rose-950/30 p-3 text-xs text-rose-700 dark:text-rose-300">
                  {driveError}
                </div>
              )}

              {loadingDrive ? (
                <div className="space-y-2">
                  {[1, 2, 3, 4].map((i) => (
                    <div key={i} className="h-11 rounded-lg bg-slate-200/70 dark:bg-slate-800/60 animate-pulse" />
                  ))}
                </div>
              ) : folders.length === 0 && files.length === 0 ? (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-10 text-center space-y-3">
                  <HardDrive className="mx-auto h-9 w-9 text-slate-400" />
                  <div className="text-sm font-medium text-slate-800 dark:text-slate-200">No items here yet</div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Upload files up to your storage quota or create a folder to organize your workspace.
                  </p>
                  {section === 'my_drive' && (
                    <button
                      type="button"
                      onClick={() => setSection('uploads')}
                      className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700"
                    >
                      <Upload className="h-3.5 w-3.5" />
                      Upload First File
                    </button>
                  )}
                </div>
              ) : viewMode === 'grid' ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                  {folders.map((folder) => (
                    <div
                      key={folder.id}
                      onDoubleClick={() => setCurrentFolderId(folder.id)}
                      className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-center justify-between gap-2 cursor-pointer hover:border-blue-400 transition-colors"
                    >
                      <button
                        type="button"
                        onClick={() => setCurrentFolderId(folder.id)}
                        className="flex items-center gap-2.5 min-w-0 text-left"
                      >
                        <Folder className="h-5 w-5 text-blue-600 dark:text-blue-400 shrink-0" />
                        <span className="truncate text-sm font-medium">{folder.folderName}</span>
                      </button>
                      {!folder.isVault && (
                        <button
                          type="button"
                          onClick={() => setShareTarget({ type: 'folder', id: folder.id, name: folder.folderName })}
                          className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                          title="Share folder"
                        >
                          <Share2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  ))}
                  {files.map((file) => (
                    <div
                      key={file.id}
                      className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          {fileCategoryIcon(file.fileCategory)}
                          <button
                            type="button"
                            onClick={() => openFilePreview(file)}
                            className="truncate text-sm font-medium text-left hover:text-blue-600"
                          >
                            {file.originalName}
                          </button>
                        </div>
                        <input
                          type="checkbox"
                          checked={selectedIds.has(file.id)}
                          onChange={(e) => {
                            const next = new Set(selectedIds);
                            if (e.target.checked) next.add(file.id);
                            else next.delete(file.id);
                            setSelectedIds(next);
                          }}
                        />
                      </div>
                      <div className="text-xs font-mono tabular-nums text-slate-500">
                        {formatBytes(file.fileSizeBytes, displayUnit)} · {file.fileCategory.toUpperCase()}
                      </div>
                      <div className="flex items-center gap-2 pt-1 border-t border-slate-100 dark:border-slate-800">
                        <button
                          type="button"
                          onClick={() => openFilePreview(file)}
                          className="p-1.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800"
                          title="Preview"
                        >
                          <Eye className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => downloadFile(file)}
                          className="p-1.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800"
                          title="Download"
                        >
                          <Download className="h-3.5 w-3.5" />
                        </button>
                        {!file.isVault && (
                          <button
                            type="button"
                            onClick={() => {
                              setCreatedLinkUrl(null);
                              setShareTarget({ type: 'file', id: file.id, name: file.originalName });
                            }}
                            className="p-1.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800"
                            title="Share"
                          >
                            <Share2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                      <tr>
                        <th className="py-2.5 px-3 w-8">
                          <CheckSquare className="h-3.5 w-3.5" />
                        </th>
                        <th className="py-2.5 px-3 font-medium">Name</th>
                        <th className="py-2.5 px-3 font-medium">Type</th>
                        <th className="py-2.5 px-3 font-medium text-right">Size</th>
                        <th className="py-2.5 px-3 font-medium">Updated</th>
                        <th className="py-2.5 px-3 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                      {folders.map((folder) => (
                        <tr key={folder.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                          <td className="py-2.5 px-3" />
                          <td className="py-2.5 px-3">
                            <button
                              type="button"
                              onClick={() => setCurrentFolderId(folder.id)}
                              className="flex items-center gap-2 font-medium text-slate-900 dark:text-slate-100 hover:text-blue-600"
                            >
                              <Folder className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                              {folder.folderName}
                            </button>
                          </td>
                          <td className="py-2.5 px-3 text-slate-500">Folder</td>
                          <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-400">—</td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-slate-500">
                            {formatDate(folder.updatedAt)}
                          </td>
                          <td className="py-2.5 px-3 text-right space-x-1">
                            <button
                              type="button"
                              onClick={() => {
                                setRenameTarget({ id: folder.id, name: folder.folderName, type: 'folder' });
                                setRenameValue(folder.folderName);
                              }}
                              className="p-1 rounded hover:bg-slate-200/60 dark:hover:bg-slate-700"
                              title="Rename"
                            >
                              <Edit3 className="h-3.5 w-3.5" />
                            </button>
                            {!folder.isVault && (
                              <button
                                type="button"
                                onClick={() => setShareTarget({ type: 'folder', id: folder.id, name: folder.folderName })}
                                className="p-1 rounded hover:bg-slate-200/60 dark:hover:bg-slate-700"
                                title="Share"
                              >
                                <Share2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                      {files.map((file) => (
                        <tr key={file.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                          <td className="py-2.5 px-3">
                            <input
                              type="checkbox"
                              checked={selectedIds.has(file.id)}
                              onChange={(e) => {
                                const next = new Set(selectedIds);
                                if (e.target.checked) next.add(file.id);
                                else next.delete(file.id);
                                setSelectedIds(next);
                              }}
                            />
                          </td>
                          <td className="py-2.5 px-3">
                            <button
                              type="button"
                              onClick={() => openFilePreview(file)}
                              className="flex items-center gap-2 font-medium text-slate-900 dark:text-slate-100 hover:text-blue-600 text-left"
                            >
                              {fileCategoryIcon(file.fileCategory)}
                              <span className="truncate max-w-xs sm:max-w-md">{file.originalName}</span>
                            </button>
                          </td>
                          <td className="py-2.5 px-3 text-slate-500">{file.fileCategory.toUpperCase()}</td>
                          <td className="py-2.5 px-3 text-right font-mono tabular-nums">
                            {formatBytes(file.fileSizeBytes, displayUnit)}
                          </td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-slate-500">
                            {formatDate(file.updatedAt)}
                          </td>
                          <td className="py-2.5 px-3 text-right whitespace-nowrap space-x-1">
                            <button
                              type="button"
                              onClick={() => openFilePreview(file)}
                              className="p-1 rounded hover:bg-slate-200/60 dark:hover:bg-slate-700"
                              title="Preview"
                            >
                              <Eye className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => downloadFile(file)}
                              className="p-1 rounded hover:bg-slate-200/60 dark:hover:bg-slate-700"
                              title="Download"
                            >
                              <Download className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={async () => {
                                await authFetch(`/api/drive/files/${file.id}`, {
                                  method: 'PATCH',
                                  body: JSON.stringify({ isStarred: !file.isStarred }),
                                });
                                await loadDriveItems();
                              }}
                              className="p-1 rounded hover:bg-slate-200/60 dark:hover:bg-slate-700"
                              title="Star"
                            >
                              <Star className={`h-3.5 w-3.5 ${file.isStarred ? 'fill-amber-400 text-amber-400' : ''}`} />
                            </button>
                            {!file.isVault && (
                              <button
                                type="button"
                                onClick={() => {
                                  setCreatedLinkUrl(null);
                                  setShareTarget({ type: 'file', id: file.id, name: file.originalName });
                                }}
                                className="p-1 rounded hover:bg-slate-200/60 dark:hover:bg-slate-700"
                                title="Share"
                              >
                                <Share2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => {
                                setRenameTarget({ id: file.id, name: file.originalName, type: 'file' });
                                setRenameValue(file.originalName);
                              }}
                              className="p-1 rounded hover:bg-slate-200/60 dark:hover:bg-slate-700"
                              title="Rename"
                            >
                              <Edit3 className="h-3.5 w-3.5" />
                            </button>
                            {section === 'trash' ? (
                              <>
                                <button
                                  type="button"
                                  onClick={async () => {
                                    await authFetch(`/api/drive/files/${file.id}/restore`, { method: 'POST' });
                                    await loadDriveItems();
                                  }}
                                  className="px-2 py-1 rounded text-emerald-600 hover:bg-emerald-50 dark:hover:bg-emerald-950/30 font-medium"
                                >
                                  Restore
                                </button>
                                <button
                                  type="button"
                                  onClick={async () => {
                                    await authFetch(`/api/drive/files/${file.id}`, { method: 'DELETE' });
                                    await onRefreshUser();
                                    await loadDriveItems();
                                  }}
                                  className="px-2 py-1 rounded text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/30 font-medium"
                                >
                                  Delete Forever
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                onClick={async () => {
                                  await authFetch(`/api/drive/files/${file.id}/trash`, { method: 'POST' });
                                  await loadDriveItems();
                                }}
                                className="p-1 rounded text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                                title="Move to Recycle Bin"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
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

          {/* SHARED WITH ME */}
          {section === 'shared_with_me' && (
            <div className="space-y-4">
              <div>
                <h1 className="text-xl font-bold">Shared with me</h1>
                <p className="text-xs text-slate-500">
                  Files and folders other CribeBase users have shared with your account ({profile.accountCode}).
                </p>
              </div>
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-3">Resource</th>
                      <th className="py-2.5 px-3">Owner</th>
                      <th className="py-2.5 px-3">Permission</th>
                      <th className="py-2.5 px-3">Size</th>
                      <th className="py-2.5 px-3">Shared</th>
                      <th className="py-2.5 px-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {sharedWithMe.files.length === 0 && sharedWithMe.folders.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-8 text-center text-slate-500">
                          No files or folders have been shared with you yet.
                        </td>
                      </tr>
                    ) : (
                      sharedWithMe.files.map((row) => (
                        <tr key={row.share.id}>
                          <td className="py-2.5 px-3 font-medium flex items-center gap-2">
                            {fileCategoryIcon(row.file.fileCategory)}
                            {row.file.originalName}
                          </td>
                          <td className="py-2.5 px-3 text-slate-500">
                            {row.ownerName} · {row.ownerCode}
                          </td>
                          <td className="py-2.5 px-3 font-mono">{row.share.permission}</td>
                          <td className="py-2.5 px-3 font-mono tabular-nums">
                            {formatBytes(row.file.fileSizeBytes, displayUnit)}
                          </td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-slate-500">
                            {formatDate(row.share.createdAt)}
                          </td>
                          <td className="py-2.5 px-3 text-right space-x-2 whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => openFilePreview(row.file)}
                              className="text-blue-600 hover:underline"
                            >
                              Preview
                            </button>
                            {row.share.allowDownload && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => downloadFile(row.file)}
                                  className="text-blue-600 hover:underline"
                                >
                                  Download
                                </button>
                                <button
                                  type="button"
                                  onClick={async () => {
                                    const res = await authFetch(`/api/sharing/shared-with-me/${row.share.id}/copy`, {
                                      method: 'POST',
                                    });
                                    if (res.ok) await onRefreshUser();
                                  }}
                                  className="text-emerald-600 hover:underline"
                                >
                                  Copy to My Drive
                                </button>
                              </>
                            )}
                            {row.share.permission === 'viewer' && (
                              <button
                                type="button"
                                onClick={async () => {
                                  await authFetch('/api/sharing/access-requests', {
                                    method: 'POST',
                                    body: JSON.stringify({
                                      fileId: row.file.id,
                                      requestedPermission: 'editor',
                                      message: 'Requesting editor access',
                                    }),
                                  });
                                }}
                                className="text-amber-600 hover:underline"
                              >
                                Request Editor
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={async () => {
                                await authFetch(`/api/sharing/shared-with-me/${row.share.id}/hide`, {
                                  method: 'POST',
                                  body: JSON.stringify({ resourceType: 'file' }),
                                });
                                await loadSharingData();
                              }}
                              className="text-rose-600 hover:underline"
                            >
                              Remove
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* SHARED BY ME */}
          {section === 'shared_by_me' && (
            <div className="space-y-6">
              <div>
                <h1 className="text-xl font-bold">Shared by me</h1>
                <p className="text-xs text-slate-500">Manage recipients, permissions, expirations, and incoming access requests.</p>
              </div>

              {sharedByMe.accessRequests.filter((r) => r.request.requestStatus === 'pending').length > 0 && (
                <div className="rounded-xl border border-amber-200 dark:border-amber-900 bg-amber-50/40 dark:bg-amber-950/20 p-4 space-y-2">
                  <div className="text-xs font-semibold">Pending Access Upgrade Requests</div>
                  {sharedByMe.accessRequests
                    .filter((r) => r.request.requestStatus === 'pending')
                    .map((r) => (
                      <div key={r.request.id} className="flex items-center justify-between text-xs py-1">
                        <span>
                          {r.requesterName} ({r.requesterCode}) requested <strong>{r.request.requestedPermission}</strong>
                        </span>
                        <div className="space-x-2">
                          <button
                            type="button"
                            onClick={async () => {
                              await authFetch(`/api/sharing/access-requests/${r.request.id}/respond`, {
                                method: 'POST',
                                body: JSON.stringify({ approve: true }),
                              });
                              await loadSharingData();
                            }}
                            className="rounded bg-emerald-600 px-2.5 py-1 text-white"
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              await authFetch(`/api/sharing/access-requests/${r.request.id}/respond`, {
                                method: 'POST',
                                body: JSON.stringify({ approve: false }),
                              });
                              await loadSharingData();
                            }}
                            className="rounded border border-slate-300 px-2.5 py-1"
                          >
                            Reject
                          </button>
                        </div>
                      </div>
                    ))}
                </div>
              )}

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-3">File</th>
                      <th className="py-2.5 px-3">Recipient</th>
                      <th className="py-2.5 px-3">Permission</th>
                      <th className="py-2.5 px-3">Download</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3 text-right">Manage</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {sharedByMe.fileShares.map((s) => (
                      <tr key={s.share.id}>
                        <td className="py-2.5 px-3 font-medium">{s.fileName}</td>
                        <td className="py-2.5 px-3">
                          {s.recipientName} · {s.recipientCode}
                        </td>
                        <td className="py-2.5 px-3">
                          <select
                            disabled={Boolean(s.share.revokedAt)}
                            value={s.share.permission}
                            onChange={async (e) => {
                              await authFetch(`/api/sharing/user-shares/${s.share.id}`, {
                                method: 'PATCH',
                                body: JSON.stringify({ resourceType: 'file', permission: e.target.value }),
                              });
                              await loadSharingData();
                            }}
                            className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1 text-xs"
                          >
                            <option value="viewer">Viewer</option>
                            <option value="commenter">Commenter</option>
                            <option value="editor">Editor</option>
                          </select>
                        </td>
                        <td className="py-2.5 px-3">
                          <button
                            type="button"
                            disabled={Boolean(s.share.revokedAt)}
                            onClick={async () => {
                              await authFetch(`/api/sharing/user-shares/${s.share.id}`, {
                                method: 'PATCH',
                                body: JSON.stringify({
                                  resourceType: 'file',
                                  allowDownload: !s.share.allowDownload,
                                }),
                              });
                              await loadSharingData();
                            }}
                            className="text-blue-600 hover:underline"
                          >
                            {s.share.allowDownload ? 'Allowed' : 'Preview Only'}
                          </button>
                        </td>
                        <td className="py-2.5 px-3 font-mono">
                          {s.share.revokedAt ? 'REVOKED' : 'ACTIVE'}
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          {!s.share.revokedAt && (
                            <button
                              type="button"
                              onClick={async () => {
                                await authFetch(`/api/sharing/user-shares/${s.share.id}`, {
                                  method: 'PATCH',
                                  body: JSON.stringify({ resourceType: 'file', revoke: true }),
                                });
                                await loadSharingData();
                              }}
                              className="text-rose-600 hover:underline"
                            >
                              Revoke Access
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

          {/* SHARED LINKS */}
          {section === 'shared_links' && (
            <div className="space-y-4">
              <div>
                <h1 className="text-xl font-bold">Shared links</h1>
                <p className="text-xs text-slate-500">
                  High-entropy hashed share tokens with password protection, download caps, and instant revocation.
                </p>
              </div>
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-3">Resource</th>
                      <th className="py-2.5 px-3">Token Prefix</th>
                      <th className="py-2.5 px-3">Protection</th>
                      <th className="py-2.5 px-3">Downloads</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {sharedByMe.shareLinks.map((lnk) => (
                      <tr key={lnk.id}>
                        <td className="py-2.5 px-3 font-medium">{lnk.label || lnk.resourceId}</td>
                        <td className="py-2.5 px-3 font-mono">{lnk.tokenPrefix}…</td>
                        <td className="py-2.5 px-3">
                          {lnk.passwordHash ? 'Password' : 'Open Link'} · {lnk.allowDownload ? 'Download' : 'Preview Only'}
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums">
                          {lnk.downloadCount}
                          {lnk.downloadLimit ? ` / ${lnk.downloadLimit}` : ''}
                        </td>
                        <td className="py-2.5 px-3 font-mono">{lnk.revokedAt ? 'REVOKED' : 'ACTIVE'}</td>
                        <td className="py-2.5 px-3 text-right">
                          {!lnk.revokedAt && (
                            <button
                              type="button"
                              onClick={async () => {
                                await authFetch(`/api/sharing/links/${lnk.id}/revoke`, { method: 'POST' });
                                await loadSharingData();
                              }}
                              className="text-rose-600 hover:underline"
                            >
                              Disable Link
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

          {/* PLANS & BDT PAYMENTS */}
          {section === 'plans' && (
            <div className="max-w-5xl mx-auto space-y-6">
              <div>
                <h1 className="text-xl font-bold">Storage Plans &amp; Manual BDT Payments</h1>
                <p className="text-xs text-slate-500">
                  Every approved payment atomically upgrades your storage quota and preserves an immutable purchase snapshot.
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {plans.map((p) => {
                  const effectivePrice = p.promoPriceBdt ?? p.priceBdt;
                  return (
                    <div
                      key={p.id}
                      className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between space-y-4"
                    >
                      <div className="space-y-2">
                        <div className="text-base font-bold">{p.name}</div>
                        <p className="text-xs text-slate-500">{p.tagline}</p>
                        <div className="pt-2 flex items-baseline gap-2">
                          <span className="text-2xl font-bold font-mono tabular-nums">{formatBdt(effectivePrice)}</span>
                          {p.promoPriceBdt && (
                            <span className="text-xs line-through text-slate-400 font-mono">{formatBdt(p.priceBdt)}</span>
                          )}
                          <span className="text-xs text-slate-500">/ {p.billingDurationDays} days</span>
                        </div>
                        <div className="text-xs font-mono font-semibold text-blue-600 dark:text-blue-400">
                          +{formatBytes(p.storageBytes, displayUnit)} Dedicated Storage
                        </div>
                        <ul className="pt-2 space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
                          {p.features.map((f, i) => (
                            <li key={i}>· {f}</li>
                          ))}
                        </ul>
                      </div>
                      <button
                        type="button"
                        disabled={!paymentsEnabled}
                        onClick={() => {
                          setSelectedPlan(p);
                          setPayFeedback(null);
                        }}
                        className="w-full rounded-lg bg-blue-600 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                      >
                        {paymentsEnabled ? 'Select & Pay via BDT Wallet' : 'Payments Paused'}
                      </button>
                    </div>
                  );
                })}
              </div>

              {selectedPlan && (
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    setPayFeedback(null);
                    const res = await authFetch('/api/user/payments/apply', {
                      method: 'POST',
                      body: JSON.stringify({
                        planId: selectedPlan.id,
                        paymentMethodCode: payMethodCode,
                        submittedAmountBdt: selectedPlan.promoPriceBdt ?? selectedPlan.priceBdt,
                        transactionId: payTxId,
                        senderNumber: paySenderNumber,
                        evidenceNotes: payNotes,
                      }),
                    });
                    const data = await res.json();
                    if (!res.ok) {
                      setPayFeedback({ ok: false, msg: data.error || 'Submission failed.' });
                    } else {
                      setPayFeedback({
                        ok: true,
                        msg: 'Payment application submitted for administrator verification.',
                      });
                      setPayTxId('');
                      setPaySenderNumber('');
                      setPayNotes('');
                      await onRefreshUser();
                    }
                  }}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
                >
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-bold">
                      Submit Payment for {selectedPlan.name} ({formatBdt(selectedPlan.promoPriceBdt ?? selectedPlan.priceBdt)})
                    </h3>
                    <button type="button" onClick={() => setSelectedPlan(null)}>
                      <X className="h-4 w-4" />
                    </button>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                      <label className="text-xs font-medium">Payment Method</label>
                      <select
                        value={payMethodCode}
                        onChange={(e) => setPayMethodCode(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs"
                      >
                        {paymentMethods.map((m) => (
                          <option key={m.code} value={m.code}>
                            {m.displayName} ({m.receivingNumber})
                          </option>
                        ))}
                      </select>
                      {paymentMethods.find((m) => m.code === payMethodCode) && (
                        <p className="mt-1.5 text-[11px] text-slate-500">
                          {paymentMethods.find((m) => m.code === payMethodCode)?.instructions}
                        </p>
                      )}
                    </div>

                    <div>
                      <label className="text-xs font-medium">Sender Mobile / Account Number</label>
                      <input
                        type="text"
                        required
                        value={paySenderNumber}
                        onChange={(e) => setPaySenderNumber(e.target.value)}
                        placeholder="01XXXXXXXXX"
                        className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs font-mono"
                      />
                    </div>

                    <div>
                      <label className="text-xs font-medium">Transaction ID (TrxID)</label>
                      <input
                        type="text"
                        required
                        value={payTxId}
                        onChange={(e) => setPayTxId(e.target.value)}
                        placeholder="e.g., BKH94K28LP"
                        className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs font-mono"
                      />
                    </div>

                    <div>
                      <label className="text-xs font-medium">Optional Evidence Reference / Note</label>
                      <input
                        type="text"
                        value={payNotes}
                        onChange={(e) => setPayNotes(e.target.value)}
                        placeholder="Payment timestamp or reference note"
                        className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs"
                      />
                    </div>
                  </div>

                  {payFeedback && (
                    <p className={`text-xs ${payFeedback.ok ? 'text-emerald-600' : 'text-rose-600'}`}>
                      {payFeedback.msg}
                    </p>
                  )}

                  <button
                    type="submit"
                    className="rounded-lg bg-blue-600 px-5 py-2 text-xs font-medium text-white hover:bg-blue-700"
                  >
                    Submit for Verification
                  </button>
                </form>
              )}

              {/* Active Subscriptions & Application History */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2">
                  <h3 className="text-sm font-semibold">Active &amp; Past Subscriptions</h3>
                  {subscriptions.length === 0 ? (
                    <p className="text-xs text-slate-500">On Free 10 GiB baseline tier.</p>
                  ) : (
                    subscriptions.map((s) => (
                      <div key={s.id} className="text-xs py-2 border-b border-slate-100 dark:border-slate-800 last:border-0">
                        <div className="font-medium">
                          {s.planNameSnapshot} · {formatBdt(s.priceBdtSnapshot)}
                        </div>
                        <div className="font-mono text-slate-500">
                          +{formatBytes(s.storageBytesSnapshot, displayUnit)} · {s.status.toUpperCase()} · Expires {formatDate(s.expiresAt)}
                        </div>
                      </div>
                    ))
                  )}
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2">
                  <h3 className="text-sm font-semibold">Payment Application History</h3>
                  {paymentApplications.length === 0 ? (
                    <p className="text-xs text-slate-500">No payment applications submitted yet.</p>
                  ) : (
                    paymentApplications.map((a) => (
                      <div key={a.id} className="text-xs py-2 border-b border-slate-100 dark:border-slate-800 last:border-0">
                        <div className="flex justify-between">
                          <span className="font-mono font-medium">
                            {a.paymentMethodCode.toUpperCase()} · {a.transactionId}
                          </span>
                          <span className="font-mono">{a.status.toUpperCase()}</span>
                        </div>
                        <div className="text-slate-500">
                          {formatBdt(a.submittedAmountBdt)} · {formatDate(a.createdAt)}
                        </div>
                        {a.rejectionReason && <div className="text-rose-600 mt-0.5">Reason: {a.rejectionReason}</div>}
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {/* SUPPORT TICKET CENTER */}
          {section === 'support' && (
            <div className="max-w-4xl mx-auto space-y-6">
              <div>
                <h1 className="text-xl font-bold">Customer Support</h1>
                <p className="text-xs text-slate-500">Open support tickets for storage, payments, or IP recovery assistance.</p>
              </div>

              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const res = await authFetch('/api/user/tickets', {
                    method: 'POST',
                    body: JSON.stringify({
                      subject: ticketSubject,
                      category: ticketCategory,
                      message: ticketMessage,
                    }),
                  });
                  if (res.ok) {
                    setTicketSubject('');
                    setTicketMessage('');
                    await loadTickets();
                  }
                }}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3"
              >
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <input
                    type="text"
                    required
                    value={ticketSubject}
                    onChange={(e) => setTicketSubject(e.target.value)}
                    placeholder="Ticket subject"
                    className="md:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs"
                  />
                  <select
                    value={ticketCategory}
                    onChange={(e) => setTicketCategory(e.target.value)}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs"
                  >
                    <option value="general">General Support</option>
                    <option value="storage">Storage &amp; Uploads</option>
                    <option value="payment">Payment Verification</option>
                    <option value="ip_recovery">IP Change / Access</option>
                  </select>
                </div>
                <textarea
                  rows={3}
                  required
                  value={ticketMessage}
                  onChange={(e) => setTicketMessage(e.target.value)}
                  placeholder="Describe your issue clearly…"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs"
                />
                <button
                  type="submit"
                  className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700"
                >
                  Open Support Ticket
                </button>
              </form>

              <div className="space-y-3">
                {tickets.map((t) => (
                  <div
                    key={t.id}
                    className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3"
                  >
                    <div className="flex items-center justify-between text-xs">
                      <div>
                        <span className="font-mono text-slate-500">{t.ticketCode}</span> ·{' '}
                        <span className="font-semibold text-slate-900 dark:text-white">{t.subject}</span>
                      </div>
                      <span className="font-mono">{t.status.toUpperCase()}</span>
                    </div>
                    <div className="space-y-2 border-t border-slate-100 dark:border-slate-800 pt-2">
                      {(t.messages || []).map((m: any) => (
                        <div key={m.id} className="text-xs">
                          <span className="font-semibold">{m.senderName}:</span> {m.messageText}
                        </div>
                      ))}
                    </div>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={replyTextByTicket[t.id] || ''}
                        onChange={(e) => setReplyTextByTicket((prev) => ({ ...prev, [t.id]: e.target.value }))}
                        placeholder="Write a reply…"
                        className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                      />
                      <button
                        type="button"
                        onClick={async () => {
                          const msg = replyTextByTicket[t.id] || '';
                          if (!msg.trim()) return;
                          await authFetch(`/api/user/tickets/${t.id}/reply`, {
                            method: 'POST',
                            body: JSON.stringify({ message: msg }),
                          });
                          setReplyTextByTicket((prev) => ({ ...prev, [t.id]: '' }));
                          await loadTickets();
                        }}
                        className="rounded-lg bg-slate-900 dark:bg-slate-100 px-3 py-1.5 text-xs font-medium text-white dark:text-slate-900"
                      >
                        Send
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* IP BINDING & ACTIVE SESSIONS */}
          {section === 'security' && (
            <div className="max-w-4xl mx-auto space-y-6">
              <div>
                <h1 className="text-xl font-bold">IP Binding &amp; Session Security</h1>
                <p className="text-xs text-slate-500">
                  CribeBase enforces One Active Public IP Address per Account as configured by platform security policy.
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2 text-xs">
                  <div className="font-semibold text-sm">Registered IP Binding</div>
                  <div>
                    Bound Public IP:{' '}
                    <span className="font-mono font-semibold">{ipBinding?.normalizedIp || 'Unbound'}</span>
                  </div>
                  <div>
                    Current Observed IP: <span className="font-mono">{observedIp}</span>
                  </div>
                  <div>
                    Account ID: <span className="font-mono">{profile.accountCode}</span>
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2 text-xs">
                  <div className="font-semibold text-sm">Active Sessions</div>
                  {sessionsData.sessions.slice(0, 5).map((s) => (
                    <div key={s.id} className="flex items-center justify-between py-1 border-b border-slate-100 dark:border-slate-800 last:border-0">
                      <div>
                        <div>{s.deviceName}</div>
                        <div className="font-mono text-[11px] text-slate-500">
                          {s.ipAddress} · {s.revokedAt ? 'REVOKED' : 'ACTIVE'}
                        </div>
                      </div>
                      {!s.revokedAt && (
                        <button
                          type="button"
                          onClick={async () => {
                            await authFetch(`/api/user/sessions/${s.id}/revoke`, { method: 'POST' });
                            await loadSessions();
                          }}
                          className="text-rose-600 hover:underline"
                        >
                          Revoke
                        </button>
                      )}
                    </div>
                  ))}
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

      {/* New Folder Modal */}
      {showNewFolderModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateFolder}
            className="w-full max-w-sm rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
          >
            <h3 className="text-sm font-bold">Create New Folder</h3>
            <input
              type="text"
              autoFocus
              required
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              placeholder="Folder name"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-sm"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowNewFolderModal(false)}
                className="rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs"
              >
                Cancel
              </button>
              <button type="submit" className="rounded-lg bg-blue-600 px-4 py-1.5 text-xs font-medium text-white">
                Create
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Rename Modal */}
      {renameTarget && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (renameTarget.type === 'file') {
                await authFetch(`/api/drive/files/${renameTarget.id}`, {
                  method: 'PATCH',
                  body: JSON.stringify({ originalName: renameValue }),
                });
              } else {
                await authFetch(`/api/drive/folders/${renameTarget.id}`, {
                  method: 'PATCH',
                  body: JSON.stringify({ folderName: renameValue }),
                });
              }
              setRenameTarget(null);
              await loadDriveItems();
            }}
            className="w-full max-w-sm rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
          >
            <h3 className="text-sm font-bold">Rename {renameTarget.type}</h3>
            <input
              type="text"
              required
              value={renameValue}
              onChange={(e) => setRenameValue(e.target.value)}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-sm"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setRenameTarget(null)}
                className="rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs"
              >
                Cancel
              </button>
              <button type="submit" className="rounded-lg bg-blue-600 px-4 py-1.5 text-xs font-medium text-white">
                Save
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Share Modal */}
      {shareTarget && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-5">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold truncate">Share “{shareTarget.name}”</h3>
              <button type="button" onClick={() => setShareTarget(null)}>
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Share with CribeBase User */}
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setShareFeedback(null);
                const res = await authFetch('/api/sharing/share-user', {
                  method: 'POST',
                  body: JSON.stringify({
                    resourceType: shareTarget.type,
                    resourceId: shareTarget.id,
                    recipientIdentifier: shareRecipient,
                    permission: sharePermission,
                    allowDownload: shareAllowDownload,
                  }),
                });
                const data = await res.json();
                setShareFeedback(res.ok ? 'Shared successfully with user.' : data.error || 'Failed to share.');
                if (res.ok) setShareRecipient('');
              }}
              className="space-y-3 border-b border-slate-200 dark:border-slate-800 pb-4"
            >
              <div className="text-xs font-semibold">Share with CribeBase User</div>
              <div className="flex gap-2">
                <input
                  type="text"
                  required
                  value={shareRecipient}
                  onChange={(e) => setShareRecipient(e.target.value)}
                  placeholder="Email, Phone, or Account ID (CB-XXXXXX)"
                  className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                />
                <select
                  value={sharePermission}
                  onChange={(e) => setSharePermission(e.target.value as 'viewer' | 'commenter' | 'editor')}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1.5 text-xs"
                >
                  <option value="viewer">Viewer</option>
                  <option value="commenter">Commenter</option>
                  <option value="editor">Editor</option>
                </select>
              </div>
              <div className="flex items-center justify-between text-xs">
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={shareAllowDownload}
                    onChange={(e) => setShareAllowDownload(e.target.checked)}
                  />
                  Allow Download &amp; Copy
                </label>
                <button type="submit" className="rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white">
                  Share User
                </button>
              </div>
            </form>

            {/* Generate Share Link */}
            {shareTarget.type === 'file' && (
              <div className="space-y-3">
                <div className="text-xs font-semibold">Create Secure Share Link</div>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="password"
                    value={linkPassword}
                    onChange={(e) => setLinkPassword(e.target.value)}
                    placeholder="Optional password"
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                  />
                  <input
                    type="number"
                    min="1"
                    value={linkDownloadLimit}
                    onChange={(e) => setLinkDownloadLimit(e.target.value)}
                    placeholder="Download limit (optional)"
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                  />
                </div>
                <div className="flex items-center justify-between text-xs">
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={linkAllowDownload}
                      onChange={(e) => setLinkAllowDownload(e.target.checked)}
                    />
                    Allow Download
                  </label>
                  <button
                    type="button"
                    onClick={async () => {
                      const res = await authFetch('/api/sharing/links', {
                        method: 'POST',
                        body: JSON.stringify({
                          resourceType: 'file',
                          resourceId: shareTarget.id,
                          password: linkPassword || null,
                          downloadLimit: linkDownloadLimit ? Number(linkDownloadLimit) : null,
                          allowDownload: linkAllowDownload,
                        }),
                      });
                      const data = await res.json();
                      if (res.ok && data.rawToken) {
                        const url = `${window.location.origin}/?share=${encodeURIComponent(data.rawToken)}`;
                        setCreatedLinkUrl(url);
                      } else {
                        setShareFeedback(data.error || 'Failed to generate link.');
                      }
                    }}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    Generate Link
                  </button>
                </div>

                {createdLinkUrl && (
                  <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 dark:bg-emerald-950/30 p-2.5 flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono truncate">{createdLinkUrl}</span>
                    <button
                      type="button"
                      onClick={() => navigator.clipboard.writeText(createdLinkUrl)}
                      className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-300 font-medium shrink-0"
                    >
                      <Copy className="h-3.5 w-3.5" />
                      Copy
                    </button>
                  </div>
                )}
              </div>
            )}

            {shareFeedback && <p className="text-xs text-blue-600 dark:text-blue-400">{shareFeedback}</p>}
          </div>
        </div>
      )}

      {/* Preview & Comments Modal */}
      {previewFile && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="w-full max-w-4xl max-h-[90vh] flex flex-col rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div className="min-w-0">
                <div className="text-sm font-bold truncate">{previewFile.originalName}</div>
                <div className="text-xs font-mono text-slate-500">
                  {formatBytes(previewFile.fileSizeBytes, displayUnit)} · {previewFile.mimeType}
                </div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => downloadFile(previewFile)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white"
                >
                  <Download className="h-3.5 w-3.5" />
                  Download
                </button>
                <button
                  type="button"
                  onClick={() => {
                    if (previewUrl) URL.revokeObjectURL(previewUrl);
                    setPreviewFile(null);
                  }}
                  className="p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div className="flex-1 overflow-y-auto grid grid-cols-1 md:grid-cols-3">
              <div className="md:col-span-2 bg-slate-100 dark:bg-slate-950 flex items-center justify-center p-4 min-h-72">
                {previewFile.fileCategory === 'image' && previewUrl ? (
                  <img src={previewUrl} alt={previewFile.originalName} className="max-h-[65vh] object-contain" />
                ) : previewFile.fileCategory === 'video' && previewUrl ? (
                  <video src={previewUrl} controls className="max-h-[65vh] w-full" />
                ) : previewFile.fileCategory === 'audio' && previewUrl ? (
                  <audio src={previewUrl} controls className="w-full" />
                ) : previewFile.fileCategory === 'pdf' && previewUrl ? (
                  <iframe src={previewUrl} title={previewFile.originalName} className="w-full h-[65vh] rounded border-0" />
                ) : (
                  <div className="text-center text-xs text-slate-500 space-y-2">
                    <FileIcon className="mx-auto h-10 w-10 text-slate-400" />
                    <div>Safe download mode enabled for {previewFile.fileCategory.toUpperCase()} files.</div>
                  </div>
                )}
              </div>

              <div className="border-l border-slate-200 dark:border-slate-800 p-4 flex flex-col justify-between space-y-4">
                <div className="space-y-3">
                  <div className="text-xs font-semibold">Versions ({previewVersions.length})</div>
                  {previewVersions.map((v) => (
                    <div key={v.id} className="text-[11px] font-mono text-slate-500">
                      v{v.versionNumber} · {formatBytes(v.fileSizeBytes, displayUnit)} · {formatDate(v.createdAt)}
                    </div>
                  ))}
                  <div className="pt-2 border-t border-slate-200 dark:border-slate-800 text-xs font-semibold">
                    Comments ({previewComments.length})
                  </div>
                  <div className="space-y-2 max-h-48 overflow-y-auto">
                    {previewComments.map((c) => (
                      <div key={c.comment.id} className="text-xs">
                        <span className="font-semibold">{c.authorName}:</span> {c.comment.commentText}
                      </div>
                    ))}
                  </div>
                </div>

                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (!newComment.trim()) return;
                    const res = await authFetch(`/api/sharing/files/${previewFile.id}/comments`, {
                      method: 'POST',
                      body: JSON.stringify({ commentText: newComment }),
                    });
                    if (res.ok) {
                      setNewComment('');
                      const commRes = await authFetch(`/api/sharing/files/${previewFile.id}/comments`);
                      if (commRes.ok) setPreviewComments((await commRes.json()).comments || []);
                    }
                  }}
                  className="flex gap-1.5"
                >
                  <input
                    type="text"
                    value={newComment}
                    onChange={(e) => setNewComment(e.target.value)}
                    placeholder="Add a comment…"
                    className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5 text-xs"
                  />
                  <button type="submit" className="rounded-lg bg-blue-600 px-3 py-1.5 text-xs text-white">
                    Post
                  </button>
                </form>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
