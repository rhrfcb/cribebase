import React, { useEffect, useState } from 'react';
import { Download, Eye, FileText, Lock, ShieldAlert } from 'lucide-react';
import { formatBytes, formatDate } from '../lib/format';

interface PublicShareViewProps {
  token: string;
  onExit: () => void;
}

export const PublicShareView: React.FC<PublicShareViewProps> = ({ token, onExit }) => {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [meta, setMeta] = useState<{
    requiresPassword: boolean;
    file: { originalName: string; fileSizeBytes: number; fileCategory: string; mimeType?: string };
    allowDownload: boolean;
    allowPreview: boolean;
    expiresAt: string | null;
    downloadLimit: number | null;
    downloadCount: number;
  } | null>(null);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    (async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(`/api/public/share/${encodeURIComponent(token)}`);
        const data = await res.json();
        if (!res.ok) {
          setError(data.error || 'Share link unavailable.');
        } else {
          setMeta(data);
        }
      } catch {
        setError('Unable to verify share link.');
      } finally {
        setLoading(false);
      }
    })();
  }, [token]);

  const handleAccess = async (mode: 'download' | 'preview') => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/public/share/${encodeURIComponent(token)}/content`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password, mode }),
      });

      const ct = res.headers.get('content-type') || '';
      if (ct.includes('application/json')) {
        const data = await res.json();
        if (!res.ok) {
          setError(data.error || 'Access denied.');
          return;
        }
        if (data.redirectUrl) {
          window.location.href = data.redirectUrl;
          return;
        }
      }

      if (!res.ok) {
        setError('Access denied.');
        return;
      }

      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = meta?.file.originalName || 'download';
      if (mode === 'preview') {
        a.target = '_blank';
        a.removeAttribute('download');
      }
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch {
      setError('Transfer failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex flex-col justify-between p-6">
      <header className="max-w-3xl w-full mx-auto flex items-center justify-between">
        <span className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-white">
          CribeBase Shared Link
        </span>
        <button
          type="button"
          onClick={onExit}
          className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
        >
          Open CribeBase Drive
        </button>
      </header>

      <main className="max-w-lg w-full mx-auto my-12 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
        {loading ? (
          <div className="py-10 text-center text-sm text-slate-500">Verifying secure share link…</div>
        ) : error && !meta ? (
          <div className="text-center space-y-3 py-6">
            <ShieldAlert className="mx-auto h-10 w-10 text-rose-500" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">Link Unavailable</h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">{error}</p>
          </div>
        ) : meta ? (
          <>
            <div className="flex items-start gap-3">
              <div className="p-2.5 rounded-lg bg-blue-50 dark:bg-blue-950/40 text-blue-600 dark:text-blue-400">
                <FileText className="h-6 w-6" />
              </div>
              <div className="min-w-0 flex-1">
                <h1 className="text-base font-semibold text-slate-900 dark:text-white truncate">
                  {meta.file.originalName}
                </h1>
                <p className="mt-1 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {formatBytes(meta.file.fileSizeBytes)} · {meta.file.fileCategory.toUpperCase()}
                  {meta.expiresAt ? ` · Expires ${formatDate(meta.expiresAt)}` : ''}
                </p>
              </div>
            </div>

            {meta.requiresPassword && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
                  <Lock className="h-3.5 w-3.5" />
                  Password Required
                </label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter link password"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-white"
                />
              </div>
            )}

            {error && <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>}

            <div className="flex flex-wrap gap-3">
              {meta.allowPreview && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleAccess('preview')}
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  <Eye className="h-4 w-4" />
                  Preview
                </button>
              )}
              {meta.allowDownload && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleAccess('download')}
                  className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700"
                >
                  <Download className="h-4 w-4" />
                  {busy ? 'Preparing…' : 'Download Original'}
                </button>
              )}
            </div>
          </>
        ) : null}
      </main>

      <footer className="text-center text-xs text-slate-500">
        CribeBase · Owned, Founded, Developed &amp; Managed By: ROCANUL HASSAN · © 2026 CribeBase. All Rights Reserved.
      </footer>
    </div>
  );
};
