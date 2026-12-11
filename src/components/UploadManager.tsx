import React, { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  FolderUp,
  Pause,
  Play,
  RefreshCw,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { authFetch } from '../lib/firebase';
import { formatBytes, formatDuration } from '../lib/format';
import type { StorageCapabilities } from '../types/cribebase';

export interface UploadTask {
  localId: string;
  file: File | null;
  fileName: string;
  mimeType: string;
  totalBytes: number;
  uploadedBytes: number;
  sessionId: string | null;
  partSizeBytes: number;
  totalParts: number;
  completedParts: Set<number>;
  partEtags: Map<number, string>;
  uploadProtocol: string;
  folderId: string | null;
  folderLabel: string;
  isVault: boolean;
  status: 'queued' | 'uploading' | 'paused' | 'completing' | 'completed' | 'failed' | 'aborted';
  speedBps: number;
  etaSeconds: number;
  retryCount: number;
  lastError: string | null;
  idempotencyKey: string;
}

interface UploadManagerProps {
  activeFolderId: string | null;
  activeFolderLabel: string;
  isVaultMode: boolean;
  displayUnit: 'GiB' | 'GB';
  capabilities: StorageCapabilities | null;
  uploadsEnabled: boolean;
  onUploadCompleted: () => void;
  externalFilesToQueue: File[] | null;
  onExternalFilesConsumed: () => void;
}

const MAX_RETRIES = 4;

export const UploadManager: React.FC<UploadManagerProps> = ({
  activeFolderId,
  activeFolderLabel,
  isVaultMode,
  displayUnit,
  capabilities,
  uploadsEnabled,
  onUploadCompleted,
  externalFilesToQueue,
  onExternalFilesConsumed,
}) => {
  const [tasks, setTasks] = useState<UploadTask[]>([]);
  const [serverSessions, setServerSessions] = useState<
    Array<{
      id: string;
      originalFileName: string;
      expectedSizeBytes: number;
      transferredSizeBytes: number;
      partSizeBytes: number;
      totalParts: number;
      uploadStatus: string;
      idempotencyKey: string;
      uploadedPartNumbers: number[];
      isVault: boolean;
      folderId: string | null;
    }>
  >([]);
  const [isDragging, setIsDragging] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const abortControllers = useRef<Map<string, AbortController>>(new Map());
  const pausedFlags = useRef<Set<string>>(new Set());

  const loadServerSessions = async () => {
    try {
      const res = await authFetch('/api/uploads/sessions');
      if (res.ok) {
        const data = await res.json();
        setServerSessions(
          (data.sessions || []).filter((s: { uploadStatus: string }) =>
            ['initiated', 'uploading', 'paused', 'failed'].includes(s.uploadStatus),
          ),
        );
      }
    } catch {
      // Ignore transient load error
    }
  };

  useEffect(() => {
    loadServerSessions();
  }, []);

  useEffect(() => {
    if (externalFilesToQueue && externalFilesToQueue.length > 0) {
      enqueueFiles(externalFilesToQueue);
      onExternalFilesConsumed();
    }
  }, [externalFilesToQueue]);

  const updateTask = (localId: string, updater: (t: UploadTask) => UploadTask) => {
    setTasks((prev) => prev.map((t) => (t.localId === localId ? updater(t) : t)));
  };

  const enqueueFiles = (fileList: FileList | File[]) => {
    const arr = Array.from(fileList);
    if (arr.length === 0) return;

    const newTasks: UploadTask[] = arr.map((f) => ({
      localId: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      file: f,
      fileName: f.name,
      mimeType: f.type || 'application/octet-stream',
      totalBytes: f.size,
      uploadedBytes: 0,
      sessionId: null,
      partSizeBytes: capabilities?.recommendedPartSizeBytes || 4 * 1024 * 1024,
      totalParts: Math.max(1, Math.ceil(f.size / (capabilities?.recommendedPartSizeBytes || 4 * 1024 * 1024))),
      completedParts: new Set<number>(),
      partEtags: new Map<number, string>(),
      uploadProtocol: capabilities?.supportsDirectPresignedParts ? 's3_multipart' : 'chunked_stream',
      folderId: activeFolderId,
      folderLabel: activeFolderLabel,
      isVault: isVaultMode,
      status: 'queued',
      speedBps: 0,
      etaSeconds: 0,
      retryCount: 0,
      lastError: null,
      idempotencyKey: `${f.name}:${f.size}:${f.lastModified}`,
    }));

    setTasks((prev) => [...newTasks, ...prev]);
    newTasks.forEach((task) => {
      void runUploadTask(task);
    });
  };

  const runUploadTask = async (initialTask: UploadTask) => {
    if (!initialTask.file) return;
    pausedFlags.current.delete(initialTask.localId);
    const controller = new AbortController();
    abortControllers.current.set(initialTask.localId, controller);

    try {
      updateTask(initialTask.localId, (t) => ({ ...t, status: 'uploading', lastError: null }));

      // 1. Initiate or resume upload session on backend (atomic quota reservation)
      let sessionId = initialTask.sessionId;
      let partSizeBytes = initialTask.partSizeBytes;
      let totalParts = initialTask.totalParts;
      let uploadProtocol = initialTask.uploadProtocol;
      const completedParts = new Set<number>(initialTask.completedParts);
      const partEtags = new Map<number, string>(initialTask.partEtags);

      if (!sessionId) {
        const initRes = await authFetch('/api/uploads/initiate', {
          method: 'POST',
          body: JSON.stringify({
            fileName: initialTask.fileName,
            mimeType: initialTask.mimeType,
            fileSizeBytes: initialTask.totalBytes,
            folderId: initialTask.folderId,
            isVault: initialTask.isVault,
            idempotencyKey: initialTask.idempotencyKey,
          }),
          signal: controller.signal,
        });

        const initJson = await initRes.json();
        if (!initRes.ok) {
          throw new Error(initJson.error || 'Failed to reserve storage quota for upload.');
        }

        sessionId = initJson.session.id;
        partSizeBytes = Number(initJson.session.partSizeBytes);
        totalParts = Number(initJson.session.totalParts);
        uploadProtocol = initJson.session.uploadProtocol;

        if (Array.isArray(initJson.uploadedParts)) {
          for (const p of initJson.uploadedParts) {
            completedParts.add(Number(p.partNumber));
            if (p.etag) partEtags.set(Number(p.partNumber), String(p.etag));
          }
        }

        updateTask(initialTask.localId, (t) => ({
          ...t,
          sessionId,
          partSizeBytes,
          totalParts,
          uploadProtocol,
          completedParts: new Set(completedParts),
          partEtags: new Map(partEtags),
        }));
      }

      // 2. Upload missing parts using File.slice() streaming (never loads whole file into RAM)
      const startTime = Date.now();
      let sessionBytesTransferred = 0;

      for (let partNumber = 1; partNumber <= totalParts; partNumber++) {
        if (pausedFlags.current.has(initialTask.localId)) {
          await authFetch(`/api/uploads/${sessionId}/pause`, { method: 'POST' });
          updateTask(initialTask.localId, (t) => ({ ...t, status: 'paused', speedBps: 0 }));
          return;
        }
        if (completedParts.has(partNumber)) continue;

        const startByte = (partNumber - 1) * partSizeBytes;
        const endByte = Math.min(initialTask.totalBytes, startByte + partSizeBytes);
        const chunk = initialTask.file.slice(startByte, endByte);

        let partSuccess = false;
        let attempt = 0;
        let lastPartErr: Error | null = null;

        while (!partSuccess && attempt < MAX_RETRIES) {
          attempt++;
          try {
            const targetRes = await authFetch(`/api/uploads/${sessionId}/part-url/${partNumber}`, {
              signal: controller.signal,
            });
            const target = await targetRes.json();
            if (!targetRes.ok) throw new Error(target.error || 'Failed to obtain upload part target');

            if (target.mode === 'presigned_put') {
              // Direct browser-to-S3 PUT (50 GB / 600 GB+ objects never touch Node.js RAM)
              const putRes = await fetch(target.url, {
                method: 'PUT',
                body: chunk,
                signal: controller.signal,
              });
              if (!putRes.ok) throw new Error(`Object storage returned HTTP ${putRes.status}`);
              const etag = putRes.headers.get('etag') || `"part-${partNumber}"`;
              partEtags.set(partNumber, etag);

              await authFetch(`/api/uploads/${sessionId}/part-recorded`, {
                method: 'POST',
                body: JSON.stringify({
                  partNumber,
                  etag,
                  partSizeBytes: chunk.size,
                }),
                signal: controller.signal,
              });
            } else {
              // Streaming chunk PUT to backend adapter
              const putRes = await authFetch(target.url, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/octet-stream' },
                body: chunk,
                signal: controller.signal,
              });
              const putJson = await putRes.json();
              if (!putRes.ok) throw new Error(putJson.error || 'Chunk upload failed');
              partEtags.set(partNumber, putJson.etag);
            }

            completedParts.add(partNumber);
            sessionBytesTransferred += chunk.size;
            const elapsedSec = Math.max(0.2, (Date.now() - startTime) / 1000);
            const speedBps = sessionBytesTransferred / elapsedSec;
            const uploadedBytes = Math.min(initialTask.totalBytes, completedParts.size * partSizeBytes);
            const remainingBytes = Math.max(0, initialTask.totalBytes - uploadedBytes);
            const etaSeconds = speedBps > 0 ? remainingBytes / speedBps : 0;

            updateTask(initialTask.localId, (t) => ({
              ...t,
              uploadedBytes,
              completedParts: new Set(completedParts),
              partEtags: new Map(partEtags),
              speedBps,
              etaSeconds,
            }));

            partSuccess = true;
          } catch (err) {
            if (controller.signal.aborted) throw err;
            lastPartErr = err instanceof Error ? err : new Error('Network error');
            updateTask(initialTask.localId, (t) => ({
              ...t,
              retryCount: t.retryCount + 1,
              lastError: lastPartErr?.message || 'Retrying part...',
            }));
            await new Promise((r) => setTimeout(r, Math.min(8000, 500 * Math.pow(2, attempt))));
          }
        }

        if (!partSuccess) {
          throw lastPartErr || new Error(`Part ${partNumber} failed after ${MAX_RETRIES} retries.`);
        }
      }

      // 3. Finalize upload atomically
      updateTask(initialTask.localId, (t) => ({ ...t, status: 'completing', speedBps: 0, etaSeconds: 0 }));
      const completeRes = await authFetch(`/api/uploads/${sessionId}/complete`, {
        method: 'POST',
        signal: controller.signal,
      });
      const completeJson = await completeRes.json();
      if (!completeRes.ok) {
        throw new Error(completeJson.error || 'Failed to finalize upload.');
      }

      updateTask(initialTask.localId, (t) => ({
        ...t,
        status: 'completed',
        uploadedBytes: t.totalBytes,
        lastError: null,
      }));
      onUploadCompleted();
      void loadServerSessions();
    } catch (err: unknown) {
      if (pausedFlags.current.has(initialTask.localId)) {
        updateTask(initialTask.localId, (t) => ({ ...t, status: 'paused', speedBps: 0 }));
        return;
      }
      const message = err instanceof Error ? err.message : 'Upload interrupted';
      updateTask(initialTask.localId, (t) => ({
        ...t,
        status: 'failed',
        speedBps: 0,
        lastError: message,
      }));
    } finally {
      abortControllers.current.delete(initialTask.localId);
    }
  };

  const pauseTask = async (task: UploadTask) => {
    pausedFlags.current.add(task.localId);
    abortControllers.current.get(task.localId)?.abort();
    if (task.sessionId) {
      await authFetch(`/api/uploads/${task.sessionId}/pause`, { method: 'POST' });
    }
    updateTask(task.localId, (t) => ({ ...t, status: 'paused', speedBps: 0 }));
  };

  const resumeTask = (task: UploadTask) => {
    if (!task.file) return;
    void runUploadTask(task);
  };

  const cancelTask = async (task: UploadTask) => {
    pausedFlags.current.delete(task.localId);
    abortControllers.current.get(task.localId)?.abort();
    if (task.sessionId && task.status !== 'completed') {
      await authFetch(`/api/uploads/${task.sessionId}/abort`, {
        method: 'POST',
        body: JSON.stringify({ errorCode: 'USER_CANCELLED', errorMessage: 'Cancelled by user' }),
      });
      onUploadCompleted();
      void loadServerSessions();
    }
    updateTask(task.localId, (t) => ({ ...t, status: 'aborted', speedBps: 0 }));
  };

  const removeTask = (localId: string) => {
    setTasks((prev) => prev.filter((t) => t.localId !== localId));
  };

  const handleResumeServerSession = (session: (typeof serverSessions)[number], file: File) => {
    const task: UploadTask = {
      localId: `resume-${session.id}`,
      file,
      fileName: session.originalFileName,
      mimeType: file.type || 'application/octet-stream',
      totalBytes: session.expectedSizeBytes,
      uploadedBytes: session.transferredSizeBytes,
      sessionId: session.id,
      partSizeBytes: session.partSizeBytes,
      totalParts: session.totalParts,
      completedParts: new Set(session.uploadedPartNumbers),
      partEtags: new Map(),
      uploadProtocol: 'resumed',
      folderId: session.folderId,
      folderLabel: session.isVault ? 'Secure Vault' : 'My Drive',
      isVault: session.isVault,
      status: 'queued',
      speedBps: 0,
      etaSeconds: 0,
      retryCount: 0,
      lastError: null,
      idempotencyKey: session.idempotencyKey,
    };
    setTasks((prev) => [task, ...prev.filter((p) => p.sessionId !== session.id)]);
    void runUploadTask(task);
  };

  return (
    <div className="space-y-6">
      {/* Storage Provider Infrastructure Notice */}
      {capabilities && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Active Upload Engine · {capabilities.displayLabel}
              </h3>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                {capabilities.configurationNote}
              </p>
            </div>
            <div className="text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
              <div>
                Max Single Object:{' '}
                <span className="font-semibold text-slate-900 dark:text-white">
                  {formatBytes(capabilities.effectiveMaxObjectBytes ?? capabilities.maxSingleObjectBytes, displayUnit)}
                </span>
              </div>
              <div className="text-slate-500 dark:text-slate-400">
                Part Chunk Size: {formatBytes(capabilities.recommendedPartSizeBytes, displayUnit)}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Drag & Drop Zone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setIsDragging(false);
          if (uploadsEnabled && e.dataTransfer.files.length > 0) {
            enqueueFiles(e.dataTransfer.files);
          }
        }}
        className={`rounded-xl border-2 border-dashed p-8 text-center transition-colors ${
          isDragging
            ? 'border-blue-600 bg-blue-50/70 dark:bg-blue-950/30'
            : 'border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900'
        }`}
      >
        <Upload className="mx-auto h-9 w-9 text-blue-600 dark:text-blue-400" />
        <h3 className="mt-3 text-base font-semibold text-slate-900 dark:text-slate-100">
          Drop large videos, 50 GB+ PDFs, archives, or folders here
        </h3>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Destination: <span className="font-medium text-slate-700 dark:text-slate-300">{activeFolderLabel}</span> · Streaming chunked transfer with automatic retry &amp; quota reservation
        </p>

        {!uploadsEnabled ? (
          <p className="mt-4 text-xs font-medium text-rose-600 dark:text-rose-400">
            Uploads are currently paused by the platform administrator.
          </p>
        ) : (
          <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                if (e.target.files) enqueueFiles(e.target.files);
                e.target.value = '';
              }}
            />
            <input
              ref={folderInputRef}
              type="file"
              multiple
              {...({ webkitdirectory: '' } as Record<string, string>)}
              className="hidden"
              onChange={(e) => {
                if (e.target.files) enqueueFiles(e.target.files);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
            >
              <Upload className="h-4 w-4" />
              Select Files
            </button>
            <button
              type="button"
              onClick={() => folderInputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors whitespace-nowrap shrink-0"
            >
              <FolderUp className="h-4 w-4" />
              Select Folder
            </button>
          </div>
        )}
      </div>

      {/* Queue Controls */}
      {tasks.length > 0 && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 px-4 py-3">
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Active Transfer Queue ({tasks.length})
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => tasks.filter((t) => t.status === 'uploading').forEach(pauseTask)}
                className="rounded-md border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                Pause All
              </button>
              <button
                type="button"
                onClick={() => tasks.filter((t) => t.status === 'paused').forEach(resumeTask)}
                className="rounded-md border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                Resume All
              </button>
              <button
                type="button"
                onClick={() => tasks.filter((t) => t.status === 'failed').forEach(resumeTask)}
                className="rounded-md border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                Retry Failed
              </button>
            </div>
          </div>

          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {tasks.map((task) => {
              const pct = task.totalBytes > 0 ? Math.min(100, Math.round((task.uploadedBytes / task.totalBytes) * 100)) : 100;
              const remaining = Math.max(0, task.totalBytes - task.uploadedBytes);
              return (
                <div key={task.localId} className="p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="truncate text-sm font-medium text-slate-900 dark:text-slate-100">
                          {task.fileName}
                        </span>
                        <span className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {task.mimeType} · {task.folderLabel}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-3 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        <span>Total: {formatBytes(task.totalBytes, displayUnit)}</span>
                        <span>Uploaded: {formatBytes(task.uploadedBytes, displayUnit)}</span>
                        <span>Remaining: {formatBytes(remaining, displayUnit)}</span>
                        <span>Part {task.completedParts.size}/{task.totalParts}</span>
                        {task.speedBps > 0 && <span>{formatBytes(task.speedBps, displayUnit)}/s</span>}
                        {task.etaSeconds > 0 && <span>ETA {formatDuration(task.etaSeconds)}</span>}
                        {task.retryCount > 0 && <span>Retries: {task.retryCount}</span>}
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <span
                        className={`text-xs font-medium flex items-center gap-1 ${
                          task.status === 'completed'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : task.status === 'failed' || task.status === 'aborted'
                              ? 'text-rose-600 dark:text-rose-400'
                              : 'text-blue-600 dark:text-blue-400'
                        }`}
                      >
                        {task.status === 'completed' && <CheckCircle2 className="h-3.5 w-3.5" />}
                        {task.status === 'failed' && <AlertCircle className="h-3.5 w-3.5" />}
                        {task.status.toUpperCase()} · {pct}%
                      </span>

                      {task.status === 'uploading' && (
                        <button
                          type="button"
                          onClick={() => pauseTask(task)}
                          title="Pause"
                          className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          <Pause className="h-3.5 w-3.5" />
                        </button>
                      )}
                      {(task.status === 'paused' || task.status === 'failed') && task.file && (
                        <button
                          type="button"
                          onClick={() => resumeTask(task)}
                          title={task.status === 'failed' ? 'Retry' : 'Resume'}
                          className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          {task.status === 'failed' ? <RefreshCw className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                        </button>
                      )}
                      {task.status !== 'completed' && task.status !== 'aborted' && (
                        <button
                          type="button"
                          onClick={() => cancelTask(task)}
                          title="Cancel & Release Quota"
                          className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      )}
                      {(task.status === 'completed' || task.status === 'aborted') && (
                        <button
                          type="button"
                          onClick={() => removeTask(task.localId)}
                          title="Remove from list"
                          className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                    <div
                      className={`h-full transition-all duration-150 ${
                        task.status === 'failed' || task.status === 'aborted'
                          ? 'bg-rose-500'
                          : task.status === 'completed'
                            ? 'bg-emerald-600'
                            : 'bg-blue-600'
                      }`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>

                  {task.lastError && (
                    <div className="text-xs text-rose-600 dark:text-rose-400">
                      Error: {task.lastError}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Interrupted / Browser-Refresh Recovery Sessions from PostgreSQL */}
      {serverSessions.length > 0 && (
        <div className="rounded-xl border border-amber-200 dark:border-amber-900/60 bg-amber-50/40 dark:bg-amber-950/20 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Interrupted Upload Sessions (Quota Reserved)
              </h4>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Re-select the original file to resume from the last verified part, or cancel to release your reserved storage quota.
              </p>
            </div>
          </div>

          <div className="divide-y divide-amber-200/70 dark:divide-amber-900/40">
            {serverSessions.map((s) => (
              <div key={s.id} className="py-2.5 flex flex-wrap items-center justify-between gap-3">
                <div className="text-xs">
                  <div className="font-medium text-slate-900 dark:text-slate-100">{s.originalFileName}</div>
                  <div className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {formatBytes(s.transferredSizeBytes, displayUnit)} / {formatBytes(s.expectedSizeBytes, displayUnit)} ·{' '}
                    {s.uploadedPartNumbers.length}/{s.totalParts} parts · Status: {s.uploadStatus}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <label className="cursor-pointer rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap">
                    Re-attach &amp; Resume
                    <input
                      type="file"
                      className="hidden"
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        if (f) handleResumeServerSession(s, f);
                        e.target.value = '';
                      }}
                    />
                  </label>
                  <button
                    type="button"
                    onClick={async () => {
                      await authFetch(`/api/uploads/${s.id}/abort`, {
                        method: 'POST',
                        body: JSON.stringify({ errorCode: 'USER_CANCELLED', errorMessage: 'Released reserved quota' }),
                      });
                      onUploadCompleted();
                      void loadServerSessions();
                    }}
                    className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/30 whitespace-nowrap"
                  >
                    Cancel &amp; Free Quota
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
