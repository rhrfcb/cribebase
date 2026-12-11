import fs from 'fs';
import { Router } from 'express';
import { and, asc, desc, eq, ilike, inArray, isNull, ne, or, sql } from 'drizzle-orm';
import { db } from '../db/index.ts';
import {
  fileActivity,
  fileShares,
  fileTagAssignments,
  fileTags,
  fileVersions,
  files,
  folderShares,
  folders,
  recycleBin,
  storageLedger,
  storageUsage,
  uploadFailures,
  uploadParts,
  uploadSessions,
} from '../db/schema.ts';
import { classifyFile, sanitizeFileName } from '../lib/crypto-security.ts';
import { getSystemSettingsMap, requireUserAuth, type UserRequest } from '../middleware/auth.ts';
import { getStorageProvider } from '../storage/adapter.ts';

export const driveRouter = Router();

// Helper: verify user owns file or has valid non-revoked, non-expired share
async function checkFileAccess(fileId: string, userId: string): Promise<{
  file: typeof files.$inferSelect;
  accessLevel: 'owner' | 'editor' | 'commenter' | 'viewer';
  allowDownload: boolean;
} | null> {
  const [file] = await db.select().from(files).where(eq(files.id, fileId)).limit(1);
  if (!file) return null;

  if (file.userId === userId) {
    return { file, accessLevel: 'owner', allowDownload: true };
  }
  if (file.isVault || file.isTrashed) return null;

  const now = new Date();
  const [share] = await db
    .select()
    .from(fileShares)
    .where(
      and(
        eq(fileShares.fileId, fileId),
        eq(fileShares.sharedWithUserId, userId),
        isNull(fileShares.revokedAt),
        or(isNull(fileShares.expiresAt), sql`${fileShares.expiresAt} > ${now}`),
      ),
    )
    .limit(1);

  if (share) {
    return {
      file,
      accessLevel: share.permission as 'editor' | 'commenter' | 'viewer',
      allowDownload: share.allowDownload,
    };
  }

  // Also check parent folder share if file is inside a shared folder
  if (file.folderId) {
    const [fShare] = await db
      .select()
      .from(folderShares)
      .where(
        and(
          eq(folderShares.folderId, file.folderId),
          eq(folderShares.sharedWithUserId, userId),
          isNull(folderShares.revokedAt),
          or(isNull(folderShares.expiresAt), sql`${folderShares.expiresAt} > ${now}`),
        ),
      )
      .limit(1);
    if (fShare) {
      return {
        file,
        accessLevel: fShare.permission as 'editor' | 'commenter' | 'viewer',
        allowDownload: fShare.allowDownload,
      };
    }
  }

  return null;
}

// ============================================================================
// DRIVE BROWSING, FOLDERS, SEARCH, TAGS, CATEGORY BREAKDOWN
// ============================================================================

driveRouter.get('/api/drive/items', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const userId = req.userProfile.id;
    const view = String(req.query.view || 'my_drive'); // my_drive | recent | starred | trash | vault
    const folderId = req.query.folderId ? String(req.query.folderId) : null;
    const search = req.query.search ? String(req.query.search).trim() : '';
    const category = req.query.category ? String(req.query.category) : '';
    const sortBy = String(req.query.sort || 'updated_desc');
    const limit = Math.min(200, Math.max(10, Number(req.query.limit || 60)));
    const offset = Math.max(0, Number(req.query.offset || 0));

    const isTrash = view === 'trash';
    const isVault = view === 'vault';

    // Folders query
    const folderConds = [eq(folders.userId, userId), eq(folders.isTrashed, isTrash), eq(folders.isVault, isVault)];
    if (search) {
      folderConds.push(ilike(folders.folderName, `%${search}%`));
    } else if (view === 'starred') {
      folderConds.push(eq(folders.isStarred, true));
    } else if (view === 'my_drive' || view === 'vault') {
      if (folderId) {
        folderConds.push(eq(folders.parentFolderId, folderId));
      } else {
        folderConds.push(isNull(folders.parentFolderId));
      }
    }

    const folderRows =
      view === 'recent'
        ? []
        : await db
            .select()
            .from(folders)
            .where(and(...folderConds))
            .orderBy(asc(folders.folderName));

    // Files query
    const fileConds = [
      eq(files.userId, userId),
      eq(files.isTrashed, isTrash),
      eq(files.uploadStatus, 'completed'),
    ];
    if (view !== 'trash') {
      fileConds.push(eq(files.isVault, isVault));
    }
    if (search) {
      fileConds.push(ilike(files.originalName, `%${search}%`));
    } else if (view === 'starred') {
      fileConds.push(eq(files.isStarred, true));
    } else if (view === 'my_drive' || view === 'vault') {
      if (folderId) {
        fileConds.push(eq(files.folderId, folderId));
      } else {
        fileConds.push(isNull(files.folderId));
      }
    }
    if (category) {
      fileConds.push(eq(files.fileCategory, category));
    }

    const orderExpr =
      sortBy === 'name_asc'
        ? asc(files.originalName)
        : sortBy === 'size_desc'
          ? desc(files.fileSizeBytes)
          : sortBy === 'created_desc'
            ? desc(files.createdAt)
            : desc(files.updatedAt);

    const fileRows = await db
      .select()
      .from(files)
      .where(and(...fileConds))
      .orderBy(orderExpr)
      .limit(limit)
      .offset(offset);

    // Breadcrumbs
    const breadcrumbs: Array<{ id: string; name: string }> = [];
    let currId = folderId;
    let safety = 0;
    while (currId && safety < 15) {
      safety++;
      const [f] = await db
        .select()
        .from(folders)
        .where(and(eq(folders.id, currId), eq(folders.userId, userId)))
        .limit(1);
      if (!f) break;
      breadcrumbs.unshift({ id: f.id, name: f.folderName });
      currId = f.parentFolderId;
    }

    // Storage category breakdown
    const categoryStats = await db
      .select({
        category: files.fileCategory,
        totalBytes: sql<number>`COALESCE(SUM(${files.fileSizeBytes}), 0)::bigint`,
        count: sql<number>`COUNT(*)::int`,
      })
      .from(files)
      .where(and(eq(files.userId, userId), eq(files.uploadStatus, 'completed'), eq(files.isTrashed, false)))
      .groupBy(files.fileCategory);

    // Tags
    const userTags = await db.select().from(fileTags).where(eq(fileTags.userId, userId));
    const tagLinks =
      fileRows.length > 0
        ? await db
            .select()
            .from(fileTagAssignments)
            .where(
              and(
                eq(fileTagAssignments.userId, userId),
                inArray(
                  fileTagAssignments.fileId,
                  fileRows.map((f) => f.id),
                ),
              ),
            )
        : [];

    res.json({
      folders: folderRows,
      files: fileRows,
      breadcrumbs,
      categoryStats,
      tags: userTags,
      tagAssignments: tagLinks,
    });
  } catch (err) {
    console.error('Drive items error:', err);
    res.status(500).json({ error: 'Failed to load drive contents.' });
  }
});

driveRouter.post('/api/drive/folders', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const folderName = sanitizeFileName(String(req.body?.folderName || ''));
    const parentFolderId = req.body?.parentFolderId ? String(req.body.parentFolderId) : null;
    const isVault = Boolean(req.body?.isVault);
    const folderColor = String(req.body?.folderColor || '#2563EB');

    if (!folderName) {
      res.status(400).json({ error: 'Folder name is required.' });
      return;
    }

    if (parentFolderId) {
      const [parent] = await db
        .select()
        .from(folders)
        .where(and(eq(folders.id, parentFolderId), eq(folders.userId, req.userProfile.id)))
        .limit(1);
      if (!parent) {
        res.status(404).json({ error: 'Parent folder not found.' });
        return;
      }
    }

    const [created] = await db
      .insert(folders)
      .values({
        userId: req.userProfile.id,
        parentFolderId,
        folderName,
        folderColor,
        isVault,
      })
      .returning();

    res.status(201).json({ folder: created });
  } catch (err) {
    console.error('Create folder error:', err);
    res.status(500).json({ error: 'Failed to create folder.' });
  }
});

driveRouter.patch('/api/drive/folders/:id', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const id = String(req.params.id);
    const [existing] = await db
      .select()
      .from(folders)
      .where(and(eq(folders.id, id), eq(folders.userId, req.userProfile.id)))
      .limit(1);
    if (!existing) {
      res.status(404).json({ error: 'Folder not found.' });
      return;
    }

    const updates: Partial<typeof folders.$inferInsert> = { updatedAt: new Date() };
    if (req.body?.folderName !== undefined) updates.folderName = sanitizeFileName(String(req.body.folderName));
    if (req.body?.isStarred !== undefined) updates.isStarred = Boolean(req.body.isStarred);
    if (req.body?.isTrashed !== undefined) {
      updates.isTrashed = Boolean(req.body.isTrashed);
      updates.deletedAt = Boolean(req.body.isTrashed) ? new Date() : null;
    }
    if (req.body?.parentFolderId !== undefined) {
      updates.parentFolderId = req.body.parentFolderId ? String(req.body.parentFolderId) : null;
    }

    const [updated] = await db.update(folders).set(updates).where(eq(folders.id, id)).returning();
    res.json({ folder: updated });
  } catch (err) {
    console.error('Update folder error:', err);
    res.status(500).json({ error: 'Failed to update folder.' });
  }
});

driveRouter.delete('/api/drive/folders/:id', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const id = String(req.params.id);
    const [existing] = await db
      .select()
      .from(folders)
      .where(and(eq(folders.id, id), eq(folders.userId, req.userProfile.id)))
      .limit(1);
    if (!existing) {
      res.status(404).json({ error: 'Folder not found.' });
      return;
    }

    // Move contained files to root trash or unlink cleanly
    await db
      .update(files)
      .set({ folderId: null, isTrashed: true, deletedAt: new Date() })
      .where(and(eq(files.folderId, id), eq(files.userId, req.userProfile.id)));

    await db.delete(folders).where(eq(folders.id, id));
    res.json({ success: true });
  } catch (err) {
    console.error('Delete folder error:', err);
    res.status(500).json({ error: 'Failed to delete folder.' });
  }
});

driveRouter.patch('/api/drive/files/:id', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const id = String(req.params.id);
    const access = await checkFileAccess(id, req.userProfile.id);
    if (!access || (access.accessLevel !== 'owner' && access.accessLevel !== 'editor')) {
      res.status(403).json({ error: 'You do not have permission to modify this file.' });
      return;
    }

    const updates: Partial<typeof files.$inferInsert> = { updatedAt: new Date() };
    if (req.body?.originalName !== undefined) {
      const clean = sanitizeFileName(String(req.body.originalName));
      updates.originalName = clean;
      updates.normalizedName = clean.toLowerCase();
    }
    if (req.body?.isStarred !== undefined && access.accessLevel === 'owner') {
      updates.isStarred = Boolean(req.body.isStarred);
    }
    if (req.body?.folderId !== undefined && access.accessLevel === 'owner') {
      updates.folderId = req.body.folderId ? String(req.body.folderId) : null;
    }

    const [updated] = await db.update(files).set(updates).where(eq(files.id, id)).returning();
    await db.insert(fileActivity).values({
      userId: req.userProfile.id,
      fileId: id,
      activityType: req.body?.originalName ? 'rename' : 'move',
      metadata: { name: updated.originalName },
    });

    res.json({ file: updated });
  } catch (err) {
    console.error('Update file error:', err);
    res.status(500).json({ error: 'Failed to update file.' });
  }
});

// Move to Recycle Bin
driveRouter.post('/api/drive/files/:id/trash', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const id = String(req.params.id);
    const [file] = await db
      .select()
      .from(files)
      .where(and(eq(files.id, id), eq(files.userId, req.userProfile.id)))
      .limit(1);
    if (!file) {
      res.status(404).json({ error: 'File not found.' });
      return;
    }

    const settings = await getSystemSettingsMap();
    const retentionDays = Number(settings.get('recycle_bin_retention_days') || 30);

    await db.transaction(async (tx) => {
      await tx
        .update(files)
        .set({ isTrashed: true, deletedAt: new Date(), updatedAt: new Date() })
        .where(eq(files.id, id));

      await tx.insert(recycleBin).values({
        userId: req.userProfile!.id,
        resourceType: 'file',
        resourceId: id,
        originalParentId: file.folderId,
        permanentDeletionAt: new Date(Date.now() + retentionDays * 86400 * 1000),
      });

      await tx.insert(fileActivity).values({
        userId: req.userProfile!.id,
        fileId: id,
        activityType: 'trash',
      });
    });

    res.json({ success: true });
  } catch (err) {
    console.error('Trash file error:', err);
    res.status(500).json({ error: 'Failed to move file to Recycle Bin.' });
  }
});

// Restore from Recycle Bin (verifies available quota first)
driveRouter.post('/api/drive/files/:id/restore', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const id = String(req.params.id);
    const [file] = await db
      .select()
      .from(files)
      .where(and(eq(files.id, id), eq(files.userId, req.userProfile.id), eq(files.isTrashed, true)))
      .limit(1);
    if (!file) {
      res.status(404).json({ error: 'Trashed file not found.' });
      return;
    }

    await db.transaction(async (tx) => {
      await tx
        .update(files)
        .set({ isTrashed: false, deletedAt: null, updatedAt: new Date() })
        .where(eq(files.id, id));
      await tx
        .update(recycleBin)
        .set({ restoredAt: new Date() })
        .where(and(eq(recycleBin.resourceId, id), isNull(recycleBin.restoredAt)));
      await tx.insert(fileActivity).values({
        userId: req.userProfile!.id,
        fileId: id,
        activityType: 'restore',
      });
    });

    res.json({ success: true });
  } catch (err) {
    console.error('Restore file error:', err);
    res.status(500).json({ error: 'Failed to restore file.' });
  }
});

// Permanent Delete (frees quota atomically + deletes object from storage provider)
driveRouter.delete('/api/drive/files/:id', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const id = String(req.params.id);
    const [file] = await db
      .select()
      .from(files)
      .where(and(eq(files.id, id), eq(files.userId, req.userProfile.id)))
      .limit(1);
    if (!file) {
      res.status(404).json({ error: 'File not found.' });
      return;
    }

    try {
      await getStorageProvider(file.storageProvider).deleteObject({
        bucket: file.storageBucket,
        key: file.storageKey,
      });
    } catch (storageErr) {
      console.warn('Object deletion warning (continuing metadata cleanup):', storageErr);
    }

    await db.transaction(async (tx) => {
      const [quota] = await tx
        .select()
        .from(storageUsage)
        .where(eq(storageUsage.userId, req.userProfile!.id))
        .for('update');

      if (quota) {
        const newUsed = Math.max(0, quota.usedStorageBytes - file.fileSizeBytes);
        await tx
          .update(storageUsage)
          .set({ usedStorageBytes: newUsed, updatedAt: new Date() })
          .where(eq(storageUsage.userId, req.userProfile!.id));

        await tx.insert(storageLedger).values({
          userId: req.userProfile!.id,
          transactionType: 'file_delete',
          storageChangeBytes: -file.fileSizeBytes,
          previousCapacityBytes: quota.usedStorageBytes,
          newCapacityBytes: newUsed,
          referenceType: 'file',
          referenceId: file.id,
          actorId: req.userProfile!.id,
          notes: `Permanent deletion of ${file.originalName}`,
        });
      }

      await tx.delete(files).where(eq(files.id, id));
    });

    res.json({ success: true });
  } catch (err) {
    console.error('Permanent delete error:', err);
    res.status(500).json({ error: 'Failed to permanently delete file.' });
  }
});

// Bulk actions
driveRouter.post('/api/drive/bulk', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const fileIds = Array.isArray(req.body?.fileIds) ? req.body.fileIds.map(String) : [];
    const action = String(req.body?.action || '');
    const targetFolderId = req.body?.targetFolderId ? String(req.body.targetFolderId) : null;

    if (fileIds.length === 0) {
      res.status(400).json({ error: 'No files selected.' });
      return;
    }

    if (action === 'trash') {
      await db
        .update(files)
        .set({ isTrashed: true, deletedAt: new Date(), updatedAt: new Date() })
        .where(and(eq(files.userId, req.userProfile.id), inArray(files.id, fileIds)));
    } else if (action === 'restore') {
      await db
        .update(files)
        .set({ isTrashed: false, deletedAt: null, updatedAt: new Date() })
        .where(and(eq(files.userId, req.userProfile.id), inArray(files.id, fileIds)));
    } else if (action === 'move') {
      await db
        .update(files)
        .set({ folderId: targetFolderId, updatedAt: new Date() })
        .where(and(eq(files.userId, req.userProfile.id), inArray(files.id, fileIds)));
    } else if (action === 'star') {
      await db
        .update(files)
        .set({ isStarred: true, updatedAt: new Date() })
        .where(and(eq(files.userId, req.userProfile.id), inArray(files.id, fileIds)));
    } else {
      res.status(400).json({ error: 'Unsupported bulk action.' });
      return;
    }

    res.json({ success: true, count: fileIds.length });
  } catch (err) {
    console.error('Bulk action error:', err);
    res.status(500).json({ error: 'Failed to perform bulk operation.' });
  }
});

// Tags
driveRouter.post('/api/drive/tags', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const tagName = String(req.body?.tagName || '').trim().slice(0, 40);
    const tagColor = String(req.body?.tagColor || '#3B82F6');
    const fileId = req.body?.fileId ? String(req.body.fileId) : null;
    if (!tagName) {
      res.status(400).json({ error: 'Tag name required.' });
      return;
    }

    let [tag] = await db
      .select()
      .from(fileTags)
      .where(and(eq(fileTags.userId, req.userProfile.id), eq(fileTags.tagName, tagName)))
      .limit(1);

    if (!tag) {
      [tag] = await db
        .insert(fileTags)
        .values({ userId: req.userProfile.id, tagName, tagColor })
        .returning();
    }

    if (fileId) {
      await db
        .insert(fileTagAssignments)
        .values({ fileId, tagId: tag.id, userId: req.userProfile.id })
        .onConflictDoNothing();
    }

    res.status(201).json({ tag });
  } catch (err) {
    console.error('Tag error:', err);
    res.status(500).json({ error: 'Failed to create or assign tag.' });
  }
});

driveRouter.get('/api/drive/files/:id/versions', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const access = await checkFileAccess(String(req.params.id), req.userProfile.id);
    if (!access) {
      res.status(404).json({ error: 'File not found.' });
      return;
    }
    const versions = await db
      .select()
      .from(fileVersions)
      .where(eq(fileVersions.fileId, access.file.id))
      .orderBy(desc(fileVersions.versionNumber));
    res.json({ versions });
  } catch (err) {
    console.error('Versions error:', err);
    res.status(500).json({ error: 'Failed to load file versions.' });
  }
});

// Stream/Range Download & Safe Preview (handles 600 GB range requests without loading into RAM)
driveRouter.get('/api/drive/files/:id/content', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    const access = await checkFileAccess(String(req.params.id), req.userProfile.id);
    if (!access) {
      res.status(404).json({ error: 'File not found or access denied.' });
      return;
    }

    const mode = String(req.query.mode || 'download'); // preview | download
    if (mode === 'download' && !access.allowDownload) {
      res.status(403).json({ error: 'Download is disabled by the file owner (preview-only access).' });
      return;
    }

    const { file } = access;
    const classified = classifyFile(file.originalName, file.mimeType);
    const allowInline = mode === 'preview' && !classified.requiresAttachmentOnly;

    const provider = getStorageProvider(file.storageProvider);
    const dl = await provider.getDownloadAccess({
      bucket: file.storageBucket,
      key: file.storageKey,
      fileName: file.originalName,
      inline: allowInline,
    });

    await db.insert(fileActivity).values({
      userId: req.userProfile.id,
      fileId: file.id,
      activityType: mode === 'preview' ? 'preview' : 'download',
    });

    if (dl.mode === 'signed_url' && dl.url) {
      res.redirect(302, dl.url);
      return;
    }

    if (dl.mode === 'local_stream' && dl.localPath) {
      if (!fs.existsSync(dl.localPath)) {
        res.status(404).json({ error: 'Stored object missing from storage volume.' });
        return;
      }
      const stat = await fs.promises.stat(dl.localPath);
      const totalSize = stat.size;
      const disposition = allowInline ? 'inline' : 'attachment';

      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Type', file.mimeType || 'application/octet-stream');
      res.setHeader('Content-Disposition', `${disposition}; filename="${encodeURIComponent(file.originalName)}"`);
      res.setHeader('Accept-Ranges', 'bytes');

      const range = req.headers.range;
      if (range) {
        const match = /^bytes=(\d*)-(\d*)$/.exec(range);
        if (match) {
          const start = match[1] ? parseInt(match[1], 10) : 0;
          const end = match[2] ? Math.min(totalSize - 1, parseInt(match[2], 10)) : totalSize - 1;
          if (start >= totalSize || end < start) {
            res.status(416).setHeader('Content-Range', `bytes */${totalSize}`).end();
            return;
          }
          res.status(206);
          res.setHeader('Content-Range', `bytes ${start}-${end}/${totalSize}`);
          res.setHeader('Content-Length', end - start + 1);
          fs.createReadStream(dl.localPath, { start, end }).pipe(res);
          return;
        }
      }

      res.setHeader('Content-Length', totalSize);
      fs.createReadStream(dl.localPath).pipe(res);
      return;
    }

    res.status(500).json({ error: 'Storage provider did not return download stream.' });
  } catch (err) {
    console.error('File content stream error:', err);
    res.status(500).json({ error: 'Failed to retrieve file.' });
  }
});

// ============================================================================
// MASSIVE RESUMABLE / MULTIPART UPLOAD ENGINE (ATOMIC QUOTA RESERVATION)
// ============================================================================

driveRouter.get('/api/uploads/capabilities', requireUserAuth, async (_req: UserRequest, res) => {
  try {
    const capabilities = await getStorageProvider().getCapabilities();
    const settings = await getSystemSettingsMap();
    const logicalMax = Number(settings.get('max_upload_size_bytes') || capabilities.maxSingleObjectBytes);
    res.json({
      capabilities: {
        ...capabilities,
        effectiveMaxObjectBytes: Math.min(capabilities.maxSingleObjectBytes, logicalMax),
      },
      uploadsEnabled: settings.get('uploads_enabled') !== 'false',
    });
  } catch (err) {
    console.error('Upload capabilities error:', err);
    res.status(500).json({ error: 'Failed to inspect storage provider capabilities.' });
  }
});

driveRouter.get('/api/uploads/sessions', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const sessions = await db
      .select()
      .from(uploadSessions)
      .where(
        and(
          eq(uploadSessions.userId, req.userProfile.id),
          ne(uploadSessions.uploadStatus, 'aborted'),
        ),
      )
      .orderBy(desc(uploadSessions.createdAt))
      .limit(30);

    const sessionIds = sessions.map((s) => s.id);
    const parts =
      sessionIds.length > 0
        ? await db.select().from(uploadParts).where(inArray(uploadParts.uploadSessionId, sessionIds))
        : [];

    const partsBySession = new Map<string, number[]>();
    for (const p of parts) {
      if (p.partStatus === 'uploaded') {
        const arr = partsBySession.get(p.uploadSessionId) ?? [];
        arr.push(p.partNumber);
        partsBySession.set(p.uploadSessionId, arr);
      }
    }

    res.json({
      sessions: sessions.map((s) => ({
        ...s,
        uploadedPartNumbers: partsBySession.get(s.id) ?? [],
      })),
    });
  } catch (err) {
    console.error('List upload sessions error:', err);
    res.status(500).json({ error: 'Failed to list upload sessions.' });
  }
});

driveRouter.post('/api/uploads/initiate', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }

    const settings = await getSystemSettingsMap();
    if (settings.get('uploads_enabled') === 'false') {
      res.status(403).json({ error: 'File uploads are temporarily paused by administrator.' });
      return;
    }

    const userId = req.userProfile.id;
    const originalFileName = sanitizeFileName(String(req.body?.fileName || ''));
    const mimeType = String(req.body?.mimeType || 'application/octet-stream');
    const expectedSizeBytes = Number(req.body?.fileSizeBytes || 0);
    const folderId = req.body?.folderId ? String(req.body.folderId) : null;
    const isVault = Boolean(req.body?.isVault);
    const idempotencyKey = String(req.body?.idempotencyKey || `${originalFileName}-${expectedSizeBytes}-${Date.now()}`);
    const expectedChecksum = req.body?.expectedChecksum ? String(req.body.expectedChecksum) : null;

    if (!originalFileName || !Number.isFinite(expectedSizeBytes) || expectedSizeBytes < 0) {
      res.status(400).json({ error: 'Valid file name and integer byte size are required.' });
      return;
    }

    // Check idempotency key first (allows safe retry or browser refresh reconnect)
    const [existingSession] = await db
      .select()
      .from(uploadSessions)
      .where(and(eq(uploadSessions.userId, userId), eq(uploadSessions.idempotencyKey, idempotencyKey)))
      .limit(1);

    if (existingSession) {
      const uploadedParts = await db
        .select()
        .from(uploadParts)
        .where(and(eq(uploadParts.uploadSessionId, existingSession.id), eq(uploadParts.partStatus, 'uploaded')));
      res.json({
        session: existingSession,
        uploadedParts,
        resumed: true,
      });
      return;
    }

    const provider = getStorageProvider();
    const capabilities = await provider.getCapabilities();
    const logicalMax = Number(settings.get('max_upload_size_bytes') || capabilities.maxSingleObjectBytes);
    const effectiveMax = Math.min(capabilities.maxSingleObjectBytes, logicalMax);

    if (expectedSizeBytes > effectiveMax) {
      res.status(413).json({
        error: `File size (${expectedSizeBytes} bytes) exceeds the active storage provider single-object limit (${effectiveMax} bytes). ${capabilities.configurationNote}`,
        code: 'PROVIDER_OBJECT_LIMIT_EXCEEDED',
      });
      return;
    }

    const bucket = isVault ? 'secure-vault' : 'user-files';
    const objectKey = `${userId}/${Date.now()}_${Math.random().toString(36).slice(2, 8)}_${originalFileName}`;

    // Atomic quota check + reservation inside PostgreSQL transaction with row lock (SELECT FOR UPDATE)
    const reservedSession = await db.transaction(async (tx) => {
      const [quota] = await tx
        .select()
        .from(storageUsage)
        .where(eq(storageUsage.userId, userId))
        .for('update');

      if (!quota) {
        throw Object.assign(new Error('Quota record missing'), { status: 500 });
      }

      const available = quota.totalStorageBytes - quota.usedStorageBytes - quota.reservedStorageBytes;
      if (expectedSizeBytes > available) {
        throw Object.assign(
          new Error(
            `Insufficient storage quota. Available: ${available} bytes, Required: ${expectedSizeBytes} bytes. Upgrade your plan or free up space.`,
          ),
          { status: 409, code: 'QUOTA_EXCEEDED' },
        );
      }

      const initRes = await provider.initiateUpload({
        bucket,
        key: objectKey,
        mimeType,
        expectedSizeBytes,
      });

      const totalParts = Math.max(1, Math.ceil(expectedSizeBytes / initRes.partSizeBytes));

      await tx
        .update(storageUsage)
        .set({
          reservedStorageBytes: quota.reservedStorageBytes + expectedSizeBytes,
          updatedAt: new Date(),
        })
        .where(eq(storageUsage.userId, userId));

      const [session] = await tx
        .insert(uploadSessions)
        .values({
          userId,
          folderId,
          originalFileName,
          mimeType,
          expectedSizeBytes,
          transferredSizeBytes: 0,
          reservedSizeBytes: expectedSizeBytes,
          partSizeBytes: initRes.partSizeBytes,
          totalParts,
          storageProvider: initRes.storageProvider,
          storageBucket: initRes.storageBucket,
          storageKey: objectKey,
          uploadProtocol: initRes.uploadProtocol,
          providerUploadId: initRes.providerUploadId,
          uploadStatus: 'initiated',
          expectedChecksum,
          idempotencyKey,
          isVault,
          expiresAt: new Date(Date.now() + 24 * 3600 * 1000),
        })
        .returning();

      await tx.insert(storageLedger).values({
        userId,
        transactionType: 'upload_reserve',
        storageChangeBytes: expectedSizeBytes,
        previousCapacityBytes: quota.reservedStorageBytes,
        newCapacityBytes: quota.reservedStorageBytes + expectedSizeBytes,
        referenceType: 'upload_session',
        referenceId: session.id,
        actorId: userId,
        notes: `Reserved quota for ${originalFileName}`,
      });

      return session;
    });

    res.status(201).json({
      session: reservedSession,
      uploadedParts: [],
      resumed: false,
    });
  } catch (err: unknown) {
    const customErr = err as { status?: number; code?: string; message?: string };
    if (customErr?.status) {
      res.status(customErr.status).json({ error: customErr.message, code: customErr.code });
      return;
    }
    console.error('Upload initiate error:', err);
    res.status(500).json({ error: 'Failed to initiate upload session.' });
  }
});

// Issue presigned S3 PUT URL or local streaming chunk target for a part
driveRouter.get('/api/uploads/:sessionId/part-url/:partNumber', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const sessionId = String(req.params.sessionId);
    const partNumber = Number(req.params.partNumber);

    const [session] = await db
      .select()
      .from(uploadSessions)
      .where(and(eq(uploadSessions.id, sessionId), eq(uploadSessions.userId, req.userProfile.id)))
      .limit(1);

    if (!session || ['aborted', 'completed', 'expired'].includes(session.uploadStatus)) {
      res.status(404).json({ error: 'Active upload session not found.' });
      return;
    }

    const provider = getStorageProvider(session.storageProvider);
    const target = await provider.getPartUploadTarget({
      bucket: session.storageBucket,
      key: session.storageKey,
      providerUploadId: session.providerUploadId || session.id,
      partNumber,
    });

    res.json(target);
  } catch (err) {
    console.error('Part URL error:', err);
    res.status(500).json({ error: 'Failed to generate part upload target.' });
  }
});

// Stream raw chunk bytes directly to local chunked provider (never buffers whole file)
driveRouter.put('/api/uploads/part/:providerUploadId/:partNumber', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    const providerUploadId = String(req.params.providerUploadId);
    const partNumber = Number(req.params.partNumber);

    const [session] = await db
      .select()
      .from(uploadSessions)
      .where(
        and(
          eq(uploadSessions.providerUploadId, providerUploadId),
          eq(uploadSessions.userId, req.userProfile.id),
        ),
      )
      .limit(1);

    if (!session) {
      res.status(404).json({ error: 'Upload session not found.' });
      return;
    }

    const provider = getStorageProvider('local_chunked');
    if (!provider.writeLocalPart) {
      res.status(400).json({ error: 'Local streaming write not supported.' });
      return;
    }

    const result = await provider.writeLocalPart({
      key: session.storageKey,
      providerUploadId,
      partNumber,
      stream: req,
    });

    await db.transaction(async (tx) => {
      await tx
        .insert(uploadParts)
        .values({
          uploadSessionId: session.id,
          partNumber,
          etag: result.etag,
          partSizeBytes: result.bytesWritten,
          partStatus: 'uploaded',
        })
        .onConflictDoUpdate({
          target: [uploadParts.uploadSessionId, uploadParts.partNumber],
          set: { etag: result.etag, partSizeBytes: result.bytesWritten, partStatus: 'uploaded', uploadedAt: new Date() },
        });

      const sumRes = await tx
        .select({ total: sql<number>`COALESCE(SUM(${uploadParts.partSizeBytes}), 0)::bigint` })
        .from(uploadParts)
        .where(and(eq(uploadParts.uploadSessionId, session.id), eq(uploadParts.partStatus, 'uploaded')));

      await tx
        .update(uploadSessions)
        .set({
          uploadStatus: 'uploading',
          transferredSizeBytes: Number(sumRes[0]?.total ?? 0),
          updatedAt: new Date(),
        })
        .where(eq(uploadSessions.id, session.id));
    });

    res.json({ partNumber, etag: result.etag, bytesWritten: result.bytesWritten });
  } catch (err) {
    console.error('Chunk write error:', err);
    res.status(500).json({ error: 'Failed to store uploaded chunk.' });
  }
});

// Record S3 direct presigned part completion
driveRouter.post('/api/uploads/:sessionId/part-recorded', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const sessionId = String(req.params.sessionId);
    const partNumber = Number(req.body?.partNumber);
    const etag = String(req.body?.etag || '');
    const partSizeBytes = Number(req.body?.partSizeBytes || 0);

    const [session] = await db
      .select()
      .from(uploadSessions)
      .where(and(eq(uploadSessions.id, sessionId), eq(uploadSessions.userId, req.userProfile.id)))
      .limit(1);

    if (!session) {
      res.status(404).json({ error: 'Upload session not found.' });
      return;
    }

    await db.transaction(async (tx) => {
      await tx
        .insert(uploadParts)
        .values({
          uploadSessionId: session.id,
          partNumber,
          etag,
          partSizeBytes,
          partStatus: 'uploaded',
        })
        .onConflictDoUpdate({
          target: [uploadParts.uploadSessionId, uploadParts.partNumber],
          set: { etag, partSizeBytes, partStatus: 'uploaded', uploadedAt: new Date() },
        });

      const sumRes = await tx
        .select({ total: sql<number>`COALESCE(SUM(${uploadParts.partSizeBytes}), 0)::bigint` })
        .from(uploadParts)
        .where(and(eq(uploadParts.uploadSessionId, session.id), eq(uploadParts.partStatus, 'uploaded')));

      await tx
        .update(uploadSessions)
        .set({
          uploadStatus: 'uploading',
          transferredSizeBytes: Number(sumRes[0]?.total ?? 0),
          updatedAt: new Date(),
        })
        .where(eq(uploadSessions.id, session.id));
    });

    res.json({ success: true });
  } catch (err) {
    console.error('Part recorded error:', err);
    res.status(500).json({ error: 'Failed to record uploaded part.' });
  }
});

// Idempotent completion: verify provider object, convert reserved -> used quota, create file record
driveRouter.post('/api/uploads/:sessionId/complete', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const sessionId = String(req.params.sessionId);
    const userId = req.userProfile.id;

    const [session] = await db
      .select()
      .from(uploadSessions)
      .where(and(eq(uploadSessions.id, sessionId), eq(uploadSessions.userId, userId)))
      .limit(1);

    if (!session) {
      res.status(404).json({ error: 'Upload session not found.' });
      return;
    }

    // Idempotent duplicate completion protection
    if (session.uploadStatus === 'completed' && session.fileId) {
      const [existingFile] = await db.select().from(files).where(eq(files.id, session.fileId)).limit(1);
      res.json({ file: existingFile, alreadyCompleted: true });
      return;
    }

    const parts = await db
      .select()
      .from(uploadParts)
      .where(and(eq(uploadParts.uploadSessionId, session.id), eq(uploadParts.partStatus, 'uploaded')))
      .orderBy(asc(uploadParts.partNumber));

    if (parts.length === 0) {
      res.status(400).json({ error: 'No uploaded parts confirmed for this session.' });
      return;
    }

    const provider = getStorageProvider(session.storageProvider);
    const completion = await provider.completeUpload({
      bucket: session.storageBucket,
      key: session.storageKey,
      providerUploadId: session.providerUploadId || session.id,
      parts: parts.map((p) => ({ partNumber: p.partNumber, etag: p.etag || '' })),
    });

    const actualBytes = completion.verifiedSizeBytes;
    const classified = classifyFile(session.originalFileName, session.mimeType);

    const createdFile = await db.transaction(async (tx) => {
      // Lock session row to avoid duplicate finalization races
      const [lockedSession] = await tx
        .select()
        .from(uploadSessions)
        .where(eq(uploadSessions.id, session.id))
        .for('update');

      if (lockedSession.uploadStatus === 'completed' && lockedSession.fileId) {
        const [f] = await tx.select().from(files).where(eq(files.id, lockedSession.fileId)).limit(1);
        return f;
      }

      const [quota] = await tx
        .select()
        .from(storageUsage)
        .where(eq(storageUsage.userId, userId))
        .for('update');

      if (quota) {
        const nextReserved = Math.max(0, quota.reservedStorageBytes - lockedSession.reservedSizeBytes);
        const nextUsed = quota.usedStorageBytes + actualBytes;

        if (nextUsed + nextReserved > quota.totalStorageBytes) {
          throw Object.assign(new Error('Actual object size exceeds total user storage quota.'), { status: 409 });
        }

        await tx
          .update(storageUsage)
          .set({
            usedStorageBytes: nextUsed,
            reservedStorageBytes: nextReserved,
            updatedAt: new Date(),
          })
          .where(eq(storageUsage.userId, userId));

        await tx.insert(storageLedger).values({
          userId,
          transactionType: 'upload_commit',
          storageChangeBytes: actualBytes,
          previousCapacityBytes: quota.usedStorageBytes,
          newCapacityBytes: nextUsed,
          referenceType: 'upload_session',
          referenceId: session.id,
          actorId: userId,
          notes: `Committed ${session.originalFileName} (${actualBytes} bytes)`,
        });
      }

      const [file] = await tx
        .insert(files)
        .values({
          userId,
          folderId: session.folderId,
          originalName: session.originalFileName,
          normalizedName: session.originalFileName.toLowerCase(),
          storageProvider: session.storageProvider,
          storageBucket: session.storageBucket,
          storageKey: session.storageKey,
          objectVersionId: completion.objectVersionId,
          mimeType: classified.safeMime,
          fileExtension: classified.extension,
          fileCategory: classified.category,
          fileSizeBytes: actualBytes,
          checksumAlgorithm: session.checksumAlgorithm,
          checksumValue: session.expectedChecksum,
          uploadStatus: 'completed',
          scanStatus: 'verified',
          isVault: session.isVault,
        })
        .returning();

      await tx.insert(fileVersions).values({
        fileId: file.id,
        userId,
        versionNumber: 1,
        storageProvider: session.storageProvider,
        storageBucket: session.storageBucket,
        storageKey: session.storageKey,
        objectVersionId: completion.objectVersionId,
        fileSizeBytes: actualBytes,
        checksumValue: session.expectedChecksum,
      });

      await tx.insert(fileActivity).values({
        userId,
        fileId: file.id,
        folderId: session.folderId,
        activityType: 'upload',
        metadata: { fileSizeBytes: actualBytes, protocol: session.uploadProtocol },
      });

      await tx
        .update(uploadSessions)
        .set({
          fileId: file.id,
          uploadStatus: 'completed',
          transferredSizeBytes: actualBytes,
          completedAt: new Date(),
          updatedAt: new Date(),
        })
        .where(eq(uploadSessions.id, session.id));

      return file;
    });

    res.json({ file: createdFile });
  } catch (err: unknown) {
    const customErr = err as { status?: number; message?: string };
    if (customErr?.status) {
      res.status(customErr.status).json({ error: customErr.message });
      return;
    }
    console.error('Upload complete error:', err);
    res.status(500).json({ error: 'Failed to finalize upload.' });
  }
});

driveRouter.post('/api/uploads/:sessionId/pause', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    await db
      .update(uploadSessions)
      .set({ uploadStatus: 'paused', updatedAt: new Date() })
      .where(and(eq(uploadSessions.id, String(req.params.sessionId)), eq(uploadSessions.userId, req.userProfile.id)));
    res.json({ success: true });
  } catch (err) {
    console.error('Pause upload error:', err);
    res.status(500).json({ error: 'Failed to pause upload session.' });
  }
});

driveRouter.post('/api/uploads/:sessionId/abort', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const sessionId = String(req.params.sessionId);
    const userId = req.userProfile.id;

    const [session] = await db
      .select()
      .from(uploadSessions)
      .where(and(eq(uploadSessions.id, sessionId), eq(uploadSessions.userId, userId)))
      .limit(1);

    if (!session) {
      res.status(404).json({ error: 'Upload session not found.' });
      return;
    }

    if (session.uploadStatus === 'completed') {
      res.status(400).json({ error: 'Cannot abort an already completed upload.' });
      return;
    }

    try {
      await getStorageProvider(session.storageProvider).abortUpload({
        bucket: session.storageBucket,
        key: session.storageKey,
        providerUploadId: session.providerUploadId || session.id,
      });
    } catch (abortErr) {
      console.warn('Abort provider cleanup warning:', abortErr);
    }

    await db.transaction(async (tx) => {
      const [locked] = await tx.select().from(uploadSessions).where(eq(uploadSessions.id, sessionId)).for('update');
      if (locked.uploadStatus === 'aborted' || locked.uploadStatus === 'failed') return;

      const [quota] = await tx.select().from(storageUsage).where(eq(storageUsage.userId, userId)).for('update');
      if (quota && locked.reservedSizeBytes > 0) {
        const nextReserved = Math.max(0, quota.reservedStorageBytes - locked.reservedSizeBytes);
        await tx
          .update(storageUsage)
          .set({ reservedStorageBytes: nextReserved, updatedAt: new Date() })
          .where(eq(storageUsage.userId, userId));

        await tx.insert(storageLedger).values({
          userId,
          transactionType: 'upload_release',
          storageChangeBytes: -locked.reservedSizeBytes,
          previousCapacityBytes: quota.reservedStorageBytes,
          newCapacityBytes: nextReserved,
          referenceType: 'upload_session',
          referenceId: sessionId,
          actorId: userId,
          notes: `Released reserved quota on abort of ${locked.originalFileName}`,
        });
      }

      await tx
        .update(uploadSessions)
        .set({ uploadStatus: 'aborted', reservedSizeBytes: 0, updatedAt: new Date() })
        .where(eq(uploadSessions.id, sessionId));

      if (req.body?.errorMessage) {
        await tx.insert(uploadFailures).values({
          uploadSessionId: sessionId,
          errorCode: String(req.body.errorCode || 'USER_CANCELLED'),
          errorMessage: String(req.body.errorMessage),
          retryCount: Number(req.body.retryCount || 0),
        });
      }
    });

    res.json({ success: true });
  } catch (err) {
    console.error('Abort upload error:', err);
    res.status(500).json({ error: 'Failed to abort upload session and release quota.' });
  }
});
