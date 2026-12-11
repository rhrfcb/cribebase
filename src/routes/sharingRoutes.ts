import fs from 'fs';
import { Router } from 'express';
import { and, desc, eq, isNull, or, sql } from 'drizzle-orm';
import { db } from '../db/index.ts';
import {
  fileAccessRequests,
  fileComments,
  fileShares,
  files,
  folderShares,
  folders,
  notifications,
  profiles,
  shareActivity,
  shareLinks,
  storageLedger,
  storageUsage,
} from '../db/schema.ts';
import {
  classifyFile,
  generateHighEntropyToken,
  hashSecret,
  sha256Hex,
  verifySecret,
} from '../lib/crypto-security.ts';
import { requireUserAuth, type UserRequest } from '../middleware/auth.ts';
import { getStorageProvider } from '../storage/adapter.ts';

export const sharingRouter = Router();

// Shared With Me (files & folders shared by other CribeBase users)
sharingRouter.get('/api/sharing/shared-with-me', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const userId = req.userProfile.id;
    const now = new Date();

    const sharedFiles = await db
      .select({
        share: fileShares,
        file: files,
        ownerName: profiles.fullName,
        ownerEmail: profiles.email,
        ownerCode: profiles.accountCode,
      })
      .from(fileShares)
      .innerJoin(files, eq(fileShares.fileId, files.id))
      .innerJoin(profiles, eq(fileShares.ownerId, profiles.id))
      .where(
        and(
          eq(fileShares.sharedWithUserId, userId),
          eq(fileShares.hiddenByRecipient, false),
          isNull(fileShares.revokedAt),
          eq(files.isTrashed, false),
          eq(files.isVault, false),
          or(isNull(fileShares.expiresAt), sql`${fileShares.expiresAt} > ${now}`),
        ),
      )
      .orderBy(desc(fileShares.createdAt));

    const sharedFolders = await db
      .select({
        share: folderShares,
        folder: folders,
        ownerName: profiles.fullName,
        ownerEmail: profiles.email,
        ownerCode: profiles.accountCode,
      })
      .from(folderShares)
      .innerJoin(folders, eq(folderShares.folderId, folders.id))
      .innerJoin(profiles, eq(folderShares.ownerId, profiles.id))
      .where(
        and(
          eq(folderShares.sharedWithUserId, userId),
          eq(folderShares.hiddenByRecipient, false),
          isNull(folderShares.revokedAt),
          eq(folders.isTrashed, false),
          eq(folders.isVault, false),
          or(isNull(folderShares.expiresAt), sql`${folderShares.expiresAt} > ${now}`),
        ),
      )
      .orderBy(desc(folderShares.createdAt));

    res.json({
      files: sharedFiles,
      folders: sharedFolders,
    });
  } catch (err) {
    console.error('Shared with me error:', err);
    res.status(500).json({ error: 'Failed to load items shared with you.' });
  }
});

// Shared By Me (user shares + links + incoming access requests)
sharingRouter.get('/api/sharing/shared-by-me', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const ownerId = req.userProfile.id;

    const outFiles = await db
      .select({
        share: fileShares,
        fileName: files.originalName,
        fileSizeBytes: files.fileSizeBytes,
        fileCategory: files.fileCategory,
        recipientName: profiles.fullName,
        recipientEmail: profiles.email,
        recipientCode: profiles.accountCode,
      })
      .from(fileShares)
      .innerJoin(files, eq(fileShares.fileId, files.id))
      .innerJoin(profiles, eq(fileShares.sharedWithUserId, profiles.id))
      .where(eq(fileShares.ownerId, ownerId))
      .orderBy(desc(fileShares.createdAt));

    const outFolders = await db
      .select({
        share: folderShares,
        folderName: folders.folderName,
        recipientName: profiles.fullName,
        recipientEmail: profiles.email,
        recipientCode: profiles.accountCode,
      })
      .from(folderShares)
      .innerJoin(folders, eq(folderShares.folderId, folders.id))
      .innerJoin(profiles, eq(folderShares.sharedWithUserId, profiles.id))
      .where(eq(folderShares.ownerId, ownerId))
      .orderBy(desc(folderShares.createdAt));

    const links = await db
      .select()
      .from(shareLinks)
      .where(eq(shareLinks.ownerId, ownerId))
      .orderBy(desc(shareLinks.createdAt));

    const accessRequests = await db
      .select({
        request: fileAccessRequests,
        requesterName: profiles.fullName,
        requesterEmail: profiles.email,
        requesterCode: profiles.accountCode,
      })
      .from(fileAccessRequests)
      .innerJoin(profiles, eq(fileAccessRequests.requesterId, profiles.id))
      .where(eq(fileAccessRequests.ownerId, ownerId))
      .orderBy(desc(fileAccessRequests.createdAt));

    res.json({
      fileShares: outFiles,
      folderShares: outFolders,
      shareLinks: links,
      accessRequests,
    });
  } catch (err) {
    console.error('Shared by me error:', err);
    res.status(500).json({ error: 'Failed to load items shared by you.' });
  }
});

// Share with another CribeBase user by phone, email, or CribeBase account ID
sharingRouter.post('/api/sharing/share-user', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const ownerId = req.userProfile.id;
    const resourceType = String(req.body?.resourceType || 'file'); // file | folder
    const resourceId = String(req.body?.resourceId || '');
    const identifier = String(req.body?.recipientIdentifier || '').trim();
    const permission = String(req.body?.permission || 'viewer'); // viewer | commenter | editor
    const allowDownload = req.body?.allowDownload !== false;
    const expiresAt = req.body?.expiresAt ? new Date(String(req.body.expiresAt)) : null;

    if (!['file', 'folder'].includes(resourceType) || !resourceId || !identifier) {
      res.status(400).json({ error: 'Resource and recipient phone, email, or CribeBase ID are required.' });
      return;
    }
    if (!['viewer', 'commenter', 'editor'].includes(permission)) {
      res.status(400).json({ error: 'Invalid permission level.' });
      return;
    }

    // Lookup recipient
    const [recipient] = await db
      .select()
      .from(profiles)
      .where(
        or(
          sql`lower(${profiles.email}) = lower(${identifier})`,
          eq(profiles.phoneNumber, identifier),
          sql`upper(${profiles.accountCode}) = upper(${identifier})`,
        ),
      )
      .limit(1);

    if (!recipient) {
      res.status(404).json({ error: `No CribeBase user found matching "${identifier}".` });
      return;
    }
    if (recipient.id === ownerId) {
      res.status(400).json({ error: 'You already own this item.' });
      return;
    }

    if (resourceType === 'file') {
      const [file] = await db
        .select()
        .from(files)
        .where(and(eq(files.id, resourceId), eq(files.userId, ownerId)))
        .limit(1);
      if (!file) {
        res.status(404).json({ error: 'File not found.' });
        return;
      }
      if (file.isVault) {
        res.status(403).json({ error: 'Secure Vault items cannot be shared.' });
        return;
      }

      const [share] = await db
        .insert(fileShares)
        .values({
          fileId: file.id,
          ownerId,
          sharedWithUserId: recipient.id,
          permission,
          allowDownload,
          expiresAt,
        })
        .returning();

      await db.insert(shareActivity).values({
        shareId: share.id,
        actorUserId: ownerId,
        activityType: 'shared',
        metadata: { recipientId: recipient.id, permission },
      });

      await db.insert(notifications).values({
        userId: recipient.id,
        title: 'File Shared With You',
        message: `${req.userProfile.fullName} shared "${file.originalName}" with you (${permission}).`,
        category: 'share',
      });

      res.status(201).json({ share });
      return;
    } else {
      const [folder] = await db
        .select()
        .from(folders)
        .where(and(eq(folders.id, resourceId), eq(folders.userId, ownerId)))
        .limit(1);
      if (!folder) {
        res.status(404).json({ error: 'Folder not found.' });
        return;
      }
      if (folder.isVault) {
        res.status(403).json({ error: 'Secure Vault folders cannot be shared.' });
        return;
      }

      const [share] = await db
        .insert(folderShares)
        .values({
          folderId: folder.id,
          ownerId,
          sharedWithUserId: recipient.id,
          permission,
          allowDownload,
          expiresAt,
        })
        .returning();

      await db.insert(notifications).values({
        userId: recipient.id,
        title: 'Folder Shared With You',
        message: `${req.userProfile.fullName} shared folder "${folder.folderName}" with you (${permission}).`,
        category: 'share',
      });

      res.status(201).json({ share });
      return;
    }
  } catch (err) {
    console.error('Share with user error:', err);
    res.status(500).json({ error: 'Failed to share item.' });
  }
});

// Owner updates or revokes user share
sharingRouter.patch('/api/sharing/user-shares/:id', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const shareId = String(req.params.id);
    const resourceType = String(req.body?.resourceType || 'file');
    const revoke = Boolean(req.body?.revoke);
    const permission = req.body?.permission ? String(req.body.permission) : undefined;
    const allowDownload = req.body?.allowDownload !== undefined ? Boolean(req.body.allowDownload) : undefined;
    const expiresAt = req.body?.expiresAt !== undefined ? (req.body.expiresAt ? new Date(String(req.body.expiresAt)) : null) : undefined;

    if (resourceType === 'folder') {
      const updates: Partial<typeof folderShares.$inferInsert> = {};
      if (revoke) updates.revokedAt = new Date();
      if (permission) updates.permission = permission;
      if (allowDownload !== undefined) updates.allowDownload = allowDownload;
      if (expiresAt !== undefined) updates.expiresAt = expiresAt;

      const [updated] = await db
        .update(folderShares)
        .set(updates)
        .where(and(eq(folderShares.id, shareId), eq(folderShares.ownerId, req.userProfile.id)))
        .returning();
      if (!updated) {
        res.status(404).json({ error: 'Share not found.' });
        return;
      }
      res.json({ share: updated });
      return;
    }

    const updates: Partial<typeof fileShares.$inferInsert> = {};
    if (revoke) updates.revokedAt = new Date();
    if (permission) updates.permission = permission;
    if (allowDownload !== undefined) updates.allowDownload = allowDownload;
    if (expiresAt !== undefined) updates.expiresAt = expiresAt;

    const [updated] = await db
      .update(fileShares)
      .set(updates)
      .where(and(eq(fileShares.id, shareId), eq(fileShares.ownerId, req.userProfile.id)))
      .returning();

    if (!updated) {
      res.status(404).json({ error: 'Share not found.' });
      return;
    }

    await db.insert(shareActivity).values({
      shareId: updated.id,
      actorUserId: req.userProfile.id,
      activityType: revoke ? 'revoked' : 'permission_changed',
      metadata: { permission: updated.permission, allowDownload: updated.allowDownload },
    });

    res.json({ share: updated });
  } catch (err) {
    console.error('Update share error:', err);
    res.status(500).json({ error: 'Failed to update share settings.' });
  }
});

// Recipient removes item from their Shared With Me view (does not delete owner's file)
sharingRouter.post('/api/sharing/shared-with-me/:id/hide', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const shareId = String(req.params.id);
    const resourceType = String(req.body?.resourceType || 'file');

    if (resourceType === 'folder') {
      await db
        .update(folderShares)
        .set({ hiddenByRecipient: true })
        .where(and(eq(folderShares.id, shareId), eq(folderShares.sharedWithUserId, req.userProfile.id)));
    } else {
      await db
        .update(fileShares)
        .set({ hiddenByRecipient: true })
        .where(and(eq(fileShares.id, shareId), eq(fileShares.sharedWithUserId, req.userProfile.id)));
    }
    res.json({ success: true });
  } catch (err) {
    console.error('Hide shared error:', err);
    res.status(500).json({ error: 'Failed to remove item from shared view.' });
  }
});

// Copy shared file to My Drive (checks allowDownload + recipient storage quota atomically)
sharingRouter.post('/api/sharing/shared-with-me/:id/copy', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const shareId = String(req.params.id);
    const userId = req.userProfile.id;

    const [shareRow] = await db
      .select({ share: fileShares, file: files })
      .from(fileShares)
      .innerJoin(files, eq(fileShares.fileId, files.id))
      .where(
        and(
          eq(fileShares.id, shareId),
          eq(fileShares.sharedWithUserId, userId),
          isNull(fileShares.revokedAt),
        ),
      )
      .limit(1);

    if (!shareRow || !shareRow.share.allowDownload) {
      res.status(403).json({ error: 'Copying is not permitted for this shared item.' });
      return;
    }

    const srcFile = shareRow.file;
    const copied = await db.transaction(async (tx) => {
      const [quota] = await tx.select().from(storageUsage).where(eq(storageUsage.userId, userId)).for('update');
      if (!quota) throw new Error('Quota record missing');
      const available = quota.totalStorageBytes - quota.usedStorageBytes - quota.reservedStorageBytes;
      if (srcFile.fileSizeBytes > available) {
        throw Object.assign(new Error('Insufficient storage quota to copy this file to My Drive.'), { status: 409 });
      }

      const [newFile] = await tx
        .insert(files)
        .values({
          userId,
          originalName: `Copy of ${srcFile.originalName}`,
          normalizedName: `copy of ${srcFile.normalizedName}`,
          storageProvider: srcFile.storageProvider,
          storageBucket: srcFile.storageBucket,
          storageKey: srcFile.storageKey,
          mimeType: srcFile.mimeType,
          fileExtension: srcFile.fileExtension,
          fileCategory: srcFile.fileCategory,
          fileSizeBytes: srcFile.fileSizeBytes,
          uploadStatus: 'completed',
          isVault: false,
        })
        .returning();

      await tx
        .update(storageUsage)
        .set({ usedStorageBytes: quota.usedStorageBytes + srcFile.fileSizeBytes, updatedAt: new Date() })
        .where(eq(storageUsage.userId, userId));

      await tx.insert(storageLedger).values({
        userId,
        transactionType: 'upload_commit',
        storageChangeBytes: srcFile.fileSizeBytes,
        previousCapacityBytes: quota.usedStorageBytes,
        newCapacityBytes: quota.usedStorageBytes + srcFile.fileSizeBytes,
        referenceType: 'shared_copy',
        referenceId: newFile.id,
        actorId: userId,
        notes: `Copied shared file ${srcFile.originalName}`,
      });

      return newFile;
    });

    res.status(201).json({ file: copied });
  } catch (err: unknown) {
    const customErr = err as { status?: number; message?: string };
    if (customErr?.status) {
      res.status(customErr.status).json({ error: customErr.message });
      return;
    }
    console.error('Copy shared error:', err);
    res.status(500).json({ error: 'Failed to copy file to My Drive.' });
  }
});

// Request higher access & owner approval
sharingRouter.post('/api/sharing/access-requests', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const fileId = String(req.body?.fileId || '');
    const requestedPermission = String(req.body?.requestedPermission || 'editor');
    const requestMessage = String(req.body?.message || '').trim();

    const [file] = await db.select().from(files).where(eq(files.id, fileId)).limit(1);
    if (!file || file.isVault) {
      res.status(404).json({ error: 'File not found.' });
      return;
    }

    const [created] = await db
      .insert(fileAccessRequests)
      .values({
        resourceType: 'file',
        resourceId: file.id,
        ownerId: file.userId,
        requesterId: req.userProfile.id,
        requestedPermission,
        requestMessage,
        requestStatus: 'pending',
      })
      .returning();

    await db.insert(notifications).values({
      userId: file.userId,
      title: 'Access Upgrade Request',
      message: `${req.userProfile.fullName} requested ${requestedPermission} access to "${file.originalName}".`,
      category: 'share',
    });

    res.status(201).json({ request: created });
  } catch (err) {
    console.error('Access request error:', err);
    res.status(500).json({ error: 'Failed to submit access request.' });
  }
});

sharingRouter.post('/api/sharing/access-requests/:id/respond', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const reqId = String(req.params.id);
    const approve = Boolean(req.body?.approve);

    const [accessReq] = await db
      .select()
      .from(fileAccessRequests)
      .where(and(eq(fileAccessRequests.id, reqId), eq(fileAccessRequests.ownerId, req.userProfile.id)))
      .limit(1);

    if (!accessReq) {
      res.status(404).json({ error: 'Access request not found.' });
      return;
    }

    await db.transaction(async (tx) => {
      await tx
        .update(fileAccessRequests)
        .set({
          requestStatus: approve ? 'approved' : 'rejected',
          reviewedAt: new Date(),
        })
        .where(eq(fileAccessRequests.id, reqId));

      if (approve) {
        await tx
          .update(fileShares)
          .set({ permission: accessReq.requestedPermission })
          .where(
            and(
              eq(fileShares.fileId, accessReq.resourceId),
              eq(fileShares.sharedWithUserId, accessReq.requesterId),
              isNull(fileShares.revokedAt),
            ),
          );
      }
    });

    res.json({ success: true });
  } catch (err) {
    console.error('Respond access request error:', err);
    res.status(500).json({ error: 'Failed to respond to access request.' });
  }
});

// Comments on shared/owned files
sharingRouter.get('/api/sharing/files/:fileId/comments', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const fileId = String(req.params.fileId);
    const comments = await db
      .select({
        comment: fileComments,
        authorName: profiles.fullName,
        authorCode: profiles.accountCode,
      })
      .from(fileComments)
      .innerJoin(profiles, eq(fileComments.userId, profiles.id))
      .where(eq(fileComments.fileId, fileId))
      .orderBy(desc(fileComments.createdAt));

    res.json({ comments });
  } catch (err) {
    console.error('Comments error:', err);
    res.status(500).json({ error: 'Failed to load comments.' });
  }
});

sharingRouter.post('/api/sharing/files/:fileId/comments', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const fileId = String(req.params.fileId);
    const commentText = String(req.body?.commentText || '').trim();
    if (!commentText) {
      res.status(400).json({ error: 'Comment text is required.' });
      return;
    }

    const [created] = await db
      .insert(fileComments)
      .values({
        fileId,
        userId: req.userProfile.id,
        commentText,
      })
      .returning();

    res.status(201).json({ comment: created });
  } catch (err) {
    console.error('Add comment error:', err);
    res.status(500).json({ error: 'Failed to add comment.' });
  }
});

// High-Entropy Share Links (Token Hash stored in DB; raw token returned once)
sharingRouter.post('/api/sharing/links', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const ownerId = req.userProfile.id;
    const resourceType = String(req.body?.resourceType || 'file');
    const resourceId = String(req.body?.resourceId || '');
    const permission = String(req.body?.permission || 'viewer');
    const password = req.body?.password ? String(req.body.password) : null;
    const expiresAt = req.body?.expiresAt ? new Date(String(req.body.expiresAt)) : null;
    const downloadLimit = req.body?.downloadLimit ? Number(req.body.downloadLimit) : null;
    const allowDownload = req.body?.allowDownload !== false;
    const allowPreview = req.body?.allowPreview !== false;

    const [file] = await db
      .select()
      .from(files)
      .where(and(eq(files.id, resourceId), eq(files.userId, ownerId)))
      .limit(1);

    if (!file) {
      res.status(404).json({ error: 'File not found.' });
      return;
    }
    if (file.isVault) {
      res.status(403).json({ error: 'Secure Vault items cannot have public share links.' });
      return;
    }

    const rawToken = generateHighEntropyToken(32);
    const tokenHash = sha256Hex(rawToken);
    const passwordHash = password ? hashSecret(password) : null;

    const [link] = await db
      .insert(shareLinks)
      .values({
        ownerId,
        resourceType,
        resourceId,
        label: file.originalName,
        tokenHash,
        tokenPrefix: rawToken.slice(0, 8),
        passwordHash,
        permission,
        expiresAt,
        downloadLimit,
        allowDownload,
        allowPreview,
      })
      .returning();

    res.status(201).json({
      link,
      rawToken, // Only returned at creation time
    });
  } catch (err) {
    console.error('Create share link error:', err);
    res.status(500).json({ error: 'Failed to create share link.' });
  }
});

sharingRouter.post('/api/sharing/links/:id/revoke', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) return;
    const [updated] = await db
      .update(shareLinks)
      .set({ revokedAt: new Date() })
      .where(and(eq(shareLinks.id, String(req.params.id)), eq(shareLinks.ownerId, req.userProfile.id)))
      .returning();
    if (!updated) {
      res.status(404).json({ error: 'Share link not found.' });
      return;
    }
    res.json({ link: updated });
  } catch (err) {
    console.error('Revoke link error:', err);
    res.status(500).json({ error: 'Failed to revoke share link.' });
  }
});

// Public / Password-Protected Share Link Metadata & Content
sharingRouter.get('/api/public/share/:token', async (req, res) => {
  try {
    const tokenHash = sha256Hex(String(req.params.token));
    const [link] = await db.select().from(shareLinks).where(eq(shareLinks.tokenHash, tokenHash)).limit(1);

    if (!link || link.revokedAt) {
      res.status(404).json({ error: 'This share link does not exist or has been revoked.' });
      return;
    }
    if (link.expiresAt && new Date(link.expiresAt) <= new Date()) {
      res.status(410).json({ error: 'This share link has expired.' });
      return;
    }
    if (link.downloadLimit !== null && link.downloadCount >= link.downloadLimit) {
      res.status(410).json({ error: 'This share link has reached its maximum download limit.' });
      return;
    }

    const [file] = await db.select().from(files).where(eq(files.id, link.resourceId)).limit(1);
    if (!file || file.isTrashed || file.isVault) {
      res.status(404).json({ error: 'Shared resource is no longer available.' });
      return;
    }

    res.json({
      requiresPassword: Boolean(link.passwordHash),
      file: link.passwordHash
        ? { originalName: file.originalName, fileSizeBytes: file.fileSizeBytes, fileCategory: file.fileCategory }
        : {
            id: file.id,
            originalName: file.originalName,
            fileSizeBytes: file.fileSizeBytes,
            fileCategory: file.fileCategory,
            mimeType: file.mimeType,
          },
      allowDownload: link.allowDownload,
      allowPreview: link.allowPreview,
      expiresAt: link.expiresAt,
      downloadLimit: link.downloadLimit,
      downloadCount: link.downloadCount,
    });
  } catch (err) {
    console.error('Public share metadata error:', err);
    res.status(500).json({ error: 'Unable to resolve share link.' });
  }
});

sharingRouter.post('/api/public/share/:token/content', async (req, res) => {
  try {
    const tokenHash = sha256Hex(String(req.params.token));
    const password = req.body?.password ? String(req.body.password) : '';
    const mode = String(req.body?.mode || 'download');

    const [link] = await db.select().from(shareLinks).where(eq(shareLinks.tokenHash, tokenHash)).limit(1);
    if (!link || link.revokedAt) {
      res.status(404).json({ error: 'Share link revoked or missing.' });
      return;
    }
    if (link.expiresAt && new Date(link.expiresAt) <= new Date()) {
      res.status(410).json({ error: 'Share link expired.' });
      return;
    }
    if (link.passwordHash && !verifySecret(password, link.passwordHash)) {
      res.status(403).json({ error: 'Incorrect share link password.' });
      return;
    }
    if (mode === 'download' && !link.allowDownload) {
      res.status(403).json({ error: 'Downloads are disabled for this link (preview only).' });
      return;
    }
    if (mode === 'download' && link.downloadLimit !== null && link.downloadCount >= link.downloadLimit) {
      res.status(410).json({ error: 'Download limit reached.' });
      return;
    }

    const [file] = await db.select().from(files).where(eq(files.id, link.resourceId)).limit(1);
    if (!file || file.isTrashed || file.isVault) {
      res.status(404).json({ error: 'Shared file unavailable.' });
      return;
    }

    if (mode === 'download') {
      await db
        .update(shareLinks)
        .set({ downloadCount: link.downloadCount + 1 })
        .where(eq(shareLinks.id, link.id));
    }

    const classified = classifyFile(file.originalName, file.mimeType);
    const allowInline = mode === 'preview' && link.allowPreview && !classified.requiresAttachmentOnly;

    const dl = await getStorageProvider(file.storageProvider).getDownloadAccess({
      bucket: file.storageBucket,
      key: file.storageKey,
      fileName: file.originalName,
      inline: allowInline,
    });

    if (dl.mode === 'signed_url' && dl.url) {
      res.json({ redirectUrl: dl.url });
      return;
    }
    if (dl.mode === 'local_stream' && dl.localPath && fs.existsSync(dl.localPath)) {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Type', file.mimeType || 'application/octet-stream');
      res.setHeader(
        'Content-Disposition',
        `${allowInline ? 'inline' : 'attachment'}; filename="${encodeURIComponent(file.originalName)}"`,
      );
      fs.createReadStream(dl.localPath).pipe(res);
      return;
    }
    res.status(404).json({ error: 'File object unavailable.' });
  } catch (err) {
    console.error('Public share download error:', err);
    res.status(500).json({ error: 'Failed to access shared file.' });
  }
});
