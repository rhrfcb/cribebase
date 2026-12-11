import { sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

// ============================================================================
// A. IDENTITY, USER ACCOUNTS & RBAC
// ============================================================================

export const profiles = pgTable(
  'profiles',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    uid: text('uid').notNull().unique(), // Firebase Auth UID
    accountCode: text('account_code').notNull().unique(), // e.g., CB-100421
    fullName: text('full_name').notNull(),
    phoneNumber: text('phone_number'),
    email: text('email').notNull(),
    avatarFileId: uuid('avatar_file_id'),
    accountStatus: text('account_status').notNull().default('active'), // active | suspended | pending_recovery | deleted
    preferredLanguage: text('preferred_language').notNull().default('en'),
    timezone: text('timezone').notNull().default('UTC'),
    adminNotes: text('admin_notes'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
    deletedAt: timestamp('deleted_at', { withTimezone: true }),
  },
  (table) => [
    index('idx_profiles_email').on(table.email),
    index('idx_profiles_phone').on(table.phoneNumber),
    index('idx_profiles_status').on(table.accountStatus),
  ],
);

export const userSecurity = pgTable('user_security', {
  userId: uuid('user_id')
    .primaryKey()
    .references(() => profiles.id, { onDelete: 'cascade' }),
  pinHash: text('pin_hash'),
  pinUpdatedAt: timestamp('pin_updated_at', { withTimezone: true }),
  vaultPinHash: text('vault_pin_hash'),
  vaultSalt: text('vault_salt'),
  failedLoginAttempts: integer('failed_login_attempts').notNull().default(0),
  lockedUntil: timestamp('locked_until', { withTimezone: true }),
  recoveryStatus: text('recovery_status').notNull().default('none'), // none | required | pending
  mfaEnabled: boolean('mfa_enabled').notNull().default(false),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

export const roles = pgTable('roles', {
  id: uuid('id').defaultRandom().primaryKey(),
  roleName: text('role_name').notNull().unique(),
  description: text('description').notNull(),
  isSystemRole: boolean('is_system_role').notNull().default(true),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const permissions = pgTable('permissions', {
  id: uuid('id').defaultRandom().primaryKey(),
  permissionCode: text('permission_code').notNull().unique(),
  description: text('description').notNull(),
});

export const rolePermissions = pgTable(
  'role_permissions',
  {
    roleId: uuid('role_id')
      .notNull()
      .references(() => roles.id, { onDelete: 'cascade' }),
    permissionId: uuid('permission_id')
      .notNull()
      .references(() => permissions.id, { onDelete: 'cascade' }),
  },
  (table) => [primaryKey({ columns: [table.roleId, table.permissionId] })],
);

export const userRoles = pgTable(
  'user_roles',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    roleId: uuid('role_id')
      .notNull()
      .references(() => roles.id, { onDelete: 'cascade' }),
    grantedBy: text('granted_by'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex('idx_user_roles_unique').on(table.userId, table.roleId)],
);

export const userSessions = pgTable(
  'user_sessions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    sessionTokenHash: text('session_token_hash').notNull(),
    deviceName: text('device_name'),
    deviceType: text('device_type'),
    browser: text('browser'),
    operatingSystem: text('operating_system'),
    ipAddress: text('ip_address').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    lastActivityAt: timestamp('last_activity_at', { withTimezone: true }).defaultNow().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
  },
  (table) => [index('idx_user_sessions_user').on(table.userId, table.revokedAt)],
);

export const loginHistory = pgTable(
  'login_history',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id').references(() => profiles.id, { onDelete: 'set null' }),
    actorType: text('actor_type').notNull().default('user'), // user | admin
    actorIdentifier: text('actor_identifier'),
    ipAddress: text('ip_address').notNull(),
    deviceInformation: text('device_information'),
    loginStatus: text('login_status').notNull(), // success | failed | blocked_ip | locked
    failureReason: text('failure_reason'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_login_history_user_created').on(table.userId, table.createdAt)],
);

// ============================================================================
// B. IP REGISTRATION & ONE-IP-ONE-ACCOUNT ENFORCEMENT
// ============================================================================

export const ipAccountBindings = pgTable(
  'ip_account_bindings',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    normalizedIp: text('normalized_ip').notNull(),
    ipVersion: integer('ip_version').notNull().default(4), // 4 | 6
    bindingStatus: text('binding_status').notNull().default('active'), // active | released | locked
    firstRegisteredAt: timestamp('first_registered_at', { withTimezone: true }).defaultNow().notNull(),
    lastObservedAt: timestamp('last_observed_at', { withTimezone: true }).defaultNow().notNull(),
    releasedAt: timestamp('released_at', { withTimezone: true }),
    releaseReason: text('release_reason'),
    adminOverrideRef: text('admin_override_ref'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('idx_ip_bindings_user').on(table.userId, table.bindingStatus),
    index('idx_ip_bindings_ip').on(table.normalizedIp, table.bindingStatus),
    uniqueIndex('idx_ip_bindings_active_unique')
      .on(table.normalizedIp)
      .where(sql`${table.bindingStatus} = 'active'`),
  ],
);

export const ipBindingHistory = pgTable(
  'ip_binding_history',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    previousIp: text('previous_ip'),
    newIp: text('new_ip').notNull(),
    changeReason: text('change_reason').notNull(),
    verificationMethod: text('verification_method').notNull(),
    approvedBy: text('approved_by'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_ip_binding_history_user').on(table.userId, table.createdAt)],
);

export const ipSecurityEvents = pgTable(
  'ip_security_events',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id').references(() => profiles.id, { onDelete: 'set null' }),
    observedIp: text('observed_ip').notNull(),
    eventType: text('event_type').notNull(), // duplicate_registration_blocked | ip_mismatch | ip_released | ip_reassigned | suspicious_activity
    severity: text('severity').notNull().default('medium'), // low | medium | high | critical
    actionTaken: text('action_taken').notNull(),
    details: text('details'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_ip_security_events_created').on(table.createdAt)],
);

export const ipRecoveryRequests = pgTable(
  'ip_recovery_requests',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    currentBoundIp: text('current_bound_ip'),
    requestedIp: text('requested_ip').notNull(),
    reason: text('reason').notNull(),
    status: text('status').notNull().default('pending'), // pending | approved | rejected
    reviewedBy: text('reviewed_by'),
    reviewNote: text('review_note'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    reviewedAt: timestamp('reviewed_at', { withTimezone: true }),
  },
  (table) => [index('idx_ip_recovery_status').on(table.status, table.createdAt)],
);

// ============================================================================
// C. FOLDERS, FILES, VERSIONS, TAGS & ACTIVITY
// ============================================================================

export const folders = pgTable(
  'folders',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    parentFolderId: uuid('parent_folder_id'),
    folderName: text('folder_name').notNull(),
    description: text('description'),
    folderColor: text('folder_color').notNull().default('#2563EB'),
    isStarred: boolean('is_starred').notNull().default(false),
    isVault: boolean('is_vault').notNull().default(false),
    isTrashed: boolean('is_trashed').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
    deletedAt: timestamp('deleted_at', { withTimezone: true }),
  },
  (table) => [
    index('idx_folders_user_parent').on(table.userId, table.parentFolderId, table.isTrashed),
  ],
);

export const files = pgTable(
  'files',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    folderId: uuid('folder_id').references(() => folders.id, { onDelete: 'set null' }),
    originalName: text('original_name').notNull(),
    normalizedName: text('normalized_name').notNull(),
    storageProvider: text('storage_provider').notNull(), // s3_multipart | local_chunked
    storageBucket: text('storage_bucket').notNull(), // user-files | secure-vault | user-avatars | payment-evidence
    storageKey: text('storage_key').notNull(),
    objectVersionId: text('object_version_id'),
    mimeType: text('mime_type').notNull(),
    fileExtension: text('file_extension').notNull().default(''),
    fileCategory: text('file_category').notNull().default('other'), // video | pdf | image | document | archive | audio | other
    fileSizeBytes: bigint('file_size_bytes', { mode: 'number' }).notNull(),
    checksumAlgorithm: text('checksum_algorithm').notNull().default('sha256'),
    checksumValue: text('checksum_value'),
    uploadStatus: text('upload_status').notNull().default('completed'), // uploading | completed | failed | quarantined
    scanStatus: text('scan_status').notNull().default('verified'), // pending | verified | quarantined
    isStarred: boolean('is_starred').notNull().default(false),
    isTrashed: boolean('is_trashed').notNull().default(false),
    isVault: boolean('is_vault').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
    deletedAt: timestamp('deleted_at', { withTimezone: true }),
  },
  (table) => [
    index('idx_files_user_folder').on(table.userId, table.folderId, table.isTrashed, table.isVault),
    index('idx_files_storage_key').on(table.storageKey),
    index('idx_files_upload_status').on(table.uploadStatus),
    index('idx_files_created_at').on(table.createdAt),
  ],
);

export const fileVersions = pgTable(
  'file_versions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    fileId: uuid('file_id')
      .notNull()
      .references(() => files.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    versionNumber: integer('version_number').notNull(),
    storageProvider: text('storage_provider').notNull(),
    storageBucket: text('storage_bucket').notNull(),
    storageKey: text('storage_key').notNull(),
    objectVersionId: text('object_version_id'),
    fileSizeBytes: bigint('file_size_bytes', { mode: 'number' }).notNull(),
    checksumValue: text('checksum_value'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_file_versions_file').on(table.fileId, table.versionNumber)],
);

export const fileMetadata = pgTable(
  'file_metadata',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    fileId: uuid('file_id')
      .notNull()
      .references(() => files.id, { onDelete: 'cascade' }),
    metadataKey: text('metadata_key').notNull(),
    metadataValue: text('metadata_value').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_file_metadata_file').on(table.fileId)],
);

export const fileTags = pgTable(
  'file_tags',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    tagName: text('tag_name').notNull(),
    tagColor: text('tag_color').notNull().default('#3B82F6'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex('idx_file_tags_user_name').on(table.userId, table.tagName)],
);

export const fileTagAssignments = pgTable(
  'file_tag_assignments',
  {
    fileId: uuid('file_id')
      .notNull()
      .references(() => files.id, { onDelete: 'cascade' }),
    tagId: uuid('tag_id')
      .notNull()
      .references(() => fileTags.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
  },
  (table) => [primaryKey({ columns: [table.fileId, table.tagId] })],
);

export const fileFavorites = pgTable(
  'file_favorites',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    fileId: uuid('file_id')
      .notNull()
      .references(() => files.id, { onDelete: 'cascade' }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex('idx_file_favorites_unique').on(table.userId, table.fileId)],
);

export const fileActivity = pgTable(
  'file_activity',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    fileId: uuid('file_id').references(() => files.id, { onDelete: 'set null' }),
    folderId: uuid('folder_id').references(() => folders.id, { onDelete: 'set null' }),
    activityType: text('activity_type').notNull(), // upload | download | preview | rename | move | copy | trash | restore | delete | vault_access
    metadata: jsonb('metadata').$type<Record<string, unknown>>(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_file_activity_user_created').on(table.userId, table.createdAt)],
);

// ============================================================================
// D. MASSIVE UPLOAD INFRASTRUCTURE & ATOMIC QUOTA LEDGER
// ============================================================================

export const uploadSessions = pgTable(
  'upload_sessions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    fileId: uuid('file_id').references(() => files.id, { onDelete: 'set null' }),
    folderId: uuid('folder_id').references(() => folders.id, { onDelete: 'set null' }),
    originalFileName: text('original_file_name').notNull(),
    mimeType: text('mime_type').notNull(),
    expectedSizeBytes: bigint('expected_size_bytes', { mode: 'number' }).notNull(),
    transferredSizeBytes: bigint('transferred_size_bytes', { mode: 'number' }).notNull().default(0),
    reservedSizeBytes: bigint('reserved_size_bytes', { mode: 'number' }).notNull(),
    partSizeBytes: bigint('part_size_bytes', { mode: 'number' }).notNull(),
    totalParts: integer('total_parts').notNull(),
    storageProvider: text('storage_provider').notNull(),
    storageBucket: text('storage_bucket').notNull(),
    storageKey: text('storage_key').notNull(),
    uploadProtocol: text('upload_protocol').notNull(), // s3_multipart | tus_resumable | chunked_stream
    providerUploadId: text('provider_upload_id'),
    uploadStatus: text('upload_status').notNull().default('initiated'), // initiated | uploading | paused | completing | completed | failed | aborted | expired
    checksumAlgorithm: text('checksum_algorithm').notNull().default('sha256'),
    expectedChecksum: text('expected_checksum'),
    idempotencyKey: text('idempotency_key').notNull(),
    isVault: boolean('is_vault').notNull().default(false),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    completedAt: timestamp('completed_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex('idx_upload_sessions_idempotency').on(table.userId, table.idempotencyKey),
    index('idx_upload_sessions_user_status').on(table.userId, table.uploadStatus),
    index('idx_upload_sessions_status').on(table.uploadStatus),
  ],
);

export const uploadParts = pgTable(
  'upload_parts',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    uploadSessionId: uuid('upload_session_id')
      .notNull()
      .references(() => uploadSessions.id, { onDelete: 'cascade' }),
    partNumber: integer('part_number').notNull(),
    providerPartId: text('provider_part_id'),
    etag: text('etag'),
    partSizeBytes: bigint('part_size_bytes', { mode: 'number' }).notNull(),
    checksum: text('checksum'),
    partStatus: text('part_status').notNull().default('uploaded'), // pending | uploaded | failed
    uploadedAt: timestamp('uploaded_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex('idx_upload_parts_unique').on(table.uploadSessionId, table.partNumber)],
);

export const uploadFailures = pgTable(
  'upload_failures',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    uploadSessionId: uuid('upload_session_id')
      .notNull()
      .references(() => uploadSessions.id, { onDelete: 'cascade' }),
    errorCode: text('error_code').notNull(),
    errorMessage: text('error_message').notNull(),
    retryCount: integer('retry_count').notNull().default(0),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_upload_failures_session').on(table.uploadSessionId)],
);

export const storageUsage = pgTable('storage_usage', {
  userId: uuid('user_id')
    .primaryKey()
    .references(() => profiles.id, { onDelete: 'cascade' }),
  baseStorageBytes: bigint('base_storage_bytes', { mode: 'number' }).notNull().default(10737418240), // 10 GiB default
  purchasedStorageBytes: bigint('purchased_storage_bytes', { mode: 'number' }).notNull().default(0),
  totalStorageBytes: bigint('total_storage_bytes', { mode: 'number' }).notNull().default(10737418240),
  usedStorageBytes: bigint('used_storage_bytes', { mode: 'number' }).notNull().default(0),
  reservedStorageBytes: bigint('reserved_storage_bytes', { mode: 'number' }).notNull().default(0),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

export const storageLedger = pgTable(
  'storage_ledger',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    transactionType: text('transaction_type').notNull(), // initial_grant | plan_purchase | admin_grant | admin_deduct | upload_reserve | upload_commit | upload_release | file_delete | quota_reconcile
    storageChangeBytes: bigint('storage_change_bytes', { mode: 'number' }).notNull(),
    previousCapacityBytes: bigint('previous_capacity_bytes', { mode: 'number' }).notNull(),
    newCapacityBytes: bigint('new_capacity_bytes', { mode: 'number' }).notNull(),
    referenceType: text('reference_type').notNull(),
    referenceId: text('reference_id').notNull(),
    actorId: text('actor_id'),
    notes: text('notes'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_storage_ledger_user_created').on(table.userId, table.createdAt)],
);

// ============================================================================
// E. SHARING & COLLABORATION (SHARE WITH ME / SHARED BY ME / LINKS)
// ============================================================================

export const fileShares = pgTable(
  'file_shares',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    fileId: uuid('file_id')
      .notNull()
      .references(() => files.id, { onDelete: 'cascade' }),
    ownerId: uuid('owner_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    sharedWithUserId: uuid('shared_with_user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    permission: text('permission').notNull().default('viewer'), // viewer | commenter | editor
    allowDownload: boolean('allow_download').notNull().default(true),
    hiddenByRecipient: boolean('hidden_by_recipient').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
  },
  (table) => [
    index('idx_file_shares_recipient').on(table.sharedWithUserId, table.revokedAt),
    index('idx_file_shares_owner').on(table.ownerId, table.fileId),
  ],
);

export const folderShares = pgTable(
  'folder_shares',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    folderId: uuid('folder_id')
      .notNull()
      .references(() => folders.id, { onDelete: 'cascade' }),
    ownerId: uuid('owner_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    sharedWithUserId: uuid('shared_with_user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    permission: text('permission').notNull().default('viewer'),
    allowDownload: boolean('allow_download').notNull().default(true),
    hiddenByRecipient: boolean('hidden_by_recipient').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
  },
  (table) => [index('idx_folder_shares_recipient').on(table.sharedWithUserId, table.revokedAt)],
);

export const shareLinks = pgTable(
  'share_links',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    ownerId: uuid('owner_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    resourceType: text('resource_type').notNull(), // file | folder
    resourceId: uuid('resource_id').notNull(),
    label: text('label'),
    tokenHash: text('token_hash').notNull().unique(),
    tokenPrefix: text('token_prefix').notNull(),
    passwordHash: text('password_hash'),
    permission: text('permission').notNull().default('viewer'), // viewer | commenter | editor
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    downloadLimit: integer('download_limit'),
    downloadCount: integer('download_count').notNull().default(0),
    allowDownload: boolean('allow_download').notNull().default(true),
    allowPreview: boolean('allow_preview').notNull().default(true),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_share_links_owner').on(table.ownerId, table.revokedAt)],
);

export const shareActivity = pgTable(
  'share_activity',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    shareId: uuid('share_id').notNull(),
    actorUserId: uuid('actor_user_id').references(() => profiles.id, { onDelete: 'set null' }),
    activityType: text('activity_type').notNull(), // shared | permission_changed | revoked | link_created | link_accessed | downloaded | copied
    metadata: jsonb('metadata').$type<Record<string, unknown>>(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_share_activity_share').on(table.shareId)],
);

export const fileComments = pgTable(
  'file_comments',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    fileId: uuid('file_id')
      .notNull()
      .references(() => files.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    commentText: text('comment_text').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_file_comments_file').on(table.fileId, table.createdAt)],
);

export const fileAccessRequests = pgTable(
  'file_access_requests',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    resourceType: text('resource_type').notNull(), // file | folder
    resourceId: uuid('resource_id').notNull(),
    ownerId: uuid('owner_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    requesterId: uuid('requester_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    requestedPermission: text('requested_permission').notNull(), // commenter | editor
    requestMessage: text('request_message'),
    requestStatus: text('request_status').notNull().default('pending'), // pending | approved | rejected
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    reviewedAt: timestamp('reviewed_at', { withTimezone: true }),
  },
  (table) => [index('idx_access_requests_owner').on(table.ownerId, table.requestStatus)],
);

// ============================================================================
// F. RECYCLE BIN & DELETION JOBS
// ============================================================================

export const recycleBin = pgTable(
  'recycle_bin',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    resourceType: text('resource_type').notNull(), // file | folder
    resourceId: uuid('resource_id').notNull(),
    originalParentId: uuid('original_parent_id'),
    deletedAt: timestamp('deleted_at', { withTimezone: true }).defaultNow().notNull(),
    permanentDeletionAt: timestamp('permanent_deletion_at', { withTimezone: true }).notNull(),
    restoredAt: timestamp('restored_at', { withTimezone: true }),
  },
  (table) => [index('idx_recycle_bin_user').on(table.userId, table.restoredAt)],
);

export const deletionJobs = pgTable('deletion_jobs', {
  id: uuid('id').defaultRandom().primaryKey(),
  userId: uuid('user_id')
    .notNull()
    .references(() => profiles.id, { onDelete: 'cascade' }),
  resourceType: text('resource_type').notNull(),
  resourceId: uuid('resource_id').notNull(),
  jobStatus: text('job_status').notNull().default('scheduled'), // scheduled | processing | completed | failed
  scheduledAt: timestamp('scheduled_at', { withTimezone: true }).defaultNow().notNull(),
  completedAt: timestamp('completed_at', { withTimezone: true }),
});

// ============================================================================
// G. SUBSCRIPTION PLANS & MANUAL PAYMENT VERIFICATION (BDT)
// ============================================================================

export const subscriptionPlans = pgTable(
  'subscription_plans',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    slug: text('slug').notNull().unique(),
    name: text('name').notNull(),
    tagline: text('tagline').notNull().default(''),
    description: text('description').notNull().default(''),
    storageBytes: bigint('storage_bytes', { mode: 'number' }).notNull(),
    priceBdt: integer('price_bdt').notNull(),
    promoPriceBdt: integer('promo_price_bdt'),
    offerStartsAt: timestamp('offer_starts_at', { withTimezone: true }),
    offerEndsAt: timestamp('offer_ends_at', { withTimezone: true }),
    billingDurationDays: integer('billing_duration_days').notNull().default(30),
    purchaseLimitPerUser: integer('purchase_limit_per_user'),
    displayOrder: integer('display_order').notNull().default(1),
    status: text('status').notNull().default('published'), // draft | published | archived
    isActive: boolean('is_active').notNull().default(true),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_subscription_plans_status').on(table.status, table.isActive, table.displayOrder)],
);

export const subscriptionPlanVersions = pgTable(
  'subscription_plan_versions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    planId: uuid('plan_id')
      .notNull()
      .references(() => subscriptionPlans.id, { onDelete: 'cascade' }),
    versionNumber: integer('version_number').notNull(),
    nameSnapshot: text('name_snapshot').notNull(),
    storageBytesSnapshot: bigint('storage_bytes_snapshot', { mode: 'number' }).notNull(),
    priceBdtSnapshot: integer('price_bdt_snapshot').notNull(),
    billingDurationDaysSnapshot: integer('billing_duration_days_snapshot').notNull(),
    featuresSnapshot: jsonb('features_snapshot').$type<string[]>().notNull().default([]),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex('idx_plan_versions_unique').on(table.planId, table.versionNumber)],
);

export const subscriptionFeatures = pgTable('subscription_features', {
  id: uuid('id').defaultRandom().primaryKey(),
  planId: uuid('plan_id')
    .notNull()
    .references(() => subscriptionPlans.id, { onDelete: 'cascade' }),
  featureText: text('feature_text').notNull(),
  displayOrder: integer('display_order').notNull().default(1),
});

export const paymentMethods = pgTable('payment_methods', {
  id: uuid('id').defaultRandom().primaryKey(),
  code: text('code').notNull().unique(), // bkash | nagad | rocket | pathaopay | cellfin | muktopay | tallypay
  displayName: text('display_name').notNull(),
  receivingNumber: text('receiving_number').notNull(),
  accountType: text('account_type').notNull().default('Merchant / Personal'),
  instructions: text('instructions').notNull(),
  isActive: boolean('is_active').notNull().default(true),
  displayOrder: integer('display_order').notNull().default(1),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

export const subscriptionApplications = pgTable(
  'subscription_applications',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    planId: uuid('plan_id')
      .notNull()
      .references(() => subscriptionPlans.id),
    planVersionId: uuid('plan_version_id')
      .notNull()
      .references(() => subscriptionPlanVersions.id),
    paymentMethodCode: text('payment_method_code').notNull(),
    submittedAmountBdt: integer('submitted_amount_bdt').notNull(),
    transactionId: text('transaction_id').notNull(),
    senderNumber: text('sender_number').notNull(),
    evidenceFileId: uuid('evidence_file_id'),
    evidenceNotes: text('evidence_notes'),
    status: text('status').notNull().default('pending'), // pending | approved | rejected
    rejectionReason: text('rejection_reason'),
    reviewedBy: text('reviewed_by'),
    reviewedAt: timestamp('reviewed_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('idx_sub_apps_status').on(table.status, table.createdAt),
    index('idx_sub_apps_txid').on(table.transactionId),
    index('idx_sub_apps_user').on(table.userId),
  ],
);

export const paymentTransactions = pgTable(
  'payment_transactions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    applicationId: uuid('application_id')
      .notNull()
      .unique()
      .references(() => subscriptionApplications.id),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id),
    transactionId: text('transaction_id').notNull(),
    paymentMethodCode: text('payment_method_code').notNull(),
    amountBdt: integer('amount_bdt').notNull(),
    status: text('status').notNull().default('verified'), // verified | reversed
    verifiedBy: text('verified_by').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex('idx_payment_tx_method_txid_unique').on(table.paymentMethodCode, table.transactionId),
  ],
);

export const userSubscriptions = pgTable(
  'user_subscriptions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    planId: uuid('plan_id')
      .notNull()
      .references(() => subscriptionPlans.id),
    planVersionId: uuid('plan_version_id')
      .notNull()
      .references(() => subscriptionPlanVersions.id),
    applicationId: uuid('application_id').references(() => subscriptionApplications.id),
    planNameSnapshot: text('plan_name_snapshot').notNull(),
    priceBdtSnapshot: integer('price_bdt_snapshot').notNull(),
    storageBytesSnapshot: bigint('storage_bytes_snapshot', { mode: 'number' }).notNull(),
    status: text('status').notNull().default('active'), // active | expired | cancelled
    startsAt: timestamp('starts_at', { withTimezone: true }).defaultNow().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_user_subs_user_status').on(table.userId, table.status, table.expiresAt)],
);

export const subscriptionPlanAuditLogs = pgTable('subscription_plan_audit_logs', {
  id: uuid('id').defaultRandom().primaryKey(),
  planId: uuid('plan_id')
    .notNull()
    .references(() => subscriptionPlans.id, { onDelete: 'cascade' }),
  adminId: text('admin_id').notNull(),
  action: text('action').notNull(),
  previousState: jsonb('previous_state'),
  newState: jsonb('new_state'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

// ============================================================================
// H. SUPER ADMIN, AUDIT LOGS, SECURITY, MONITORING, SUPPORT & BACKUPS
// ============================================================================

export const adminAccounts = pgTable(
  'admin_accounts',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    profileId: uuid('profile_id').references(() => profiles.id, { onDelete: 'set null' }),
    phoneNumber: text('phone_number').notNull().unique(),
    fullName: text('full_name').notNull(),
    passcodeHash: text('passcode_hash').notNull(),
    roleName: text('role_name').notNull().default('Administrator'), // Super Admin | Administrator | Finance Admin | Storage Admin | Security Admin | Support Admin | Read-only Auditor
    mfaEnabled: boolean('mfa_enabled').notNull().default(false),
    totpSecret: text('totp_secret'),
    failedAttempts: integer('failed_attempts').notNull().default(0),
    lockedUntil: timestamp('locked_until', { withTimezone: true }),
    status: text('status').notNull().default('active'), // active | suspended | revoked
    lastLoginAt: timestamp('last_login_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_admin_accounts_phone').on(table.phoneNumber)],
);

export const adminSessions = pgTable(
  'admin_sessions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    adminId: uuid('admin_id')
      .notNull()
      .references(() => adminAccounts.id, { onDelete: 'cascade' }),
    tokenHash: text('token_hash').notNull().unique(),
    ipAddress: text('ip_address').notNull(),
    deviceInfo: text('device_info'),
    reauthAt: timestamp('reauth_at', { withTimezone: true }).defaultNow().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_admin_sessions_admin').on(table.adminId, table.revokedAt)],
);

export const adminAuditLogs = pgTable(
  'admin_audit_logs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    adminId: text('admin_id').notNull(),
    adminRole: text('admin_role').notNull(),
    actionPerformed: text('action_performed').notNull(),
    targetTable: text('target_table').notNull(),
    targetRecordId: text('target_record_id').notNull(),
    previousValue: jsonb('previous_value'),
    newValue: jsonb('new_value'),
    requestIp: text('request_ip').notNull(),
    sessionId: text('session_id'),
    resultStatus: text('result_status').notNull().default('success'), // success | failed | denied
    details: text('details'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_admin_audit_created').on(table.createdAt)],
);

export const securityAlerts = pgTable(
  'security_alerts',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    alertType: text('alert_type').notNull(), // failed_login | ip_conflict | duplicate_txid | upload_abuse | rate_limit | privilege_change
    severity: text('severity').notNull().default('medium'), // low | medium | high | critical
    userId: uuid('user_id').references(() => profiles.id, { onDelete: 'set null' }),
    observedIp: text('observed_ip'),
    title: text('title').notNull(),
    description: text('description').notNull(),
    status: text('status').notNull().default('open'), // open | investigating | resolved | dismissed
    resolvedBy: text('resolved_by'),
    resolvedAt: timestamp('resolved_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_security_alerts_status').on(table.status, table.createdAt)],
);

export const systemSettings = pgTable('system_settings', {
  settingKey: text('setting_key').primaryKey(),
  settingValue: text('setting_value').notNull(),
  category: text('category').notNull().default('general'),
  description: text('description').notNull().default(''),
  updatedBy: text('updated_by'),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

export const systemAnnouncements = pgTable('system_announcements', {
  id: uuid('id').defaultRandom().primaryKey(),
  title: text('title').notNull(),
  body: text('body').notNull(),
  noticeType: text('notice_type').notNull().default('announcement'), // announcement | maintenance | security | interruption
  targetGroup: text('target_group').notNull().default('all'), // all | paid | free
  isActive: boolean('is_active').notNull().default(true),
  startsAt: timestamp('starts_at', { withTimezone: true }).defaultNow().notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }),
  createdBy: text('created_by').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const notifications = pgTable(
  'notifications',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    title: text('title').notNull(),
    message: text('message').notNull(),
    category: text('category').notNull().default('system'), // system | payment | security | share | storage
    isRead: boolean('is_read').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_notifications_user').on(table.userId, table.isRead, table.createdAt)],
);

export const supportTickets = pgTable(
  'support_tickets',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    ticketCode: text('ticket_code').notNull().unique(),
    userId: uuid('user_id')
      .notNull()
      .references(() => profiles.id, { onDelete: 'cascade' }),
    subject: text('subject').notNull(),
    category: text('category').notNull().default('general'), // general | storage | payment | ip_recovery | security
    priority: text('priority').notNull().default('normal'), // low | normal | high | urgent
    status: text('status').notNull().default('open'), // open | in_progress | waiting_user | resolved | closed
    assignedAdminId: uuid('assigned_admin_id').references(() => adminAccounts.id, { onDelete: 'set null' }),
    internalNotes: text('internal_notes'),
    firstResponseAt: timestamp('first_response_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_support_tickets_status').on(table.status, table.priority, table.createdAt)],
);

export const supportTicketMessages = pgTable(
  'support_ticket_messages',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    ticketId: uuid('ticket_id')
      .notNull()
      .references(() => supportTickets.id, { onDelete: 'cascade' }),
    senderType: text('sender_type').notNull(), // user | admin
    senderId: text('sender_id').notNull(),
    senderName: text('sender_name').notNull(),
    messageText: text('message_text').notNull(),
    isInternal: boolean('is_internal').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('idx_ticket_messages_ticket').on(table.ticketId, table.createdAt)],
);

export const systemHealthSnapshots = pgTable('system_health_snapshots', {
  id: uuid('id').defaultRandom().primaryKey(),
  dbStatus: text('db_status').notNull(),
  dbLatencyMs: integer('db_latency_ms').notNull(),
  storageStatus: text('storage_status').notNull(),
  storageProvider: text('storage_provider').notNull(),
  apiStatus: text('api_status').notNull(),
  activeUploads: integer('active_uploads').notNull().default(0),
  recordedAt: timestamp('recorded_at', { withTimezone: true }).defaultNow().notNull(),
});

export const backupHistory = pgTable('backup_history', {
  id: uuid('id').defaultRandom().primaryKey(),
  backupTarget: text('backup_target').notNull(), // database | object_storage
  backupType: text('backup_type').notNull().default('scheduled'), // scheduled | manual | restore_drill
  status: text('status').notNull(), // verified | failed | in_progress | unconfigured
  providerRef: text('provider_ref'),
  sizeBytes: bigint('size_bytes', { mode: 'number' }).notNull().default(0),
  checksum: text('checksum'),
  notes: text('notes'),
  triggeredBy: text('triggered_by').notNull(),
  startedAt: timestamp('started_at', { withTimezone: true }).defaultNow().notNull(),
  completedAt: timestamp('completed_at', { withTimezone: true }),
});

export const backgroundJobs = pgTable('background_jobs', {
  id: uuid('id').defaultRandom().primaryKey(),
  jobType: text('job_type').notNull(), // storage_reconcile | cleanup_expired_uploads | recycle_bin_purge | backup_verify
  jobStatus: text('job_status').notNull().default('completed'), // queued | running | completed | failed
  payload: jsonb('payload').$type<Record<string, unknown>>(),
  resultSummary: jsonb('result_summary').$type<Record<string, unknown>>(),
  errorMessage: text('error_message'),
  retryCount: integer('retry_count').notNull().default(0),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  completedAt: timestamp('completed_at', { withTimezone: true }),
});
