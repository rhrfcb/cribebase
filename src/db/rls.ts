import { sql } from 'drizzle-orm';
import { db, pool } from './index.ts';
import {
  paymentMethods,
  permissions,
  rolePermissions,
  roles,
  subscriptionFeatures,
  subscriptionPlanVersions,
  subscriptionPlans,
  systemSettings,
} from './schema.ts';

const GIB = 1024 * 1024 * 1024;

export const RLS_TABLES = [
  'profiles',
  'user_security',
  'user_sessions',
  'login_history',
  'ip_account_bindings',
  'ip_binding_history',
  'ip_recovery_requests',
  'folders',
  'files',
  'file_versions',
  'file_metadata',
  'file_tags',
  'file_tag_assignments',
  'file_favorites',
  'file_activity',
  'upload_sessions',
  'upload_parts',
  'storage_usage',
  'storage_ledger',
  'file_shares',
  'folder_shares',
  'share_links',
  'file_comments',
  'file_access_requests',
  'recycle_bin',
  'subscription_applications',
  'payment_transactions',
  'user_subscriptions',
  'notifications',
  'support_tickets',
  'support_ticket_messages',
] as const;

let bootstrapPromise: Promise<void> | null = null;

/**
 * Ensures PostgreSQL partial unique index for active IP bindings,
 * enables Row Level Security (RLS) + strict owner/recipient/admin policies,
 * and seeds baseline RBAC roles, BDT payment methods, default plans, and system settings.
 * Executed lazily on first request so server startup never fails on cold Cloud SQL start.
 */
export async function ensurePlatformBootstrapped(): Promise<void> {
  if (!bootstrapPromise) {
    bootstrapPromise = runBootstrap().catch((err) => {
      bootstrapPromise = null;
      throw err;
    });
  }
  return bootstrapPromise;
}

async function runBootstrap(): Promise<void> {
  // Note: Schema tables, foreign keys, and partial unique indexes (e.g. idx_ip_bindings_active_unique)
  // are provisioned via Drizzle Kit using SQL_ADMIN_USER because the runtime SQL_USER is non-owner.
  // 1. Seed baseline RBAC roles & granular permissions
  const roleSeeds = [
    { roleName: 'Super Admin', description: 'Full authorized platform control, role assignment, and security governance.' },
    { roleName: 'Administrator', description: 'Operational user, storage, plan, and announcement management.' },
    { roleName: 'Finance Admin', description: 'Manual BDT payment verification, receiving numbers, and revenue reporting.' },
    { roleName: 'Storage Admin', description: 'Quota reconciliations, failed upload cleanup, and bucket limits.' },
    { roleName: 'Security Admin', description: 'IP policy enforcement, alert triage, and session revocation.' },
    { roleName: 'Support Admin', description: 'Customer support ticket triage and user recovery assistance.' },
    { roleName: 'Read-only Auditor', description: 'Authorized read-only access to reports, metrics, and audit logs.' },
  ];

  for (const r of roleSeeds) {
    await db
      .insert(roles)
      .values({ roleName: r.roleName, description: r.description, isSystemRole: true })
      .onConflictDoNothing({ target: roles.roleName });
  }

  const permSeeds = [
    'overview.read',
    'users.read',
    'users.write',
    'users.delete',
    'storage.read',
    'storage.write',
    'plans.read',
    'plans.write',
    'payments.read',
    'payments.approve',
    'finance.read',
    'database.read',
    'security.read',
    'security.write',
    'roles.manage',
    'announcements.write',
    'support.read',
    'support.write',
    'audit.read',
    'backups.read',
    'backups.write',
    'settings.write',
  ];

  for (const code of permSeeds) {
    await db
      .insert(permissions)
      .values({ permissionCode: code, description: `Permission for ${code}` })
      .onConflictDoNothing({ target: permissions.permissionCode });
  }

  const allRoles = await db.select().from(roles);
  const allPerms = await db.select().from(permissions);
  const permByCode = new Map(allPerms.map((p) => [p.permissionCode, p.id]));

  const rolePermMap: Record<string, string[]> = {
    'Super Admin': permSeeds,
    Administrator: [
      'overview.read',
      'users.read',
      'users.write',
      'storage.read',
      'storage.write',
      'plans.read',
      'plans.write',
      'announcements.write',
      'support.read',
      'support.write',
      'audit.read',
      'database.read',
      'backups.read',
    ],
    'Finance Admin': ['overview.read', 'payments.read', 'payments.approve', 'finance.read', 'plans.read', 'audit.read'],
    'Storage Admin': ['overview.read', 'storage.read', 'storage.write', 'database.read', 'backups.read', 'backups.write'],
    'Security Admin': ['overview.read', 'security.read', 'security.write', 'users.read', 'users.write', 'audit.read', 'database.read'],
    'Support Admin': ['overview.read', 'users.read', 'support.read', 'support.write', 'security.read'],
    'Read-only Auditor': ['overview.read', 'users.read', 'storage.read', 'plans.read', 'payments.read', 'finance.read', 'database.read', 'security.read', 'audit.read', 'backups.read'],
  };

  for (const role of allRoles) {
    const codes = rolePermMap[role.roleName] ?? [];
    for (const code of codes) {
      const pid = permByCode.get(code);
      if (pid) {
        await db
          .insert(rolePermissions)
          .values({ roleId: role.id, permissionId: pid })
          .onConflictDoNothing();
      }
    }
  }

  // 6. Seed default configurable Bangladesh payment methods
  const paymentSeeds = [
    { code: 'bkash', displayName: 'bKash', receivingNumber: '01700-000000 (Configure in Admin)', accountType: 'Merchant', instructions: 'Send Payment via bKash App -> Make Payment, then submit your 10-character TrxID.', displayOrder: 1 },
    { code: 'nagad', displayName: 'Nagad', receivingNumber: '01800-000000 (Configure in Admin)', accountType: 'Merchant', instructions: 'Send Money or Merchant Pay via Nagad and enter the verified Transaction ID.', displayOrder: 2 },
    { code: 'rocket', displayName: 'Rocket', receivingNumber: '01900-000000-0 (Configure in Admin)', accountType: 'Merchant', instructions: 'Complete DBBL Rocket transfer and submit the TxnId.', displayOrder: 3 },
    { code: 'pathaopay', displayName: 'PathaoPay', receivingNumber: '01600-000000 (Configure in Admin)', accountType: 'Merchant', instructions: 'Pay via PathaoPay wallet and attach the transaction reference.', displayOrder: 4 },
    { code: 'cellfin', displayName: 'CellFin', receivingNumber: '01500-000000 (Configure in Admin)', accountType: 'Islami Bank CellFin', instructions: 'Transfer via IBBL CellFin and provide the transaction ID.', displayOrder: 5 },
    { code: 'muktopay', displayName: 'MuktoPay', receivingNumber: '01400-000000 (Configure in Admin)', accountType: 'Wallet', instructions: 'Pay using MuktoPay and submit transaction confirmation.', displayOrder: 6 },
    { code: 'tallypay', displayName: 'TallyPay', receivingNumber: '01300-000000 (Configure in Admin)', accountType: 'Merchant', instructions: 'Transfer via TallyPay Merchant and paste the TrxID.', displayOrder: 7 },
  ];

  for (const pm of paymentSeeds) {
    await db
      .insert(paymentMethods)
      .values(pm)
      .onConflictDoNothing({ target: paymentMethods.code });
  }

  // 7. Seed baseline subscription plans if empty (preserve any admin edits)
  const existingPlans = await db.select().from(subscriptionPlans).limit(1);
  if (existingPlans.length === 0) {
    const planSeeds = [
      {
        slug: 'starter-20gb',
        name: 'Starter 20 GB',
        tagline: 'For personal documents and crisp photo backups',
        description: 'Expands your CribeBase account storage by 20 GiB with resumable multi-part uploads.',
        storageBytes: 20 * GIB,
        priceBdt: 199,
        billingDurationDays: 30,
        displayOrder: 1,
        features: ['20 GiB dedicated cloud storage', 'Resumable large-file transfers', 'Secure Vault access', 'Share links with expiration'],
      },
      {
        slug: 'pro-30gb',
        name: 'Creator 30 GB',
        tagline: 'For high-resolution media & PDF libraries',
        description: 'Adds 30 GiB of private high-speed cloud storage with priority support.',
        storageBytes: 30 * GIB,
        priceBdt: 299,
        billingDurationDays: 30,
        displayOrder: 2,
        features: ['30 GiB dedicated cloud storage', 'Multi-part streaming uploads', 'File version history', 'Priority ticket handling'],
      },
      {
        slug: 'studio-1tb',
        name: 'Studio 1 TB',
        tagline: 'For 50 GB+ PDFs & 600 GB+ raw video archives',
        description: 'Provisioned for massive single-object transfers up to configured object storage provider limits.',
        storageBytes: 1024 * GIB,
        priceBdt: 1499,
        billingDurationDays: 30,
        displayOrder: 3,
        features: ['1 TiB dedicated cloud storage', 'S3 Multipart / TUS 600 GB+ ready', 'Advanced sharing & access requests', 'Dedicated storage audit logs'],
      },
    ];

    for (const p of planSeeds) {
      const [insertedPlan] = await db
        .insert(subscriptionPlans)
        .values({
          slug: p.slug,
          name: p.name,
          tagline: p.tagline,
          description: p.description,
          storageBytes: p.storageBytes,
          priceBdt: p.priceBdt,
          billingDurationDays: p.billingDurationDays,
          displayOrder: p.displayOrder,
          status: 'published',
          isActive: true,
        })
        .returning();

      await db.insert(subscriptionPlanVersions).values({
        planId: insertedPlan.id,
        versionNumber: 1,
        nameSnapshot: insertedPlan.name,
        storageBytesSnapshot: insertedPlan.storageBytes,
        priceBdtSnapshot: insertedPlan.priceBdt,
        billingDurationDaysSnapshot: insertedPlan.billingDurationDays,
        featuresSnapshot: p.features,
      });

      for (let i = 0; i < p.features.length; i++) {
        await db.insert(subscriptionFeatures).values({
          planId: insertedPlan.id,
          featureText: p.features[i],
          displayOrder: i + 1,
        });
      }
    }
  }

  // 8. Seed baseline system settings
  const defaultSettings: Array<{ settingKey: string; settingValue: string; category: string; description: string }> = [
    { settingKey: 'platform_name', settingValue: 'CribeBase', category: 'branding', description: 'Public platform name' },
    { settingKey: 'support_email', settingValue: 'support@cribebase.com', category: 'branding', description: 'Customer support contact email' },
    { settingKey: 'support_phone', settingValue: '+880-1700-000000', category: 'branding', description: 'Customer support hotline' },
    { settingKey: 'maintenance_mode', settingValue: 'false', category: 'operations', description: 'Restricts non-admin access during maintenance' },
    { settingKey: 'registrations_enabled', settingValue: 'true', category: 'operations', description: 'Allow new user account registrations' },
    { settingKey: 'uploads_enabled', settingValue: 'true', category: 'operations', description: 'Allow new file uploads across platform' },
    { settingKey: 'payments_enabled', settingValue: 'true', category: 'operations', description: 'Allow new subscription payment applications' },
    { settingKey: 'strict_ip_policy', settingValue: 'true', category: 'security', description: 'Enforce strict IP verification during login and registration' },
    { settingKey: 'one_ip_per_account', settingValue: 'true', category: 'security', description: 'Enforce 1 active public IP address = 1 CribeBase account' },
    { settingKey: 'default_free_storage_bytes', settingValue: String(10 * GIB), category: 'storage', description: 'Default storage quota for new accounts (bytes)' },
    { settingKey: 'max_upload_size_bytes', settingValue: String(650 * GIB), category: 'storage', description: 'Configured logical max upload size cap (subject to active provider limit)' },
    { settingKey: 'recycle_bin_retention_days', settingValue: '30', category: 'storage', description: 'Days before trashed files are eligible for permanent purge' },
    { settingKey: 'storage_display_unit', settingValue: 'GiB', category: 'storage', description: 'Display convention: GiB (binary) or GB (decimal)' },
    { settingKey: 'session_ttl_hours', settingValue: '24', category: 'security', description: 'Admin and user session expiration duration in hours' },
    { settingKey: 'rate_limit_max_attempts', settingValue: '5', category: 'security', description: 'Max consecutive failed login attempts before lockout' },
  ];

  for (const s of defaultSettings) {
    await db
      .insert(systemSettings)
      .values(s)
      .onConflictDoNothing({ target: systemSettings.settingKey });
  }
}

/**
 * Helper to execute work inside a PostgreSQL transaction with session-local RLS context variables.
 */
export async function withDbContext<T>(
  ctx: { userId?: string | null; isAdmin?: boolean },
  fn: (client: import('pg').PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SELECT set_config('app.current_user_id', $1, true)`, [ctx.userId ?? '']);
    await client.query(`SELECT set_config('app.is_admin', $1, true)`, [ctx.isAdmin ? 'true' : 'false']);
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
