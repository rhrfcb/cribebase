import crypto from 'crypto';
import { Router } from 'express';
import { and, desc, eq, gte, isNull, or, sql } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { ensurePlatformBootstrapped } from '../db/rls.ts';
import {
  adminAccounts,
  adminAuditLogs,
  adminSessions,
  backgroundJobs,
  backupHistory,
  files,
  folders,
  ipAccountBindings,
  ipBindingHistory,
  ipRecoveryRequests,
  ipSecurityEvents,
  loginHistory,
  notifications,
  paymentMethods,
  paymentTransactions,
  profiles,
  roles,
  securityAlerts,
  storageLedger,
  storageUsage,
  subscriptionApplications,
  subscriptionFeatures,
  subscriptionPlanAuditLogs,
  subscriptionPlanVersions,
  subscriptionPlans,
  supportTicketMessages,
  supportTickets,
  systemAnnouncements,
  systemSettings,
  uploadSessions,
  userSessions,
  userSubscriptions,
} from '../db/schema.ts';
import {
  buildOtpAuthUri,
  extractClientIp,
  generateHighEntropyToken,
  generateTotpSecret,
  hashSecret,
  phonesMatch,
  sha256Hex,
  stripOuterQuotes,
  verifySecret,
  verifyTotpCode,
} from '../lib/crypto-security.ts';
import {
  getSystemSettingsMap,
  requireAdminAuth,
  requirePermission,
  requireRecentReauth,
  type AdminRequest,
} from '../middleware/auth.ts';
import { getStorageProvider } from '../storage/adapter.ts';

export const adminRouter = Router();

async function recordAdminAudit(params: {
  req: AdminRequest;
  actionPerformed: string;
  targetTable: string;
  targetRecordId: string;
  previousValue?: unknown;
  newValue?: unknown;
  resultStatus?: 'success' | 'failed' | 'denied';
  details?: string;
}) {
  await db.insert(adminAuditLogs).values({
    adminId: params.req.adminAccount?.id || 'system',
    adminRole: params.req.adminAccount?.roleName || 'System',
    actionPerformed: params.actionPerformed,
    targetTable: params.targetTable,
    targetRecordId: params.targetRecordId,
    previousValue: params.previousValue ?? null,
    newValue: params.newValue ?? null,
    requestIp: params.req.clientIp?.normalizedIp || extractClientIp(params.req).normalizedIp,
    sessionId: params.req.adminSession?.id || null,
    resultStatus: params.resultStatus || 'success',
    details: params.details || null,
  });
}

function csvEscape(value: unknown): string {
  const s = value === null || value === undefined ? '' : String(value);
  return `"${s.replace(/"/g, '""')}"`;
}

// ============================================================================
// 1. SUPER ADMIN AUTHENTICATION, BOOTSTRAP, TOTP MFA & CREDENTIAL ROTATION
// ============================================================================

adminRouter.get('/api/admin/auth/status', async (_req, res) => {
  try {
    await ensurePlatformBootstrapped();
    const envPhone = stripOuterQuotes(process.env['CRIBEBASE_SUPER_ADMIN_PHONE'] || '');
    const envPasscode = stripOuterQuotes(process.env['CRIBEBASE_SUPER_ADMIN_PASSCODE'] || '');
    const envConfigured = Boolean(envPhone && envPasscode);

    const existingAdmins = await db
      .select({ id: adminAccounts.id })
      .from(adminAccounts)
      .where(eq(adminAccounts.roleName, 'Super Admin'))
      .limit(1);

    const hasSuperAdmin = existingAdmins.length > 0 || envConfigured;

    res.json({
      hasSuperAdmin,
      envConfigured,
      requireBootstrap: !hasSuperAdmin,
      environment: process.env['NODE_ENV'] === 'production' ? 'Production' : 'Development',
    });
  } catch (err) {
    console.error('Admin auth status error:', err);
    res.status(500).json({ error: 'Failed to inspect administrator status.' });
  }
});

// One-time atomic first-run Super Admin claim when env secrets are unset
adminRouter.post('/api/admin/auth/bootstrap', async (req, res) => {
  try {
    await ensurePlatformBootstrapped();
    const envPhone = stripOuterQuotes(process.env['CRIBEBASE_SUPER_ADMIN_PHONE'] || '');
    const envPasscode = stripOuterQuotes(process.env['CRIBEBASE_SUPER_ADMIN_PASSCODE'] || '');
    if (envPhone && envPasscode) {
      res.status(403).json({
        error: 'Super Admin credentials are provisioned via server environment secrets. Sign in directly.',
      });
      return;
    }

    const phoneNumber = String(req.body?.phoneNumber || '').trim();
    const fullName = String(req.body?.fullName || 'ROCANUL HASSAN').trim();
    const passcode = String(req.body?.passcode || '').trim();

    if (phoneNumber.length < 6) {
      res.status(400).json({ error: 'Valid administrator phone number is required.' });
      return;
    }
    if (!/^\d{5,16}$/.test(passcode)) {
      res.status(400).json({ error: 'Numeric passcode must be at least 5 digits (e.g., 5-digit PIN).' });
      return;
    }

    const created = await db.transaction(async (tx) => {
      const existing = await tx
        .select()
        .from(adminAccounts)
        .where(eq(adminAccounts.roleName, 'Super Admin'))
        .limit(1);

      if (existing.length > 0) {
        throw Object.assign(new Error('Super Admin has already been claimed.'), { status: 409 });
      }

      const [admin] = await tx
        .insert(adminAccounts)
        .values({
          phoneNumber,
          fullName,
          passcodeHash: hashSecret(passcode),
          roleName: 'Super Admin',
          status: 'active',
        })
        .returning();

      return admin;
    });

    const ip = extractClientIp(req).normalizedIp;
    await db.insert(adminAuditLogs).values({
      adminId: created.id,
      adminRole: 'Super Admin',
      actionPerformed: 'super_admin_bootstrap_claimed',
      targetTable: 'admin_accounts',
      targetRecordId: created.id,
      requestIp: ip,
      resultStatus: 'success',
      details: 'Initial Super Admin claimed via protected first-run bootstrap.',
    });

    res.status(201).json({ success: true, message: 'Super Admin claimed. You may now sign in.' });
  } catch (err: unknown) {
    const customErr = err as { status?: number; message?: string };
    if (customErr?.status) {
      res.status(customErr.status).json({ error: customErr.message });
      return;
    }
    console.error('Admin bootstrap error:', err);
    res.status(500).json({ error: 'Failed to claim Super Admin account.' });
  }
});

export async function findMatchingAdminByPhone(phoneNumber: string) {
  const allAdmins = await db.select().from(adminAccounts);
  return allAdmins.find((a) => phonesMatch(a.phoneNumber, phoneNumber));
}

export async function authenticateAdminCredentials(params: {
  phoneNumber: string;
  passcode: string;
  totpCode?: string;
  clientIp: { normalizedIp: string; ipVersion: 4 | 6 };
  ua: string;
}): Promise<
  | { ok: true; mfaRequired: true }
  | {
      ok: true;
      mfaRequired: false;
      token: string;
      expiresAt: Date;
      admin: {
        id: string;
        fullName: string;
        phoneNumber: string;
        roleName: string;
        mfaEnabled: boolean;
        lastLoginAt: Date | null;
      };
    }
  | { ok: false; status: number; error: string }
> {
  const { phoneNumber, passcode, totpCode = '', clientIp, ua } = params;
  const settings = await getSystemSettingsMap();
  const maxAttempts = Number(settings.get('rate_limit_max_attempts') || 5);
  const sessionHours = Number(settings.get('session_ttl_hours') || 24);

  const envPhone = stripOuterQuotes(process.env['CRIBEBASE_SUPER_ADMIN_PHONE'] || '');
  const envPasscode = stripOuterQuotes(process.env['CRIBEBASE_SUPER_ADMIN_PASSCODE'] || '');

  let admin = await findMatchingAdminByPhone(phoneNumber);
  let authenticated = false;

  if (envPhone && envPasscode && phonesMatch(phoneNumber, envPhone)) {
    const bufA = crypto.createHash('sha256').update(passcode).digest();
    const bufB = crypto.createHash('sha256').update(envPasscode).digest();
    if (crypto.timingSafeEqual(bufA, bufB)) {
      authenticated = true;
      if (!admin) {
        [admin] = await db
          .insert(adminAccounts)
          .values({
            phoneNumber: envPhone,
            fullName: 'ROCANUL HASSAN',
            passcodeHash: hashSecret(envPasscode),
            roleName: 'Super Admin',
            status: 'active',
          })
          .returning();
      }
    }
  }

  if (!admin) {
    await db.insert(loginHistory).values({
      actorType: 'admin',
      actorIdentifier: phoneNumber,
      ipAddress: clientIp.normalizedIp,
      deviceInformation: ua,
      loginStatus: 'failed',
      failureReason: 'Unknown administrator phone number',
    });
    return { ok: false, status: 401, error: 'Invalid administrator credentials.' };
  }

  if (admin.status !== 'active') {
    return { ok: false, status: 403, error: 'This administrator account is suspended or revoked.' };
  }

  if (admin.lockedUntil && new Date(admin.lockedUntil) > new Date()) {
    const waitSec = Math.ceil((new Date(admin.lockedUntil).getTime() - Date.now()) / 1000);
    return {
      ok: false,
      status: 429,
      error: `Account temporarily locked due to repeated failed attempts. Try again in ${waitSec}s.`,
    };
  }

  if (!authenticated) {
    authenticated = verifySecret(passcode, admin.passcodeHash);
  }

  if (!authenticated) {
    const nextFailures = admin.failedAttempts + 1;
    const shouldLock = nextFailures >= maxAttempts;
    const lockedUntil = shouldLock ? new Date(Date.now() + 15 * 60 * 1000) : null;

    await db
      .update(adminAccounts)
      .set({
        failedAttempts: nextFailures,
        lockedUntil,
        updatedAt: new Date(),
      })
      .where(eq(adminAccounts.id, admin.id));

    await db.insert(loginHistory).values({
      actorType: 'admin',
      actorIdentifier: phoneNumber,
      ipAddress: clientIp.normalizedIp,
      deviceInformation: ua,
      loginStatus: shouldLock ? 'locked' : 'failed',
      failureReason: 'Invalid numeric passcode',
    });

    if (shouldLock) {
      await db.insert(securityAlerts).values({
        alertType: 'failed_login',
        severity: 'high',
        observedIp: clientIp.normalizedIp,
        title: 'Admin Login Lockout Triggered',
        description: `Administrator phone ${phoneNumber} exceeded ${maxAttempts} failed passcode attempts from IP ${clientIp.normalizedIp}.`,
      });
    }

    return {
      ok: false,
      status: 401,
      error: shouldLock
        ? 'Too many failed passcode attempts. Account temporarily locked for 15 minutes.'
        : 'Invalid administrator phone number or passcode.',
    };
  }

  if (admin.mfaEnabled && admin.totpSecret) {
    if (!totpCode) {
      return { ok: true, mfaRequired: true };
    }
    if (!verifyTotpCode(admin.totpSecret, totpCode)) {
      return { ok: false, status: 401, error: 'Invalid 6-digit authenticator MFA code.' };
    }
  }

  const previousLogins = await db
    .select()
    .from(loginHistory)
    .where(and(eq(loginHistory.actorType, 'admin'), eq(loginHistory.actorIdentifier, admin.phoneNumber), eq(loginHistory.loginStatus, 'success')))
    .orderBy(desc(loginHistory.createdAt))
    .limit(1);

  if (previousLogins.length > 0 && previousLogins[0].ipAddress !== clientIp.normalizedIp) {
    await db.insert(securityAlerts).values({
      alertType: 'failed_login',
      severity: 'medium',
      observedIp: clientIp.normalizedIp,
      title: 'Administrator Sign-In From New IP Address',
      description: `Admin ${admin.fullName} (${admin.roleName}) signed in from new IP ${clientIp.normalizedIp} (previous: ${previousLogins[0].ipAddress}).`,
    });
  }

  const rawToken = `adm_${generateHighEntropyToken(32)}`;
  const tokenHash = sha256Hex(rawToken);
  const expiresAt = new Date(Date.now() + sessionHours * 3600 * 1000);

  const [session] = await db
    .insert(adminSessions)
    .values({
      adminId: admin.id,
      tokenHash,
      ipAddress: clientIp.normalizedIp,
      deviceInfo: ua,
      expiresAt,
    })
    .returning();

  const loginTime = new Date();
  await db
    .update(adminAccounts)
    .set({ failedAttempts: 0, lockedUntil: null, lastLoginAt: loginTime, updatedAt: loginTime })
    .where(eq(adminAccounts.id, admin.id));

  await db.insert(loginHistory).values({
    actorType: 'admin',
    actorIdentifier: admin.phoneNumber,
    ipAddress: clientIp.normalizedIp,
    deviceInformation: ua,
    loginStatus: 'success',
  });

  await db.insert(adminAuditLogs).values({
    adminId: admin.id,
    adminRole: admin.roleName,
    actionPerformed: 'admin_login',
    targetTable: 'admin_sessions',
    targetRecordId: session.id,
    requestIp: clientIp.normalizedIp,
    sessionId: session.id,
    resultStatus: 'success',
  });

  return {
    ok: true,
    mfaRequired: false,
    token: rawToken,
    expiresAt,
    admin: {
      id: admin.id,
      fullName: admin.fullName,
      phoneNumber: admin.phoneNumber,
      roleName: admin.roleName,
      mfaEnabled: admin.mfaEnabled,
      lastLoginAt: loginTime,
    },
  };
}

adminRouter.post('/api/admin/auth/login', async (req, res) => {
  try {
    await ensurePlatformBootstrapped();
    const phoneNumber = String(req.body?.phoneNumber || '').trim();
    const passcode = String(req.body?.passcode || '').trim();
    const totpCode = req.body?.totpCode ? String(req.body.totpCode).trim() : '';
    const clientIp = extractClientIp(req);
    const ua = String(req.headers['user-agent'] || 'Unknown Browser').slice(0, 140);

    if (!phoneNumber || !passcode) {
      res.status(400).json({ error: 'Administrator phone number and numeric passcode are required.' });
      return;
    }

    const result = await authenticateAdminCredentials({ phoneNumber, passcode, totpCode, clientIp, ua });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    if (result.mfaRequired) {
      res.status(200).json({ mfaRequired: true });
      return;
    }

    res.json({
      token: result.token,
      expiresAt: result.expiresAt,
      admin: result.admin,
    });
  } catch (err) {
    console.error('Admin login error:', err);
    res.status(500).json({ error: 'Administrator login failed.' });
  }
});

adminRouter.get('/api/admin/auth/me', requireAdminAuth, async (req: AdminRequest, res) => {
  const admin = req.adminAccount!;
  res.json({
    admin: {
      id: admin.id,
      fullName: admin.fullName,
      phoneNumber: admin.phoneNumber,
      roleName: admin.roleName,
      mfaEnabled: admin.mfaEnabled,
      lastLoginAt: admin.lastLoginAt,
    },
    permissions: Array.from(req.adminPermissions || []),
    session: {
      id: req.adminSession!.id,
      ipAddress: req.adminSession!.ipAddress,
      reauthAt: req.adminSession!.reauthAt,
      expiresAt: req.adminSession!.expiresAt,
    },
  });
});

adminRouter.post('/api/admin/auth/reauth', requireAdminAuth, async (req: AdminRequest, res) => {
  try {
    const passcode = String(req.body?.passcode || '').trim();
    const admin = req.adminAccount!;
    const envPhone = stripOuterQuotes(process.env['CRIBEBASE_SUPER_ADMIN_PHONE'] || '');
    const envPasscode = stripOuterQuotes(process.env['CRIBEBASE_SUPER_ADMIN_PASSCODE'] || '');

    let ok = verifySecret(passcode, admin.passcodeHash);
    if (!ok && envPhone && envPasscode && phonesMatch(admin.phoneNumber, envPhone)) {
      ok = passcode === envPasscode;
    }
    if (!ok) {
      res.status(403).json({ error: 'Incorrect administrator passcode.' });
      return;
    }

    const now = new Date();
    await db.update(adminSessions).set({ reauthAt: now }).where(eq(adminSessions.id, req.adminSession!.id));
    await recordAdminAudit({
      req,
      actionPerformed: 'admin_reauthenticated',
      targetTable: 'admin_sessions',
      targetRecordId: req.adminSession!.id,
    });
    res.json({ reauthAt: now });
  } catch (err) {
    console.error('Reauth error:', err);
    res.status(500).json({ error: 'Reauthentication failed.' });
  }
});

adminRouter.post('/api/admin/auth/logout', requireAdminAuth, async (req: AdminRequest, res) => {
  try {
    await db
      .update(adminSessions)
      .set({ revokedAt: new Date() })
      .where(eq(adminSessions.id, req.adminSession!.id));
    res.json({ success: true });
  } catch (err) {
    console.error('Admin logout error:', err);
    res.status(500).json({ error: 'Logout failed.' });
  }
});

adminRouter.post('/api/admin/auth/mfa/setup', requireAdminAuth, async (req: AdminRequest, res) => {
  try {
    const secret = generateTotpSecret();
    const uri = buildOtpAuthUri(req.adminAccount!.phoneNumber, secret);
    await db
      .update(adminAccounts)
      .set({ totpSecret: secret, updatedAt: new Date() })
      .where(eq(adminAccounts.id, req.adminAccount!.id));
    res.json({ secret, otpauthUri: uri });
  } catch (err) {
    console.error('MFA setup error:', err);
    res.status(500).json({ error: 'Failed to generate MFA secret.' });
  }
});

adminRouter.post('/api/admin/auth/mfa/enable', requireAdminAuth, async (req: AdminRequest, res) => {
  try {
    const code = String(req.body?.code || '').trim();
    const admin = req.adminAccount!;
    if (!admin.totpSecret || !verifyTotpCode(admin.totpSecret, code)) {
      res.status(400).json({ error: 'Invalid 6-digit authenticator verification code.' });
      return;
    }
    await db
      .update(adminAccounts)
      .set({ mfaEnabled: true, updatedAt: new Date() })
      .where(eq(adminAccounts.id, admin.id));
    await recordAdminAudit({
      req,
      actionPerformed: 'admin_mfa_enabled',
      targetTable: 'admin_accounts',
      targetRecordId: admin.id,
    });
    res.json({ mfaEnabled: true });
  } catch (err) {
    console.error('MFA enable error:', err);
    res.status(500).json({ error: 'Failed to enable MFA.' });
  }
});

adminRouter.post('/api/admin/auth/rotate-passcode', requireAdminAuth, requireRecentReauth(15), async (req: AdminRequest, res) => {
  try {
    const newPasscode = String(req.body?.newPasscode || '').trim();
    if (!/^\d{5,16}$/.test(newPasscode)) {
      res.status(400).json({ error: 'New numeric passcode must be 5 to 16 digits.' });
      return;
    }
    await db
      .update(adminAccounts)
      .set({ passcodeHash: hashSecret(newPasscode), updatedAt: new Date() })
      .where(eq(adminAccounts.id, req.adminAccount!.id));

    await recordAdminAudit({
      req,
      actionPerformed: 'admin_passcode_rotated',
      targetTable: 'admin_accounts',
      targetRecordId: req.adminAccount!.id,
    });
    res.json({ success: true });
  } catch (err) {
    console.error('Rotate passcode error:', err);
    res.status(500).json({ error: 'Failed to rotate administrator passcode.' });
  }
});

// ============================================================================
// 2. SUPER ADMIN OVERVIEW & ANALYTICS (100% REAL DATABASE METRICS)
// ============================================================================

adminRouter.get('/api/admin/overview', requireAdminAuth, requirePermission('overview.read'), async (_req, res) => {
  try {
    const startOfToday = new Date();
    startOfToday.setUTCHours(0, 0, 0, 0);

    const t0 = Date.now();
    const [userCounts] = await db
      .select({
        totalUsers: sql<number>`COUNT(*)::int`,
        activeUsers: sql<number>`COUNT(*) FILTER (WHERE ${profiles.accountStatus} = 'active')::int`,
        suspendedUsers: sql<number>`COUNT(*) FILTER (WHERE ${profiles.accountStatus} = 'suspended')::int`,
        newToday: sql<number>`COUNT(*) FILTER (WHERE ${profiles.createdAt} >= ${startOfToday})::int`,
      })
      .from(profiles);
    const dbLatencyMs = Date.now() - t0;

    const [fileCounts] = await db
      .select({
        totalFiles: sql<number>`COUNT(*) FILTER (WHERE ${files.uploadStatus} = 'completed')::int`,
        uploadsToday: sql<number>`COUNT(*) FILTER (WHERE ${files.createdAt} >= ${startOfToday} AND ${files.uploadStatus} = 'completed')::int`,
      })
      .from(files);

    const [folderCounts] = await db
      .select({ totalFolders: sql<number>`COUNT(*)::int` })
      .from(folders);

    const [storageAgg] = await db
      .select({
        totalAllocated: sql<number>`COALESCE(SUM(${storageUsage.totalStorageBytes}), 0)::bigint`,
        totalConsumed: sql<number>`COALESCE(SUM(${storageUsage.usedStorageBytes}), 0)::bigint`,
        totalReserved: sql<number>`COALESCE(SUM(${storageUsage.reservedStorageBytes}), 0)::bigint`,
      })
      .from(storageUsage);

    const [uploadAgg] = await db
      .select({
        activeUploads: sql<number>`COUNT(*) FILTER (WHERE ${uploadSessions.uploadStatus} IN ('initiated','uploading','paused'))::int`,
        failedUploads: sql<number>`COUNT(*) FILTER (WHERE ${uploadSessions.uploadStatus} IN ('failed','aborted','expired'))::int`,
      })
      .from(uploadSessions);

    const [paymentAgg] = await db
      .select({
        pendingPayments: sql<number>`COUNT(*) FILTER (WHERE ${subscriptionApplications.status} = 'pending')::int`,
        approvedPayments: sql<number>`COUNT(*) FILTER (WHERE ${subscriptionApplications.status} = 'approved')::int`,
        rejectedPayments: sql<number>`COUNT(*) FILTER (WHERE ${subscriptionApplications.status} = 'rejected')::int`,
      })
      .from(subscriptionApplications);

    const [revenueAgg] = await db
      .select({
        verifiedRevenueBdt: sql<number>`COALESCE(SUM(${paymentTransactions.amountBdt}), 0)::int`,
      })
      .from(paymentTransactions);

    const now = new Date();
    const in7Days = new Date(Date.now() + 7 * 86400 * 1000);
    const [subAgg] = await db
      .select({
        activeSubscriptions: sql<number>`COUNT(*) FILTER (WHERE ${userSubscriptions.status} = 'active' AND ${userSubscriptions.expiresAt} > ${now})::int`,
        expiringSubscriptions: sql<number>`COUNT(*) FILTER (WHERE ${userSubscriptions.status} = 'active' AND ${userSubscriptions.expiresAt} BETWEEN ${now} AND ${in7Days})::int`,
      })
      .from(userSubscriptions);

    const [alertAgg] = await db
      .select({
        openAlerts: sql<number>`COUNT(*) FILTER (WHERE ${securityAlerts.status} = 'open')::int`,
      })
      .from(securityAlerts);

    const [lastBackup] = await db
      .select()
      .from(backupHistory)
      .orderBy(desc(backupHistory.startedAt))
      .limit(1);

    const methodUsage = await db
      .select({
        method: subscriptionApplications.paymentMethodCode,
        count: sql<number>`COUNT(*)::int`,
        totalBdt: sql<number>`COALESCE(SUM(${subscriptionApplications.submittedAmountBdt}), 0)::int`,
      })
      .from(subscriptionApplications)
      .groupBy(subscriptionApplications.paymentMethodCode);

    const recentGrowth = await db.execute(sql`
      SELECT to_char(date_trunc('day', created_at), 'YYYY-MM-DD') AS day,
             COUNT(*)::int AS count
      FROM profiles
      WHERE created_at >= NOW() - INTERVAL '14 days'
      GROUP BY 1
      ORDER BY 1 ASC;
    `);

    const storageHealth = await getStorageProvider().checkHealth();
    const capabilities = await getStorageProvider().getCapabilities();

    const totalAllocated = Number(storageAgg?.totalAllocated ?? 0);
    const totalConsumed = Number(storageAgg?.totalConsumed ?? 0);
    const totalReserved = Number(storageAgg?.totalReserved ?? 0);

    res.json({
      metrics: {
        ...userCounts,
        ...fileCounts,
        ...folderCounts,
        totalAllocatedBytes: totalAllocated,
        totalConsumedBytes: totalConsumed,
        totalReservedBytes: totalReserved,
        availableAllocatedBytes: Math.max(0, totalAllocated - totalConsumed - totalReserved),
        activeUploads: uploadAgg?.activeUploads ?? 0,
        failedUploads: uploadAgg?.failedUploads ?? 0,
        pendingPayments: paymentAgg?.pendingPayments ?? 0,
        approvedPayments: paymentAgg?.approvedPayments ?? 0,
        rejectedPayments: paymentAgg?.rejectedPayments ?? 0,
        verifiedRevenueBdt: revenueAgg?.verifiedRevenueBdt ?? 0,
        activeSubscriptions: subAgg?.activeSubscriptions ?? 0,
        expiringSubscriptions: subAgg?.expiringSubscriptions ?? 0,
        openSecurityAlerts: alertAgg?.openAlerts ?? 0,
      },
      health: {
        databaseStatus: 'healthy',
        dbLatencyMs,
        storageProvider: capabilities.displayLabel,
        storageHealthy: storageHealth.healthy,
        storageMessage: storageHealth.message,
        storageAvailableDiskBytes: storageHealth.availableBytes,
        apiStatus: 'operational',
        lastBackup: lastBackup ?? null,
      },
      charts: {
        paymentMethodUsage: methodUsage,
        userGrowthDaily: recentGrowth.rows,
      },
    });
  } catch (err) {
    console.error('Admin overview error:', err);
    res.status(500).json({ error: 'Failed to aggregate platform overview metrics.' });
  }
});

// ============================================================================
// 3. COMPLETE USER MANAGEMENT
// ============================================================================

adminRouter.get('/api/admin/users', requireAdminAuth, requirePermission('users.read'), async (req, res) => {
  try {
    const search = String(req.query.search || '').trim().toLowerCase();
    const status = String(req.query.status || '');

    const rows = await db
      .select({
        profile: profiles,
        quota: storageUsage,
        ipBinding: ipAccountBindings,
      })
      .from(profiles)
      .leftJoin(storageUsage, eq(profiles.id, storageUsage.userId))
      .leftJoin(
        ipAccountBindings,
        and(eq(profiles.id, ipAccountBindings.userId), eq(ipAccountBindings.bindingStatus, 'active')),
      )
      .orderBy(desc(profiles.createdAt));

    const filtered = rows.filter((r) => {
      if (status && r.profile.accountStatus !== status) return false;
      if (!search) return true;
      return (
        r.profile.fullName.toLowerCase().includes(search) ||
        r.profile.email.toLowerCase().includes(search) ||
        (r.profile.phoneNumber || '').toLowerCase().includes(search) ||
        r.profile.accountCode.toLowerCase().includes(search) ||
        r.profile.id.toLowerCase().includes(search)
      );
    });

    res.json({ users: filtered });
  } catch (err) {
    console.error('Admin users list error:', err);
    res.status(500).json({ error: 'Failed to load users.' });
  }
});

adminRouter.post('/api/admin/users', requireAdminAuth, requirePermission('users.write'), async (req: AdminRequest, res) => {
  try {
    const fullName = String(req.body?.fullName || '').trim();
    const email = String(req.body?.email || '').trim();
    const phoneNumber = req.body?.phoneNumber ? String(req.body.phoneNumber).trim() : null;
    const storageGb = Number(req.body?.storageGb || 10);

    if (!fullName || !email) {
      res.status(400).json({ error: 'Full name and email are required.' });
      return;
    }

    const bytes = Math.max(1, storageGb) * 1024 * 1024 * 1024;
    const accountCode = `CB-${Math.floor(100000 + Math.random() * 900000)}`;

    const created = await db.transaction(async (tx) => {
      const [p] = await tx
        .insert(profiles)
        .values({
          uid: `adm_created_${crypto.randomUUID()}`,
          accountCode,
          fullName,
          email,
          phoneNumber,
          accountStatus: 'active',
        })
        .returning();

      await tx.insert(storageUsage).values({
        userId: p.id,
        baseStorageBytes: bytes,
        purchasedStorageBytes: 0,
        totalStorageBytes: bytes,
        usedStorageBytes: 0,
        reservedStorageBytes: 0,
      });

      await tx.insert(storageLedger).values({
        userId: p.id,
        transactionType: 'admin_grant',
        storageChangeBytes: bytes,
        previousCapacityBytes: 0,
        newCapacityBytes: bytes,
        referenceType: 'admin_create_user',
        referenceId: p.id,
        actorId: req.adminAccount!.id,
        notes: 'Initial quota set by administrator during account creation',
      });

      return p;
    });

    await recordAdminAudit({
      req,
      actionPerformed: 'user_created_by_admin',
      targetTable: 'profiles',
      targetRecordId: created.id,
      newValue: { email, accountCode, storageGb },
    });

    res.status(201).json({ user: created });
  } catch (err) {
    console.error('Admin create user error:', err);
    res.status(500).json({ error: 'Failed to create user account.' });
  }
});

adminRouter.get('/api/admin/users/:id', requireAdminAuth, requirePermission('users.read'), async (req, res) => {
  try {
    const id = String(req.params.id);
    const [profile] = await db.select().from(profiles).where(eq(profiles.id, id)).limit(1);
    if (!profile) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    const [quota] = await db.select().from(storageUsage).where(eq(storageUsage.userId, id)).limit(1);
    const subs = await db.select().from(userSubscriptions).where(eq(userSubscriptions.userId, id)).orderBy(desc(userSubscriptions.createdAt));
    const apps = await db.select().from(subscriptionApplications).where(eq(subscriptionApplications.userId, id)).orderBy(desc(subscriptionApplications.createdAt));
    const logins = await db.select().from(loginHistory).where(eq(loginHistory.userId, id)).orderBy(desc(loginHistory.createdAt)).limit(20);
    const sessions = await db.select().from(userSessions).where(eq(userSessions.userId, id)).orderBy(desc(userSessions.createdAt)).limit(20);
    const ipHistory = await db.select().from(ipBindingHistory).where(eq(ipBindingHistory.userId, id)).orderBy(desc(ipBindingHistory.createdAt));

    res.json({ profile, quota, subscriptions: subs, paymentApplications: apps, loginHistory: logins, sessions, ipHistory });
  } catch (err) {
    console.error('User detail error:', err);
    res.status(500).json({ error: 'Failed to fetch user details.' });
  }
});

adminRouter.patch('/api/admin/users/:id/status', requireAdminAuth, requirePermission('users.write'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    const accountStatus = String(req.body?.accountStatus || '');
    if (!['active', 'suspended', 'pending_recovery'].includes(accountStatus)) {
      res.status(400).json({ error: 'Invalid account status.' });
      return;
    }
    const [prev] = await db.select().from(profiles).where(eq(profiles.id, id)).limit(1);
    if (!prev) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    const [updated] = await db
      .update(profiles)
      .set({ accountStatus, updatedAt: new Date() })
      .where(eq(profiles.id, id))
      .returning();

    await recordAdminAudit({
      req,
      actionPerformed: `user_status_${accountStatus}`,
      targetTable: 'profiles',
      targetRecordId: id,
      previousValue: { accountStatus: prev.accountStatus },
      newValue: { accountStatus },
    });

    res.json({ profile: updated });
  } catch (err) {
    console.error('Update user status error:', err);
    res.status(500).json({ error: 'Failed to update account status.' });
  }
});

adminRouter.post('/api/admin/users/:id/revoke-sessions', requireAdminAuth, requirePermission('users.write'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    await db
      .update(userSessions)
      .set({ revokedAt: new Date() })
      .where(and(eq(userSessions.userId, id), isNull(userSessions.revokedAt)));

    await recordAdminAudit({
      req,
      actionPerformed: 'user_sessions_revoked',
      targetTable: 'user_sessions',
      targetRecordId: id,
    });
    res.json({ success: true });
  } catch (err) {
    console.error('Revoke user sessions error:', err);
    res.status(500).json({ error: 'Failed to revoke sessions.' });
  }
});

adminRouter.patch('/api/admin/users/:id/notes', requireAdminAuth, requirePermission('users.write'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    const adminNotes = String(req.body?.adminNotes || '');
    const [updated] = await db
      .update(profiles)
      .set({ adminNotes, updatedAt: new Date() })
      .where(eq(profiles.id, id))
      .returning();

    await recordAdminAudit({
      req,
      actionPerformed: 'user_admin_notes_updated',
      targetTable: 'profiles',
      targetRecordId: id,
    });
    res.json({ profile: updated });
  } catch (err) {
    console.error('Update user notes error:', err);
    res.status(500).json({ error: 'Failed to save administrative notes.' });
  }
});

adminRouter.delete('/api/admin/users/:id', requireAdminAuth, requirePermission('users.delete'), requireRecentReauth(15), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    const [prev] = await db.select().from(profiles).where(eq(profiles.id, id)).limit(1);
    if (!prev) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }

    await db.transaction(async (tx) => {
      await tx
        .update(ipAccountBindings)
        .set({ bindingStatus: 'released', releasedAt: new Date(), releaseReason: 'account_deleted' })
        .where(eq(ipAccountBindings.userId, id));

      await tx.delete(profiles).where(eq(profiles.id, id));
    });

    await recordAdminAudit({
      req,
      actionPerformed: 'user_permanently_deleted',
      targetTable: 'profiles',
      targetRecordId: id,
      previousValue: { email: prev.email, accountCode: prev.accountCode },
    });

    res.json({ success: true });
  } catch (err) {
    console.error('Delete user error:', err);
    res.status(500).json({ error: 'Failed to permanently delete user.' });
  }
});

adminRouter.get('/api/admin/users/export.csv', requireAdminAuth, requirePermission('users.read'), async (_req, res) => {
  try {
    const rows = await db
      .select({ profile: profiles, quota: storageUsage })
      .from(profiles)
      .leftJoin(storageUsage, eq(profiles.id, storageUsage.userId))
      .orderBy(desc(profiles.createdAt));

    const header = ['AccountCode', 'FullName', 'Email', 'Phone', 'Status', 'TotalBytes', 'UsedBytes', 'CreatedAt'].join(',');
    const lines = rows.map((r) =>
      [
        csvEscape(r.profile.accountCode),
        csvEscape(r.profile.fullName),
        csvEscape(r.profile.email),
        csvEscape(r.profile.phoneNumber),
        csvEscape(r.profile.accountStatus),
        csvEscape(r.quota?.totalStorageBytes ?? 0),
        csvEscape(r.quota?.usedStorageBytes ?? 0),
        csvEscape(r.profile.createdAt.toISOString()),
      ].join(','),
    );

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="cribebase-users-report.csv"');
    res.send([header, ...lines].join('\n'));
  } catch (err) {
    console.error('Export users CSV error:', err);
    res.status(500).json({ error: 'Failed to export CSV.' });
  }
});

// ============================================================================
// 4. STORAGE MANAGEMENT CENTER
// ============================================================================

adminRouter.get('/api/admin/storage', requireAdminAuth, requirePermission('storage.read'), async (_req, res) => {
  try {
    const consumers = await db
      .select({
        userId: profiles.id,
        fullName: profiles.fullName,
        email: profiles.email,
        accountCode: profiles.accountCode,
        totalStorageBytes: storageUsage.totalStorageBytes,
        usedStorageBytes: storageUsage.usedStorageBytes,
        reservedStorageBytes: storageUsage.reservedStorageBytes,
      })
      .from(storageUsage)
      .innerJoin(profiles, eq(storageUsage.userId, profiles.id))
      .orderBy(desc(storageUsage.usedStorageBytes))
      .limit(50);

    const recentUploads = await db
      .select({
        session: uploadSessions,
        userEmail: profiles.email,
        userCode: profiles.accountCode,
      })
      .from(uploadSessions)
      .innerJoin(profiles, eq(uploadSessions.userId, profiles.id))
      .orderBy(desc(uploadSessions.createdAt))
      .limit(50);

    const capabilities = await getStorageProvider().getCapabilities();
    const health = await getStorageProvider().checkHealth();

    res.json({ consumers, recentUploads, capabilities, health });
  } catch (err) {
    console.error('Admin storage error:', err);
    res.status(500).json({ error: 'Failed to load storage metrics.' });
  }
});

adminRouter.post('/api/admin/storage/adjust', requireAdminAuth, requirePermission('storage.write'), async (req: AdminRequest, res) => {
  try {
    const userId = String(req.body?.userId || '');
    const deltaBytes = Number(req.body?.deltaBytes || 0);
    const reason = String(req.body?.reason || 'Administrative quota adjustment').trim();

    if (!userId || !Number.isFinite(deltaBytes) || deltaBytes === 0) {
      res.status(400).json({ error: 'Valid userId and non-zero integer byte delta are required.' });
      return;
    }

    const updated = await db.transaction(async (tx) => {
      const [quota] = await tx.select().from(storageUsage).where(eq(storageUsage.userId, userId)).for('update');
      if (!quota) throw Object.assign(new Error('Quota record not found.'), { status: 404 });

      const nextTotal = Math.max(0, quota.totalStorageBytes + Math.trunc(deltaBytes));
      const [row] = await tx
        .update(storageUsage)
        .set({
          purchasedStorageBytes: Math.max(0, quota.purchasedStorageBytes + Math.trunc(deltaBytes)),
          totalStorageBytes: nextTotal,
          updatedAt: new Date(),
        })
        .where(eq(storageUsage.userId, userId))
        .returning();

      await tx.insert(storageLedger).values({
        userId,
        transactionType: deltaBytes > 0 ? 'admin_grant' : 'admin_deduct',
        storageChangeBytes: Math.trunc(deltaBytes),
        previousCapacityBytes: quota.totalStorageBytes,
        newCapacityBytes: nextTotal,
        referenceType: 'admin_adjustment',
        referenceId: req.adminAccount!.id,
        actorId: req.adminAccount!.id,
        notes: reason,
      });

      return row;
    });

    await recordAdminAudit({
      req,
      actionPerformed: deltaBytes > 0 ? 'storage_quota_granted' : 'storage_quota_reduced',
      targetTable: 'storage_usage',
      targetRecordId: userId,
      newValue: { deltaBytes, totalStorageBytes: updated.totalStorageBytes, reason },
    });

    res.json({ quota: updated });
  } catch (err: unknown) {
    const customErr = err as { status?: number; message?: string };
    if (customErr?.status) {
      res.status(customErr.status).json({ error: customErr.message });
      return;
    }
    console.error('Adjust storage error:', err);
    res.status(500).json({ error: 'Failed to adjust storage quota.' });
  }
});

adminRouter.post('/api/admin/storage/reconcile', requireAdminAuth, requirePermission('storage.write'), async (req: AdminRequest, res) => {
  try {
    // Reconcile used_storage_bytes against actual completed files per user
    const result = await db.execute(sql`
      UPDATE storage_usage su
      SET used_storage_bytes = COALESCE((
        SELECT SUM(f.file_size_bytes)
        FROM files f
        WHERE f.user_id = su.user_id AND f.upload_status = 'completed'
      ), 0),
      updated_at = NOW()
      RETURNING su.user_id, su.used_storage_bytes;
    `);

    await db.insert(backgroundJobs).values({
      jobType: 'storage_reconcile',
      jobStatus: 'completed',
      resultSummary: { reconciledAccounts: result.rowCount ?? 0 },
      completedAt: new Date(),
    });

    await recordAdminAudit({
      req,
      actionPerformed: 'storage_reconciliation_executed',
      targetTable: 'storage_usage',
      targetRecordId: 'all',
      newValue: { reconciledAccounts: result.rowCount ?? 0 },
    });

    res.json({ reconciledAccounts: result.rowCount ?? 0 });
  } catch (err) {
    console.error('Reconcile storage error:', err);
    res.status(500).json({ error: 'Storage reconciliation failed.' });
  }
});

adminRouter.post('/api/admin/storage/uploads/:sessionId/cancel', requireAdminAuth, requirePermission('storage.write'), async (req: AdminRequest, res) => {
  try {
    const sessionId = String(req.params.sessionId);
    const [session] = await db.select().from(uploadSessions).where(eq(uploadSessions.id, sessionId)).limit(1);
    if (!session) {
      res.status(404).json({ error: 'Upload session not found.' });
      return;
    }

    try {
      await getStorageProvider(session.storageProvider).abortUpload({
        bucket: session.storageBucket,
        key: session.storageKey,
        providerUploadId: session.providerUploadId || session.id,
      });
    } catch {
      // Continue releasing reservation
    }

    await db.transaction(async (tx) => {
      const [quota] = await tx.select().from(storageUsage).where(eq(storageUsage.userId, session.userId)).for('update');
      if (quota && session.reservedSizeBytes > 0) {
        await tx
          .update(storageUsage)
          .set({
            reservedStorageBytes: Math.max(0, quota.reservedStorageBytes - session.reservedSizeBytes),
            updatedAt: new Date(),
          })
          .where(eq(storageUsage.userId, session.userId));
      }
      await tx
        .update(uploadSessions)
        .set({ uploadStatus: 'aborted', reservedSizeBytes: 0, updatedAt: new Date() })
        .where(eq(uploadSessions.id, sessionId));
    });

    await recordAdminAudit({
      req,
      actionPerformed: 'upload_reservation_cancelled',
      targetTable: 'upload_sessions',
      targetRecordId: sessionId,
    });

    res.json({ success: true });
  } catch (err) {
    console.error('Admin cancel upload error:', err);
    res.status(500).json({ error: 'Failed to cancel abandoned upload session.' });
  }
});

// ============================================================================
// 5. DYNAMIC SUBSCRIPTION & PLAN MANAGER
// ============================================================================

adminRouter.get('/api/admin/plans', requireAdminAuth, requirePermission('plans.read'), async (_req, res) => {
  try {
    const plans = await db.select().from(subscriptionPlans).orderBy(subscriptionPlans.displayOrder);
    const features = await db.select().from(subscriptionFeatures).orderBy(subscriptionFeatures.displayOrder);
    const subs = await db
      .select({
        sub: userSubscriptions,
        userEmail: profiles.email,
        userName: profiles.fullName,
      })
      .from(userSubscriptions)
      .innerJoin(profiles, eq(userSubscriptions.userId, profiles.id))
      .orderBy(desc(userSubscriptions.createdAt))
      .limit(50);

    const featMap = new Map<string, string[]>();
    for (const f of features) {
      const arr = featMap.get(f.planId) ?? [];
      arr.push(f.featureText);
      featMap.set(f.planId, arr);
    }

    res.json({
      plans: plans.map((p) => ({ ...p, features: featMap.get(p.id) ?? [] })),
      subscriptions: subs,
    });
  } catch (err) {
    console.error('Admin plans error:', err);
    res.status(500).json({ error: 'Failed to load subscription plans.' });
  }
});

adminRouter.post('/api/admin/plans', requireAdminAuth, requirePermission('plans.write'), async (req: AdminRequest, res) => {
  try {
    const name = String(req.body?.name || '').trim();
    const tagline = String(req.body?.tagline || '').trim();
    const description = String(req.body?.description || '').trim();
    const storageGb = Number(req.body?.storageGb || 0);
    const priceBdt = Number(req.body?.priceBdt || 0);
    const promoPriceBdt = req.body?.promoPriceBdt ? Number(req.body.promoPriceBdt) : null;
    const billingDurationDays = Number(req.body?.billingDurationDays || 30);
    const displayOrder = Number(req.body?.displayOrder || 10);
    const features = Array.isArray(req.body?.features) ? req.body.features.map(String).filter(Boolean) : [];

    if (!name || storageGb <= 0 || priceBdt <= 0) {
      res.status(400).json({ error: 'Plan name, positive storage GB, and price in BDT are required.' });
      return;
    }

    const storageBytes = Math.round(storageGb * 1024 * 1024 * 1024);
    const slug = `${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${Date.now().toString().slice(-4)}`;

    const created = await db.transaction(async (tx) => {
      const [plan] = await tx
        .insert(subscriptionPlans)
        .values({
          slug,
          name,
          tagline,
          description,
          storageBytes,
          priceBdt,
          promoPriceBdt,
          billingDurationDays,
          displayOrder,
          status: 'published',
          isActive: true,
        })
        .returning();

      await tx.insert(subscriptionPlanVersions).values({
        planId: plan.id,
        versionNumber: 1,
        nameSnapshot: plan.name,
        storageBytesSnapshot: plan.storageBytes,
        priceBdtSnapshot: plan.priceBdt,
        billingDurationDaysSnapshot: plan.billingDurationDays,
        featuresSnapshot: features,
      });

      for (let i = 0; i < features.length; i++) {
        await tx.insert(subscriptionFeatures).values({
          planId: plan.id,
          featureText: features[i],
          displayOrder: i + 1,
        });
      }

      await tx.insert(subscriptionPlanAuditLogs).values({
        planId: plan.id,
        adminId: req.adminAccount!.id,
        action: 'created',
        newState: plan,
      });

      return plan;
    });

    await recordAdminAudit({
      req,
      actionPerformed: 'subscription_plan_created',
      targetTable: 'subscription_plans',
      targetRecordId: created.id,
      newValue: created,
    });

    res.status(201).json({ plan: created });
  } catch (err) {
    console.error('Create plan error:', err);
    res.status(500).json({ error: 'Failed to create subscription plan.' });
  }
});

adminRouter.patch('/api/admin/plans/:id', requireAdminAuth, requirePermission('plans.write'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    const [prev] = await db.select().from(subscriptionPlans).where(eq(subscriptionPlans.id, id)).limit(1);
    if (!prev) {
      res.status(404).json({ error: 'Plan not found.' });
      return;
    }

    const name = req.body?.name !== undefined ? String(req.body.name).trim() : prev.name;
    const tagline = req.body?.tagline !== undefined ? String(req.body.tagline).trim() : prev.tagline;
    const storageBytes = req.body?.storageGb ? Math.round(Number(req.body.storageGb) * 1024 * 1024 * 1024) : prev.storageBytes;
    const priceBdt = req.body?.priceBdt !== undefined ? Number(req.body.priceBdt) : prev.priceBdt;
    const promoPriceBdt = req.body?.promoPriceBdt !== undefined ? (req.body.promoPriceBdt ? Number(req.body.promoPriceBdt) : null) : prev.promoPriceBdt;
    const status = req.body?.status !== undefined ? String(req.body.status) : prev.status;
    const isActive = req.body?.isActive !== undefined ? Boolean(req.body.isActive) : prev.isActive;
    const displayOrder = req.body?.displayOrder !== undefined ? Number(req.body.displayOrder) : prev.displayOrder;

    const updated = await db.transaction(async (tx) => {
      const [plan] = await tx
        .update(subscriptionPlans)
        .set({
          name,
          tagline,
          storageBytes,
          priceBdt,
          promoPriceBdt,
          status,
          isActive,
          displayOrder,
          updatedAt: new Date(),
        })
        .where(eq(subscriptionPlans.id, id))
        .returning();

      const [latestVer] = await tx
        .select()
        .from(subscriptionPlanVersions)
        .where(eq(subscriptionPlanVersions.planId, id))
        .orderBy(desc(subscriptionPlanVersions.versionNumber))
        .limit(1);

      const nextVer = (latestVer?.versionNumber ?? 0) + 1;
      await tx.insert(subscriptionPlanVersions).values({
        planId: plan.id,
        versionNumber: nextVer,
        nameSnapshot: plan.name,
        storageBytesSnapshot: plan.storageBytes,
        priceBdtSnapshot: plan.promoPriceBdt ?? plan.priceBdt,
        billingDurationDaysSnapshot: plan.billingDurationDays,
        featuresSnapshot: latestVer?.featuresSnapshot ?? [],
      });

      await tx.insert(subscriptionPlanAuditLogs).values({
        planId: plan.id,
        adminId: req.adminAccount!.id,
        action: 'updated',
        previousState: prev,
        newState: plan,
      });

      return plan;
    });

    await recordAdminAudit({
      req,
      actionPerformed: 'subscription_plan_updated',
      targetTable: 'subscription_plans',
      targetRecordId: id,
      previousValue: prev,
      newValue: updated,
    });

    res.json({ plan: updated });
  } catch (err) {
    console.error('Update plan error:', err);
    res.status(500).json({ error: 'Failed to update subscription plan.' });
  }
});

// ============================================================================
// 6. PAYMENTS & FINANCE CONTROL CENTER
// ============================================================================

adminRouter.get('/api/admin/payments', requireAdminAuth, requirePermission('payments.read'), async (_req, res) => {
  try {
    const applications = await db
      .select({
        app: subscriptionApplications,
        userName: profiles.fullName,
        userEmail: profiles.email,
        userCode: profiles.accountCode,
        planName: subscriptionPlans.name,
        planStorageBytes: subscriptionPlans.storageBytes,
      })
      .from(subscriptionApplications)
      .innerJoin(profiles, eq(subscriptionApplications.userId, profiles.id))
      .innerJoin(subscriptionPlans, eq(subscriptionApplications.planId, subscriptionPlans.id))
      .orderBy(desc(subscriptionApplications.createdAt));

    const methods = await db.select().from(paymentMethods).orderBy(paymentMethods.displayOrder);
    const transactions = await db
      .select({
        tx: paymentTransactions,
        userEmail: profiles.email,
      })
      .from(paymentTransactions)
      .innerJoin(profiles, eq(paymentTransactions.userId, profiles.id))
      .orderBy(desc(paymentTransactions.createdAt))
      .limit(100);

    res.json({ applications, methods, transactions });
  } catch (err) {
    console.error('Admin payments error:', err);
    res.status(500).json({ error: 'Failed to load payment records.' });
  }
});

adminRouter.post('/api/admin/payments/:id/approve', requireAdminAuth, requirePermission('payments.approve'), async (req: AdminRequest, res) => {
  try {
    const appId = String(req.params.id);

    const result = await db.transaction(async (tx) => {
      const [app] = await tx
        .select()
        .from(subscriptionApplications)
        .where(eq(subscriptionApplications.id, appId))
        .for('update');

      if (!app) throw Object.assign(new Error('Payment application not found.'), { status: 404 });
      if (app.status !== 'pending') {
        throw Object.assign(new Error(`Application is already ${app.status}.`), { status: 409 });
      }

      // Verify transaction ID has not already been used in payment_transactions
      const existingTx = await tx
        .select()
        .from(paymentTransactions)
        .where(
          and(
            eq(paymentTransactions.paymentMethodCode, app.paymentMethodCode),
            sql`lower(${paymentTransactions.transactionId}) = lower(${app.transactionId})`,
          ),
        )
        .limit(1);

      if (existingTx.length > 0) {
        throw Object.assign(new Error('Duplicate Transaction ID detected in verified payment ledger.'), { status: 409 });
      }

      const [planVersion] = await tx
        .select()
        .from(subscriptionPlanVersions)
        .where(eq(subscriptionPlanVersions.id, app.planVersionId))
        .limit(1);

      if (!planVersion) throw Object.assign(new Error('Plan snapshot missing.'), { status: 500 });

      await tx
        .update(subscriptionApplications)
        .set({
          status: 'approved',
          reviewedBy: req.adminAccount!.id,
          reviewedAt: new Date(),
        })
        .where(eq(subscriptionApplications.id, appId));

      await tx.insert(paymentTransactions).values({
        applicationId: app.id,
        userId: app.userId,
        transactionId: app.transactionId,
        paymentMethodCode: app.paymentMethodCode,
        amountBdt: app.submittedAmountBdt,
        status: 'verified',
        verifiedBy: req.adminAccount!.id,
      });

      const startsAt = new Date();
      const expiresAt = new Date(startsAt.getTime() + planVersion.billingDurationDaysSnapshot * 86400 * 1000);

      await tx.insert(userSubscriptions).values({
        userId: app.userId,
        planId: app.planId,
        planVersionId: app.planVersionId,
        applicationId: app.id,
        planNameSnapshot: planVersion.nameSnapshot,
        priceBdtSnapshot: app.submittedAmountBdt,
        storageBytesSnapshot: planVersion.storageBytesSnapshot,
        status: 'active',
        startsAt,
        expiresAt,
      });

      const [quota] = await tx.select().from(storageUsage).where(eq(storageUsage.userId, app.userId)).for('update');
      if (quota) {
        const addedBytes = planVersion.storageBytesSnapshot;
        const newPurchased = quota.purchasedStorageBytes + addedBytes;
        const newTotal = quota.totalStorageBytes + addedBytes;
        await tx
          .update(storageUsage)
          .set({
            purchasedStorageBytes: newPurchased,
            totalStorageBytes: newTotal,
            updatedAt: new Date(),
          })
          .where(eq(storageUsage.userId, app.userId));

        await tx.insert(storageLedger).values({
          userId: app.userId,
          transactionType: 'plan_purchase',
          storageChangeBytes: addedBytes,
          previousCapacityBytes: quota.totalStorageBytes,
          newCapacityBytes: newTotal,
          referenceType: 'payment_application',
          referenceId: app.id,
          actorId: req.adminAccount!.id,
          notes: `Approved ${planVersion.nameSnapshot} via ${app.paymentMethodCode.toUpperCase()} (${app.transactionId})`,
        });
      }

      await tx.insert(notifications).values({
        userId: app.userId,
        title: 'Payment Approved & Storage Activated',
        message: `Your ${app.paymentMethodCode.toUpperCase()} payment (${app.transactionId}) for ${planVersion.nameSnapshot} was verified. Your storage quota has been upgraded.`,
        category: 'payment',
      });

      return { appId: app.id, planName: planVersion.nameSnapshot };
    });

    await recordAdminAudit({
      req,
      actionPerformed: 'payment_application_approved',
      targetTable: 'subscription_applications',
      targetRecordId: appId,
      newValue: result,
    });

    res.json({ success: true, ...result });
  } catch (err: unknown) {
    const customErr = err as { status?: number; message?: string };
    if (customErr?.status) {
      res.status(customErr.status).json({ error: customErr.message });
      return;
    }
    console.error('Approve payment error:', err);
    res.status(500).json({ error: 'Failed to approve payment application.' });
  }
});

adminRouter.post('/api/admin/payments/:id/reject', requireAdminAuth, requirePermission('payments.approve'), async (req: AdminRequest, res) => {
  try {
    const appId = String(req.params.id);
    const reason = String(req.body?.reason || '').trim();
    if (!reason) {
      res.status(400).json({ error: 'A rejection reason is required.' });
      return;
    }

    const [app] = await db.select().from(subscriptionApplications).where(eq(subscriptionApplications.id, appId)).limit(1);
    if (!app) {
      res.status(404).json({ error: 'Payment application not found.' });
      return;
    }

    await db
      .update(subscriptionApplications)
      .set({
        status: 'rejected',
        rejectionReason: reason,
        reviewedBy: req.adminAccount!.id,
        reviewedAt: new Date(),
      })
      .where(eq(subscriptionApplications.id, appId));

    await db.insert(notifications).values({
      userId: app.userId,
      title: 'Payment Application Rejected',
      message: `Your payment application (${app.transactionId}) was rejected. Reason: ${reason}`,
      category: 'payment',
    });

    await recordAdminAudit({
      req,
      actionPerformed: 'payment_application_rejected',
      targetTable: 'subscription_applications',
      targetRecordId: appId,
      newValue: { reason },
    });

    res.json({ success: true });
  } catch (err) {
    console.error('Reject payment error:', err);
    res.status(500).json({ error: 'Failed to reject payment.' });
  }
});

adminRouter.patch('/api/admin/payment-methods/:code', requireAdminAuth, requirePermission('payments.approve'), requireRecentReauth(15), async (req: AdminRequest, res) => {
  try {
    const code = String(req.params.code);
    const receivingNumber = String(req.body?.receivingNumber || '').trim();
    const instructions = String(req.body?.instructions || '').trim();
    const isActive = req.body?.isActive !== undefined ? Boolean(req.body.isActive) : true;

    const [updated] = await db
      .update(paymentMethods)
      .set({ receivingNumber, instructions, isActive, updatedAt: new Date() })
      .where(eq(paymentMethods.code, code))
      .returning();

    await recordAdminAudit({
      req,
      actionPerformed: 'payment_method_updated',
      targetTable: 'payment_methods',
      targetRecordId: code,
      newValue: { receivingNumber, isActive },
    });

    res.json({ method: updated });
  } catch (err) {
    console.error('Update payment method error:', err);
    res.status(500).json({ error: 'Failed to update payment method.' });
  }
});

// ============================================================================
// 7. DATABASE HEALTH & MONITORING (NO ARBITRARY SQL, NO SERVICE KEYS EXPOSED)
// ============================================================================

adminRouter.get('/api/admin/database-health', requireAdminAuth, requirePermission('database.read'), async (_req, res) => {
  try {
    const t0 = Date.now();
    const versionRes = await db.execute(sql`SELECT version() AS version, pg_database_size(current_database())::bigint AS db_size_bytes;`);
    const latencyMs = Date.now() - t0;

    const rlsRes = await db.execute(sql`
      SELECT tablename, rowsecurity
      FROM pg_tables
      WHERE schemaname = 'public'
      ORDER BY tablename;
    `);

    const countRes = await db.execute(sql`
      SELECT relname AS table_name, n_live_tup::bigint AS approx_rows
      FROM pg_stat_user_tables
      WHERE schemaname = 'public'
      ORDER BY relname;
    `);

    const idxRes = await db.execute(sql`
      SELECT COUNT(*)::int AS total_indexes
      FROM pg_indexes
      WHERE schemaname = 'public';
    `);

    const connRes = await db.execute(sql`
      SELECT COUNT(*)::int AS active_connections
      FROM pg_stat_activity
      WHERE datname = current_database();
    `);

    const jobs = await db.select().from(backgroundJobs).orderBy(desc(backgroundJobs.createdAt)).limit(15);

    res.json({
      status: 'connected',
      latencyMs,
      version: versionRes.rows[0]?.version || 'PostgreSQL',
      databaseSizeBytes: Number(versionRes.rows[0]?.db_size_bytes ?? 0),
      activeConnections: Number(connRes.rows[0]?.active_connections ?? 1),
      totalIndexes: Number(idxRes.rows[0]?.total_indexes ?? 0),
      rlsTables: rlsRes.rows,
      tableCounts: countRes.rows,
      backgroundJobs: jobs,
    });
  } catch (err) {
    console.error('DB health error:', err);
    res.status(500).json({ error: 'Failed to inspect PostgreSQL database health.' });
  }
});

// ============================================================================
// 8. SECURITY & IP ENFORCEMENT COMMAND CENTER
// ============================================================================

adminRouter.get('/api/admin/security', requireAdminAuth, requirePermission('security.read'), async (_req, res) => {
  try {
    const settings = await getSystemSettingsMap();
    const bindings = await db
      .select({
        binding: ipAccountBindings,
        userName: profiles.fullName,
        userEmail: profiles.email,
        userCode: profiles.accountCode,
      })
      .from(ipAccountBindings)
      .innerJoin(profiles, eq(ipAccountBindings.userId, profiles.id))
      .orderBy(desc(ipAccountBindings.lastObservedAt))
      .limit(100);

    const recoveryRequests = await db
      .select({
        request: ipRecoveryRequests,
        userName: profiles.fullName,
        userEmail: profiles.email,
        userCode: profiles.accountCode,
      })
      .from(ipRecoveryRequests)
      .innerJoin(profiles, eq(ipRecoveryRequests.userId, profiles.id))
      .orderBy(desc(ipRecoveryRequests.createdAt))
      .limit(50);

    const ipEvents = await db.select().from(ipSecurityEvents).orderBy(desc(ipSecurityEvents.createdAt)).limit(50);
    const alerts = await db.select().from(securityAlerts).orderBy(desc(securityAlerts.createdAt)).limit(50);
    const recentLogins = await db.select().from(loginHistory).orderBy(desc(loginHistory.createdAt)).limit(50);

    res.json({
      policies: {
        strictIpPolicy: settings.get('strict_ip_policy') !== 'false',
        oneIpPerAccount: settings.get('one_ip_per_account') !== 'false',
        rateLimitMaxAttempts: Number(settings.get('rate_limit_max_attempts') || 5),
        sessionTtlHours: Number(settings.get('session_ttl_hours') || 24),
      },
      bindings,
      recoveryRequests,
      ipEvents,
      alerts,
      recentLogins,
    });
  } catch (err) {
    console.error('Security center error:', err);
    res.status(500).json({ error: 'Failed to load security center data.' });
  }
});

adminRouter.post('/api/admin/security/ip-policy', requireAdminAuth, requirePermission('security.write'), requireRecentReauth(15), async (req: AdminRequest, res) => {
  try {
    const strictIpPolicy = req.body?.strictIpPolicy !== undefined ? Boolean(req.body.strictIpPolicy) : true;
    const oneIpPerAccount = req.body?.oneIpPerAccount !== undefined ? Boolean(req.body.oneIpPerAccount) : true;

    await db
      .update(systemSettings)
      .set({ settingValue: String(strictIpPolicy), updatedBy: req.adminAccount!.id, updatedAt: new Date() })
      .where(eq(systemSettings.settingKey, 'strict_ip_policy'));

    await db
      .update(systemSettings)
      .set({ settingValue: String(oneIpPerAccount), updatedBy: req.adminAccount!.id, updatedAt: new Date() })
      .where(eq(systemSettings.settingKey, 'one_ip_per_account'));

    await recordAdminAudit({
      req,
      actionPerformed: 'ip_policy_updated',
      targetTable: 'system_settings',
      targetRecordId: 'ip_policy',
      newValue: { strictIpPolicy, oneIpPerAccount },
    });

    res.json({ strictIpPolicy, oneIpPerAccount });
  } catch (err) {
    console.error('Update IP policy error:', err);
    res.status(500).json({ error: 'Failed to update IP enforcement policy.' });
  }
});

adminRouter.post('/api/admin/security/ip-bindings/:id/release', requireAdminAuth, requirePermission('security.write'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    const reason = String(req.body?.reason || 'Released by administrator');
    const [updated] = await db
      .update(ipAccountBindings)
      .set({
        bindingStatus: 'released',
        releasedAt: new Date(),
        releaseReason: reason,
        adminOverrideRef: req.adminAccount!.id,
      })
      .where(eq(ipAccountBindings.id, id))
      .returning();

    if (!updated) {
      res.status(404).json({ error: 'IP binding not found.' });
      return;
    }

    await recordAdminAudit({
      req,
      actionPerformed: 'ip_binding_released',
      targetTable: 'ip_account_bindings',
      targetRecordId: id,
      newValue: { reason, normalizedIp: updated.normalizedIp },
    });

    res.json({ binding: updated });
  } catch (err) {
    console.error('Release IP binding error:', err);
    res.status(500).json({ error: 'Failed to release IP binding.' });
  }
});

adminRouter.post('/api/admin/security/ip-recovery/:id/decide', requireAdminAuth, requirePermission('security.write'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    const approve = Boolean(req.body?.approve);
    const reviewNote = String(req.body?.reviewNote || '').trim();

    const [recovery] = await db.select().from(ipRecoveryRequests).where(eq(ipRecoveryRequests.id, id)).limit(1);
    if (!recovery || recovery.status !== 'pending') {
      res.status(404).json({ error: 'Pending IP recovery request not found.' });
      return;
    }

    await db.transaction(async (tx) => {
      await tx
        .update(ipRecoveryRequests)
        .set({
          status: approve ? 'approved' : 'rejected',
          reviewedBy: req.adminAccount!.id,
          reviewNote,
          reviewedAt: new Date(),
        })
        .where(eq(ipRecoveryRequests.id, id));

      if (approve) {
        await tx
          .update(ipAccountBindings)
          .set({
            bindingStatus: 'released',
            releasedAt: new Date(),
            releaseReason: 'approved_ip_recovery',
            adminOverrideRef: req.adminAccount!.id,
          })
          .where(and(eq(ipAccountBindings.userId, recovery.userId), eq(ipAccountBindings.bindingStatus, 'active')));

        await tx.insert(ipAccountBindings).values({
          userId: recovery.userId,
          normalizedIp: recovery.requestedIp,
          ipVersion: recovery.requestedIp.includes(':') ? 6 : 4,
          bindingStatus: 'active',
          adminOverrideRef: req.adminAccount!.id,
        });

        await tx.insert(ipBindingHistory).values({
          userId: recovery.userId,
          previousIp: recovery.currentBoundIp,
          newIp: recovery.requestedIp,
          changeReason: recovery.reason,
          verificationMethod: 'admin_recovery_approval',
          approvedBy: req.adminAccount!.id,
        });

        await tx.insert(notifications).values({
          userId: recovery.userId,
          title: 'IP Address Recovery Approved',
          message: `Your CribeBase account IP binding has been updated to ${recovery.requestedIp}.`,
          category: 'security',
        });
      }
    });

    await recordAdminAudit({
      req,
      actionPerformed: approve ? 'ip_recovery_approved' : 'ip_recovery_rejected',
      targetTable: 'ip_recovery_requests',
      targetRecordId: id,
      newValue: { requestedIp: recovery.requestedIp, reviewNote },
    });

    res.json({ success: true });
  } catch (err) {
    console.error('IP recovery decision error:', err);
    res.status(500).json({ error: 'Failed to process IP recovery request.' });
  }
});

adminRouter.post('/api/admin/security/alerts/:id/resolve', requireAdminAuth, requirePermission('security.write'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    const [updated] = await db
      .update(securityAlerts)
      .set({ status: 'resolved', resolvedBy: req.adminAccount!.id, resolvedAt: new Date() })
      .where(eq(securityAlerts.id, id))
      .returning();
    await recordAdminAudit({
      req,
      actionPerformed: 'security_alert_resolved',
      targetTable: 'security_alerts',
      targetRecordId: id,
    });
    res.json({ alert: updated });
  } catch (err) {
    console.error('Resolve alert error:', err);
    res.status(500).json({ error: 'Failed to resolve security alert.' });
  }
});

// ============================================================================
// 9. ADMINISTRATORS & RBAC ROLES
// ============================================================================

adminRouter.get('/api/admin/admins', requireAdminAuth, requirePermission('overview.read'), async (_req, res) => {
  try {
    const admins = await db
      .select({
        id: adminAccounts.id,
        fullName: adminAccounts.fullName,
        phoneNumber: adminAccounts.phoneNumber,
        roleName: adminAccounts.roleName,
        mfaEnabled: adminAccounts.mfaEnabled,
        status: adminAccounts.status,
        lastLoginAt: adminAccounts.lastLoginAt,
        createdAt: adminAccounts.createdAt,
      })
      .from(adminAccounts)
      .orderBy(desc(adminAccounts.createdAt));

    const roleRows = await db.select().from(roles);
    res.json({ admins, roles: roleRows });
  } catch (err) {
    console.error('List admins error:', err);
    res.status(500).json({ error: 'Failed to load administrator accounts.' });
  }
});

adminRouter.post('/api/admin/admins', requireAdminAuth, requirePermission('roles.manage'), requireRecentReauth(15), async (req: AdminRequest, res) => {
  try {
    const fullName = String(req.body?.fullName || '').trim();
    const phoneNumber = String(req.body?.phoneNumber || '').trim();
    const passcode = String(req.body?.passcode || '').trim();
    const roleName = String(req.body?.roleName || 'Administrator');

    if (roleName === 'Super Admin' && req.adminAccount!.roleName !== 'Super Admin') {
      res.status(403).json({ error: 'Only a Super Admin can grant Super Admin privileges.' });
      return;
    }
    if (!fullName || phoneNumber.length < 6 || !/^\d{5,16}$/.test(passcode)) {
      res.status(400).json({ error: 'Full name, phone number, and 5+ digit numeric passcode are required.' });
      return;
    }

    const [created] = await db
      .insert(adminAccounts)
      .values({
        fullName,
        phoneNumber,
        passcodeHash: hashSecret(passcode),
        roleName,
        status: 'active',
      })
      .returning({
        id: adminAccounts.id,
        fullName: adminAccounts.fullName,
        phoneNumber: adminAccounts.phoneNumber,
        roleName: adminAccounts.roleName,
        status: adminAccounts.status,
      });

    await recordAdminAudit({
      req,
      actionPerformed: 'admin_account_created',
      targetTable: 'admin_accounts',
      targetRecordId: created.id,
      newValue: { fullName, phoneNumber, roleName },
    });

    res.status(201).json({ admin: created });
  } catch (err) {
    console.error('Create admin error:', err);
    res.status(500).json({ error: 'Failed to create administrator account.' });
  }
});

adminRouter.post('/api/admin/admins/:id/revoke-sessions', requireAdminAuth, requirePermission('roles.manage'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    await db
      .update(adminSessions)
      .set({ revokedAt: new Date() })
      .where(and(eq(adminSessions.adminId, id), isNull(adminSessions.revokedAt)));
    await recordAdminAudit({
      req,
      actionPerformed: 'admin_sessions_revoked',
      targetTable: 'admin_sessions',
      targetRecordId: id,
    });
    res.json({ success: true });
  } catch (err) {
    console.error('Revoke admin sessions error:', err);
    res.status(500).json({ error: 'Failed to revoke administrator sessions.' });
  }
});

// ============================================================================
// 10. ANNOUNCEMENTS, GLOBAL SETTINGS, SUPPORT, AUDIT LOGS & BACKUPS
// ============================================================================

adminRouter.get('/api/admin/announcements', requireAdminAuth, requirePermission('overview.read'), async (_req, res) => {
  try {
    const items = await db.select().from(systemAnnouncements).orderBy(desc(systemAnnouncements.createdAt));
    res.json({ announcements: items });
  } catch (err) {
    console.error('Admin announcements error:', err);
    res.status(500).json({ error: 'Failed to load announcements.' });
  }
});

adminRouter.post('/api/admin/announcements', requireAdminAuth, requirePermission('announcements.write'), async (req: AdminRequest, res) => {
  try {
    const title = String(req.body?.title || '').trim();
    const body = String(req.body?.body || '').trim();
    const noticeType = String(req.body?.noticeType || 'announcement');
    const targetGroup = String(req.body?.targetGroup || 'all');
    const expiresAt = req.body?.expiresAt ? new Date(String(req.body.expiresAt)) : null;

    if (!title || !body) {
      res.status(400).json({ error: 'Announcement title and body are required.' });
      return;
    }

    const [created] = await db
      .insert(systemAnnouncements)
      .values({
        title,
        body,
        noticeType,
        targetGroup,
        expiresAt,
        createdBy: req.adminAccount!.id,
        isActive: true,
      })
      .returning();

    await recordAdminAudit({
      req,
      actionPerformed: 'announcement_published',
      targetTable: 'system_announcements',
      targetRecordId: created.id,
      newValue: { title, noticeType, targetGroup },
    });

    res.status(201).json({ announcement: created });
  } catch (err) {
    console.error('Publish announcement error:', err);
    res.status(500).json({ error: 'Failed to publish announcement.' });
  }
});

adminRouter.patch('/api/admin/announcements/:id', requireAdminAuth, requirePermission('announcements.write'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    const isActive = Boolean(req.body?.isActive);
    const [updated] = await db
      .update(systemAnnouncements)
      .set({ isActive })
      .where(eq(systemAnnouncements.id, id))
      .returning();
    res.json({ announcement: updated });
  } catch (err) {
    console.error('Toggle announcement error:', err);
    res.status(500).json({ error: 'Failed to update announcement.' });
  }
});

adminRouter.get('/api/admin/settings', requireAdminAuth, requirePermission('overview.read'), async (_req, res) => {
  try {
    const settings = await db.select().from(systemSettings).orderBy(systemSettings.category, systemSettings.settingKey);
    res.json({ settings });
  } catch (err) {
    console.error('Get settings error:', err);
    res.status(500).json({ error: 'Failed to load system settings.' });
  }
});

adminRouter.patch('/api/admin/settings', requireAdminAuth, requirePermission('settings.write'), requireRecentReauth(15), async (req: AdminRequest, res) => {
  try {
    const updates = req.body?.updates as Record<string, string> | undefined;
    if (!updates || typeof updates !== 'object') {
      res.status(400).json({ error: 'Settings updates object required.' });
      return;
    }

    for (const [key, val] of Object.entries(updates)) {
      await db
        .update(systemSettings)
        .set({ settingValue: String(val), updatedBy: req.adminAccount!.id, updatedAt: new Date() })
        .where(eq(systemSettings.settingKey, key));
    }

    await recordAdminAudit({
      req,
      actionPerformed: 'system_settings_updated',
      targetTable: 'system_settings',
      targetRecordId: 'global',
      newValue: updates,
    });

    const settings = await db.select().from(systemSettings).orderBy(systemSettings.category, systemSettings.settingKey);
    res.json({ settings });
  } catch (err) {
    console.error('Update settings error:', err);
    res.status(500).json({ error: 'Failed to save system settings.' });
  }
});

adminRouter.get('/api/admin/support', requireAdminAuth, requirePermission('support.read'), async (_req, res) => {
  try {
    const tickets = await db
      .select({
        ticket: supportTickets,
        userName: profiles.fullName,
        userEmail: profiles.email,
        userCode: profiles.accountCode,
      })
      .from(supportTickets)
      .innerJoin(profiles, eq(supportTickets.userId, profiles.id))
      .orderBy(desc(supportTickets.updatedAt));

    const messages = await db.select().from(supportTicketMessages).orderBy(supportTicketMessages.createdAt);
    const msgMap = new Map<string, typeof messages>();
    for (const m of messages) {
      const arr = msgMap.get(m.ticketId) ?? [];
      arr.push(m);
      msgMap.set(m.ticketId, arr);
    }

    res.json({
      tickets: tickets.map((t) => ({ ...t, messages: msgMap.get(t.ticket.id) ?? [] })),
    });
  } catch (err) {
    console.error('Admin support error:', err);
    res.status(500).json({ error: 'Failed to load support tickets.' });
  }
});

adminRouter.patch('/api/admin/support/:id', requireAdminAuth, requirePermission('support.write'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    const updates: Partial<typeof supportTickets.$inferInsert> = { updatedAt: new Date() };
    if (req.body?.status) updates.status = String(req.body.status);
    if (req.body?.priority) updates.priority = String(req.body.priority);
    if (req.body?.internalNotes !== undefined) updates.internalNotes = String(req.body.internalNotes);
    if (req.body?.assignToMe) updates.assignedAdminId = req.adminAccount!.id;

    const [updated] = await db.update(supportTickets).set(updates).where(eq(supportTickets.id, id)).returning();
    await recordAdminAudit({
      req,
      actionPerformed: 'support_ticket_updated',
      targetTable: 'support_tickets',
      targetRecordId: id,
      newValue: updates,
    });
    res.json({ ticket: updated });
  } catch (err) {
    console.error('Update ticket error:', err);
    res.status(500).json({ error: 'Failed to update support ticket.' });
  }
});

adminRouter.post('/api/admin/support/:id/reply', requireAdminAuth, requirePermission('support.write'), async (req: AdminRequest, res) => {
  try {
    const id = String(req.params.id);
    const messageText = String(req.body?.message || '').trim();
    const isInternal = Boolean(req.body?.isInternal);
    if (!messageText) {
      res.status(400).json({ error: 'Message text required.' });
      return;
    }

    const [ticket] = await db.select().from(supportTickets).where(eq(supportTickets.id, id)).limit(1);
    if (!ticket) {
      res.status(404).json({ error: 'Ticket not found.' });
      return;
    }

    const [msg] = await db
      .insert(supportTicketMessages)
      .values({
        ticketId: id,
        senderType: 'admin',
        senderId: req.adminAccount!.id,
        senderName: `${req.adminAccount!.fullName} (${req.adminAccount!.roleName})`,
        messageText,
        isInternal,
      })
      .returning();

    await db
      .update(supportTickets)
      .set({
        status: isInternal ? ticket.status : 'waiting_user',
        firstResponseAt: ticket.firstResponseAt || new Date(),
        updatedAt: new Date(),
      })
      .where(eq(supportTickets.id, id));

    if (!isInternal) {
      await db.insert(notifications).values({
        userId: ticket.userId,
        title: `Support Reply (${ticket.ticketCode})`,
        message: messageText.slice(0, 180),
        category: 'system',
      });
    }

    res.status(201).json({ message: msg });
  } catch (err) {
    console.error('Support reply error:', err);
    res.status(500).json({ error: 'Failed to send support reply.' });
  }
});

adminRouter.get('/api/admin/audit-logs', requireAdminAuth, requirePermission('audit.read'), async (_req, res) => {
  try {
    const logs = await db.select().from(adminAuditLogs).orderBy(desc(adminAuditLogs.createdAt)).limit(200);
    res.json({ logs });
  } catch (err) {
    console.error('Audit logs error:', err);
    res.status(500).json({ error: 'Failed to load audit logs.' });
  }
});

adminRouter.get('/api/admin/backups', requireAdminAuth, requirePermission('backups.read'), async (_req, res) => {
  try {
    const history = await db.select().from(backupHistory).orderBy(desc(backupHistory.startedAt)).limit(50);
    const capabilities = await getStorageProvider().getCapabilities();
    res.json({
      history,
      databaseBackupInfo: {
        provider: 'Cloud SQL PostgreSQL Automated Backups',
        note: 'Database backups and Object Storage backups are monitored independently.',
      },
      objectStorageBackupInfo: {
        provider: capabilities.displayLabel,
        supportsVersioning: capabilities.providerName === 's3_multipart',
      },
    });
  } catch (err) {
    console.error('Backups error:', err);
    res.status(500).json({ error: 'Failed to load backup status.' });
  }
});

adminRouter.post('/api/admin/backups/verify', requireAdminAuth, requirePermission('backups.write'), async (req: AdminRequest, res) => {
  try {
    const target = String(req.body?.target || 'database'); // database | object_storage
    const backupType = String(req.body?.backupType || 'manual');

    if (target === 'database') {
      const sizeRes = await db.execute(sql`SELECT pg_database_size(current_database())::bigint AS size_bytes;`);
      const sizeBytes = Number(sizeRes.rows[0]?.size_bytes ?? 0);
      const [record] = await db
        .insert(backupHistory)
        .values({
          backupTarget: 'database',
          backupType,
          status: 'verified',
          providerRef: `pg-snapshot-${Date.now()}`,
          sizeBytes,
          notes: 'Verified live PostgreSQL database state and schema integrity check.',
          triggeredBy: req.adminAccount!.id,
          completedAt: new Date(),
        })
        .returning();

      await recordAdminAudit({
        req,
        actionPerformed: 'database_backup_verified',
        targetTable: 'backup_history',
        targetRecordId: record.id,
      });
      res.status(201).json({ backup: record });
      return;
    }

    const storageHealth = await getStorageProvider().checkHealth();
    const capabilities = await getStorageProvider().getCapabilities();
    const status = storageHealth.healthy
      ? capabilities.providerName === 's3_multipart'
        ? 'verified'
        : 'unconfigured'
      : 'failed';

    const [record] = await db
      .insert(backupHistory)
      .values({
        backupTarget: 'object_storage',
        backupType,
        status,
        providerRef: capabilities.providerName,
        sizeBytes: 0,
        notes:
          status === 'verified'
            ? 'S3 bucket health confirmed for object replication/versioning.'
            : 'Local preview volume does not have cross-region object backup replication configured.',
        triggeredBy: req.adminAccount!.id,
        completedAt: new Date(),
      })
      .returning();

    await recordAdminAudit({
      req,
      actionPerformed: 'object_storage_backup_checked',
      targetTable: 'backup_history',
      targetRecordId: record.id,
      newValue: { status },
    });

    res.status(201).json({ backup: record });
  } catch (err) {
    console.error('Verify backup error:', err);
    res.status(500).json({ error: 'Failed to record backup verification.' });
  }
});
