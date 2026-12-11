import { Router } from 'express';
import { and, desc, eq, gt, isNull, or, sql } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { ensurePlatformBootstrapped } from '../db/rls.ts';
import {
  ipAccountBindings,
  ipBindingHistory,
  ipRecoveryRequests,
  ipSecurityEvents,
  loginHistory,
  notifications,
  paymentMethods,
  profiles,
  securityAlerts,
  storageLedger,
  storageUsage,
  subscriptionApplications,
  subscriptionFeatures,
  subscriptionPlanVersions,
  subscriptionPlans,
  supportTicketMessages,
  supportTickets,
  systemAnnouncements,
  systemSettings,
  userSecurity,
  userSessions,
  userSubscriptions,
} from '../db/schema.ts';
import {
  extractClientIp,
  generateHighEntropyToken,
  hashSecret,
  phonesMatch,
  sha256Hex,
  signRecoveryToken,
  stripOuterQuotes,
  verifyRecoveryToken,
  verifySecret,
} from '../lib/crypto-security.ts';
import { getSystemSettingsMap, requireUserAuth, type UserRequest } from '../middleware/auth.ts';
import { getStorageProvider } from '../storage/adapter.ts';
import { authenticateAdminCredentials, findMatchingAdminByPhone } from './adminRoutes.ts';

export const userRouter = Router();

function generateAccountCode(): string {
  const num = Math.floor(100000 + Math.random() * 900000);
  return `CB-${num}`;
}

function parseUserAgent(ua: string | undefined) {
  const raw = ua || 'Unknown Device';
  const browser = raw.includes('Chrome')
    ? 'Chrome'
    : raw.includes('Firefox')
      ? 'Firefox'
      : raw.includes('Safari')
        ? 'Safari'
        : raw.includes('Edge')
          ? 'Edge'
          : 'Browser';
  const os = raw.includes('Windows')
    ? 'Windows'
    : raw.includes('Mac OS')
      ? 'macOS'
      : raw.includes('Android')
        ? 'Android'
        : raw.includes('iPhone') || raw.includes('iPad')
          ? 'iOS'
          : raw.includes('Linux')
            ? 'Linux'
            : 'OS';
  const deviceType = raw.includes('Mobile') || raw.includes('Android') || raw.includes('iPhone') ? 'Mobile' : 'Desktop';
  return { browser, os, deviceType, deviceName: `${os} · ${browser}` };
}

// Public non-sensitive platform configuration, plans, payment methods, announcements
userRouter.get('/api/public/bootstrap', async (_req, res) => {
  try {
    await ensurePlatformBootstrapped();
    const settings = await getSystemSettingsMap();
    const plans = await db
      .select()
      .from(subscriptionPlans)
      .where(and(eq(subscriptionPlans.status, 'published'), eq(subscriptionPlans.isActive, true)))
      .orderBy(subscriptionPlans.displayOrder);

    const features = await db.select().from(subscriptionFeatures).orderBy(subscriptionFeatures.displayOrder);
    const featuresByPlan = new Map<string, string[]>();
    for (const f of features) {
      const list = featuresByPlan.get(f.planId) ?? [];
      list.push(f.featureText);
      featuresByPlan.set(f.planId, list);
    }

    const methods = await db
      .select()
      .from(paymentMethods)
      .where(eq(paymentMethods.isActive, true))
      .orderBy(paymentMethods.displayOrder);

    const now = new Date();
    const announcements = await db
      .select()
      .from(systemAnnouncements)
      .where(
        and(
          eq(systemAnnouncements.isActive, true),
          or(isNull(systemAnnouncements.expiresAt), gt(systemAnnouncements.expiresAt, now)),
        ),
      )
      .orderBy(desc(systemAnnouncements.createdAt))
      .limit(5);

    const capabilities = await getStorageProvider().getCapabilities();

    res.json({
      platformName: settings.get('platform_name') ?? 'CribeBase',
      supportEmail: settings.get('support_email') ?? 'support@cribebase.com',
      supportPhone: settings.get('support_phone') ?? '',
      maintenanceMode: settings.get('maintenance_mode') === 'true',
      registrationsEnabled: settings.get('registrations_enabled') !== 'false',
      uploadsEnabled: settings.get('uploads_enabled') !== 'false',
      paymentsEnabled: settings.get('payments_enabled') !== 'false',
      oneIpPerAccount: settings.get('one_ip_per_account') !== 'false',
      strictIpPolicy: settings.get('strict_ip_policy') !== 'false',
      storageDisplayUnit: settings.get('storage_display_unit') ?? 'GiB',
      environment: process.env['NODE_ENV'] === 'production' ? 'Production' : 'Development',
      storageCapabilities: capabilities,
      plans: plans.map((p) => ({
        ...p,
        features: featuresByPlan.get(p.id) ?? [],
      })),
      paymentMethods: methods,
      announcements,
    });
  } catch (err) {
    console.error('Bootstrap error:', err);
    res.status(500).json({ error: 'Unable to load CribeBase configuration.' });
  }
});

// Authenticate & enforce strict One IP = One Account policy
userRouter.post('/api/auth/sync', requireUserAuth, async (req: UserRequest, res) => {
  try {
    const firebaseUser = req.firebaseUser!;
    const clientIp = req.clientIp!;
    const settings = await getSystemSettingsMap();
    const oneIpPerAccount = settings.get('one_ip_per_account') !== 'false';
    const strictIpPolicy = settings.get('strict_ip_policy') !== 'false';
    const registrationsEnabled = settings.get('registrations_enabled') !== 'false';
    const defaultStorageBytes = Number(settings.get('default_free_storage_bytes') || 10737418240);
    const uaInfo = parseUserAgent(req.headers['user-agent']);

    let profile = req.userProfile;

    if (!profile) {
      if (!registrationsEnabled) {
        res.status(403).json({
          error: 'New account registrations are temporarily paused by the administrator.',
        });
        return;
      }

      // Atomic registration + IP binding inside transaction
      try {
        profile = await db.transaction(async (tx) => {
          if (oneIpPerAccount) {
            const existingIpBinding = await tx
              .select()
              .from(ipAccountBindings)
              .where(
                and(
                  eq(ipAccountBindings.normalizedIp, clientIp.normalizedIp),
                  eq(ipAccountBindings.bindingStatus, 'active'),
                ),
              )
              .limit(1);

            if (existingIpBinding.length > 0) {
              throw Object.assign(new Error('IP_ALREADY_BOUND'), {
                code: 'IP_ALREADY_BOUND',
                existingUserId: existingIpBinding[0].userId,
              });
            }
          }

          const [createdProfile] = await tx
            .insert(profiles)
            .values({
              uid: firebaseUser.uid,
              accountCode: generateAccountCode(),
              fullName: firebaseUser.name || firebaseUser.email?.split('@')[0] || 'CribeBase User',
              email: firebaseUser.email || '',
              phoneNumber: (req.body?.phoneNumber as string | undefined) || null,
              accountStatus: 'active',
            })
            .returning();

          await tx.insert(userSecurity).values({
            userId: createdProfile.id,
          });

          await tx.insert(storageUsage).values({
            userId: createdProfile.id,
            baseStorageBytes: defaultStorageBytes,
            purchasedStorageBytes: 0,
            totalStorageBytes: defaultStorageBytes,
            usedStorageBytes: 0,
            reservedStorageBytes: 0,
          });

          await tx.insert(storageLedger).values({
            userId: createdProfile.id,
            transactionType: 'initial_grant',
            storageChangeBytes: defaultStorageBytes,
            previousCapacityBytes: 0,
            newCapacityBytes: defaultStorageBytes,
            referenceType: 'registration',
            referenceId: createdProfile.id,
            actorId: 'system',
            notes: 'Initial free storage allocation on registration',
          });

          await tx.insert(ipAccountBindings).values({
            userId: createdProfile.id,
            normalizedIp: clientIp.normalizedIp,
            ipVersion: clientIp.ipVersion,
            bindingStatus: 'active',
          });

          await tx.insert(ipBindingHistory).values({
            userId: createdProfile.id,
            previousIp: null,
            newIp: clientIp.normalizedIp,
            changeReason: 'initial_registration',
            verificationMethod: 'trusted_backend_ip',
            approvedBy: 'system',
          });

          await tx.insert(loginHistory).values({
            userId: createdProfile.id,
            actorType: 'user',
            actorIdentifier: createdProfile.email,
            ipAddress: clientIp.normalizedIp,
            deviceInformation: uaInfo.deviceName,
            loginStatus: 'success',
          });

          return createdProfile;
        });
      } catch (err: unknown) {
        const errCode = (err as { code?: string })?.code;
        // Handle both our explicit check and PostgreSQL 23505 unique partial index race condition
        if (errCode === 'IP_ALREADY_BOUND' || errCode === '23505') {
          await db.insert(ipSecurityEvents).values({
            observedIp: clientIp.normalizedIp,
            eventType: 'duplicate_registration_blocked',
            severity: 'high',
            actionTaken: 'blocked_registration',
            details: `Blocked duplicate registration attempt from IP ${clientIp.normalizedIp} for ${firebaseUser.email || firebaseUser.uid}`,
          });
          await db.insert(securityAlerts).values({
            alertType: 'ip_conflict',
            severity: 'high',
            observedIp: clientIp.normalizedIp,
            title: 'Duplicate Registration Blocked (One IP = One Account)',
            description: `Public IP ${clientIp.normalizedIp} attempted to register another account (${firebaseUser.email || firebaseUser.uid}) while already bound to an active account.`,
          });

          res.status(409).json({
            error:
              'Registration blocked by CribeBase One-IP-One-Account policy: This public IP address is already bound to an existing account.',
            code: 'IP_ALREADY_BOUND',
            observedIp: clientIp.normalizedIp,
          });
          return;
        }
        throw err;
      }
    } else {
      // Existing user login check against active IP binding
      const [activeBinding] = await db
        .select()
        .from(ipAccountBindings)
        .where(
          and(
            eq(ipAccountBindings.userId, profile.id),
            eq(ipAccountBindings.bindingStatus, 'active'),
          ),
        )
        .limit(1);

      if (activeBinding && activeBinding.normalizedIp !== clientIp.normalizedIp) {
        await db.insert(ipSecurityEvents).values({
          userId: profile.id,
          observedIp: clientIp.normalizedIp,
          eventType: 'ip_mismatch',
          severity: strictIpPolicy ? 'high' : 'medium',
          actionTaken: strictIpPolicy ? 'challenged_ip_recovery' : 'allowed_with_notice',
          details: `Account bound to ${activeBinding.normalizedIp}, observed login from ${clientIp.normalizedIp}`,
        });

        await db.insert(loginHistory).values({
          userId: profile.id,
          actorType: 'user',
          actorIdentifier: profile.email,
          ipAddress: clientIp.normalizedIp,
          deviceInformation: uaInfo.deviceName,
          loginStatus: strictIpPolicy ? 'blocked_ip' : 'success',
          failureReason: strictIpPolicy
            ? `IP mismatch: bound=${activeBinding.normalizedIp}, observed=${clientIp.normalizedIp}`
            : null,
        });

        if (strictIpPolicy) {
          res.status(403).json({
            error:
              'Strict IP Policy: Your current public IP address differs from the IP bound to this CribeBase account. Submit an IP Change Recovery Request below or sign in from your registered network.',
            code: 'IP_MISMATCH',
            boundIp: activeBinding.normalizedIp,
            observedIp: clientIp.normalizedIp,
            canRequestRecovery: true,
          });
          return;
        }
      } else {
        if (activeBinding) {
          await db
            .update(ipAccountBindings)
            .set({ lastObservedAt: new Date() })
            .where(eq(ipAccountBindings.id, activeBinding.id));
        } else {
          // If admin previously released binding, attempt to bind new IP cleanly
          try {
            await db.insert(ipAccountBindings).values({
              userId: profile.id,
              normalizedIp: clientIp.normalizedIp,
              ipVersion: clientIp.ipVersion,
              bindingStatus: 'active',
            });
          } catch {
            // Ignore if another account holds this IP when rebinding
          }
        }

        await db.insert(loginHistory).values({
          userId: profile.id,
          actorType: 'user',
          actorIdentifier: profile.email,
          ipAddress: clientIp.normalizedIp,
          deviceInformation: uaInfo.deviceName,
          loginStatus: 'success',
        });
      }

      // Record session metadata
      const ttlHours = Number(settings.get('session_ttl_hours') || 24);
      const tokenHash = sha256Hex(generateHighEntropyToken(24));
      await db.insert(userSessions).values({
        userId: profile.id,
        sessionTokenHash: tokenHash,
        deviceName: uaInfo.deviceName,
        deviceType: uaInfo.deviceType,
        browser: uaInfo.browser,
        operatingSystem: uaInfo.os,
        ipAddress: clientIp.normalizedIp,
        expiresAt: new Date(Date.now() + ttlHours * 3600 * 1000),
      });
    }

    const payload = await loadUserDashboardState(profile.id, clientIp.normalizedIp);
    res.json(payload);
  } catch (err) {
    console.error('Auth sync error:', err);
    res.status(500).json({ error: 'Unable to verify and synchronize user account.' });
  }
});

// Direct CribeBase Account Registration (PostgreSQL + One IP = One Account)
userRouter.post('/api/auth/register', async (req, res) => {
  try {
    await ensurePlatformBootstrapped();
    const clientIp = extractClientIp(req);
    const settings = await getSystemSettingsMap();

    if (settings.get('maintenance_mode') === 'true') {
      res.status(503).json({
        error: 'CribeBase is currently in scheduled maintenance mode. Please try again shortly.',
      });
      return;
    }
    if (settings.get('registrations_enabled') === 'false') {
      res.status(403).json({
        error: 'New account registrations are temporarily paused by the administrator.',
      });
      return;
    }

    const fullName = String(req.body?.fullName || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const phoneNumber = req.body?.phoneNumber ? String(req.body.phoneNumber).trim() : null;
    const password = String(req.body?.password || '');

    if (fullName.length < 2) {
      res.status(400).json({ error: 'Please enter your full name (at least 2 characters).' });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (password.length < 6) {
      res.status(400).json({ error: 'Password must be at least 6 characters.' });
      return;
    }

    // Prevent email duplication cleanly
    const existingEmail = await db
      .select({ id: profiles.id })
      .from(profiles)
      .where(sql`lower(${profiles.email}) = ${email}`)
      .limit(1);

    if (existingEmail.length > 0) {
      res.status(409).json({
        error: 'An account with this email already exists. Please sign in instead.',
      });
      return;
    }

    const oneIpPerAccount = settings.get('one_ip_per_account') !== 'false';
    const defaultStorageBytes = Number(settings.get('default_free_storage_bytes') || 10737418240);
    const ttlHours = Number(settings.get('session_ttl_hours') || 24);
    const uaInfo = parseUserAgent(req.headers['user-agent']);

    const rawToken = `usr_${generateHighEntropyToken(32)}`;
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = new Date(Date.now() + ttlHours * 3600 * 1000);

    let createdProfile: typeof profiles.$inferSelect;
    try {
      createdProfile = await db.transaction(async (tx) => {
        if (oneIpPerAccount) {
          const existingIpBinding = await tx
            .select()
            .from(ipAccountBindings)
            .where(
              and(
                eq(ipAccountBindings.normalizedIp, clientIp.normalizedIp),
                eq(ipAccountBindings.bindingStatus, 'active'),
              ),
            )
            .limit(1);

          if (existingIpBinding.length > 0) {
            throw Object.assign(new Error('IP_ALREADY_BOUND'), { code: 'IP_ALREADY_BOUND' });
          }
        }

        const [p] = await tx
          .insert(profiles)
          .values({
            uid: `cb_${generateHighEntropyToken(16)}`,
            accountCode: generateAccountCode(),
            fullName,
            email,
            phoneNumber,
            accountStatus: 'active',
          })
          .returning();

        await tx.insert(userSecurity).values({
          userId: p.id,
          pinHash: hashSecret(password),
          pinUpdatedAt: new Date(),
        });

        await tx.insert(storageUsage).values({
          userId: p.id,
          baseStorageBytes: defaultStorageBytes,
          purchasedStorageBytes: 0,
          totalStorageBytes: defaultStorageBytes,
          usedStorageBytes: 0,
          reservedStorageBytes: 0,
        });

        await tx.insert(storageLedger).values({
          userId: p.id,
          transactionType: 'initial_grant',
          storageChangeBytes: defaultStorageBytes,
          previousCapacityBytes: 0,
          newCapacityBytes: defaultStorageBytes,
          referenceType: 'registration',
          referenceId: p.id,
          actorId: 'system',
          notes: 'Initial free storage allocation on registration',
        });

        await tx.insert(ipAccountBindings).values({
          userId: p.id,
          normalizedIp: clientIp.normalizedIp,
          ipVersion: clientIp.ipVersion,
          bindingStatus: 'active',
        });

        await tx.insert(ipBindingHistory).values({
          userId: p.id,
          previousIp: null,
          newIp: clientIp.normalizedIp,
          changeReason: 'initial_registration',
          verificationMethod: 'trusted_backend_ip',
          approvedBy: 'system',
        });

        await tx.insert(userSessions).values({
          userId: p.id,
          sessionTokenHash: tokenHash,
          deviceName: uaInfo.deviceName,
          deviceType: uaInfo.deviceType,
          browser: uaInfo.browser,
          operatingSystem: uaInfo.os,
          ipAddress: clientIp.normalizedIp,
          expiresAt,
        });

        await tx.insert(loginHistory).values({
          userId: p.id,
          actorType: 'user',
          actorIdentifier: email,
          ipAddress: clientIp.normalizedIp,
          deviceInformation: uaInfo.deviceName,
          loginStatus: 'success',
        });

        return p;
      });
    } catch (err: unknown) {
      const errCode = (err as { code?: string })?.code;
      if (errCode === 'IP_ALREADY_BOUND' || errCode === '23505') {
        await db.insert(ipSecurityEvents).values({
          observedIp: clientIp.normalizedIp,
          eventType: 'duplicate_registration_blocked',
          severity: 'high',
          actionTaken: 'blocked_registration',
          details: `Blocked duplicate registration attempt from IP ${clientIp.normalizedIp} for ${email}`,
        });
        await db.insert(securityAlerts).values({
          alertType: 'ip_conflict',
          severity: 'high',
          observedIp: clientIp.normalizedIp,
          title: 'Duplicate Registration Blocked (One IP = One Account)',
          description: `Public IP ${clientIp.normalizedIp} attempted to register another account (${email}) while already bound to an active account.`,
        });
        res.status(409).json({
          error:
            'Registration blocked by CribeBase One-IP-One-Account policy: This public IP address is already bound to an existing account.',
          code: 'IP_ALREADY_BOUND',
          observedIp: clientIp.normalizedIp,
        });
        return;
      }
      throw err;
    }

    const userState = await loadUserDashboardState(createdProfile.id, clientIp.normalizedIp);
    res.status(201).json({
      accountType: 'user',
      token: rawToken,
      userState,
    });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Unable to create account right now. Please try again.' });
  }
});

// Unified Sign-In Endpoint: supports regular user (email/phone + password) AND administrator (phone + numeric passcode) on the same login form
userRouter.post('/api/auth/login', async (req, res) => {
  try {
    await ensurePlatformBootstrapped();
    const identifier = String(req.body?.identifier || '').trim();
    const password = String(req.body?.password || '');
    const totpCode = req.body?.totpCode ? String(req.body.totpCode).trim() : '';
    const clientIp = extractClientIp(req);
    const uaInfo = parseUserAgent(req.headers['user-agent']);

    if (!identifier || !password) {
      res.status(400).json({ error: 'Email or phone number and password/passcode are required.' });
      return;
    }

    // 1. Check if identifier matches an administrator phone number (hidden portal routing)
    if (!identifier.includes('@')) {
      const envPhone = stripOuterQuotes(process.env['CRIBEBASE_SUPER_ADMIN_PHONE'] || '');
      const envPasscode = stripOuterQuotes(process.env['CRIBEBASE_SUPER_ADMIN_PASSCODE'] || '');
      const matchedDbAdmin = await findMatchingAdminByPhone(identifier);
      const matchesEnvAdmin = Boolean(envPhone && envPasscode && phonesMatch(identifier, envPhone));

      if (matchedDbAdmin || matchesEnvAdmin) {
        const adminAuthRes = await authenticateAdminCredentials({
          phoneNumber: identifier,
          passcode: password.trim(),
          totpCode,
          clientIp,
          ua: uaInfo.deviceName,
        });
        if (!adminAuthRes.ok) {
          res.status(adminAuthRes.status).json({ error: adminAuthRes.error });
          return;
        }
        if (adminAuthRes.mfaRequired) {
          res.status(200).json({ accountType: 'admin', mfaRequired: true });
          return;
        }
        res.json({
          accountType: 'admin',
          token: adminAuthRes.token,
          expiresAt: adminAuthRes.expiresAt,
          admin: adminAuthRes.admin,
        });
        return;
      }
    }

    // 2. Regular User Login
    const settings = await getSystemSettingsMap();
    if (settings.get('maintenance_mode') === 'true') {
      res.status(503).json({
        error: 'CribeBase is currently in scheduled maintenance mode. Please try again shortly.',
      });
      return;
    }

    let userProfile: typeof profiles.$inferSelect | undefined;
    if (identifier.includes('@')) {
      const lowerEmail = identifier.toLowerCase();
      const [found] = await db
        .select()
        .from(profiles)
        .where(sql`lower(${profiles.email}) = ${lowerEmail}`)
        .limit(1);
      userProfile = found;
    } else {
      const candidates = await db.select().from(profiles);
      userProfile = candidates.find((p) => phonesMatch(p.phoneNumber, identifier));
    }

    if (!userProfile) {
      await db.insert(loginHistory).values({
        actorType: 'user',
        actorIdentifier: identifier,
        ipAddress: clientIp.normalizedIp,
        deviceInformation: uaInfo.deviceName,
        loginStatus: 'failed',
        failureReason: 'Account not found',
      });
      res.status(401).json({ error: 'Invalid email/phone or password.' });
      return;
    }

    if (userProfile.accountStatus === 'suspended') {
      res.status(403).json({ error: 'Account suspended. Contact CribeBase support.' });
      return;
    }
    if (userProfile.accountStatus === 'deleted') {
      res.status(403).json({ error: 'Account has been deactivated.' });
      return;
    }

    const [sec] = await db
      .select()
      .from(userSecurity)
      .where(eq(userSecurity.userId, userProfile.id))
      .limit(1);

    if (sec?.lockedUntil && new Date(sec.lockedUntil) > new Date()) {
      const waitSec = Math.ceil((new Date(sec.lockedUntil).getTime() - Date.now()) / 1000);
      res.status(429).json({
        error: `Account temporarily locked due to repeated failed attempts. Try again in ${waitSec}s.`,
      });
      return;
    }

    if (!sec?.pinHash) {
      res.status(401).json({
        error: 'This account uses Google Sign-In. Please click "Continue with Google".',
      });
      return;
    }

    const maxAttempts = Number(settings.get('rate_limit_max_attempts') || 5);
    if (!verifySecret(password, sec.pinHash)) {
      const nextFailures = sec.failedLoginAttempts + 1;
      const shouldLock = nextFailures >= maxAttempts;
      await db
        .update(userSecurity)
        .set({
          failedLoginAttempts: nextFailures,
          lockedUntil: shouldLock ? new Date(Date.now() + 15 * 60 * 1000) : null,
          updatedAt: new Date(),
        })
        .where(eq(userSecurity.userId, userProfile.id));

      await db.insert(loginHistory).values({
        userId: userProfile.id,
        actorType: 'user',
        actorIdentifier: userProfile.email,
        ipAddress: clientIp.normalizedIp,
        deviceInformation: uaInfo.deviceName,
        loginStatus: shouldLock ? 'locked' : 'failed',
        failureReason: 'Invalid password',
      });

      res.status(401).json({
        error: shouldLock
          ? 'Too many failed attempts. Account temporarily locked for 15 minutes.'
          : 'Invalid email/phone or password.',
      });
      return;
    }

    await db
      .update(userSecurity)
      .set({ failedLoginAttempts: 0, lockedUntil: null, updatedAt: new Date() })
      .where(eq(userSecurity.userId, userProfile.id));

    // Strict IP binding check
    const strictIpPolicy = settings.get('strict_ip_policy') !== 'false';
    const [activeBinding] = await db
      .select()
      .from(ipAccountBindings)
      .where(and(eq(ipAccountBindings.userId, userProfile.id), eq(ipAccountBindings.bindingStatus, 'active')))
      .limit(1);

    if (activeBinding && activeBinding.normalizedIp !== clientIp.normalizedIp) {
      await db.insert(ipSecurityEvents).values({
        userId: userProfile.id,
        observedIp: clientIp.normalizedIp,
        eventType: 'ip_mismatch',
        severity: strictIpPolicy ? 'high' : 'medium',
        actionTaken: strictIpPolicy ? 'challenged_ip_recovery' : 'allowed_with_notice',
        details: `Account bound to ${activeBinding.normalizedIp}, observed login from ${clientIp.normalizedIp}`,
      });

      await db.insert(loginHistory).values({
        userId: userProfile.id,
        actorType: 'user',
        actorIdentifier: userProfile.email,
        ipAddress: clientIp.normalizedIp,
        deviceInformation: uaInfo.deviceName,
        loginStatus: strictIpPolicy ? 'blocked_ip' : 'success',
        failureReason: strictIpPolicy
          ? `IP mismatch: bound=${activeBinding.normalizedIp}, observed=${clientIp.normalizedIp}`
          : null,
      });

      if (strictIpPolicy) {
        res.status(403).json({
          error:
            'Strict IP Policy: Your current public IP address differs from the IP bound to this CribeBase account. Submit an IP Change Recovery Request below or sign in from your registered network.',
          code: 'IP_MISMATCH',
          boundIp: activeBinding.normalizedIp,
          observedIp: clientIp.normalizedIp,
          canRequestRecovery: true,
          recoveryToken: signRecoveryToken(userProfile.id),
        });
        return;
      }
    } else if (activeBinding) {
      await db
        .update(ipAccountBindings)
        .set({ lastObservedAt: new Date() })
        .where(eq(ipAccountBindings.id, activeBinding.id));
    }

    const ttlHours = Number(settings.get('session_ttl_hours') || 24);
    const rawToken = `usr_${generateHighEntropyToken(32)}`;
    const tokenHash = sha256Hex(rawToken);
    await db.insert(userSessions).values({
      userId: userProfile.id,
      sessionTokenHash: tokenHash,
      deviceName: uaInfo.deviceName,
      deviceType: uaInfo.deviceType,
      browser: uaInfo.browser,
      operatingSystem: uaInfo.os,
      ipAddress: clientIp.normalizedIp,
      expiresAt: new Date(Date.now() + ttlHours * 3600 * 1000),
    });

    await db.insert(loginHistory).values({
      userId: userProfile.id,
      actorType: 'user',
      actorIdentifier: userProfile.email,
      ipAddress: clientIp.normalizedIp,
      deviceInformation: uaInfo.deviceName,
      loginStatus: 'success',
    });

    const userState = await loadUserDashboardState(userProfile.id, clientIp.normalizedIp);
    res.json({
      accountType: 'user',
      token: rawToken,
      userState,
    });
  } catch (err) {
    console.error('Unified login error:', err);
    res.status(500).json({ error: 'Unable to sign in right now. Please try again.' });
  }
});

userRouter.post('/api/auth/logout', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (req.userSessionId) {
      await db
        .update(userSessions)
        .set({ revokedAt: new Date() })
        .where(eq(userSessions.id, req.userSessionId));
    }
    res.json({ success: true });
  } catch {
    res.json({ success: true });
  }
});

// Submit IP Change Recovery Request (supports both Bearer session/Firebase token AND signed recoveryToken from blocked IP_MISMATCH login)
userRouter.post('/api/auth/ip-recovery-request', async (req, res) => {
  try {
    await ensurePlatformBootstrapped();
    const clientIp = extractClientIp(req);
    const reason = String(req.body?.reason || '').trim();
    if (reason.length < 6) {
      res.status(400).json({ error: 'Please explain why your IP address changed (min 6 characters).' });
      return;
    }

    let profile: typeof profiles.$inferSelect | undefined;
    const recoveryToken = req.body?.recoveryToken ? String(req.body.recoveryToken) : '';
    if (recoveryToken) {
      const uid = verifyRecoveryToken(recoveryToken);
      if (!uid) {
        res.status(401).json({ error: 'Recovery session expired. Please sign in again to submit.' });
        return;
      }
      const [p] = await db.select().from(profiles).where(eq(profiles.id, uid)).limit(1);
      profile = p;
    } else {
      const authHeader = req.headers.authorization;
      if (!authHeader || !authHeader.startsWith('Bearer ')) {
        res.status(401).json({ error: 'Unauthorized: Missing authentication token' });
        return;
      }
      const token = authHeader.slice('Bearer '.length).trim();
      if (token.startsWith('usr_')) {
        const [row] = await db
          .select({ profile: profiles })
          .from(userSessions)
          .innerJoin(profiles, eq(userSessions.userId, profiles.id))
          .where(and(eq(userSessions.sessionTokenHash, sha256Hex(token)), isNull(userSessions.revokedAt)))
          .limit(1);
        profile = row?.profile;
      } else {
        const { adminAuth } = await import('../lib/firebase-admin.ts');
        const decoded = await adminAuth.verifyIdToken(token);
        const [p] = await db.select().from(profiles).where(eq(profiles.uid, decoded.uid)).limit(1);
        profile = p;
      }
    }

    if (!profile) {
      res.status(404).json({ error: 'Account profile not found.' });
      return;
    }

    const [activeBinding] = await db
      .select()
      .from(ipAccountBindings)
      .where(and(eq(ipAccountBindings.userId, profile.id), eq(ipAccountBindings.bindingStatus, 'active')))
      .limit(1);

    const [created] = await db
      .insert(ipRecoveryRequests)
      .values({
        userId: profile.id,
        currentBoundIp: activeBinding?.normalizedIp || null,
        requestedIp: clientIp.normalizedIp,
        reason,
        status: 'pending',
      })
      .returning();

    await db.insert(securityAlerts).values({
      alertType: 'ip_conflict',
      severity: 'medium',
      userId: profile.id,
      observedIp: clientIp.normalizedIp,
      title: 'IP Change Recovery Requested',
      description: `${profile.email} (${profile.accountCode}) requested IP reassignment from ${activeBinding?.normalizedIp || 'unbound'} to ${clientIp.normalizedIp}. Reason: ${reason}`,
    });

    res.status(201).json({ request: created });
  } catch (err) {
    console.error('IP recovery request error:', err);
    res.status(500).json({ error: 'Failed to submit IP change recovery request.' });
  }
});

async function loadUserDashboardState(userId: string, observedIp: string) {
  const [profile] = await db.select().from(profiles).where(eq(profiles.id, userId)).limit(1);
  const [quota] = await db.select().from(storageUsage).where(eq(storageUsage.userId, userId)).limit(1);
  const [security] = await db.select().from(userSecurity).where(eq(userSecurity.userId, userId)).limit(1);
  const [ipBinding] = await db
    .select()
    .from(ipAccountBindings)
    .where(and(eq(ipAccountBindings.userId, userId), eq(ipAccountBindings.bindingStatus, 'active')))
    .limit(1);

  const subs = await db
    .select()
    .from(userSubscriptions)
    .where(eq(userSubscriptions.userId, userId))
    .orderBy(desc(userSubscriptions.createdAt));

  const apps = await db
    .select()
    .from(subscriptionApplications)
    .where(eq(subscriptionApplications.userId, userId))
    .orderBy(desc(subscriptionApplications.createdAt))
    .limit(20);

  const notifs = await db
    .select()
    .from(notifications)
    .where(eq(notifications.userId, userId))
    .orderBy(desc(notifications.createdAt))
    .limit(25);

  const total = quota?.totalStorageBytes ?? 0;
  const used = quota?.usedStorageBytes ?? 0;
  const reserved = quota?.reservedStorageBytes ?? 0;

  return {
    profile,
    observedIp,
    ipBinding: ipBinding ?? null,
    vaultConfigured: Boolean(security?.vaultPinHash),
    quota: {
      baseStorageBytes: quota?.baseStorageBytes ?? 0,
      purchasedStorageBytes: quota?.purchasedStorageBytes ?? 0,
      totalStorageBytes: total,
      usedStorageBytes: used,
      reservedStorageBytes: reserved,
      availableStorageBytes: Math.max(0, total - used - reserved),
    },
    subscriptions: subs,
    paymentApplications: apps,
    notifications: notifs,
  };
}

userRouter.get('/api/user/me', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not yet synchronized.' });
      return;
    }
    const payload = await loadUserDashboardState(req.userProfile.id, req.clientIp!.normalizedIp);
    res.json(payload);
  } catch (err) {
    console.error('Get me error:', err);
    res.status(500).json({ error: 'Unable to load account details.' });
  }
});

userRouter.patch('/api/user/profile', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const fullName = String(req.body?.fullName ?? req.userProfile.fullName).trim();
    const phoneNumber = req.body?.phoneNumber !== undefined ? String(req.body.phoneNumber).trim() || null : req.userProfile.phoneNumber;
    const preferredLanguage = String(req.body?.preferredLanguage ?? req.userProfile.preferredLanguage).trim() || 'en';
    const timezone = String(req.body?.timezone ?? req.userProfile.timezone).trim() || 'UTC';

    if (fullName.length < 2) {
      res.status(400).json({ error: 'Full name must be at least 2 characters.' });
      return;
    }

    const [updated] = await db
      .update(profiles)
      .set({
        fullName,
        phoneNumber,
        preferredLanguage,
        timezone,
        updatedAt: new Date(),
      })
      .where(eq(profiles.id, req.userProfile.id))
      .returning();

    res.json({ profile: updated });
  } catch (err) {
    console.error('Update profile error:', err);
    res.status(500).json({ error: 'Failed to update profile.' });
  }
});

// Secure Vault PIN setup & verification
userRouter.post('/api/user/vault/setup', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const pin = String(req.body?.pin || '').trim();
    const currentPin = req.body?.currentPin ? String(req.body.currentPin).trim() : '';

    if (!/^\d{4,12}$/.test(pin)) {
      res.status(400).json({ error: 'Vault PIN must be 4 to 12 numeric digits.' });
      return;
    }

    const [sec] = await db
      .select()
      .from(userSecurity)
      .where(eq(userSecurity.userId, req.userProfile.id))
      .limit(1);

    if (sec?.vaultPinHash && !verifySecret(currentPin, sec.vaultPinHash)) {
      res.status(403).json({ error: 'Current Vault PIN is incorrect.' });
      return;
    }

    await db
      .update(userSecurity)
      .set({
        vaultPinHash: hashSecret(pin),
        updatedAt: new Date(),
      })
      .where(eq(userSecurity.userId, req.userProfile.id));

    res.json({ success: true });
  } catch (err) {
    console.error('Vault setup error:', err);
    res.status(500).json({ error: 'Failed to configure Secure Vault PIN.' });
  }
});

userRouter.post('/api/user/vault/verify', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const pin = String(req.body?.pin || '').trim();
    const [sec] = await db
      .select()
      .from(userSecurity)
      .where(eq(userSecurity.userId, req.userProfile.id))
      .limit(1);

    if (!sec?.vaultPinHash) {
      res.status(400).json({ error: 'Secure Vault PIN is not set up yet.' });
      return;
    }

    if (!verifySecret(pin, sec.vaultPinHash)) {
      res.status(403).json({ error: 'Incorrect Secure Vault PIN.' });
      return;
    }

    res.json({ verified: true, unlockedUntil: Date.now() + 30 * 60 * 1000 });
  } catch (err) {
    console.error('Vault verify error:', err);
    res.status(500).json({ error: 'Failed to verify Secure Vault PIN.' });
  }
});

userRouter.get('/api/user/sessions', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const sessions = await db
      .select()
      .from(userSessions)
      .where(eq(userSessions.userId, req.userProfile.id))
      .orderBy(desc(userSessions.createdAt))
      .limit(25);

    const history = await db
      .select()
      .from(loginHistory)
      .where(eq(loginHistory.userId, req.userProfile.id))
      .orderBy(desc(loginHistory.createdAt))
      .limit(25);

    res.json({ sessions, loginHistory: history });
  } catch (err) {
    console.error('Sessions error:', err);
    res.status(500).json({ error: 'Failed to load sessions.' });
  }
});

userRouter.post('/api/user/sessions/:id/revoke', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    await db
      .update(userSessions)
      .set({ revokedAt: new Date() })
      .where(and(eq(userSessions.id, String(req.params.id)), eq(userSessions.userId, req.userProfile.id)));
    res.json({ success: true });
  } catch (err) {
    console.error('Session revoke error:', err);
    res.status(500).json({ error: 'Failed to revoke session.' });
  }
});

userRouter.post('/api/user/notifications/read-all', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    await db
      .update(notifications)
      .set({ isRead: true })
      .where(eq(notifications.userId, req.userProfile.id));
    res.json({ success: true });
  } catch (err) {
    console.error('Read notifications error:', err);
    res.status(500).json({ error: 'Failed to mark notifications as read.' });
  }
});

// Submit manual BDT payment application
userRouter.post('/api/user/payments/apply', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const settings = await getSystemSettingsMap();
    if (settings.get('payments_enabled') === 'false') {
      res.status(403).json({ error: 'New payment submissions are temporarily disabled by administrator.' });
      return;
    }

    const planId = String(req.body?.planId || '');
    const paymentMethodCode = String(req.body?.paymentMethodCode || '').toLowerCase();
    const transactionId = String(req.body?.transactionId || '').trim();
    const senderNumber = String(req.body?.senderNumber || '').trim();
    const submittedAmountBdt = Number(req.body?.submittedAmountBdt || 0);
    const evidenceNotes = req.body?.evidenceNotes ? String(req.body.evidenceNotes).trim() : null;

    if (!planId || !paymentMethodCode || transactionId.length < 5 || senderNumber.length < 6 || submittedAmountBdt <= 0) {
      res.status(400).json({ error: 'Valid plan, payment method, sender number, transaction ID, and BDT amount are required.' });
      return;
    }

    const [plan] = await db
      .select()
      .from(subscriptionPlans)
      .where(and(eq(subscriptionPlans.id, planId), eq(subscriptionPlans.status, 'published'), eq(subscriptionPlans.isActive, true)))
      .limit(1);

    if (!plan) {
      res.status(404).json({ error: 'Selected subscription plan is not available.' });
      return;
    }

    const [method] = await db
      .select()
      .from(paymentMethods)
      .where(and(eq(paymentMethods.code, paymentMethodCode), eq(paymentMethods.isActive, true)))
      .limit(1);

    if (!method) {
      res.status(400).json({ error: 'Selected payment method is not currently active.' });
      return;
    }

    // Check duplicate transaction ID across pending/approved applications
    const duplicate = await db
      .select()
      .from(subscriptionApplications)
      .where(
        and(
          eq(subscriptionApplications.paymentMethodCode, paymentMethodCode),
          sql`lower(${subscriptionApplications.transactionId}) = lower(${transactionId})`,
          or(eq(subscriptionApplications.status, 'pending'), eq(subscriptionApplications.status, 'approved')),
        ),
      )
      .limit(1);

    if (duplicate.length > 0) {
      await db.insert(securityAlerts).values({
        alertType: 'duplicate_txid',
        severity: 'high',
        userId: req.userProfile.id,
        observedIp: req.clientIp!.normalizedIp,
        title: 'Duplicate Payment Transaction ID Submitted',
        description: `${req.userProfile.email} submitted duplicate ${paymentMethodCode.toUpperCase()} TrxID "${transactionId}".`,
      });
      res.status(409).json({
        error: `Transaction ID "${transactionId}" has already been submitted for ${method.displayName}. Duplicate transaction IDs cannot be reused.`,
      });
      return;
    }

    // Enforce per-user purchase limit if configured
    if (plan.purchaseLimitPerUser) {
      const priorCount = await db
        .select({ count: sql<number>`count(*)::int` })
        .from(userSubscriptions)
        .where(and(eq(userSubscriptions.userId, req.userProfile.id), eq(userSubscriptions.planId, plan.id)));
      if ((priorCount[0]?.count ?? 0) >= plan.purchaseLimitPerUser) {
        res.status(400).json({ error: `Purchase limit (${plan.purchaseLimitPerUser}) reached for this plan.` });
        return;
      }
    }

    const [latestVersion] = await db
      .select()
      .from(subscriptionPlanVersions)
      .where(eq(subscriptionPlanVersions.planId, plan.id))
      .orderBy(desc(subscriptionPlanVersions.versionNumber))
      .limit(1);

    if (!latestVersion) {
      res.status(500).json({ error: 'Plan version snapshot missing.' });
      return;
    }

    const [application] = await db
      .insert(subscriptionApplications)
      .values({
        userId: req.userProfile.id,
        planId: plan.id,
        planVersionId: latestVersion.id,
        paymentMethodCode,
        submittedAmountBdt,
        transactionId,
        senderNumber,
        evidenceNotes,
        status: 'pending',
      })
      .returning();

    res.status(201).json({ application });
  } catch (err) {
    console.error('Payment apply error:', err);
    res.status(500).json({ error: 'Failed to submit payment application.' });
  }
});

// Support tickets for users
userRouter.get('/api/user/tickets', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const tickets = await db
      .select()
      .from(supportTickets)
      .where(eq(supportTickets.userId, req.userProfile.id))
      .orderBy(desc(supportTickets.updatedAt));

    const messages = await db
      .select()
      .from(supportTicketMessages)
      .where(eq(supportTicketMessages.isInternal, false))
      .orderBy(supportTicketMessages.createdAt);

    const msgByTicket = new Map<string, typeof messages>();
    for (const m of messages) {
      const arr = msgByTicket.get(m.ticketId) ?? [];
      arr.push(m);
      msgByTicket.set(m.ticketId, arr);
    }

    res.json({
      tickets: tickets.map((t) => ({ ...t, messages: msgByTicket.get(t.id) ?? [] })),
    });
  } catch (err) {
    console.error('User tickets error:', err);
    res.status(500).json({ error: 'Failed to load support tickets.' });
  }
});

userRouter.post('/api/user/tickets', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const subject = String(req.body?.subject || '').trim();
    const category = String(req.body?.category || 'general');
    const priority = String(req.body?.priority || 'normal');
    const messageText = String(req.body?.message || '').trim();

    if (subject.length < 3 || messageText.length < 5) {
      res.status(400).json({ error: 'Subject and detailed message are required.' });
      return;
    }

    const ticketCode = `TKT-${Date.now().toString().slice(-6)}`;
    const [ticket] = await db
      .insert(supportTickets)
      .values({
        ticketCode,
        userId: req.userProfile.id,
        subject,
        category,
        priority,
        status: 'open',
      })
      .returning();

    await db.insert(supportTicketMessages).values({
      ticketId: ticket.id,
      senderType: 'user',
      senderId: req.userProfile.id,
      senderName: req.userProfile.fullName,
      messageText,
      isInternal: false,
    });

    res.status(201).json({ ticket });
  } catch (err) {
    console.error('Create ticket error:', err);
    res.status(500).json({ error: 'Failed to create support ticket.' });
  }
});

userRouter.post('/api/user/tickets/:id/reply', requireUserAuth, async (req: UserRequest, res) => {
  try {
    if (!req.userProfile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const ticketId = String(req.params.id);
    const messageText = String(req.body?.message || '').trim();
    if (!messageText) {
      res.status(400).json({ error: 'Message cannot be empty.' });
      return;
    }

    const [ticket] = await db
      .select()
      .from(supportTickets)
      .where(and(eq(supportTickets.id, ticketId), eq(supportTickets.userId, req.userProfile.id)))
      .limit(1);

    if (!ticket) {
      res.status(404).json({ error: 'Support ticket not found.' });
      return;
    }

    const [msg] = await db
      .insert(supportTicketMessages)
      .values({
        ticketId: ticket.id,
        senderType: 'user',
        senderId: req.userProfile.id,
        senderName: req.userProfile.fullName,
        messageText,
        isInternal: false,
      })
      .returning();

    await db
      .update(supportTickets)
      .set({ status: 'open', updatedAt: new Date() })
      .where(eq(supportTickets.id, ticket.id));

    res.status(201).json({ message: msg });
  } catch (err) {
    console.error('Reply ticket error:', err);
    res.status(500).json({ error: 'Failed to send reply.' });
  }
});
