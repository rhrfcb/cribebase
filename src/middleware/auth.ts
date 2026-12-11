import type { NextFunction, Request, Response } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { and, eq, gt, isNull } from 'drizzle-orm';
import { adminAuth } from '../lib/firebase-admin.ts';
import { db } from '../db/index.ts';
import { ensurePlatformBootstrapped } from '../db/rls.ts';
import {
  adminAccounts,
  adminSessions,
  permissions,
  profiles,
  rolePermissions,
  roles,
  systemSettings,
  userSessions,
} from '../db/schema.ts';
import { extractClientIp, sha256Hex } from '../lib/crypto-security.ts';

export interface UserRequest extends Request {
  firebaseUser?: DecodedIdToken;
  userProfile?: typeof profiles.$inferSelect;
  userSessionId?: string;
  clientIp?: { normalizedIp: string; ipVersion: 4 | 6 };
}

export interface AdminRequest extends Request {
  adminAccount?: typeof adminAccounts.$inferSelect;
  adminSession?: typeof adminSessions.$inferSelect;
  adminPermissions?: Set<string>;
  clientIp?: { normalizedIp: string; ipVersion: 4 | 6 };
}

export async function getSystemSettingsMap(): Promise<Map<string, string>> {
  const rows = await db.select().from(systemSettings);
  return new Map(rows.map((r) => [r.settingKey, r.settingValue]));
}

export const requireUserAuth = async (
  req: UserRequest,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  try {
    await ensurePlatformBootstrapped();
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Unauthorized: Missing authentication token' });
      return;
    }

    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) {
      res.status(401).json({ error: 'Unauthorized: Empty authentication token' });
      return;
    }

    req.clientIp = extractClientIp(req);

    // Check maintenance mode
    const settings = await getSystemSettingsMap();
    if (settings.get('maintenance_mode') === 'true') {
      res.status(503).json({
        error: 'CribeBase is currently in scheduled maintenance mode. Please try again shortly.',
        maintenanceMode: true,
      });
      return;
    }

    let profile: typeof profiles.$inferSelect | undefined;

    if (token.startsWith('usr_')) {
      const tokenHash = sha256Hex(token);
      const now = new Date();
      const rows = await db
        .select({
          session: userSessions,
          profile: profiles,
        })
        .from(userSessions)
        .innerJoin(profiles, eq(userSessions.userId, profiles.id))
        .where(
          and(
            eq(userSessions.sessionTokenHash, tokenHash),
            isNull(userSessions.revokedAt),
            gt(userSessions.expiresAt, now),
          ),
        )
        .limit(1);

      if (rows.length === 0) {
        res.status(401).json({ error: 'Unauthorized: Invalid or expired session token' });
        return;
      }

      profile = rows[0].profile;
      req.userSessionId = rows[0].session.id;

      await db
        .update(userSessions)
        .set({ lastActivityAt: now })
        .where(eq(userSessions.id, rows[0].session.id));
    } else {
      const decoded = await adminAuth.verifyIdToken(token);
      req.firebaseUser = decoded;
      const [found] = await db.select().from(profiles).where(eq(profiles.uid, decoded.uid)).limit(1);
      profile = found;
    }

    if (profile) {
      if (profile.accountStatus === 'suspended') {
        res.status(403).json({ error: 'Account suspended. Contact CribeBase support.' });
        return;
      }
      if (profile.accountStatus === 'deleted') {
        res.status(403).json({ error: 'Account has been deactivated.' });
        return;
      }
      req.userProfile = profile;
    }

    next();
  } catch (err) {
    console.error('User auth error:', err);
    res.status(401).json({ error: 'Unauthorized: Invalid or expired session token' });
  }
};

export const requireAdminAuth = async (
  req: AdminRequest,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  try {
    await ensurePlatformBootstrapped();
    const tokenHeader =
      (req.headers['x-admin-token'] as string | undefined) ||
      (req.headers.authorization?.startsWith('Bearer ')
        ? req.headers.authorization.slice('Bearer '.length).trim()
        : undefined);

    if (!tokenHeader) {
      res.status(401).json({ error: 'Admin authentication required.' });
      return;
    }

    const tokenHash = sha256Hex(tokenHeader);
    const now = new Date();

    const rows = await db
      .select({
        session: adminSessions,
        admin: adminAccounts,
      })
      .from(adminSessions)
      .innerJoin(adminAccounts, eq(adminSessions.adminId, adminAccounts.id))
      .where(
        and(
          eq(adminSessions.tokenHash, tokenHash),
          isNull(adminSessions.revokedAt),
          gt(adminSessions.expiresAt, now),
        ),
      )
      .limit(1);

    if (rows.length === 0) {
      res.status(401).json({ error: 'Invalid or expired administrator session.' });
      return;
    }

    const { session, admin } = rows[0];
    if (admin.status !== 'active') {
      res.status(403).json({ error: 'Administrator account is suspended or revoked.' });
      return;
    }

    // Load granular permissions for the administrator's role
    const permRows = await db
      .select({ code: permissions.permissionCode })
      .from(roles)
      .innerJoin(rolePermissions, eq(roles.id, rolePermissions.roleId))
      .innerJoin(permissions, eq(rolePermissions.permissionId, permissions.id))
      .where(eq(roles.roleName, admin.roleName));

    req.adminAccount = admin;
    req.adminSession = session;
    req.adminPermissions = new Set(permRows.map((p) => p.code));
    req.clientIp = extractClientIp(req);

    next();
  } catch (err) {
    console.error('Admin auth error:', err);
    res.status(500).json({ error: 'Administrator verification failed.' });
  }
};

export function requirePermission(permissionCode: string) {
  return (req: AdminRequest, res: Response, next: NextFunction): void => {
    if (!req.adminAccount || !req.adminPermissions) {
      res.status(401).json({ error: 'Administrator authentication required.' });
      return;
    }
    if (req.adminAccount.roleName === 'Super Admin' || req.adminPermissions.has(permissionCode)) {
      next();
      return;
    }
    res.status(403).json({
      error: `Insufficient permissions: "${permissionCode}" is required for this operation.`,
    });
  };
}

export function requireRecentReauth(maxAgeMinutes = 15) {
  return (req: AdminRequest, res: Response, next: NextFunction): void => {
    if (!req.adminSession) {
      res.status(401).json({ error: 'Administrator session required.' });
      return;
    }
    const elapsedMs = Date.now() - new Date(req.adminSession.reauthAt).getTime();
    if (elapsedMs > maxAgeMinutes * 60 * 1000) {
      res.status(428).json({
        error: 'Recent passcode reauthentication is required before performing this critical operation.',
        reauthRequired: true,
      });
      return;
    }
    next();
  };
}
