import crypto from 'crypto';
import net from 'net';
import type { Request } from 'express';

const EPHEMERAL_SESSION_SECRET = crypto.randomBytes(32).toString('hex');

export function getSessionSecret(): string {
  return process.env['CRIBEBASE_SESSION_SECRET'] || EPHEMERAL_SESSION_SECRET;
}

export function hashSecret(secret: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(secret, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifySecret(secret: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(secret, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function generateHighEntropyToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

// ============================================================================
// RFC 6238 TOTP (Authenticator App MFA)
// ============================================================================

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(length = 20): string {
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += BASE32_ALPHABET[bytes[i] % 32];
  }
  return out;
}

function base32ToBuffer(base32: string): Buffer {
  const cleaned = base32.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx >= 0) bits += idx.toString(2).padStart(5, '0');
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

export function buildOtpAuthUri(accountLabel: string, secret: string, issuer = 'CribeBase Admin'): string {
  const encodedIssuer = encodeURIComponent(issuer);
  const encodedLabel = encodeURIComponent(`${issuer}:${accountLabel}`);
  return `otpauth://totp/${encodedLabel}?secret=${secret}&issuer=${encodedIssuer}&algorithm=SHA1&digits=6&period=30`;
}

export function verifyTotpCode(secret: string, code: string, windowSteps = 1): boolean {
  const normalizedCode = code.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalizedCode)) return false;
  const key = base32ToBuffer(secret);
  const currentCounter = Math.floor(Date.now() / 1000 / 30);

  for (let offset = -windowSteps; offset <= windowSteps; offset++) {
    const counter = currentCounter + offset;
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(counter));
    const hmac = crypto.createHmac('sha1', key).update(buf).digest();
    const dynOffset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[dynOffset] & 0x7f) << 24) |
      ((hmac[dynOffset + 1] & 0xff) << 16) |
      ((hmac[dynOffset + 2] & 0xff) << 8) |
      (hmac[dynOffset + 3] & 0xff);
    const otp = String(binary % 1_000_000).padStart(6, '0');
    if (crypto.timingSafeEqual(Buffer.from(otp), Buffer.from(normalizedCode))) {
      return true;
    }
  }
  return false;
}

// ============================================================================
// PUBLIC IP EXTRACTION & NORMALIZATION (NO CLIENT SPOOFING)
// ============================================================================

export function normalizeIp(rawIp: string | undefined | null): { normalizedIp: string; ipVersion: 4 | 6 } {
  if (!rawIp) {
    return { normalizedIp: '127.0.0.1', ipVersion: 4 };
  }
  let candidate = rawIp.trim();
  // Strip IPv6 brackets or port if present
  if (candidate.startsWith('[')) {
    const endBracket = candidate.indexOf(']');
    if (endBracket > 0) {
      candidate = candidate.slice(1, endBracket);
    }
  } else if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(candidate)) {
    candidate = candidate.split(':')[0];
  }

  // Convert IPv4-mapped IPv6 (e.g. ::ffff:203.0.113.5) to canonical IPv4
  if (candidate.toLowerCase().startsWith('::ffff:')) {
    const v4 = candidate.slice(7);
    if (net.isIPv4(v4)) {
      return { normalizedIp: v4, ipVersion: 4 };
    }
  }

  if (candidate === '::1') {
    return { normalizedIp: '127.0.0.1', ipVersion: 4 };
  }

  const ver = net.isIP(candidate);
  if (ver === 4) {
    return { normalizedIp: candidate, ipVersion: 4 };
  }
  if (ver === 6) {
    // Expand/normalize lowercase IPv6 canonical representation
    return { normalizedIp: candidate.toLowerCase(), ipVersion: 6 };
  }
  return { normalizedIp: '127.0.0.1', ipVersion: 4 };
}

export function stripOuterQuotes(val: string): string {
  const trimmed = val.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

export function normalizePhone(raw: string): string {
  const cleaned = stripOuterQuotes(raw).replace(/[\s\-().]/g, '');
  if (!cleaned) return '';
  // Normalize Bangladesh numbers (+8801XXXXXXXXX / 8801XXXXXXXXX / 01XXXXXXXXX -> 8801XXXXXXXXX)
  if (/^\+8801[3-9]\d{8}$/.test(cleaned)) {
    return cleaned.slice(1);
  }
  if (/^8801[3-9]\d{8}$/.test(cleaned)) {
    return cleaned;
  }
  if (/^01[3-9]\d{8}$/.test(cleaned)) {
    return `88${cleaned}`;
  }
  return cleaned.startsWith('+') ? cleaned.slice(1) : cleaned;
}

export function phonesMatch(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  const rawA = stripOuterQuotes(a).replace(/[\s\-().]/g, '');
  const rawB = stripOuterQuotes(b).replace(/[\s\-().]/g, '');
  if (!rawA || !rawB) return false;
  if (rawA === rawB) return true;
  const normA = normalizePhone(rawA);
  const normB = normalizePhone(rawB);
  return Boolean(normA && normB && normA === normB);
}

export function signRecoveryToken(userId: string): string {
  const exp = Date.now() + 15 * 60 * 1000;
  const payload = `${userId}.${exp}`;
  const sig = crypto.createHmac('sha256', getSessionSecret()).update(payload).digest('base64url');
  return `rec_${payload}.${sig}`;
}

export function verifyRecoveryToken(token: string): string | null {
  if (!token || !token.startsWith('rec_')) return null;
  const body = token.slice(4);
  const parts = body.split('.');
  if (parts.length !== 3) return null;
  const [userId, expStr, sig] = parts;
  const exp = Number(expStr);
  if (!userId || !Number.isFinite(exp) || Date.now() > exp) return null;
  const expectedSig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(`${userId}.${expStr}`)
    .digest('base64url');
  const bufA = Buffer.from(sig);
  const bufB = Buffer.from(expectedSig);
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) return null;
  return userId;
}

export function extractClientIp(req: Request): { normalizedIp: string; ipVersion: 4 | 6 } {
  // Never trust arbitrary client headers like X-Client-IP or X-Real-IP unless forwarded via Express trusted proxy
  const trustedList = (process.env['CRIBEBASE_TRUSTED_PROXY_IPS'] || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const socketAddr = req.socket?.remoteAddress || '';
  const { normalizedIp: socketNorm } = normalizeIp(socketAddr);

  const isLoopbackOrPrivateProxy =
    socketNorm === '127.0.0.1' ||
    socketNorm.startsWith('10.') ||
    socketNorm.startsWith('192.168.') ||
    socketNorm.startsWith('169.254.') ||
    socketNorm.startsWith('fe80:') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(socketNorm) ||
    trustedList.includes(socketNorm);

  if (isLoopbackOrPrivateProxy) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim().length > 0) {
      const firstHop = xff.split(',')[0].trim();
      if (net.isIP(firstHop.replace(/^::ffff:/i, ''))) {
        return normalizeIp(firstHop);
      }
    }
  }

  return normalizeIp(req.ip || socketAddr);
}

// ============================================================================
// SAFE FILENAME & CATEGORY CLASSIFICATION
// ============================================================================

const DANGEROUS_EXTENSIONS = new Set(['exe', 'bat', 'cmd', 'com', 'msi', 'scr', 'pif', 'vbs', 'ps1', 'sh']);

export function sanitizeFileName(name: string): string {
  const base = name.replace(/[\\/\0<>:"|?*]/g, '_').trim();
  return base.slice(0, 240) || 'untitled_file';
}

export function classifyFile(fileName: string, mimeType: string): {
  extension: string;
  category: string;
  safeMime: string;
  requiresAttachmentOnly: boolean;
} {
  const parts = fileName.toLowerCase().split('.');
  const extension = parts.length > 1 ? parts[parts.length - 1] : '';
  const safeMime = (mimeType || 'application/octet-stream').toLowerCase();

  if (safeMime.startsWith('video/') || ['mp4', 'mkv', 'mov', 'avi', 'webm', 'm4v', 'ts'].includes(extension)) {
    return { extension, category: 'video', safeMime, requiresAttachmentOnly: false };
  }
  if (safeMime === 'application/pdf' || extension === 'pdf') {
    return { extension, category: 'pdf', safeMime: 'application/pdf', requiresAttachmentOnly: false };
  }
  if (safeMime.startsWith('image/') && !safeMime.includes('svg')) {
    return { extension, category: 'image', safeMime, requiresAttachmentOnly: false };
  }
  if (safeMime.startsWith('audio/') || ['mp3', 'wav', 'flac', 'aac', 'ogg', 'm4a'].includes(extension)) {
    return { extension, category: 'audio', safeMime, requiresAttachmentOnly: false };
  }
  if (['zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz', 'iso'].includes(extension)) {
    return { extension, category: 'archive', safeMime, requiresAttachmentOnly: true };
  }
  if (['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'md', 'csv', 'json'].includes(extension) || safeMime.startsWith('text/plain')) {
    return { extension, category: 'document', safeMime, requiresAttachmentOnly: extension === 'html' || extension === 'htm' || extension === 'svg' };
  }

  // Never inline-execute HTML, SVG scripts, or binaries
  const requiresAttachmentOnly =
    DANGEROUS_EXTENSIONS.has(extension) ||
    ['html', 'htm', 'svg', 'js', 'mjs', 'cjs', 'php', 'py'].includes(extension) ||
    safeMime.includes('html') ||
    safeMime.includes('javascript') ||
    safeMime.includes('svg');

  return { extension, category: 'other', safeMime, requiresAttachmentOnly };
}
