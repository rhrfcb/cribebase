import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { Request } from 'express';
import {
  classifyFile,
  extractClientIp,
  generateTotpSecret,
  hashSecret,
  normalizeIp,
  phonesMatch,
  sanitizeFileName,
  sha256Hex,
  signRecoveryToken,
  verifyRecoveryToken,
  verifySecret,
  verifyTotpCode,
} from '../src/lib/crypto-security.ts';
import { formatBdt, formatBytes } from '../src/lib/format.ts';

function generateCurrentTotp(secret: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of secret.toUpperCase()) {
    const idx = alphabet.indexOf(ch);
    if (idx >= 0) bits += idx.toString(2).padStart(5, '0');
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  const key = Buffer.from(bytes);
  const counter = Math.floor(Date.now() / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

// 1. Secret hashing & timing-safe verification
{
  const pass = '984210';
  const hash1 = hashSecret(pass);
  const hash2 = hashSecret(pass);
  assert.notEqual(hash1, hash2, 'scrypt salts must be random per hash');
  assert.equal(verifySecret(pass, hash1), true);
  assert.equal(verifySecret('984211', hash1), false);
  assert.equal(verifySecret(pass, 'malformed'), false);
}

// 2. RFC 6238 TOTP MFA
{
  const secret = generateTotpSecret();
  assert.equal(secret.length, 20);
  const code = generateCurrentTotp(secret);
  assert.equal(verifyTotpCode(secret, code), true);
  assert.equal(verifyTotpCode(secret, '000000') && code !== '000000', false);
  assert.equal(verifyTotpCode(secret, 'not-a-code'), false);
}

// 3. IPv4 / IPv6 normalization & untrusted header spoofing defense
{
  assert.deepEqual(normalizeIp('::ffff:203.0.113.45'), { normalizedIp: '203.0.113.45', ipVersion: 4 });
  assert.deepEqual(normalizeIp('[2001:DB8::1]:443'), { normalizedIp: '2001:db8::1', ipVersion: 6 });
  assert.deepEqual(normalizeIp('198.51.100.2:54321'), { normalizedIp: '198.51.100.2', ipVersion: 4 });
  assert.deepEqual(normalizeIp('::1'), { normalizedIp: '127.0.0.1', ipVersion: 4 });

  // Direct public socket cannot spoof X-Forwarded-For
  const directPublicReq = {
    headers: { 'x-forwarded-for': '8.8.8.8' },
    socket: { remoteAddress: '203.0.113.10' },
    ip: '203.0.113.10',
  } as unknown as Request;
  assert.equal(extractClientIp(directPublicReq).normalizedIp, '203.0.113.10');

  // Loopback proxy can forward X-Forwarded-For
  const proxiedReq = {
    headers: { 'x-forwarded-for': '103.112.54.9, 10.0.0.1' },
    socket: { remoteAddress: '127.0.0.1' },
    ip: '127.0.0.1',
  } as unknown as Request;
  assert.equal(extractClientIp(proxiedReq).normalizedIp, '103.112.54.9');
}

// 4. Phone normalization & recovery tokens
{
  assert.equal(phonesMatch('+8801712345678', '01712345678'), true);
  assert.equal(phonesMatch('8801712-345-678', '"01712345678"'), true);
  assert.equal(phonesMatch('01712345678', '01812345678'), false);

  const tok = signRecoveryToken('user-uuid-123');
  assert.equal(verifyRecoveryToken(tok), 'user-uuid-123');
  assert.equal(verifyRecoveryToken(`${tok}tamper`), null);
}

// 5. Safe filename & non-execution attachment enforcement
{
  assert.equal(sanitizeFileName('../../../etc/passwd'), '.._.._.._etc_passwd');
  assert.equal(classifyFile('payload.html', 'text/html').requiresAttachmentOnly, true);
  assert.equal(classifyFile('vector.svg', 'image/svg+xml').requiresAttachmentOnly, true);
  assert.equal(classifyFile('installer.exe', 'application/octet-stream').requiresAttachmentOnly, true);
  assert.equal(classifyFile('lecture_600gb.mp4', 'video/mp4').category, 'video');
  assert.equal(classifyFile('manual_50gb.pdf', 'application/pdf').category, 'pdf');
}

// 6. Formatting & BIGINT Quota math invariants
{
  const gib50 = 50 * 1024 * 1024 * 1024;
  const gib600 = 600 * 1024 * 1024 * 1024;
  assert.equal(formatBytes(gib50, 'GiB'), '50.0 GiB');
  assert.equal(formatBytes(gib600, 'GiB'), '600 GiB');
  assert.equal(formatBdt(1499), '৳1,499');

  const total = 650 * 1024 ** 3;
  const used = 120 * 1024 ** 3;
  const reserved = 50 * 1024 ** 3;
  const available = Math.max(0, total - used - reserved);
  assert.equal(available, 480 * 1024 ** 3);
  assert.equal(sha256Hex('test').length, 64);
}

console.log('All CribeBase security, IP normalization, classification, and quota invariant tests passed.');
