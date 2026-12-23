import { createHmac, timingSafeEqual } from 'node:crypto';

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** How authenticator apps expect to be given a secret. */
export function base32(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    for (bits += 8; bits >= 5; bits -= 5) out += BASE32[(value >>> (bits - 5)) & 31];
    value &= 0xff;
  }
  return bits ? out + BASE32[(value << (5 - bits)) & 31] : out;
}

/** The six digits for one 30 second step (RFC 4226 and 6238). */
export function codeAt(secret: Uint8Array, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac('sha1', secret).update(counter).digest();
  const at = mac[19]! & 15;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

/**
 * Checks a code, allowing for a clock that's half a minute out either way. Answers the step it belongs to, or undefined.
 * Steps up to `last` don't count: a code that someone read over a shoulder is already used up.
 */
export function checkCode(secret: Uint8Array, code: string, now: number, last: number): number | undefined {
  if (!/^\d{6}$/.test(code)) return undefined;
  const step = Math.floor(now / 30_000);
  return [step, step - 1, step + 1].find(s => s > last && timingSafeEqual(Buffer.from(codeAt(secret, s)), Buffer.from(code)));
}

/** What the QR code for an authenticator app holds. */
export function setupUri(secret: Uint8Array, issuer: string, email: string): string {
  const name = encodeURIComponent(issuer);
  return `otpauth://totp/${name}:${encodeURIComponent(email)}?secret=${base32(secret)}&issuer=${name}&algorithm=SHA1&digits=6&period=30`;
}
