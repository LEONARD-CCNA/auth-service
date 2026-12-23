import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

/** A new token that can't be guessed. */
export const newToken = () => randomBytes(32).toString('base64url');

/**
 * How a token is kept. Tokens are 32 random bytes, so nobody can try them all and a fast hash is enough; whoever reads
 * the database still can't use what's in it.
 */
export const hashToken = (token: string) => createHash('sha256').update(token).digest('base64url');

/** Encrypts something the service itself has to read again. `about` is checked when it's opened, so one user's secret can't be moved to another. */
export function seal(key: Buffer, about: string, plain: Buffer): Buffer {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(Buffer.from(about));
  return Buffer.concat([nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}

export function unseal(key: Buffer, about: string, sealed: Uint8Array): Buffer {
  const b = Buffer.from(sealed);
  const cipher = createDecipheriv('aes-256-gcm', key, b.subarray(0, 12)).setAAD(Buffer.from(about)).setAuthTag(b.subarray(-16));
  try {
    return Buffer.concat([cipher.update(b.subarray(12, -16)), cipher.final()]);
  } catch {
    throw new Error('Could not decrypt a secret from the database. Has AUTH_SECRET changed?');
  }
}
