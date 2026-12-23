import { createHash } from 'node:crypto';

export interface Config {
  port: number;
  database: string;
  /** This service's own address. It goes into every token as the issuer. */
  issuer: string;
  /** Who the tokens are for. Services that check tokens have to expect the same name. */
  audience: string;
  /** Encrypts two-factor secrets and signing keys in the database. */
  secret: Buffer;
  /** Mail is sent to this address as JSON, or written to the log if it's empty. */
  mailUrl: string;
  /** Pages in your app that the links in mails lead to, with the token added after #. */
  verifyPage: string;
  resetPage: string;
  trustProxy: boolean;
  /** All in seconds. */
  accessLife: number;
  refreshLife: number;
  /** Cost of a password hash: 2^cost blocks of 1 KB, three times over. */
  hashCost: number;
}

export function fromEnvironment(env: Record<string, string | undefined> = process.env): Config {
  const secret = env['AUTH_SECRET'] ?? '';
  if (secret.length < 32) throw new Error('Set AUTH_SECRET to at least 32 random characters, for instance from: openssl rand -base64 48');
  const port = Number(env['PORT'] ?? 8100);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`PORT is "${env['PORT']}", which isn't a port number`);
  const issuer = new URL(env['ISSUER'] ?? `http://localhost:${port}`).origin;
  return {
    port, issuer,
    database: env['DATABASE'] ?? 'auth.db',
    audience: env['AUDIENCE'] ?? 'my-app',
    secret: createHash('sha256').update(secret).digest(),
    mailUrl: env['MAIL_URL'] ?? '',
    verifyPage: env['VERIFY_PAGE'] ?? 'http://localhost:3000/verify',
    resetPage: env['RESET_PAGE'] ?? 'http://localhost:3000/reset',
    trustProxy: env['TRUST_PROXY'] === '1',
    accessLife: 10 * 60,
    refreshLife: 30 * 86_400,
    hashCost: 15,
  };
}
