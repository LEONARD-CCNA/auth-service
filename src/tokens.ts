import { createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign, type JsonWebKey, type KeyObject } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { Config } from './config.ts';
import { transaction } from './db.ts';
import { seal, unseal } from './secrets.ts';
import { verify, type Claims } from './verify.ts';

interface Key { id: string; private: KeyObject; public: KeyObject; jwk: JsonWebKey; retired: number | null }

/** Makes and checks access tokens: JWTs signed with Ed25519. */
export class Tokens {
  private readonly db: DatabaseSync;
  private readonly config: Config;
  private readonly now: () => number;
  private keys: Key[] = [];
  private read = 0;

  constructor(db: DatabaseSync, config: Config, now: () => number) {
    this.db = db;
    this.config = config;
    this.now = now;
    if (!db.prepare('SELECT 1 FROM signing_keys WHERE retired IS NULL').get()) this.rotate();
    this.load();
  }

  /** Signs with a new key from now on. The old one is still published until every token it signed has run out. */
  rotate(): string {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const id = randomUUID();
    const sealed = seal(this.config.secret, `key ${id}`, privateKey.export({ type: 'pkcs8', format: 'der' }));
    transaction(this.db, () => {
      this.db.prepare('DELETE FROM signing_keys WHERE retired < ?').run(this.now() - 2 * this.config.accessLife * 1000 - 3_600_000);
      this.db.prepare('UPDATE signing_keys SET retired = ? WHERE retired IS NULL').run(this.now());
      this.db.prepare('INSERT INTO signing_keys (id, public, private, created) VALUES (?, ?, ?, ?)').run(id, JSON.stringify(publicKey.export({ format: 'jwk' })), sealed, this.now());
    });
    this.load();
    return id;
  }

  private load(): void {
    const rows = this.db.prepare('SELECT id, public, private, retired FROM signing_keys ORDER BY retired IS NOT NULL, created DESC').all() as { id: string; public: string; private: Uint8Array; retired: number | null }[];
    this.keys = rows.map(r => {
      const jwk = JSON.parse(r.public) as JsonWebKey;
      return { id: r.id, jwk, retired: r.retired, public: createPublicKey({ key: jwk, format: 'jwk' }), private: createPrivateKey({ key: unseal(this.config.secret, `key ${r.id}`, r.private), format: 'der', type: 'pkcs8' }) };
    });
    this.read = this.now();
  }

  /** The keys, read again each minute in case `rotate-keys` was run beside us. */
  private current(): Key[] {
    if (this.now() - this.read > 60_000) this.load();
    return this.keys;
  }

  issue(user: string, session: string, claims: { email: string; email_verified: boolean }): string {
    const key = this.current()[0]!;
    const now = Math.floor(this.now() / 1000);
    const part = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const body = `${part({ alg: 'EdDSA', typ: 'at+jwt', kid: key.id })}.${part({ iss: this.config.issuer, aud: this.config.audience, sub: user, sid: session, iat: now, exp: now + this.config.accessLife, ...claims })}`;
    return `${body}.${sign(null, Buffer.from(body), key.private).toString('base64url')}`;
  }

  check(token: string): Claims {
    return verify(token, id => this.current().find(k => k.id === id)?.public, { issuer: this.config.issuer, audience: this.config.audience, now: this.now() });
  }

  /** The public keys, for other services to check tokens with. */
  published(): { keys: object[] } {
    return { keys: this.current().map(k => ({ ...k.jwk, kid: k.id, use: 'sig', alg: 'EdDSA' })) };
  }
}
