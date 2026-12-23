/**
 * Checks access tokens. Copy this one file into any Node service that should accept them: it needs nothing else from
 * here, only the address of the auth service.
 */
import { createPublicKey, verify as checkSignature, type JsonWebKey, type KeyObject } from 'node:crypto';

export interface Claims { iss: string; aud: string; sub: string; sid: string; iat: number; exp: number; email: string; email_verified: boolean }
export interface Expected { issuer: string; audience: string; now?: number }

export class BadToken extends Error {}

export function verify(token: string, keyFor: (id: string) => KeyObject | undefined, expected: Expected): Claims {
  const parts = token.split('.');
  if (parts.length !== 3 || token.length > 4096) throw new BadToken('not a token');
  const read = (part: string): Record<string, unknown> => {
    try {
      const value: unknown = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
      if (typeof value === 'object' && value !== null) return value as Record<string, unknown>;
    } catch { /* fall through */ }
    throw new BadToken('not a token');
  };
  const header = read(parts[0]!);
  // The token doesn't get to choose how it's checked. Many holes in JWT libraries came from believing this field.
  if (header['alg'] !== 'EdDSA' || header['typ'] !== 'at+jwt' || typeof header['kid'] !== 'string') throw new BadToken('wrong kind of token');
  const key = keyFor(header['kid']);
  if (!key) throw new BadToken('signed with an unknown key');
  if (!checkSignature(null, Buffer.from(`${parts[0]}.${parts[1]}`), key, Buffer.from(parts[2]!, 'base64url'))) throw new BadToken('bad signature');
  const claims = read(parts[1]!) as unknown as Claims;
  const now = (expected.now ?? Date.now()) / 1000;
  if (claims.iss !== expected.issuer || claims.aud !== expected.audience) throw new BadToken('meant for someone else');
  if (typeof claims.exp !== 'number' || claims.exp <= now) throw new BadToken('expired');
  return claims;
}

/** Fetches the public keys when they're first needed, and again when a token names one we haven't seen. */
export function remoteVerifier(expected: Expected, fetchKeys = async () => (await fetch(`${expected.issuer}/.well-known/jwks.json`, { signal: AbortSignal.timeout(5000) })).json()) {
  let keys = new Map<string, KeyObject>();
  let asked = -Infinity;
  let asking: Promise<void> | undefined;
  const refresh = () => asking ??= (async () => {
    asked = Date.now();
    const { keys: list } = await fetchKeys() as { keys: (JsonWebKey & { kid: string })[] };
    keys = new Map(list.map(k => [k.kid, createPublicKey({ key: k, format: 'jwk' })]));
  })().finally(() => { asking = undefined; });

  return async (token: string): Promise<Claims> => {
    let id: unknown;
    try { id = (JSON.parse(Buffer.from(token.split('.')[0]!, 'base64url').toString()) as { kid?: unknown }).kid; } catch { throw new BadToken('not a token'); }
    // At most every ten seconds, or anyone could make us hammer the auth service with made-up key names.
    if (typeof id === 'string' && !keys.has(id) && (asking || Date.now() - asked > 10_000)) await refresh();
    return verify(token, k => keys.get(k), { ...expected, now: expected.now ?? Date.now() });
  };
}
