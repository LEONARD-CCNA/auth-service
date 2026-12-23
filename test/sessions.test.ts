import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { test } from 'node:test';
import { remoteVerifier, verify } from '../src/verify.ts';
import { config, PASSWORD, service } from './setup.ts';

const email = 'achieng@example.com';
const later = 60_000;

test('a refresh token is swapped for a new one each time', async t => {
  const s = await service(t);
  let { refreshToken } = await s.member();
  for (let i = 0; i < 5; i++) {
    s.clock.now += later;
    const r = await s.post('/refresh', { refreshToken });
    assert.equal(r.status, 200);
    assert.notEqual(r.body.refreshToken, refreshToken);
    assert.equal((await s.get('/me', r.body.accessToken)).status, 200);
    refreshToken = r.body.refreshToken;
  }
});

test('a stolen refresh token ends the session for both', async t => {
  const s = await service(t);
  const { refreshToken: stolen } = await s.member();
  s.clock.now += later;
  const thief = (await s.call('POST', '/refresh', { refreshToken: stolen }, undefined, '6.6.6.6')).body;
  s.clock.now += later;
  assert.equal((await s.post('/refresh', { refreshToken: stolen })).status, 401); // the owner comes back with the same one
  assert.equal((await s.post('/refresh', { refreshToken: thief.refreshToken })).status, 401);
  assert.equal((await s.get('/me', thief.accessToken)).status, 401);
  const again = (await s.post('/login', { email, password: PASSWORD })).body;
  assert.ok((await s.get('/me/events', again.accessToken)).body.some((e: { what: string }) => e.what.includes('used twice')));
});

test('two tabs that refresh together are not a theft', async t => {
  const s = await service(t);
  const { refreshToken } = await s.member();
  const both = await Promise.all([1, 2, 3, 4].map(() => s.post('/refresh', { refreshToken })));
  assert.deepEqual(both.map(r => r.status).sort(), [200, 409, 409, 409]);
  assert.equal((await s.post('/refresh', { refreshToken: both.find(r => r.status === 200)!.body.refreshToken })).status, 200);
});

test('sessions end when unused for 30 days, and can be ended by hand', async t => {
  const s = await service(t);
  const a = await s.member();
  const b = (await s.post('/login', { email, password: PASSWORD })).body;
  const list = (await s.get('/me/sessions', a.accessToken)).body as { id: string; current: boolean }[];
  assert.equal(list.length, 2);
  assert.equal(list.filter(x => x.current).length, 1);
  assert.equal((await s.call('DELETE', `/me/sessions/${list.find(x => !x.current)!.id}`, undefined, a.accessToken)).status, 204);
  assert.equal((await s.get('/me', b.accessToken)).status, 401);
  const stranger = await s.member('other@example.com');
  assert.equal((await s.call('DELETE', `/me/sessions/${list.find(x => x.current)!.id}`, undefined, stranger.accessToken)).status, 404, "someone else's session");
  assert.equal((await s.call('DELETE', '/me/sessions', undefined, a.accessToken)).body.ended, 0);
  assert.equal((await s.post('/logout', { refreshToken: a.refreshToken })).status, 204);
  assert.equal((await s.get('/me', a.accessToken)).status, 401);
  assert.equal((await s.post('/logout', { refreshToken: 'whatever' })).status, 204);
  s.clock.now += 30 * 86_400_000;
  assert.equal((await s.post('/refresh', { refreshToken: stranger.refreshToken })).status, 401);
  s.accounts.tidy();
  assert.equal((s.db.prepare('SELECT count(*) AS n FROM refresh_tokens').get() as { n: number }).n, 0);
});

test('access tokens run out, and forged ones never work', async t => {
  const s = await service(t);
  const { accessToken } = await s.member();
  const [head, body, signature] = accessToken.split('.') as [string, string, string];
  const part = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const header = JSON.parse(Buffer.from(head, 'base64url').toString());
  const claims = JSON.parse(Buffer.from(body, 'base64url').toString());
  const mine = generateKeyPairSync('ed25519').privateKey;
  const forge = (h: object, c: object) => { const x = `${part(h)}.${part(c)}`; return `${x}.${sign(null, Buffer.from(x), mine).toString('base64url')}`; };
  for (const [why, bad] of Object.entries({
    'no signature': `${part({ ...header, alg: 'none' })}.${body}.`,
    'signature removed': `${head}.${body}.`,
    'another person': `${head}.${part({ ...claims, sub: 'someone' })}.${signature}`,
    'another key': forge(header, claims),
    'unknown key': forge({ ...header, kid: 'mine' }, claims),
    'other kind': `${part({ ...header, typ: 'JWT' })}.${body}.${signature}`,
    nonsense: 'a.b.c', empty: '', null: 'bnVsbA.bnVsbA.x', long: 'x'.repeat(5000),
  })) assert.equal((await s.get('/me', bad)).status, 401, why);
  assert.equal((await s.get('/me', accessToken)).status, 200);
  s.clock.now += 600_000;
  assert.equal((await s.get('/me', accessToken)).status, 401);
});

test('other services can check tokens with the public keys alone, through a key change', async t => {
  const s = await service(t);
  const first = await s.member();
  let asked = 0;
  const jwks = async () => { asked++; return (await s.get('/.well-known/jwks.json')).body; };
  const published = await jwks();
  assert.deepEqual(Object.keys(published.keys[0]).sort(), ['alg', 'crv', 'kid', 'kty', 'use', 'x'], 'and nothing private');
  asked = 0;
  const check = remoteVerifier({ issuer: config.issuer, audience: config.audience, now: s.clock.now }, jwks);
  assert.equal((await check(first.accessToken)).email, email);
  await check(first.accessToken);
  assert.equal(asked, 1);
  await assert.rejects(check('eyJraWQiOiJtYWRlLXVwIn0.e30.x'), /not a token|wrong kind|unknown key/);
  assert.equal(asked, 1, 'made-up keys do not make it ask again and again');

  s.tokens.rotate();
  const second = (await s.post('/login', { email, password: PASSWORD })).body;
  const fresh = remoteVerifier({ issuer: config.issuer, audience: config.audience, now: s.clock.now }, jwks);
  assert.equal((await fresh(second.accessToken)).sub, (await fresh(first.accessToken)).sub, 'old and new both work');
  s.clock.now += 2 * 3_600_000;
  s.tokens.rotate();
  assert.equal((await jwks()).keys.length, 2, 'the first key has gone');

  const key = () => s.tokens['keys'][1]!.public;
  assert.throws(() => verify(second.accessToken, key, { ...config, audience: 'another-app', now: 0 }), /someone else/);
  assert.throws(() => verify(second.accessToken, key, { ...config, issuer: 'https://evil.example', now: 0 }), /someone else/);
});
