import assert from 'node:assert/strict';
import { test } from 'node:test';
import { base32, checkCode, codeAt } from '../src/totp.ts';
import { PASSWORD, service } from './setup.ts';

const email = 'achieng@example.com';

test('codes match the examples in RFC 6238', () => {
  const secret = Buffer.from('12345678901234567890');
  for (const [seconds, code] of [[59, '94287082'], [1111111109, '07081804'], [1234567890, '89005924'], [20000000000, '65353130']] as const) {
    assert.equal(codeAt(secret, Math.floor(seconds / 30)), code.slice(2));
  }
  assert.equal(base32(secret), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.equal(base32(Buffer.from('foobar')), 'MZXW6YTBOI');
  const now = 1_000_000 * 30_000;
  assert.equal(checkCode(secret, codeAt(secret, 1_000_001), now, 0), 1_000_001);
  assert.equal(checkCode(secret, codeAt(secret, 999_999), now, 0), 999_999);
  assert.equal(checkCode(secret, codeAt(secret, 999_998), now, 0), undefined);
  assert.equal(checkCode(secret, codeAt(secret, 1_000_000), now, 1_000_000), undefined, 'used already');
});

/** Reads base32 back, the way a phone would. */
function decode(text: string): Buffer {
  const bits = [...text].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  return Buffer.from(bits.match(/.{8}/g)!.map(b => parseInt(b, 2)));
}

async function withCodes(t: Parameters<typeof service>[0]) {
  const s = await service(t);
  const me = await s.member();
  const started = await s.post('/me/two-factor/start', { password: PASSWORD }, me.accessToken);
  assert.match(started.body.uri, /^otpauth:\/\/totp\/my-app:achieng%40example\.com\?secret=[A-Z2-7]{32}&issuer=my-app/);
  const secret = decode(started.body.secret);
  const code = () => codeAt(secret, Math.floor(s.clock.now / 30_000));
  const { recoveryCodes } = (await s.post('/me/two-factor/confirm', { code: code() }, me.accessToken)).body as { recoveryCodes: string[] };
  s.clock.now += 30_000;
  return { ...s, me, code, recoveryCodes, first: async () => (await s.post('/login', { email, password: PASSWORD })).body.codeToken as string };
}

test('with codes on, a password alone is not enough', async t => {
  const s = await withCodes(t);
  assert.equal(s.recoveryCodes.length, 10);
  const r = await s.post('/login', { email, password: PASSWORD });
  assert.deepEqual(Object.keys(r.body), ['codeToken']);
  assert.equal((await s.get('/me', r.body.codeToken)).status, 401);
  assert.equal((await s.post('/refresh', { refreshToken: r.body.codeToken })).status, 401);
  const code = s.code();
  const done = await s.post('/login/code', { codeToken: r.body.codeToken, code: `${code.slice(0, 3)} ${code.slice(3)}` });
  assert.equal(done.status, 200);
  assert.equal((await s.get('/me', done.body.accessToken)).body.twoFactor, true);
  assert.equal((await s.post('/login/code', { codeToken: await s.first(), code })).status, 401, 'a code works once, even within its half minute');
  assert.equal((await s.post('/login/code', { codeToken: r.body.codeToken, code: s.code() })).status, 400, 'and so does the step before it');
});

test('codes cannot be guessed', async t => {
  const s = await withCodes(t);
  const wrong = s.code() === '000000' ? '000001' : '000000';
  const codeToken = await s.first();
  for (let i = 0; i < 5; i++) assert.equal((await s.post('/login/code', { codeToken, code: wrong })).body.error, 'wrong_code');
  assert.equal((await s.post('/login/code', { codeToken, code: s.code() })).status, 401, 'five tries, then back to the password');
  assert.equal((await s.post('/login/code', { codeToken, code: s.code() })).status, 400);
  const second = await s.first();
  const answers = [];
  for (let i = 0; i < 5; i++) answers.push((await s.post('/login/code', { codeToken: second, code: wrong })).status);
  assert.equal(answers.at(-1), 429, 'starting over with the password does not give endless tries');
  const late = await s.first();
  s.clock.now += 300_000;
  assert.equal((await s.post('/login/code', { codeToken: late, code: s.code() })).status, 400, 'after five minutes');
});

test('a recovery code works once, in place of the phone', async t => {
  const s = await withCodes(t);
  const code = s.recoveryCodes[3]!;
  const r = await s.post('/login/code', { codeToken: await s.first(), code: ` ${code.toUpperCase()}` });
  assert.equal(r.status, 200);
  assert.equal((await s.get('/me', r.body.accessToken)).body.recoveryCodesLeft, 9);
  assert.equal((await s.post('/login/code', { codeToken: await s.first(), code })).status, 401);
});

test('setting up and turning off', async t => {
  const s = await withCodes(t);
  assert.equal((await s.post('/me/two-factor/start', { password: PASSWORD }, s.me.accessToken)).body.error, 'already_on');
  assert.equal((await s.post('/me/two-factor/stop', { password: 'nope nope nope', code: s.code() }, s.me.accessToken)).status, 403);
  assert.equal((await s.post('/me/two-factor/stop', { password: PASSWORD, code: '12' }, s.me.accessToken)).status, 403);
  assert.equal((await s.post('/me/two-factor/stop', { password: PASSWORD, code: s.code() }, s.me.accessToken)).status, 204);
  assert.ok((await s.post('/login', { email, password: PASSWORD })).body.accessToken);
  assert.equal((await s.post('/me/two-factor/confirm', { code: '123456' }, s.me.accessToken)).body.error, 'not_started');
  await s.post('/me/two-factor/start', { password: PASSWORD }, s.me.accessToken);
  assert.equal((await s.post('/me/two-factor/confirm', { code: 'abcdef' }, s.me.accessToken)).body.error, 'wrong_code');
  assert.ok((await s.post('/login', { email, password: PASSWORD })).body.accessToken, 'half set up is still off');
});

test('a password reset does not get round the codes', async t => {
  const s = await withCodes(t);
  await s.post('/password/forgot', { email });
  await s.post('/password/reset', { token: s.mailed(), password: 'a much better one' });
  assert.ok((await s.post('/login', { email, password: 'a much better one' })).body.codeToken);
});
