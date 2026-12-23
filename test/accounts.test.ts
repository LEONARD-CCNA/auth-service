import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PASSWORD, service } from './setup.ts';

const email = 'achieng@example.com';

test('register, confirm, sign in', async t => {
  const s = await service(t);
  assert.equal((await s.post('/register', { email: ' Achieng@Example.com ', password: PASSWORD })).status, 202);
  assert.equal(s.mails[0]!.to, email);
  assert.equal((await s.post('/login', { email, password: PASSWORD })).body.error, 'not_confirmed');
  assert.equal((await s.post('/login', { email, password: 'something else' })).body.error, 'wrong_login', 'strangers are not told that it is unconfirmed');
  const token = s.mailed();
  assert.equal((await s.post('/verify-email', { token, password: PASSWORD })).status, 204);
  assert.equal((await s.post('/verify-email', { token, password: PASSWORD })).status, 400, 'a link works once');
  const r = await s.post('/login', { email, password: PASSWORD });
  assert.equal(r.status, 200);
  assert.equal(r.body.expiresIn, 600);
  assert.equal(r.headers.get('cache-control'), 'no-store');
  const me = (await s.get('/me', r.body.accessToken)).body;
  assert.deepEqual({ ...me, id: '' }, { id: '', email, emailConfirmed: true, created: '2027-01-10T09:00:00.000Z', twoFactor: false, recoveryCodesLeft: 0 });
});

test('a link from someone else\'s registration does not give them the account', async t => {
  const s = await service(t);
  await s.post('/register', { email, password: PASSWORD });
  const mine = s.mailed();
  await s.post('/register', { email, password: 'the thief chose this' });
  const theirs = s.mailed();
  assert.equal((await s.post('/verify-email', { token: theirs, password: PASSWORD })).status, 401);
  assert.equal((await s.post('/verify-email', { token: mine, password: PASSWORD })).status, 204);
  assert.equal((await s.post('/verify-email', { token: theirs, password: 'the thief chose this' })).status, 400, 'the other link is dead now');
  assert.equal((await s.post('/login', { email, password: 'the thief chose this' })).status, 401);
  assert.equal((await s.post('/login', { email, password: PASSWORD })).status, 200);
});

test('nobody can find out who has an account', async t => {
  const s = await service(t);
  await s.member();
  const [known, unknown] = [await s.post('/register', { email, password: PASSWORD }), await s.post('/register', { email: 'new@example.com', password: PASSWORD })];
  assert.deepEqual([known.status, known.body], [unknown.status, unknown.body]);
  assert.match(s.mails.find(m => m.subject.includes('already'))!.text, /already has an account/);
  const [a, b] = [await s.post('/password/forgot', { email }), await s.post('/password/forgot', { email: 'nobody@example.com' })];
  assert.deepEqual([a.status, a.body], [b.status, b.body]);
  assert.ok(!s.mails.some(m => m.to === 'nobody@example.com'));
  const [c, d] = [await s.post('/login', { email, password: 'wrong wrong' }), await s.post('/login', { email: 'nobody@example.com', password: 'wrong wrong' })];
  assert.deepEqual([c.status, c.body], [d.status, d.body]);
});

test('weak passwords and odd addresses are refused', async t => {
  const s = await service(t);
  for (const password of ['short', 'Password123', 'aaaaaaaaaaaa', 'achieng2027!', 'x'.repeat(201)]) assert.equal((await s.post('/register', { email, password })).body.error, 'weak_password', password);
  for (const bad of ['x', 'x@y', '@example.com', 'a b@example.com', 'a@b@example.com', 'a@example..com', 'Name <a@example.com>', 'a@example.com\nBcc: b@example.com']) {
    assert.equal((await s.post('/register', { email: bad, password: PASSWORD })).body.error, 'bad_email', bad);
  }
  assert.equal(s.mails.length, 0);
});

test('the same password typed on another keyboard still works', async t => {
  const s = await service(t);
  await s.member(email, 'cafe\u0301 au lait');
  assert.equal((await s.post('/login', { email, password: 'caf\u00e9 au lait' })).status, 200);
});

test('a forgotten password can be replaced, which signs out everywhere', async t => {
  const s = await service(t);
  const old = await s.member();
  await s.post('/password/forgot', { email });
  const token = s.mailed();
  assert.equal((await s.post('/password/reset', { token, password: 'short' })).body.error, 'weak_password');
  assert.equal((await s.post('/password/reset', { token, password: 'a much better one' })).status, 204, 'a weak try did not use up the link');
  assert.equal((await s.post('/password/reset', { token, password: 'a much better two' })).status, 400);
  assert.match(s.mails.at(-1)!.subject, /was changed/);
  assert.equal((await s.get('/me', old.accessToken)).status, 401);
  assert.equal((await s.post('/refresh', { refreshToken: old.refreshToken })).status, 401);
  assert.equal((await s.post('/login', { email, password: PASSWORD })).status, 401);
  assert.equal((await s.post('/login', { email, password: 'a much better one' })).status, 200);
  await s.post('/password/forgot', { email });
  s.clock.now += 1800_000;
  assert.equal((await s.post('/password/reset', { token: s.mailed(), password: 'a much better one' })).status, 400, 'half an hour is over');
});

test('changing the password needs the old one and keeps only this session', async t => {
  const s = await service(t);
  const here = await s.member();
  const there = (await s.post('/login', { email, password: PASSWORD })).body;
  assert.equal((await s.post('/me/password', { current: 'nope nope nope', new: 'a much better one' }, here.accessToken)).status, 403);
  assert.equal((await s.post('/me/password', { current: PASSWORD, new: 'a much better one' }, here.accessToken)).status, 204);
  assert.equal((await s.get('/me', here.accessToken)).status, 200);
  assert.equal((await s.get('/me', there.accessToken)).status, 401);
});

test('guessing is slowed down, and a restart does not help', async t => {
  const s = await service(t);
  await s.member();
  for (let i = 0; i < 10; i++) assert.equal((await s.call('POST', '/login', { email, password: `guess ${i}` }, undefined, `10.1.0.${i}`)).status, 401);
  const stopped = await s.post('/login', { email, password: PASSWORD });
  assert.equal(stopped.status, 429);
  assert.equal(stopped.headers.get('retry-after'), '60');
  assert.equal((s.db.prepare(`SELECT count(*) AS n FROM attempts WHERE what = 'login by account'`).get() as { n: number }).n, 1);
  s.clock.now += 60_000;
  assert.equal((await s.post('/login', { email, password: PASSWORD })).status, 200, 'the owner gets in a minute later');
  for (let i = 0; i < 10; i++) assert.notEqual((await s.post('/login', { email, password: `guess ${i}` })).status, 429, 'and has all ten tries again');
  let refused = 0;
  for (let i = 0; i < 40; i++) refused += (await s.call('POST', '/login', { email: `someone${i}@example.com`, password: 'one password' }, undefined, '10.2.0.1')).status === 429 ? 1 : 0;
  assert.equal(refused, 10, 'one address trying many accounts is stopped too');
});

test('a stranger cannot fill an inbox', async t => {
  const s = await service(t);
  await s.member();
  const before = s.mails.length;
  for (let i = 0; i < 9; i++) assert.equal((await s.call('POST', '/password/forgot', { email }, undefined, `10.3.0.${i}`)).status, 202);
  assert.equal(s.mails.length - before, 2, 'three in all, with the one from registering');
});

test('an account can be removed with everything in it', async t => {
  const s = await service(t);
  const me = await s.member();
  assert.equal((await s.post('/me/remove', { password: 'nope nope nope' }, me.accessToken)).status, 403);
  assert.equal((await s.post('/me/remove', { password: PASSWORD }, me.accessToken)).status, 204);
  assert.equal((await s.get('/me', me.accessToken)).status, 401);
  for (const table of ['users', 'sessions', 'refresh_tokens', 'events', 'tickets']) assert.equal((s.db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n, 0, table);
});

test('what people see about their account', async t => {
  const s = await service(t);
  const me = await s.member();
  await s.call('POST', '/login', { email, password: 'wrong wrong' }, undefined, '6.6.6.6');
  const events = (await s.get('/me/events', me.accessToken)).body as { what: string; ip: string }[];
  assert.deepEqual(events.map(e => e.what), ['wrong password', 'signed in', 'email confirmed', 'registered']);
  assert.equal(events[0]!.ip, '6.6.6.6');
});

test('nothing in the database can be used to sign in', async t => {
  const s = await service(t);
  const me = await s.member();
  await s.post('/password/forgot', { email });
  const { secret } = (await s.post('/me/two-factor/start', { password: PASSWORD }, me.accessToken)).body;
  const everything = ['users', 'sessions', 'refresh_tokens', 'tickets', 'signing_keys'].map(x => JSON.stringify(s.db.prepare(`SELECT * FROM ${x}`).all())).join();
  for (const hidden of [PASSWORD, me.refreshToken, s.mailed(), secret, '"d":']) assert.ok(!everything.includes(hidden));
});
