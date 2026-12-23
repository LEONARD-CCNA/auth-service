import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fromEnvironment } from '../src/config.ts';
import { Passwords } from '../src/passwords.ts';
import { seal, unseal } from '../src/secrets.ts';
import { PASSWORD, service } from './setup.ts';

test('odd requests get clear answers', async t => {
  const s = await service(t);
  assert.equal((await s.get('/health')).body.ok, true);
  assert.equal((await s.get('/nowhere')).status, 404);
  assert.equal((await s.get('/login')).status, 404);
  assert.equal((await s.get('/constructor')).status, 404);
  assert.equal((await s.post('/login', { email: 'a@example.com' })).body.message, 'password is missing.');
  assert.equal((await s.post('/login', { email: { $ne: 1 }, password: 'x' })).status, 400);
  assert.equal((await s.post('/login', { email: 'a@example.com', password: 'x'.repeat(20_000) })).status, 413);
  const form = (body: string, type: string) => fetch(`${s.base}/login`, { method: 'POST', body, headers: { 'Content-Type': type } });
  assert.equal((await form('{"email":"a@example.com","password":"x"}', 'text/plain')).status, 415, 'what a page on another site could send');
  assert.equal((await form('[]', 'application/json')).status, 400);
  assert.equal((await form('{', 'application/json')).status, 400);
  for (const path of ['/me', '/me/sessions', '/me/events']) assert.equal((await s.get(path)).status, 401);
});

test('a mail that cannot be sent does not break anything', async t => {
  const s = await service(t);
  const silent = t.mock.method(console, 'error', () => {});
  s.mails.push = () => { throw new Error('mail is down'); };
  assert.equal((await s.post('/register', { email: 'a@example.com', password: PASSWORD })).status, 202);
  await new Promise(setImmediate);
  assert.equal(silent.mock.callCount(), 1);
});

test('password hashes are made again when the cost goes up', async () => {
  const [cheap, dear] = [new Passwords(4), new Passwords(5)];
  const hash = await cheap.hash('a password');
  assert.ok(await dear.check('a password', hash));
  assert.ok(!await dear.check('a passwore', hash));
  assert.ok(!await dear.check('nobody has this password', undefined));
  assert.ok(dear.outdated(hash) && !cheap.outdated(hash));
  assert.notEqual(hash, await cheap.hash('a password'));
});

test('a rush of sign-ins waits in line, and a flood is turned away', async () => {
  const p = new Passwords(10);
  const hash = await p.hash('a password');
  const all = await Promise.allSettled(Array.from({ length: 80 }, () => p.check('a password', hash)));
  assert.equal(all.filter(r => r.status === 'fulfilled' && r.value).length, 53);
  assert.ok(all.every(r => r.status === 'fulfilled' || r.reason.status === 503));
  assert.ok(await p.check('a password', hash), 'and it works again afterwards');
});

test('sealed secrets only open with the right key, for the right person', () => {
  const key = Buffer.alloc(32, 1);
  const box = seal(key, 'totp ann', Buffer.from('hello'));
  assert.equal(unseal(key, 'totp ann', box).toString(), 'hello');
  assert.throws(() => unseal(key, 'totp ben', box), /AUTH_SECRET/);
  assert.throws(() => unseal(Buffer.alloc(32, 2), 'totp ann', box), /AUTH_SECRET/);
  box[14]! ^= 1;
  assert.throws(() => unseal(key, 'totp ann', box), /AUTH_SECRET/);
});

test('settings are checked', () => {
  const AUTH_SECRET = 'x'.repeat(32);
  assert.equal(fromEnvironment({ AUTH_SECRET }).issuer, 'http://localhost:8100');
  assert.throws(() => fromEnvironment({}), /AUTH_SECRET/);
  assert.throws(() => fromEnvironment({ AUTH_SECRET: 'short' }), /32/);
  assert.throws(() => fromEnvironment({ AUTH_SECRET, PORT: 'x' }), /port/);
});
