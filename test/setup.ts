import type { AddressInfo } from 'node:net';
import type { TestContext } from 'node:test';
import type { Config } from '../src/config.ts';
import { open } from '../src/db.ts';
import type { Mail } from '../src/mail.ts';
import { createApp } from '../src/server.ts';

export const config: Config = {
  port: 0, database: ':memory:', issuer: 'https://auth.example.com', audience: 'my-app', secret: Buffer.alloc(32, 7), mailUrl: '', verifyPage: 'https://app.example.com/verify',
  resetPage: 'https://app.example.com/reset', trustProxy: true, accessLife: 600, refreshLife: 30 * 86_400, hashCost: 4,
};

export const PASSWORD = 'correct horse battery';
export interface Answer { status: number; body: any; headers: Headers }

/** The service on a free port with an empty database, a clock that the test moves, and mail kept in a list. */
export async function service(t: TestContext, settings: Partial<Config> = {}) {
  const db = open(':memory:');
  const clock = { now: Date.parse('2027-01-10T09:00:00Z') };
  const mails: Mail[] = [];
  const app = createApp(db, { ...config, ...settings }, async mail => { mails.push(mail); }, () => clock.now);
  await new Promise<void>(done => app.server.listen(0, '127.0.0.1', done));
  t.after(() => { app.server.closeAllConnections(); app.server.close(); db.close(); });
  const base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;

  async function call(method: string, path: string, body?: unknown, access?: string, ip = '10.0.0.1'): Promise<Answer> {
    const r = await fetch(base + path, {
      method, headers: { 'X-Forwarded-For': ip, 'User-Agent': 'tests', ...(access && { Authorization: `Bearer ${access}` }), ...(body !== undefined && { 'Content-Type': 'application/json' }) },
      ...(body !== undefined && { body: JSON.stringify(body) }),
    });
    const text = await r.text();
    return { status: r.status, body: text ? JSON.parse(text) : undefined, headers: r.headers };
  }
  /** The token from the newest mail. */
  const mailed = () => mails.at(-1)!.text.match(/#([\w-]{43})/)![1]!;

  return {
    db, clock, mails, base, call, mailed, ...app,
    post: (path: string, body: unknown = {}, access?: string) => call('POST', path, body, access),
    get: (path: string, access?: string) => call('GET', path, undefined, access),
    async member(email = 'achieng@example.com', password = PASSWORD) {
      await call('POST', '/register', { email, password });
      const r = await call('POST', '/verify-email', { token: mailed(), password });
      if (r.status !== 204) throw new Error(JSON.stringify(r.body));
      return (await call('POST', '/login', { email, password })).body as { accessToken: string; refreshToken: string };
    },
  };
}
