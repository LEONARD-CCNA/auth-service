import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { DatabaseSync } from 'node:sqlite';
import { Accounts, type Caller } from './accounts.ts';
import type { Config } from './config.ts';
import type { Mailer } from './mail.ts';
import { Problem } from './problem.ts';
import { Tokens } from './tokens.ts';

type Body = Record<string, unknown>;

export function createApp(db: DatabaseSync, config: Config, mailer: Mailer, now: () => number = Date.now): { server: Server; tokens: Tokens; accounts: Accounts } {
  const tokens = new Tokens(db, config, now);
  const accounts = new Accounts(db, config, tokens, mailer, now);
  type Signed = ReturnType<Accounts['who']>;

  /** Open to everyone. */
  const open: Record<string, (body: Body, caller: Caller) => unknown> = {
    'POST /register': async (b, c) => { await accounts.register(text(b, 'email'), text(b, 'password'), c); return accepted('Check your mail for a link to confirm your address.'); },
    'POST /verify-email': (b, c) => accounts.verifyEmail(text(b, 'token'), text(b, 'password'), c),
    'POST /login': (b, c) => accounts.login(text(b, 'email'), text(b, 'password'), c),
    'POST /login/code': (b, c) => accounts.loginCode(text(b, 'codeToken'), text(b, 'code'), c),
    'POST /refresh': (b, c) => accounts.refresh(text(b, 'refreshToken'), c),
    'POST /logout': b => accounts.logout(text(b, 'refreshToken')),
    'POST /password/forgot': (b, c) => { accounts.forgot(text(b, 'email'), c); return accepted('If that address has an account, a link is on its way.'); },
    'POST /password/reset': (b, c) => accounts.reset(text(b, 'token'), text(b, 'password'), c),
    'GET /.well-known/jwks.json': () => tokens.published(),
    'GET /health': () => ({ ok: true }),
  };

  /** Need an access token. */
  const signedIn: Record<string, (me: Signed, body: Body, caller: Caller, id: string) => unknown> = {
    'GET /me': me => accounts.profile(me.user),
    'POST /me/password': (me, b, c) => accounts.changePassword(me.user, me.session, text(b, 'current'), text(b, 'new'), c),
    'POST /me/remove': (me, b, c) => accounts.remove(me.user, text(b, 'password'), c),
    'GET /me/events': me => accounts.events(me.user),
    'GET /me/sessions': me => accounts.sessions(me.user, me.session),
    'DELETE /me/sessions': me => ({ ended: accounts.endOthers(me.user, me.session) }),
    'DELETE /me/sessions/:id': (me, _b, _c, id) => accounts.endSession(me.user, id),
    'POST /me/two-factor/start': (me, b, c) => accounts.startTwoFactor(me.user, text(b, 'password'), c),
    'POST /me/two-factor/confirm': (me, b, c) => accounts.confirmTwoFactor(me.user, text(b, 'code'), c),
    'POST /me/two-factor/stop': (me, b, c) => accounts.stopTwoFactor(me.user, text(b, 'password'), text(b, 'code'), c),
  };

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const path = (req.url ?? '/').split('?')[0]!;
    const caller = { ip: address(req), agent: (req.headers['user-agent'] ?? '').slice(0, 200) };
    let route = `${req.method} ${path}`;
    let result: unknown;
    if (Object.hasOwn(open, route)) {
      result = await open[route]!(await read(req), caller);
    } else {
      const id = path.match(/^\/me\/sessions\/([\w-]{36})$/)?.[1];
      if (id) route = `${req.method} /me/sessions/:id`;
      if (!Object.hasOwn(signedIn, route)) throw new Problem(404, 'not_found', `There's no ${req.method} ${path.slice(0, 100)}.`);
      const me = accounts.who(/^Bearer +(\S+)$/i.exec(req.headers.authorization ?? '')?.[1] ?? '');
      result = await signedIn[route]!(me, await read(req), caller, id ?? '');
    }
    if (result === undefined) return void res.writeHead(204, { 'Cache-Control': 'no-store' }).end();
    const { status, body } = result instanceof Accepted ? { status: 202, body: { message: result.message } } : { status: 200, body: result };
    json(res, status, body, route === 'GET /.well-known/jwks.json' ? { 'Cache-Control': 'public, max-age=300' } : {});
  }

  function address(req: IncomingMessage): string {
    const forwarded = config.trustProxy ? String(req.headers['x-forwarded-for'] ?? '').split(',').at(-1)?.trim() : '';
    return forwarded || req.socket.remoteAddress || '';
  }

  const server = createServer((req, res) => {
    handle(req, res).catch((e: unknown) => {
      if (res.headersSent) return void res.destroy();
      if (e instanceof Problem) {
        return json(res, e.status, { error: e.code, message: e.message }, { ...(e.retryAfter && { 'Retry-After': String(e.retryAfter) }), ...(e.status === 401 && { 'WWW-Authenticate': 'Bearer' }) });
      }
      console.error(`${req.method} ${req.url?.split('?')[0]}:`, e);
      json(res, 500, { error: 'server_error', message: 'Something went wrong here. It has been logged.' });
    });
  });
  return { server, tokens, accounts };
}

class Accepted {
  readonly message: string;
  constructor(message: string) { this.message = message; }
}
const accepted = (message: string) => new Accepted(message);

function json(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers }).end(JSON.stringify(body));
}

function text(body: Body, name: string): string {
  const value = body[name];
  if (typeof value !== 'string' || !value) throw new Problem(400, 'missing', `${name} is missing.`);
  if (value.length > 1000) throw new Problem(400, 'too_long', `${name} is too long.`);
  return value;
}

async function read(req: IncomingMessage): Promise<Body> {
  if (req.method === 'GET' || req.method === 'DELETE') return {};
  // A page on another site can only send plain forms without asking the browser first, so insist on JSON.
  if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) throw new Problem(415, 'not_json', 'Send JSON, with Content-Type: application/json.');
  const parts: Buffer[] = [];
  let size = 0;
  for await (const part of req as AsyncIterable<Buffer>) {
    if ((size += part.length) > 10_000) throw new Problem(413, 'too_long', 'That is too much to send.');
    parts.push(part);
  }
  try {
    const value: unknown = JSON.parse(Buffer.concat(parts).toString('utf8'));
    if (typeof value === 'object' && value !== null && !Array.isArray(value)) return value as Body;
  } catch { /* fall through */ }
  throw new Problem(400, 'not_json', 'The body has to be a JSON object.');
}
