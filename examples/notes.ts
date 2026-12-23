/**
 * A small service that keeps notes for people who signed in with auth-service. It never sees a password, shares no
 * secret with the auth service, and doesn't call it for each request: it only needs the public keys.
 *
 *   node examples/notes.ts
 */
import { createServer } from 'node:http';
import { remoteVerifier } from '../src/verify.ts';

const check = remoteVerifier({ issuer: process.env['ISSUER'] ?? 'http://localhost:8100', audience: 'my-app' });
const notes = new Map<string, string[]>();
const port = Number(process.env['NOTES_PORT'] ?? 8101);

createServer(async (req, res) => {
  const answer = (status: number, body: unknown) => res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body));
  let me;
  try {
    me = await check(req.headers.authorization?.replace(/^Bearer /, '') ?? '');
  } catch {
    return answer(401, { error: 'Sign in first.' });
  }
  const mine = notes.get(me.sub) ?? [];
  if (req.method === 'POST') {
    let text = '';
    for await (const part of req) text += part;
    notes.set(me.sub, [...mine, text.slice(0, 1000)]);
    return answer(201, { saved: true });
  }
  answer(200, { email: me.email, notes: mine });
}).listen(port, () => console.log(`notes are at http://localhost:${port}`));
