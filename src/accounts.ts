import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { Config } from './config.ts';
import { transaction } from './db.ts';
import { Limits } from './limits.ts';
import type { Mail, Mailer } from './mail.ts';
import { checkNewPassword, Passwords } from './passwords.ts';
import { Problem } from './problem.ts';
import { hashToken, newToken, seal, unseal } from './secrets.ts';
import type { Tokens } from './tokens.ts';
import { checkCode, setupUri, base32 } from './totp.ts';

export interface Caller { ip: string; agent: string }
export interface SignedIn { accessToken: string; refreshToken: string; expiresIn: number }
interface User { id: string; email: string; password: string; verified: number; created: number; totp: Uint8Array | null; totp_next: Uint8Array | null; totp_step: number }

/** Seconds that each one-time token is good for. */
const LIFE = { verify: 86_400, reset: 1800, code: 300 } as const;
type Purpose = keyof typeof LIFE;

/** Two tabs that refresh together aren't a thief. */
const SAME_MOMENT = 5000;

export class Accounts {
  private readonly db: DatabaseSync;
  private readonly config: Config;
  private readonly tokens: Tokens;
  private readonly mailer: Mailer;
  private readonly now: () => number;
  private readonly limits: Limits;
  private readonly passwords: Passwords;

  constructor(db: DatabaseSync, config: Config, tokens: Tokens, mailer: Mailer, now: () => number) {
    this.db = db;
    this.config = config;
    this.tokens = tokens;
    this.mailer = mailer;
    this.now = now;
    this.limits = new Limits(db, now);
    this.passwords = new Passwords(config.hashCost);
  }

  // ---- Registering and mail

  /** Always looks the same from outside, so that nobody can find out who has an account. The mail says which it was. */
  async register(email: string, password: string, caller: Caller): Promise<void> {
    email = cleanEmail(email);
    checkNewPassword(password, email);
    this.limits.take('mail by address', caller.ip);
    const hash = await this.passwords.hash(password);
    const id = randomUUID();
    const added = this.db.prepare('INSERT INTO users (id, email, password, created) VALUES (?, ?, ?, ?) ON CONFLICT (email) DO NOTHING').run(id, email, hash, this.now()).changes === 1;
    if (added) this.note(id, 'registered', caller);
    if (!this.mayMail(email)) return;
    const user = this.byEmail(email)!;
    if (user.verified) {
      this.send({ to: email, subject: 'You already have an account', text: `Someone, probably you, tried to register with this address, which already has an account. If you've forgotten the password, ask for a new one:\n\n${this.config.resetPage}\n\nIf it wasn't you, there's nothing to do.` });
    } else {
      this.send({ to: email, subject: 'Confirm your address', text: `Open this link and enter the password you chose, to finish making your account:\n\n${this.config.verifyPage}#${this.ticket('verify', user.id, hash)}\n\nIt works for a day. If this wasn't you, ignore it.` });
    }
  }

  /**
   * Finishes a registration. The password is asked for again on purpose. Otherwise someone could register with your
   * address and their password, and your click on the link would open the account for them.
   */
  async verifyEmail(token: string, password: string, caller: Caller): Promise<void> {
    const { id, email } = this.findTicket('verify', token);
    const { password: hash } = this.db.prepare('SELECT password FROM tickets WHERE hash = ?').get(hashToken(token)) as { password: string };
    this.limits.take('login by account', email);
    if (!await this.passwords.check(password, hash)) throw new Problem(401, 'wrong_login', "That isn't the password given with this registration. If you didn't register, ignore the mail.");
    transaction(this.db, () => {
      this.useTicket('verify', token);
      this.db.prepare('UPDATE users SET verified = 1, password = ? WHERE id = ?').run(hash, id);
      this.dropTickets(id);
      this.note(id, 'email confirmed', caller);
    });
    this.limits.clear('login by account', email);
  }

  forgot(email: string, caller: Caller): void {
    email = cleanEmail(email);
    this.limits.take('mail by address', caller.ip);
    const user = this.byEmail(email);
    if (!user || !this.mayMail(email)) return;
    this.send({ to: email, subject: 'Choose a new password', text: `Open this link to choose a new password:\n\n${this.config.resetPage}#${this.ticket('reset', user.id)}\n\nIt works for half an hour. If you didn't ask for this, ignore it: your password stays as it is.` });
  }

  /** Sets a new password from a mailed link, and signs out everywhere: a thief may be why it's being changed. */
  async reset(token: string, password: string, caller: Caller): Promise<void> {
    const { email } = this.findTicket('reset', token);
    checkNewPassword(password, email);
    const hash = await this.passwords.hash(password);
    transaction(this.db, () => {
      const user = this.useTicket('reset', token);
      this.db.prepare('UPDATE users SET password = ?, verified = 1 WHERE id = ?').run(hash, user.id);
      this.db.prepare('DELETE FROM sessions WHERE user = ?').run(user.id);
      this.dropTickets(user.id);
      this.note(user.id, 'password reset', caller);
    });
    this.limits.clear('login by account', email);
    this.tellChanged(email);
  }

  // ---- Signing in

  async login(email: string, password: string, caller: Caller): Promise<SignedIn | { codeToken: string }> {
    email = cleanEmail(email);
    this.limits.take('login by address', caller.ip);
    this.limits.take('login by account', email);
    const user = this.byEmail(email);
    const right = await this.passwords.check(password, user?.password);
    if (!user || !right) {
      if (user) this.note(user.id, 'wrong password', caller);
      throw new Problem(401, 'wrong_login', "That address and password don't match.");
    }
    this.limits.clear('login by account', email);
    if (!user.verified) throw new Problem(403, 'not_confirmed', 'Confirm your address first. The link is in the mail we sent you.');
    if (this.passwords.outdated(user.password)) {
      this.db.prepare('UPDATE users SET password = ? WHERE id = ? AND password = ?').run(await this.passwords.hash(password), user.id, user.password);
    }
    return user.totp ? { codeToken: this.ticket('code', user.id) } : this.begin(user, caller);
  }

  /** The second step, for those with two-factor codes on: six digits from their app, or a recovery code. */
  loginCode(codeToken: string, code: string, caller: Caller): SignedIn {
    const user = this.findTicket('code', codeToken);
    this.limits.take('codes by account', user.id);
    // Counted before it's checked, and thrown away after five.
    const { tries } = this.db.prepare('UPDATE tickets SET tries = tries + 1 WHERE hash = ? RETURNING tries').get(hashToken(codeToken)) as { tries: number };
    if (tries > 5) {
      this.db.prepare('DELETE FROM tickets WHERE hash = ?').run(hashToken(codeToken));
      throw new Problem(401, 'bad_token', 'Too many wrong codes. Sign in again from the start.');
    }
    if (!this.codeFits(user, code, caller)) {
      this.note(user.id, 'wrong code', caller);
      throw new Problem(401, 'wrong_code', "That code isn't right. Wait for the next one and try again.");
    }
    this.useTicket('code', codeToken);
    this.limits.clear('codes by account', user.id);
    return this.begin(user, caller);
  }

  private begin(user: User, caller: Caller): SignedIn {
    return transaction(this.db, () => {
      const session = randomUUID();
      this.db.prepare('INSERT INTO sessions (id, user, agent, ip, created, seen, expires) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(session, user.id, caller.agent, caller.ip, this.now(), this.now(), this.now() + this.config.refreshLife * 1000);
      this.note(user.id, 'signed in', caller);
      return this.handOut(user, session);
    });
  }

  private handOut(user: User, session: string): SignedIn {
    const refreshToken = newToken();
    this.db.prepare('INSERT INTO refresh_tokens (hash, session) VALUES (?, ?)').run(hashToken(refreshToken), session);
    return { accessToken: this.tokens.issue(user.id, session, { email: user.email, email_verified: user.verified === 1 }), refreshToken, expiresIn: this.config.accessLife };
  }

  /**
   * Swaps a refresh token for a new pair. Each token works once. If a used one comes back, two people have it, and since
   * there's no telling which is the thief, the whole session ends for both.
   */
  refresh(token: string, caller: Caller): SignedIn {
    const answer = transaction(this.db, () => {
      const row = this.db.prepare('SELECT t.hash, t.used, s.id, s.user, s.expires FROM refresh_tokens t JOIN sessions s ON s.id = t.session WHERE t.hash = ?').get(hashToken(token)) as { hash: string; used: number | null; id: string; user: string; expires: number } | undefined;
      if (!row || row.expires <= this.now()) return 'unknown';
      if (row.used !== null) {
        if (this.now() - row.used < SAME_MOMENT) return 'just used';
        this.db.prepare('DELETE FROM sessions WHERE id = ?').run(row.id);
        this.note(row.user, 'refresh token used twice, session ended', caller);
        return 'stolen';
      }
      this.db.prepare('UPDATE refresh_tokens SET used = ? WHERE hash = ?').run(this.now(), row.hash);
      this.db.prepare('UPDATE sessions SET seen = ?, ip = ?, agent = ?, expires = ? WHERE id = ?').run(this.now(), caller.ip, caller.agent, this.now() + this.config.refreshLife * 1000, row.id);
      return this.handOut(this.byId(row.user), row.id);
    });
    if (answer === 'just used') throw new Problem(409, 'just_used', 'This token was swapped a moment ago, perhaps in another tab. Use the new one.');
    if (typeof answer === 'string') throw new Problem(401, 'bad_token', 'This session has ended. Sign in again.');
    return answer;
  }

  logout(token: string): void {
    this.db.prepare('DELETE FROM sessions WHERE id = (SELECT session FROM refresh_tokens WHERE hash = ?)').run(hashToken(token));
  }

  // ---- For someone who is signed in

  /** Checks an access token, and that its session hasn't been ended since. Other services only do the first part. */
  who(accessToken: string): { user: User; session: string } {
    try {
      const claims = this.tokens.check(accessToken);
      const live = this.db.prepare('SELECT 1 FROM sessions WHERE id = ? AND user = ? AND expires > ?').get(claims.sid, claims.sub, this.now());
      if (live) return { user: this.byId(claims.sub), session: claims.sid };
    } catch { /* the answer is the same for every reason */ }
    throw new Problem(401, 'bad_token', 'Sign in first.');
  }

  profile(user: User) {
    const { n } = this.db.prepare('SELECT count(*) AS n FROM recovery_codes WHERE user = ?').get(user.id) as { n: number };
    return { id: user.id, email: user.email, emailConfirmed: user.verified === 1, created: new Date(user.created).toISOString(), twoFactor: user.totp !== null, recoveryCodesLeft: n };
  }

  sessions(user: User, current: string) {
    const rows = this.db.prepare('SELECT id, agent, ip, created, seen FROM sessions WHERE user = ? AND expires > ? ORDER BY seen DESC').all(user.id, this.now()) as { id: string; agent: string; ip: string; created: number; seen: number }[];
    return rows.map(r => ({ id: r.id, agent: r.agent, ip: r.ip, created: new Date(r.created).toISOString(), lastSeen: new Date(r.seen).toISOString(), current: r.id === current }));
  }

  endSession(user: User, id: string): void {
    if (!this.db.prepare('DELETE FROM sessions WHERE id = ? AND user = ?').run(id, user.id).changes) throw new Problem(404, 'not_found', 'There is no such session.');
  }

  endOthers(user: User, current: string): number {
    return Number(this.db.prepare('DELETE FROM sessions WHERE user = ? AND id <> ?').run(user.id, current).changes);
  }

  events(user: User) {
    const rows = this.db.prepare('SELECT at, what, ip, agent FROM events WHERE user = ? ORDER BY id DESC LIMIT 50').all(user.id) as { at: number; what: string; ip: string; agent: string }[];
    return rows.map(r => ({ ...r, at: new Date(r.at).toISOString() }));
  }

  /** A stolen access token shouldn't be enough to take over an account, so big changes ask for the password again. */
  private async confirm(user: User, password: string, caller: Caller): Promise<void> {
    this.limits.take('login by account', user.email);
    if (!await this.passwords.check(password, user.password)) {
      this.note(user.id, 'wrong password', caller);
      throw new Problem(403, 'wrong_password', "That isn't your current password.");
    }
    this.limits.clear('login by account', user.email);
  }

  async changePassword(user: User, session: string, current: string, next: string, caller: Caller): Promise<void> {
    await this.confirm(user, current, caller);
    checkNewPassword(next, user.email);
    const hash = await this.passwords.hash(next);
    transaction(this.db, () => {
      this.db.prepare('UPDATE users SET password = ? WHERE id = ?').run(hash, user.id);
      this.endOthers(user, session);
      this.dropTickets(user.id);
      this.note(user.id, 'password changed', caller);
    });
    this.tellChanged(user.email);
  }

  async remove(user: User, password: string, caller: Caller): Promise<void> {
    await this.confirm(user, password, caller);
    this.db.prepare('DELETE FROM users WHERE id = ?').run(user.id);
  }

  // ---- Two-factor codes

  async startTwoFactor(user: User, password: string, caller: Caller): Promise<{ secret: string; uri: string }> {
    await this.confirm(user, password, caller);
    if (user.totp) throw new Problem(409, 'already_on', 'Two-factor codes are already on.');
    const secret = randomBytes(20);
    this.db.prepare('UPDATE users SET totp_next = ? WHERE id = ?').run(seal(this.config.secret, `totp ${user.id}`, secret), user.id);
    return { secret: base32(secret), uri: setupUri(secret, this.config.audience, user.email) };
  }

  /** Turns codes on once the app has shown that it makes the right ones. The recovery codes are shown this once. */
  confirmTwoFactor(user: User, code: string, caller: Caller): { recoveryCodes: string[] } {
    if (!user.totp_next) throw new Problem(409, 'not_started', 'Start setting up two-factor codes first.');
    this.limits.take('codes by account', user.id);
    const step = checkCode(unseal(this.config.secret, `totp ${user.id}`, user.totp_next), code, this.now(), 0);
    if (step === undefined) throw new Problem(400, 'wrong_code', "That code isn't right. Check that your phone's clock is set by itself.");
    const codes = Array.from({ length: 10 }, recoveryCode);
    transaction(this.db, () => {
      this.db.prepare('UPDATE users SET totp = totp_next, totp_next = NULL, totp_step = ? WHERE id = ?').run(step, user.id);
      this.db.prepare('DELETE FROM recovery_codes WHERE user = ?').run(user.id);
      const add = this.db.prepare('INSERT INTO recovery_codes (user, hash) VALUES (?, ?)');
      for (const c of codes) add.run(user.id, hashToken(c));
      this.note(user.id, 'two-factor codes turned on', caller);
    });
    return { recoveryCodes: codes };
  }

  async stopTwoFactor(user: User, password: string, code: string, caller: Caller): Promise<void> {
    if (!user.totp) throw new Problem(409, 'not_on', "Two-factor codes aren't on.");
    await this.confirm(user, password, caller);
    this.limits.take('codes by account', user.id);
    if (!this.codeFits(user, code, caller)) throw new Problem(403, 'wrong_code', "That code isn't right.");
    this.db.prepare('UPDATE users SET totp = NULL, totp_next = NULL WHERE id = ?').run(user.id);
    this.db.prepare('DELETE FROM recovery_codes WHERE user = ?').run(user.id);
    this.note(user.id, 'two-factor codes turned off', caller);
  }

  private codeFits(user: User, code: string, caller: Caller): boolean {
    const text = code.replace(/\s/g, '').toLowerCase();
    if (text.length > 6) {
      const used = this.db.prepare('DELETE FROM recovery_codes WHERE user = ? AND hash = ?').run(user.id, hashToken(text)).changes === 1;
      if (used) this.note(user.id, 'recovery code used', caller);
      return used;
    }
    const step = checkCode(unseal(this.config.secret, `totp ${user.id}`, user.totp!), text, this.now(), user.totp_step);
    return step !== undefined && this.db.prepare('UPDATE users SET totp_step = ? WHERE id = ? AND totp_step < ?').run(step, user.id, step).changes === 1;
  }

  // ---- Small parts

  private byEmail(email: string): User | undefined {
    return this.db.prepare('SELECT * FROM users WHERE email = ?').get(email) as User | undefined;
  }

  private byId(id: string): User {
    return this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) as unknown as User;
  }

  private ticket(purpose: Purpose, user: string, password: string | null = null): string {
    const token = newToken();
    this.db.prepare('INSERT INTO tickets (hash, purpose, user, expires, password) VALUES (?, ?, ?, ?, ?)').run(hashToken(token), purpose, user, this.now() + LIFE[purpose] * 1000, password);
    return token;
  }

  private findTicket(purpose: Purpose, token: string): User {
    const row = this.db.prepare('SELECT user FROM tickets WHERE hash = ? AND purpose = ? AND expires > ?').get(hashToken(token), purpose, this.now()) as { user: string } | undefined;
    if (!row) throw new Problem(400, 'bad_token', 'This link or code has been used already, or is too old. Ask for a new one.');
    return this.byId(row.user);
  }

  private useTicket(purpose: Purpose, token: string): User {
    const user = this.findTicket(purpose, token);
    this.db.prepare('DELETE FROM tickets WHERE hash = ?').run(hashToken(token));
    return user;
  }

  private dropTickets(user: string): void {
    this.db.prepare('DELETE FROM tickets WHERE user = ?').run(user);
  }

  /** Nobody's inbox should be filled by a stranger. Over the limit, mail is quietly not sent. */
  private mayMail(email: string): boolean {
    try {
      this.limits.take('mail to one person', email);
      return true;
    } catch {
      return false;
    }
  }

  /** Doesn't wait: how long a mail takes would tell a caller whether one was sent. */
  private send(mail: Mail): void {
    this.mailer(mail).catch((e: unknown) => console.error(`could not send "${mail.subject}":`, e));
  }

  private tellChanged(email: string): void {
    this.send({ to: email, subject: 'Your password was changed', text: `Your password has just been changed. If that wasn't you, choose a new one now:\n\n${this.config.resetPage}` });
  }

  private note(user: string, what: string, caller: Caller): void {
    this.db.prepare('INSERT INTO events (user, at, what, ip, agent) VALUES (?, ?, ?, ?, ?)').run(user, this.now(), what, caller.ip, caller.agent);
  }

  /** Throws out what has run out. Called every hour. */
  tidy(): void {
    this.db.prepare('DELETE FROM sessions WHERE expires <= ?').run(this.now());
    this.db.prepare('DELETE FROM tickets WHERE expires <= ?').run(this.now());
    this.db.prepare('DELETE FROM events WHERE at < ?').run(this.now() - 90 * 86_400_000);
    this.limits.tidy();
  }
}

function cleanEmail(email: string): string {
  const clean = email.trim().toLowerCase();
  if (clean.length > 254 || !/^[^\s@<>(),;:"\\]+@[^\s@.<>(),;:"\\]+(\.[^\s@.<>(),;:"\\]+)+$/.test(clean)) throw new Problem(400, 'bad_email', "That doesn't look like an email address.");
  return clean;
}

function recoveryCode(): string {
  const letters = 'abcdefghjkmnpqrstuvwxyz23456789';
  const part = () => Array.from({ length: 5 }, () => letters[randomInt(letters.length)]).join('');
  return `${part()}-${part()}-${part()}`;
}
