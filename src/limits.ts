import type { DatabaseSync } from 'node:sqlite';
import { Problem } from './problem.ts';

/** `burst` tries at once, and one more every `refill` seconds. */
const RULES = {
  'login by address': { burst: 30, refill: 20 },
  // Someone else's guesses can use this one up, so it refills fast enough for the owner to get in.
  'login by account': { burst: 10, refill: 60 },
  'mail to one person': { burst: 3, refill: 600 },
  'mail by address': { burst: 10, refill: 300 },
  'codes by account': { burst: 10, refill: 120 },
} as const;

/** Token buckets, kept in the database so that a restart doesn't hand out new tries. */
export class Limits {
  private readonly db: DatabaseSync;
  private readonly now: () => number;

  constructor(db: DatabaseSync, now: () => number) {
    this.db = db;
    this.now = now;
  }

  /** Uses up one try, or refuses. */
  take(what: keyof typeof RULES, who: string): void {
    const { burst, refill } = RULES[what];
    const now = this.now();
    const row = this.db.prepare('SELECT left, at FROM attempts WHERE what = ? AND who = ?').get(what, who) as { left: number; at: number } | undefined;
    const left = row ? Math.min(burst, row.left + (now - row.at) / 1000 / refill) : burst;
    if (left < 1) {
      const wait = Math.ceil((1 - left) * refill);
      throw new Problem(429, 'too_many_tries', `Too many tries. Wait ${wait < 90 ? `${wait} seconds` : `${Math.ceil(wait / 60)} minutes`} and try again.`, wait);
    }
    this.db.prepare('INSERT INTO attempts (what, who, left, at) VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET left = excluded.left, at = excluded.at').run(what, who, left - 1, now);
  }

  /** Forgets failed tries once someone has got in. */
  clear(what: keyof typeof RULES, who: string): void {
    this.db.prepare('DELETE FROM attempts WHERE what = ? AND who = ?').run(what, who);
  }

  /** Buckets that have long been full again say nothing. */
  tidy(): void {
    this.db.prepare('DELETE FROM attempts WHERE at < ?').run(this.now() - 86_400_000);
  }
}
