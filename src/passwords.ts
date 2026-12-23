import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { Problem } from './problem.ts';

// Long enough to pass the length check and still among the first that anyone tries.
const COMMON = new Set(['1234567890', '12345678910', '0123456789', '9876543210', '1111111111', '0000000000', 'qwertyuiop', 'password12', 'password123', 'password1234',
  'passw0rd123', 'iloveyou123', 'qwerty12345', 'qwerty123456', '1q2w3e4r5t', 'abcdefghij', 'abcd123456', 'letmein123', 'welcome123', 'admin12345', 'football123', '123456789a', 'a123456789']);

/** Length matters more than symbols, so that's the only demand, besides not being obvious. */
export function checkNewPassword(password: string, email: string): void {
  const problem = (message: string) => new Problem(400, 'weak_password', message);
  if (password.length < 10) throw problem('Use at least 10 characters. A few words in a row are fine.');
  if (password.length > 200) throw problem('Use at most 200 characters.');
  const lower = password.toLowerCase();
  if (COMMON.has(lower) || new Set(lower).size < 4) throw problem('That password is too easy to guess.');
  const name = email.split('@')[0]!;
  if (name.length >= 4 && lower.includes(name)) throw problem("Don't use your email address in your password.");
}

/** scrypt, slow and hungry for memory on purpose. Only a few run at a time, so that a rush of sign-ins can't use up the machine. */
export class Passwords {
  private readonly cost: number;
  private running = 0;
  private readonly waiting: (() => void)[] = [];
  /** Checked when an account doesn't exist, so that answering takes just as long. */
  private dummy: string | undefined;

  constructor(cost: number) {
    this.cost = cost;
  }

  async hash(password: string): Promise<string> {
    const salt = randomBytes(16);
    return `scrypt$${this.cost}$8$3$${salt.toString('base64url')}$${(await this.derive(password, salt, this.cost)).toString('base64url')}`;
  }

  async check(password: string, stored: string | undefined): Promise<boolean> {
    const real = stored !== undefined;
    stored ??= this.dummy ??= await this.hash('nobody has this password');
    const [, cost, , , salt, hash] = stored.split('$');
    const got = await this.derive(password, Buffer.from(salt!, 'base64url'), Number(cost));
    return timingSafeEqual(got, Buffer.from(hash!, 'base64url')) && real;
  }

  /** Whether a hash was made with an older cost and should be made again while the password is at hand. */
  outdated(stored: string): boolean {
    return !stored.startsWith(`scrypt$${this.cost}$8$3$`);
  }

  private async derive(password: string, salt: Buffer, cost: number): Promise<Buffer> {
    if (this.running >= 3) {
      if (this.waiting.length >= 50) throw new Problem(503, 'busy', 'Too many people are signing in right now. Try again in a moment.', 5);
      await new Promise<void>(go => this.waiting.push(go)); // whoever finishes hands over its place
    } else {
      this.running++;
    }
    try {
      const N = 2 ** cost;
      // The same password can be typed as different characters on different keyboards: é as one or as e and an accent.
      return await new Promise((done, fail) => scrypt(password.normalize('NFKC'), salt, 32, { N, r: 8, p: 3, maxmem: 256 * N * 8 }, (e, key) => (e ? fail(e) : done(key))));
    } finally {
      const next = this.waiting.shift();
      if (next) next();
      else this.running--;
    }
  }
}
