import { DatabaseSync } from 'node:sqlite';

/** Each step brings an older database up to date. Add to the end; never change one that's been used. */
const STEPS = [
  `CREATE TABLE users (
     id        TEXT PRIMARY KEY,
     email     TEXT NOT NULL UNIQUE,
     password  TEXT NOT NULL,
     verified  INTEGER NOT NULL DEFAULT 0,
     created   INTEGER NOT NULL,
     totp      BLOB,                       -- encrypted, once two-factor codes are on
     totp_next BLOB,                       -- encrypted, while they're being set up
     totp_step INTEGER NOT NULL DEFAULT 0  -- the last code used, so that none works twice
   ) STRICT;
   CREATE TABLE recovery_codes (
     user TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     hash TEXT NOT NULL,
     PRIMARY KEY (user, hash)
   ) STRICT;
   CREATE TABLE sessions (
     id      TEXT PRIMARY KEY,
     user    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     agent   TEXT NOT NULL,
     ip      TEXT NOT NULL,
     created INTEGER NOT NULL,
     seen    INTEGER NOT NULL,
     expires INTEGER NOT NULL
   ) STRICT;
   CREATE INDEX sessions_by_user ON sessions (user);
   -- Used tokens are kept until their session ends: seeing one again is how theft is noticed.
   CREATE TABLE refresh_tokens (
     hash    TEXT PRIMARY KEY,
     session TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
     used    INTEGER
   ) STRICT;
   CREATE INDEX refresh_by_session ON refresh_tokens (session);
   -- One-time tokens: from a mail, or between a password and a two-factor code.
   CREATE TABLE tickets (
     hash     TEXT PRIMARY KEY,
     purpose  TEXT NOT NULL,
     user     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     expires  INTEGER NOT NULL,
     tries    INTEGER NOT NULL DEFAULT 0,
     password TEXT -- the hash of the password given with this registration
   ) STRICT;
   CREATE TABLE signing_keys (
     id      TEXT PRIMARY KEY,
     public  TEXT NOT NULL,
     private BLOB NOT NULL, -- encrypted
     created INTEGER NOT NULL,
     retired INTEGER
   ) STRICT;
   CREATE TABLE attempts (
     what  TEXT NOT NULL,
     who   TEXT NOT NULL,
     left  REAL NOT NULL,
     at    INTEGER NOT NULL,
     PRIMARY KEY (what, who)
   ) STRICT;
   CREATE TABLE events (
     id    INTEGER PRIMARY KEY,
     user  TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     at    INTEGER NOT NULL,
     what  TEXT NOT NULL,
     ip    TEXT NOT NULL,
     agent TEXT NOT NULL
   ) STRICT;
   CREATE INDEX events_by_user ON events (user, id);`,
];

export function open(path: string): DatabaseSync {
  const db = new DatabaseSync(path);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  const { user_version: done } = db.prepare('PRAGMA user_version').get() as { user_version: number };
  if (done > STEPS.length) throw new Error(`${path} was made by a newer version of auth-service`);
  for (let i = done; i < STEPS.length; i++) transaction(db, () => db.exec(`${STEPS[i]}; PRAGMA user_version = ${i + 1};`));
  return db;
}

/** Runs `work` as one step. It can't be async, so nothing else in this program gets in between either. */
export function transaction<T>(db: DatabaseSync, work: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = work();
    db.exec('COMMIT');
    return result;
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}
