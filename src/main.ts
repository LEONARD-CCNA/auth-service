import { fromEnvironment } from './config.ts';
import { open } from './db.ts';
import { logMailer, webhookMailer } from './mail.ts';
import { createApp } from './server.ts';
import { Tokens } from './tokens.ts';

function run(command: string | undefined): void {
  if (command !== 'serve' && command !== 'rotate-keys') {
    console.error('Use "serve" to run the service, or "rotate-keys" to sign with a new key from now on.');
    process.exitCode = 2;
    return;
  }
  const config = fromEnvironment();
  const db = open(config.database);
  if (command === 'rotate-keys') {
    console.log(`Signing with ${new Tokens(db, config, Date.now).rotate()} from now on.`);
    db.close();
    return;
  }
  const { server, accounts } = createApp(db, config, config.mailUrl ? webhookMailer(config.mailUrl) : logMailer);
  if (!config.mailUrl) console.log('MAIL_URL is not set, so mail is written here instead of being sent.');
  const tidy = setInterval(() => accounts.tidy(), 3_600_000);
  server.on('error', e => { console.error(e.message); process.exit(1); });
  server.listen(config.port, () => console.log(`auth-service is at ${config.issuer}`));
  const stop = () => {
    clearInterval(tidy);
    server.close(() => { db.close(); process.exit(0); });
    server.closeIdleConnections();
  };
  process.once('SIGTERM', stop).once('SIGINT', stop);
}

try {
  run(process.argv[2]);
} catch (e) {
  console.error(e instanceof Error ? e.message : e);
  process.exitCode = 1;
}
