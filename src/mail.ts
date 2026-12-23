export interface Mail { to: string; subject: string; text: string }
export type Mailer = (mail: Mail) => Promise<void>;

/** For trying things out: the mail, with its link, in the log. */
export const logMailer: Mailer = async mail => {
  console.log(`--- mail to ${mail.to}: ${mail.subject}\n${mail.text}\n---`);
};

/** Hands mail to whatever sends it for you, as a JSON POST of { to, subject, text }. */
export function webhookMailer(url: string): Mailer {
  return async mail => {
    const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(mail), signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new Error(`the mail service answered ${r.status}`);
  };
}
