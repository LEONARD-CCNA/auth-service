# auth-service

Accounts and sign-in for your other programs, so that none of them has to handle a password. It registers people and confirms their address, signs them in with short-lived tokens, keeps them signed in with refresh tokens that notice when they've been stolen, and supports two-factor codes from any authenticator app.

It's TypeScript on Node 22 with an SQLite file, using only what comes with Node. There are no packages to install to run it.

```console
$ curl localhost:8100/login -H 'Content-Type: application/json' -d '{"email": "achieng@example.com", "password": "correct horse battery"}'
{"accessToken":"eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIs...","refreshToken":"dZ7mD1c1r0oWc3PX...","expiresIn":600}
```

## Try it

```bash
export AUTH_SECRET=$(openssl rand -base64 48)   # keep this one: it opens the secrets in the database
npm start
```

In another terminal:

```bash
curl localhost:8100/register -H 'Content-Type: application/json' -d '{"email": "you@example.com", "password": "correct horse battery"}'
```

With no mail service set, the mail is written to the first terminal. Take the part of its link after `#` and send it back with the password:

```bash
curl localhost:8100/verify-email -H 'Content-Type: application/json' -d '{"token": "...", "password": "correct horse battery"}'
```

Now you can sign in as above. `node examples/notes.ts` starts a second small service that accepts the access token.

## The API

| Open to all | Takes | Gives |
| --- | --- | --- |
| `POST /register` | `email`, `password` | always the same answer |
| `POST /verify-email` | `token` from the mail, `password` | |
| `POST /login` | `email`, `password` | tokens, or a `codeToken` if two-factor codes are on |
| `POST /login/code` | `codeToken`, `code` | tokens |
| `POST /refresh` | `refreshToken` | new tokens |
| `POST /logout` | `refreshToken` | |
| `POST /password/forgot`, `/password/reset` | `email`; then `token`, `password` | |
| `GET /.well-known/jwks.json` | | the public keys |

| With an access token | Takes |
| --- | --- |
| `GET /me`, `/me/sessions`, `/me/events` | |
| `DELETE /me/sessions/{id}`, or `/me/sessions` for all the others | |
| `POST /me/password` | `current`, `new` |
| `POST /me/two-factor/start`, then `/confirm` | `password`; then `code`, which gives ten recovery codes |
| `POST /me/two-factor/stop` | `password`, `code` |
| `POST /me/remove` | `password` |

Errors look like `{"error": "too_many_tries", "message": "Too many tries. Wait 60 seconds and try again."}`: the first for programs, the second for people.

## Accepting the tokens in another service

Copy `src/verify.ts` into it. That one file fetches the public keys, checks tokens with them, and needs nothing else from here:

```ts
const check = remoteVerifier({ issuer: 'https://auth.example.com', audience: 'my-app' });
const { sub, email } = await check(token); // throws if anything is wrong with it
```

The other service holds no secret, so breaking into it doesn't let anyone make tokens. It also doesn't call here for each request. The price is that when someone signs out, their last access token still works there until its ten minutes are up. This service itself notices at once.

## What it defends against

- **A stolen refresh token.** Each one works once and is swapped for a new one. When a used one comes back, two people must have it, so the session ends for both. Two tabs refreshing in the same few seconds get a polite "just used" instead.
- **A copied database.** Passwords are hashed with scrypt (32 MB and three rounds each). Refresh tokens, mailed links and recovery codes are kept only as hashes. Two-factor secrets and signing keys are encrypted with `AUTH_SECRET`, which isn't in the database.
- **Guessing.** Tries are limited per account and per address, for passwords and for codes, and the count survives a restart. A two-factor code works once, so reading it over someone's shoulder doesn't help.
- **Finding out who has an account.** Registering, asking for a new password and signing in answer the same for known and unknown addresses, and a password is hashed either way so that the time taken matches. The difference only shows in the mail.
- **Registering with someone else's address.** If a stranger registers with your address and you click the link in the mail, many services then open an account for you with the stranger's password on it. Here the link also asks for the password, so only the person who both chose it and gets the mail can finish.
- **Forged tokens.** They're signed with Ed25519, and the checker decides which method to use, never the token.
- **A stolen access token.** It can read your profile for ten minutes. Changing the password, two-factor codes or the account needs the password too.

## What it doesn't do

- There are no pages, only the API. The links in its mails lead to pages in your app: set `VERIFY_PAGE` and `RESET_PAGE`.
- It doesn't send mail itself. It posts `{to, subject, text}` to `MAIL_URL`. Mail that fails is logged and not tried again.
- There's no "sign in with Google", no passkeys and no roles.
- It runs as one process with one SQLite file.
- It has had no independent security review. For something that matters, use a service that has been looked at by many people.

## Settings

| Variable | Usual value | |
| --- | --- | --- |
| `AUTH_SECRET` | none, it has to be set | at least 32 random characters |
| `PORT`, `DATABASE` | `8100`, `auth.db` | |
| `ISSUER` | `http://localhost:8100` | this service's address |
| `AUDIENCE` | `my-app` | who the tokens are for |
| `MAIL_URL` | none | where to post mail |
| `VERIFY_PAGE`, `RESET_PAGE` | on `localhost:3000` | pages in your app |
| `TRUST_PROXY` | off | set to `1` behind a proxy that adds `X-Forwarded-For` |

`npm run rotate-keys` signs with a new key from then on. Tokens signed with the old one keep working until they run out.

## Tests

```bash
npm install     # only for TypeScript itself
npm run check
npm test
```

The two-factor codes are checked against the examples in RFC 6238. CI also runs the real service together with the example: it registers, confirms, signs in, sets up two-factor codes with `oathtool`, changes the signing key while people are signed in, and plays a thief with a used refresh token.

## Licence

MIT
