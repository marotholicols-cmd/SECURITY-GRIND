# Marotholi Grinders Security Portal

A defensive-security portal with a Node.js HTTP backend and Supabase Auth. Anyone can register with an email address; access requires a verified email OTP and a verified TOTP authenticator. The server keeps Supabase tokens in an encrypted, `HttpOnly`, `SameSite=Strict` cookie and only releases the tool catalog after AAL2 MFA.

The portal includes a 55-entry defensive catalog, local URL/message analysis, browser-generated passwords, PBKDF2 and file-hash learning utilities, a local AES-GCM note vault, copied-header review, device/privacy checklists, and business/security guidance. It does not expose a general-purpose command shell or conduct remote scans.

An optional profile migration records one UUID-only profile per approved account and its most recent authenticated activity. The admin-only Usage Metrics view shows total profiles and activity in the last five minutes. It does not record emails, IPs, tool inputs, or vault contents. Apply [`supabase/migrations/202612060001_profiles_and_usage.sql`](supabase/migrations/202612060001_profiles_and_usage.sql) and follow [`supabase/ADMIN_SETUP.md`](supabase/ADMIN_SETUP.md) before expecting metrics.

## Requirements

- Node.js 22 or newer
- A Supabase project with Auth email OTP and TOTP MFA enabled
- Public email signup and email confirmation enabled in Supabase Auth
- A strong `SESSION_SECRET`

## Configure

Copy `.env.example` to `.env`, then set:

- `SUPABASE_URL` and `SUPABASE_ANON_KEY` (publishable/anon key only; never use a service-role key)
- `SESSION_SECRET` to a random secret of at least 32 characters
- `PORTAL_ADMIN_EMAILS` to the administrator email(s) allowed to open usage metrics
- `NODE_ENV=production` when served behind HTTPS

In Supabase, enable public signups and email confirmation, configure email OTP templates to show the one-time token (`{{ .Token }}`), and enable TOTP MFA. New users are created when they request an OTP and become portal users only after confirming the email and completing MFA. A verified email proves control of that mailbox; it does not assert a legal identity.

## Run locally

```bash
cp .env.example .env
# Fill in the required Supabase and secret values in .env
npm start
```

Open `http://localhost:8000`. The app intentionally stays locked until backend configuration and MFA are available. For development, run `npm run dev`.

No Supabase project credentials or user identities are included in this repository. Until you configure those values, the server serves the locked sign-in screen and returns `503` for protected catalog requests.

## Tests

```bash
npm test
```

See [runbooks/LOCAL-TESTING.md](runbooks/LOCAL-TESTING.md), [docs/SAFETY.md](docs/SAFETY.md), and [.env.example](.env.example).
