# Marotholi Grinders Security Portal

A defensive-security portal with a Node.js backend for local use and Cloudflare Pages Functions when deployed, integrated with Supabase Auth. Anyone can register with an email address; access requires a verified email OTP and a verified TOTP authenticator. The backend keeps Supabase tokens in an encrypted, `HttpOnly`, `SameSite=Strict` cookie and only releases the tool catalog after AAL2 MFA.

The portal includes a 55-entry defensive catalog, local URL/message analysis, browser-generated passwords, PBKDF2 and file-hash learning utilities, a local AES-GCM note vault, copied-header review, device/privacy checklists, and business/security guidance. It does not expose a general-purpose command shell or conduct remote scans.

Optional profile migrations record one UUID-only profile per verified, MFA-authenticated account and its most recent activity. The admin-only Usage Metrics view shows total profiles and activity in the last five minutes. It does not record emails, IPs, tool inputs, or vault contents. Apply the migrations in order and follow [`supabase/ADMIN_SETUP.md`](supabase/ADMIN_SETUP.md) before expecting metrics.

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

## Deploy to Cloudflare Pages

This repository includes Pages Functions for the `/api/*` backend. In the Pages project settings, use the repository root as the project root, `npm run build` as the build command, and `dist` as the build output directory. The build intentionally excludes `assets/data/tools.json`; the authenticated API imports and serves that catalog only after MFA.

Add these environment variables under **Settings → Variables and Secrets** for production (and preview only if you intend to test preview deployments):

- `SUPABASE_URL`
- `SUPABASE_ANON_KEY` (Supabase publishable/anon key only)
- `SESSION_SECRET` (unique random value of at least 32 characters)
- `PORTAL_ADMIN_EMAILS` (optional comma-separated metrics administrators)
- `NODE_ENV=production`

Deploy, then confirm `/api/config` responds with `configured`, `publicSignup`, `emailVerificationRequired`, and `mfaRequired` set as expected. `/api/tools` must reject unauthenticated requests. Do not put secrets in Pages build variables that are exposed to client builds; set them as runtime secrets/variables for Pages Functions.

## Tests

```bash
npm test
```

See [runbooks/LOCAL-TESTING.md](runbooks/LOCAL-TESTING.md), [docs/SAFETY.md](docs/SAFETY.md), and [.env.example](.env.example).
