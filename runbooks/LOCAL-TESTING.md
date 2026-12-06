# Local run and smoke test

1. Use Node.js 22+ and configure `.env` as documented in [README.md](../README.md).
2. Run `npm start` and open `http://localhost:8000`.
3. Enter an email address not previously registered in Supabase.
4. Enter the emailed one-time code and confirm the email is verified.
5. Add the displayed TOTP setup key to an authenticator app, enter its six-digit code, and verify.
6. Confirm the authenticated catalog loads. Sign out and confirm the tool endpoint rejects the old session.
7. Test a URL, password generation, pasted-header audit, connection diagnostics, local file hashing, and the AES note vault.

Run automated tests with `npm test`. The auth integration test uses a mock identity provider and verifies that AAL1 sessions cannot fetch the catalog; it does not require real Supabase credentials.

For production, set `NODE_ENV=production`, use HTTPS, use a unique random `SESSION_SECRET`, enable Supabase email confirmation and signup abuse protections, and keep the Supabase project on its publishable/anon key. This app does not set up a Supabase project or send mail itself.
