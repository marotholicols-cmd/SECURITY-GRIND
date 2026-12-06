# Grinders Security scope

The portal is designed for defensive security work on systems you own or are authorized to administer. Public registration is enabled through Supabase email OTP; the backend releases the tool catalog only after email confirmation and mandatory TOTP MFA.

## Protection model

- Anyone may request an email OTP. Supabase creates new accounts, and the backend requires Supabase to confirm the same email address before continuing.
- The server checks email confirmation and requires a Supabase `aal2` session after TOTP verification.
- Access and refresh tokens are encrypted server-side into a short-lived `HttpOnly`, `SameSite=Strict` cookie; browser JavaScript cannot read them.
- Mutating API requests require a same-origin `Origin` header. OTP and MFA attempts are rate-limited in-process.
- The catalog endpoint requires an authenticated AAL2 session. Static app code remains public, as is normal for web applications; client-side UI hiding is not treated as an authorization control.
- The backend uses only a Supabase publishable/anon key. Never configure a service-role key.
- Optional profile analytics stores UUIDs for users who complete email verification and MFA, plus last-activity timestamps. Aggregate metrics are AAL2- and admin-gated; the migrations must be applied explicitly.

Email verification proves control of a mailbox. It is not government-ID verification or proof of a user's legal identity. Protect the Supabase project and email-delivery account, and use Supabase's abuse-prevention and rate-limit settings for public registration.

## Defensive tools

The link/message checks are local heuristics. The header auditor reviews manually pasted headers and does not connect to a target. Connection diagnostics report browser APIs only. Password hashing is a throwaway-value demonstration; do not enter real credentials. File hashes and AES-GCM note encryption stay in the browser.

## Deliberately excluded

No exploit execution, payload generation, credential cracking, arbitrary network/port scanning, packet interception, covert location tracking, remote-control installation, or unrestricted shell is provided. Authorized security assessments should use approved tools and a defined written scope.

The checklist percentage counts checked items; it is not a measured security score. Browser checks and heuristic results are not a guarantee of safety.
