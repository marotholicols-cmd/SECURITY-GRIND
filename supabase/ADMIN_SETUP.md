# Apply the profile and usage migration

The app's publishable Supabase key cannot run DDL. Apply the migration through the Supabase Dashboard:

1. Open **SQL Editor** for the Grinders project.
2. Run [`migrations/202612060001_profiles_and_usage.sql`](migrations/202612060001_profiles_and_usage.sql), then [`migrations/202612060002_track_public_members.sql`](migrations/202612060002_track_public_members.sql), in that order.
3. In a separate query, promote the portal owner to metrics admin. Replace the placeholder with the exact confirmed account email:

   ```sql
   insert into public.portal_members (user_id, is_admin)
   select id, true
   from auth.users
   where lower(email) = lower('YOUR_CONFIRMED_EMAIL')
     and email_confirmed_at is not null
   on conflict (user_id) do update set is_admin = true;
   ```

4. Confirm the query inserted one row. If it inserted zero rows, register and verify the email first, then run it again.
5. In the local ignored `.env`, set `PORTAL_ADMIN_EMAILS` to the same email, then restart `npm start`.
6. Sign in again. The **Usage metrics** page shows unique profiles and users active in the last five minutes.

The profile table stores only the Supabase user UUID, first profile creation time, and last activity time. It does not store emails, tool inputs, URLs, passwords, vault notes, IP addresses, or message content. Activity is refreshed once per minute while the authenticated app is open. The metrics are approximate browser activity, not proof a person is actively looking at the screen.

After both migrations, profiles are created for any account that completes email verification and AAL2 MFA and opens the portal. Row-level security lets each authenticated user read only their own profile; the aggregate metrics function checks both AAL2 and the administrator's `is_admin` role. The `portal_members` table remains private and is used only to assign admin access; ordinary users do not need manual approval. Do not grant general access to `portal_members` or expose service-role credentials.
