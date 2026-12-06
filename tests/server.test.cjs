const test = require("node:test");
const assert = require("node:assert/strict");
const { createServer } = require("node:http");
const { once } = require("node:events");
const appModule = import("../server/index.mjs");

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return `http://127.0.0.1:${server.address().port}`;
}

async function close(server) {
  if (!server.listening) return;
  const closed = once(server, "close");
  server.close();
  await closed;
}

async function post(base, route, body, cookie) {
  return fetch(`${base}${route}`, {
    method: "POST",
    headers: {
      Origin: base,
      "Content-Type": "application/json",
      ...(cookie ? { Cookie: cookie } : {}),
    },
    body: JSON.stringify(body),
  });
}

test("unconfigured backend locks auth and tool data, while serving the login shell", async t => {
  const { createAppServer } = await appModule;
  const server = createAppServer({ env: {} });
  const base = await listen(server);
  t.after(() => close(server));

  const config = await fetch(`${base}/api/config`);
  assert.deepEqual(await config.json(), {
    configured: false,
    publicSignup: true,
    emailVerificationRequired: true,
    mfaRequired: true,
  });

  const app = await fetch(base);
  assert.equal(app.status, 200);
  assert.match(app.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  assert.equal((await fetch(`${base}/api/tools`)).status, 503);
  assert.equal((await fetch(`${base}/assets/data/tools.json`)).status, 404);
  assert.equal((await fetch(`${base}/server/index.mjs`)).status, 404);
});

test("portal supports public email signup and requires verified email plus TOTP MFA", async t => {
  const { createAppServer } = await appModule;
  const calls = [];
  const identityServer = createServer(async (request, response) => {
    const url = new URL(request.url, "http://identity.local");
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {};
    calls.push({ path: url.pathname, body });
    response.setHeader("Content-Type", "application/json");

    if (url.pathname === "/auth/v1/otp") {
      response.end(JSON.stringify({}));
    } else if (url.pathname === "/auth/v1/verify") {
      const verified = body.email !== "unverified@example.com";
      response.end(JSON.stringify({
        access_token: "email-token",
        refresh_token: "email-refresh",
        expires_in: 3600,
        user: {
          id: "user-1",
          email: body.email,
          ...(verified ? { email_confirmed_at: "2026-01-01T00:00:00Z" } : {}),
        },
      }));
    } else if (url.pathname === "/auth/v1/factors" && request.method === "GET") {
      response.end(JSON.stringify({ all: [] }));
    } else if (url.pathname === "/auth/v1/factors" && request.method === "POST") {
      response.end(JSON.stringify({
        id: "factor-1",
        totp: { secret: "TEST-SECRET-ONLY", uri: "otpauth://totp/Grinders?secret=TEST" },
      }));
    } else if (url.pathname === "/auth/v1/factors/factor-1/challenge") {
      response.end(JSON.stringify({ id: "challenge-1" }));
    } else if (url.pathname === "/auth/v1/factors/factor-1/verify") {
      response.end(JSON.stringify({
        access_token: `token.${Buffer.from(JSON.stringify({ aal: "aal2" })).toString("base64url")}.signature`,
        refresh_token: "mfa-refresh",
        expires_in: 3600,
      }));
    } else if (url.pathname === "/auth/v1/user") {
      response.end(JSON.stringify({
        id: "user-1",
        email: "owner@example.com",
        email_confirmed_at: "2026-01-01T00:00:00Z",
      }));
    } else if (url.pathname === "/auth/v1/logout") {
      response.end(JSON.stringify({}));
    } else if (url.pathname === "/rest/v1/rpc/record_my_activity") {
      response.end("null");
    } else if (url.pathname === "/rest/v1/rpc/portal_usage_summary") {
      response.end(JSON.stringify([{ total_profiles: 3, active_users: 1 }]));
    } else {
      response.writeHead(404);
      response.end(JSON.stringify({ message: "unknown test route" }));
    }
  });
  const identityBase = await listen(identityServer);
  t.after(() => close(identityServer));

  const server = createAppServer({
    env: {
      NODE_ENV: "test",
      SUPABASE_URL: identityBase,
      SUPABASE_ANON_KEY: "test-publishable-key",
      SESSION_SECRET: "a-test-only-session-secret-with-more-than-thirty-two-characters",
      PORTAL_ADMIN_EMAILS: "owner@example.com",
    },
  });
  const base = await listen(server);
  t.after(() => close(server));

  const publicConfig = await fetch(`${base}/api/config`);
  assert.deepEqual(await publicConfig.json(), {
    configured: true,
    publicSignup: true,
    emailVerificationRequired: true,
    mfaRequired: true,
  });

  const forbiddenOrigin = await fetch(`${base}/api/auth/otp`, {
    method: "POST",
    headers: { Origin: "https://evil.example", "Content-Type": "application/json" },
    body: JSON.stringify({ email: "owner@example.com" }),
  });
  assert.equal(forbiddenOrigin.status, 403);

  const unverifiedOtp = await post(base, "/api/auth/otp", { email: "unverified@example.com" });
  assert.equal(unverifiedOtp.status, 200);
  const unverifiedVerify = await post(base, "/api/auth/verify-otp", {
    email: "unverified@example.com",
    token: "123456",
  });
  assert.equal(unverifiedVerify.status, 403);

  const requestCode = await post(base, "/api/auth/otp", { email: "owner@example.com" });
  assert.equal(requestCode.status, 200);
  assert.equal(calls.find(call => call.path === "/auth/v1/otp" && call.body.email === "owner@example.com").body.create_user, true);

  const verifyEmail = await post(base, "/api/auth/verify-otp", {
    email: "owner@example.com",
    token: "123456",
  });
  assert.equal(verifyEmail.status, 200);
  const emailResult = await verifyEmail.json();
  assert.equal(emailResult.stage, "mfa-enroll");
  assert.equal(emailResult.enrollment.secret, "TEST-SECRET-ONLY");
  const partialCookie = verifyEmail.headers.get("set-cookie").split(";")[0];
  assert.match(verifyEmail.headers.get("set-cookie"), /HttpOnly/);

  const beforeMfa = await fetch(`${base}/api/tools`, { headers: { Cookie: partialCookie } });
  assert.equal(beforeMfa.status, 403);

  const completeMfa = await post(base, "/api/auth/mfa/complete", { code: "654321" }, partialCookie);
  assert.equal(completeMfa.status, 200);
  assert.equal((await completeMfa.json()).isAdmin, true);
  const mfaCookie = completeMfa.headers.get("set-cookie").split(";")[0];

  const toolsResponse = await fetch(`${base}/api/tools`, { headers: { Cookie: mfaCookie } });
  assert.equal(toolsResponse.status, 200);
  assert.equal((await toolsResponse.json()).tools.length, 55);

  const activityResponse = await post(base, "/api/activity", {}, mfaCookie);
  assert.equal(activityResponse.status, 200);
  assert.equal((await activityResponse.json()).recorded, true);

  const metricsResponse = await fetch(`${base}/api/metrics`, { headers: { Cookie: mfaCookie } });
  assert.equal(metricsResponse.status, 200);
  assert.deepEqual(await metricsResponse.json(), { totalProfiles: 3, activeUsers: 1 });
});
