const test = require("node:test");
const assert = require("node:assert/strict");
const apiModule = import("../functions/api/[[path]].js");

test("Pages API reports public signup and MFA requirements", async () => {
  const { onRequest } = await apiModule;
  const response = await onRequest({
    request: new Request("https://portal.example/api/config"),
    env: {},
  });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {
    configured: false,
    publicSignup: true,
    emailVerificationRequired: true,
    mfaRequired: true,
  });
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("x-frame-options"), "DENY");
});

test("Pages API protects tools and rejects cross-origin signup", async () => {
  const { onRequest } = await apiModule;
  const env = {
    SUPABASE_URL: "https://project.supabase.co",
    SUPABASE_ANON_KEY: "test-publishable-key",
    SESSION_SECRET: "a-test-only-session-secret-with-more-than-thirty-two-characters",
  };
  const toolsResponse = await onRequest({
    request: new Request("https://portal.example/api/tools"),
    env,
  });
  assert.equal(toolsResponse.status, 401);

  const signupResponse = await onRequest({
    request: new Request("https://portal.example/api/auth/otp", {
      method: "POST",
      headers: {
        Origin: "https://attacker.example",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ email: "person@example.com" }),
    }),
    env,
  });
  assert.equal(signupResponse.status, 403);
});
