import toolsCatalog from "../../assets/data/tools.json" with { type: "json" };

const SESSION_SECONDS = 8 * 60 * 60;
const MAX_BODY_BYTES = 16 * 1024;
const limits = new Map();
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const sessionKeys = new Map();

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function getConfig(env) {
  let supabaseUrl;
  try {
    const parsed = new URL(env.SUPABASE_URL || "");
    if (parsed.protocol === "https:" || (env.NODE_ENV !== "production" && parsed.protocol === "http:")) {
      supabaseUrl = parsed.origin;
    }
  } catch {
    supabaseUrl = undefined;
  }
  const adminEmails = new Set(
    (env.PORTAL_ADMIN_EMAILS || "").split(",").map(value => value.trim().toLowerCase()).filter(Boolean)
  );
  const sessionSecret = env.SESSION_SECRET || "";
  const configured = Boolean(supabaseUrl && env.SUPABASE_ANON_KEY && sessionSecret.length >= 32);
  return {
    configured,
    supabaseUrl,
    anonKey: env.SUPABASE_ANON_KEY,
    sessionSecret,
    adminEmails,
  };
}

function responseHeaders(request) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; upgrade-insecure-requests",
  });
  if (new URL(request.url).protocol === "https:") {
    headers.set("Strict-Transport-Security", "max-age=31536000");
  }
  return headers;
}

function json(request, status, value, extraHeaders = {}) {
  const headers = responseHeaders(request);
  for (const [name, content] of Object.entries(extraHeaders)) headers.set(name, content);
  return new Response(JSON.stringify(value), { status, headers });
}

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

function fromBase64Url(value) {
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  const binary = atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
  return Uint8Array.from(binary, character => character.charCodeAt(0));
}

async function getSessionKey(config) {
  if (!sessionKeys.has(config.sessionSecret)) {
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(config.sessionSecret));
    sessionKeys.set(config.sessionSecret, crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]));
  }
  return sessionKeys.get(config.sessionSecret);
}

async function sealSession(session, config, secure) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    await getSessionKey(config),
    encoder.encode(JSON.stringify(session))
  ));
  const data = new Uint8Array(iv.length + encrypted.length);
  data.set(iv);
  data.set(encrypted, iv.length);
  return `grinders_session=${toBase64Url(data)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_SECONDS}${secure ? "; Secure" : ""}`;
}

function clearCookie(secure) {
  return `grinders_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? "; Secure" : ""}`;
}

async function readSession(request, config) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";").map(part => part.trim()).find(part => part.startsWith("grinders_session="));
  if (!item || !config.sessionSecret || config.sessionSecret.length < 32) return null;
  try {
    const data = fromBase64Url(item.slice("grinders_session=".length));
    if (data.length < 29 || data.length > 12_000) return null;
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: data.subarray(0, 12) },
      await getSessionKey(config),
      data.subarray(12)
    );
    const session = JSON.parse(decoder.decode(plaintext));
    if (!session.expiresAt || session.expiresAt < Date.now()) return null;
    return session;
  } catch {
    return null;
  }
}

function bearerLevel(token) {
  try {
    return JSON.parse(decoder.decode(fromBase64Url(token.split(".")[1]))).aal;
  } catch {
    return null;
  }
}

function originIsSame(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

function rateLimit(request, key, max = 5, windowMs = 15 * 60_000) {
  const now = Date.now();
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const id = `${ip}:${key}`;
  const current = limits.get(id);
  if (!current || current.until <= now) {
    limits.set(id, { count: 1, until: now + windowMs });
    if (limits.size > 2000) {
      for (const [entry, data] of limits) if (data.until <= now) limits.delete(entry);
    }
    return;
  }
  if (current.count >= max) throw new HttpError(429, "Too many attempts. Wait and try again.");
  current.count += 1;
}

async function readJson(request) {
  const declaredLength = Number(request.headers.get("Content-Length") || 0);
  if (declaredLength > MAX_BODY_BYTES) throw new HttpError(413, "Request body is too large.");
  if (!request.body) return {};
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel();
      throw new HttpError(413, "Request body is too large.");
    }
    chunks.push(value);
  }
  const data = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    data.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const text = decoder.decode(data);
  try {
    return JSON.parse(text || "{}");
  } catch {
    throw new HttpError(400, "Invalid JSON request.");
  }
}

async function provider(config, endpoint, { method = "GET", token, body } = {}) {
  const headers = new Headers({ apikey: config.anonKey, Accept: "application/json" });
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (body !== undefined) headers.set("Content-Type", "application/json");
  let response;
  try {
    response = await fetch(`${config.supabaseUrl}/auth/v1/${endpoint}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    throw new HttpError(502, "Authentication service is unavailable.");
  }
  const text = await response.text();
  let payload = {};
  try { payload = text ? JSON.parse(text) : {}; } catch { payload = {}; }
  if (!response.ok) {
    const code = response.status === 429 ? 429 : response.status >= 500 ? 502 : 401;
    const message = code === 429 ? "Authentication service rate limit reached. Try later." :
      code === 502 ? "Authentication service returned an error." : "Identity verification failed.";
    throw new HttpError(code, message);
  }
  return payload;
}

async function databaseRpc(config, token, functionName) {
  let response;
  try {
    response = await fetch(`${config.supabaseUrl}/rest/v1/rpc/${functionName}`, {
      method: "POST",
      headers: {
        apikey: config.anonKey,
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: "{}",
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    throw new HttpError(502, "Profile database is unavailable.");
  }
  const text = await response.text();
  let result;
  try { result = text ? JSON.parse(text) : null; } catch { result = null; }
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      throw new HttpError(403, "Profile database access denied. Check the migration and admin setup.");
    }
    throw new HttpError(503, "Profile tracking is not ready. Apply the Supabase profile migrations.");
  }
  return result;
}

function makeSession(result, email, stage, extra = {}) {
  const now = Date.now();
  return {
    accessToken: result.access_token,
    refreshToken: result.refresh_token,
    accessExpiresAt: now + Math.max(60, Number(result.expires_in) || 3600) * 1000,
    expiresAt: now + SESSION_SECONDS * 1000,
    email,
    stage,
    ...extra,
  };
}

async function authenticateUser(session, config) {
  if (!session?.accessToken) throw new HttpError(401, "Please authenticate again.");
  if ((session.accessExpiresAt || 0) - Date.now() < 60_000 && session.refreshToken) {
    const refreshed = await provider(config, "token?grant_type=refresh_token", {
      method: "POST",
      body: { refresh_token: session.refreshToken },
    });
    session.accessToken = refreshed.access_token;
    session.refreshToken = refreshed.refresh_token;
    session.accessExpiresAt = Date.now() + Math.max(60, Number(refreshed.expires_in) || 3600) * 1000;
  }
  const user = await provider(config, "user", { token: session.accessToken });
  const verifiedEmail = (user.email || "").toLowerCase();
  if (!user.id || verifiedEmail !== session.email || !(user.email_confirmed_at || user.confirmed_at)) {
    throw new HttpError(403, "A verified email address is required for portal access.");
  }
  return user;
}

async function factorsFor(session, config) {
  const result = await provider(config, "factors", { token: session.accessToken });
  if (Array.isArray(result)) return result;
  return result.factors || result.all || result.totp || [];
}

async function createTotpFactor(session, config) {
  const result = await provider(config, "factors", {
    method: "POST",
    token: session.accessToken,
    body: { factor_type: "totp", friendly_name: "Grinders Security" },
  });
  if (!result.id || !result.totp?.secret) {
    throw new HttpError(502, "Authenticator enrollment did not return valid setup details.");
  }
  session.factorId = result.id;
  session.stage = "mfa-enroll";
  session.enrollment = { secret: result.totp.secret, uri: result.totp.uri };
}

async function sessionForRequest(request, config) {
  const session = await readSession(request, config);
  if (!session) throw new HttpError(401, "Authentication required.");
  await authenticateUser(session, config);
  if (session.stage !== "authenticated" || bearerLevel(session.accessToken) !== "aal2") {
    throw new HttpError(403, "Complete multi-factor authentication first.");
  }
  return session;
}

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const config = getConfig(env);
  const secure = url.protocol === "https:";
  const send = (status, data, headers) => json(request, status, data, headers);

  if (path === "/api/config" && request.method === "GET") {
    return send(200, {
      configured: config.configured,
      publicSignup: true,
      emailVerificationRequired: true,
      mfaRequired: true,
    });
  }
  if (!config.configured) return send(503, { error: "Authentication is not configured. Set the Pages Function environment variables." });
  if (!path.startsWith("/api/")) return send(404, { error: "Not found." });

  if (request.method === "GET" && path === "/api/session") {
    const session = await readSession(request, config);
    if (!session) return send(200, { configured: true, authenticated: false });
    const user = await authenticateUser(session, config);
    const headers = { "Set-Cookie": await sealSession(session, config, secure) };
    if (session.stage === "authenticated" && bearerLevel(session.accessToken) === "aal2") {
      return send(200, {
        configured: true,
        authenticated: true,
        email: user.email,
        isAdmin: config.adminEmails.has(session.email),
      }, headers);
    }
    return send(200, {
      configured: true,
      authenticated: false,
      stage: session.stage,
      email: user.email,
      factorId: session.factorId,
      enrollment: session.stage === "mfa-enroll" ? session.enrollment : undefined,
    }, headers);
  }

  if (request.method === "GET" && path === "/api/tools") {
    await sessionForRequest(request, config);
    return send(200, toolsCatalog);
  }

  if (request.method === "GET" && path === "/api/metrics") {
    const session = await sessionForRequest(request, config);
    if (!config.adminEmails.has(session.email)) throw new HttpError(403, "Admin access is required.");
    const result = await databaseRpc(config, session.accessToken, "portal_usage_summary");
    const summary = Array.isArray(result) ? result[0] : result;
    if (!summary || !Number.isFinite(Number(summary.total_profiles)) ||
        !Number.isFinite(Number(summary.active_users))) {
      throw new HttpError(502, "Profile metrics returned an invalid response.");
    }
    return send(200, {
      totalProfiles: Number(summary.total_profiles),
      activeUsers: Number(summary.active_users),
    });
  }

  if (request.method !== "POST") return send(404, { error: "Not found." });
  if (!originIsSame(request)) return send(403, { error: "Cross-origin request rejected." });

  if (path === "/api/auth/otp") {
    const body = await readJson(request);
    const email = String(body.email || "").trim().toLowerCase();
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      throw new HttpError(400, "Enter a valid email address.");
    }
    rateLimit(request, "otp-ip", 8);
    rateLimit(request, `otp-email:${email}`, 4);
    await provider(config, "otp", { method: "POST", body: { email, create_user: true } });
    return send(200, { ok: true, message: "If this address can receive email, a verification code has been sent." });
  }

  if (path === "/api/auth/verify-otp") {
    const body = await readJson(request);
    const email = String(body.email || "").trim().toLowerCase();
    const token = String(body.token || "").trim();
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6,8}$/.test(token)) {
      throw new HttpError(401, "Identity verification failed.");
    }
    rateLimit(request, `verify:${email}`, 8);
    const result = await provider(config, "verify", { method: "POST", body: { type: "email", email, token } });
    if (!result.access_token || !result.refresh_token ||
        (result.user?.email || "").toLowerCase() !== email ||
        !(result.user?.email_confirmed_at || result.user?.confirmed_at)) {
      throw new HttpError(403, "Verify ownership of this email address using the code sent to your inbox.");
    }
    const session = makeSession(result, email, "mfa-check");
    const currentFactors = await factorsFor(session, config);
    const verifiedTotp = currentFactors.find(factor => factor.factor_type === "totp" && factor.status === "verified");
    if (verifiedTotp) {
      session.stage = "mfa-challenge";
      session.factorId = verifiedTotp.id;
    } else {
      for (const factor of currentFactors) {
        if (factor.factor_type === "totp" && factor.status !== "verified" && factor.id) {
          await provider(config, `factors/${encodeURIComponent(factor.id)}`, { method: "DELETE", token: session.accessToken });
        }
      }
      await createTotpFactor(session, config);
    }
    return send(200, {
      stage: session.stage,
      enrollment: session.enrollment,
      message: session.stage === "mfa-enroll" ? "Set up an authenticator app to continue." : "Enter your authenticator code to continue.",
    }, { "Set-Cookie": await sealSession(session, config, secure) });
  }

  if (path === "/api/auth/mfa/enroll") {
    const session = await readSession(request, config);
    if (!session || session.stage !== "mfa-enroll") throw new HttpError(401, "Verify your email first.");
    await authenticateUser(session, config);
    return send(200, { enrollment: session.enrollment }, {
      "Set-Cookie": await sealSession(session, config, secure),
    });
  }

  if (path === "/api/auth/mfa/complete") {
    const body = await readJson(request);
    const code = String(body.code || "").trim();
    const session = await readSession(request, config);
    if (!session || !["mfa-enroll", "mfa-challenge"].includes(session.stage) || !session.factorId) {
      throw new HttpError(401, "Verify your email first.");
    }
    if (!/^\d{6}$/.test(code)) throw new HttpError(400, "Enter the 6-digit authenticator code.");
    rateLimit(request, `mfa:${session.email}`, 8);
    await authenticateUser(session, config);
    const challenge = await provider(config, `factors/${encodeURIComponent(session.factorId)}/challenge`, {
      method: "POST",
      token: session.accessToken,
      body: {},
    });
    if (!challenge.id) throw new HttpError(502, "Authenticator challenge could not be created.");
    const result = await provider(config, `factors/${encodeURIComponent(session.factorId)}/verify`, {
      method: "POST",
      token: session.accessToken,
      body: { challenge_id: challenge.id, code },
    });
    if (!result.access_token || !result.refresh_token || bearerLevel(result.access_token) !== "aal2") {
      throw new HttpError(401, "Authenticator verification did not reach the required security level.");
    }
    const verified = makeSession(result, session.email, "authenticated");
    return send(200, {
      authenticated: true,
      email: session.email,
      isAdmin: config.adminEmails.has(session.email),
    }, { "Set-Cookie": await sealSession(verified, config, secure) });
  }

  if (path === "/api/auth/logout") {
    const session = await readSession(request, config);
    if (session?.accessToken) await provider(config, "logout", { method: "POST", token: session.accessToken });
    return send(200, { ok: true }, { "Set-Cookie": clearCookie(secure) });
  }

  if (path === "/api/activity") {
    const session = await sessionForRequest(request, config);
    await databaseRpc(config, session.accessToken, "record_my_activity");
    return send(200, { recorded: true });
  }

  return send(404, { error: "Not found." });
}

export async function onRequest({ request, env }) {
  try {
    return await handle(request, env);
  } catch (error) {
    if (error instanceof HttpError) {
      const headers = error.status === 429 ? { "Retry-After": "900" } : {};
      return json(request, error.status, { error: error.message }, headers);
    }
    console.error("Pages API request failed:", error?.message || "unknown error");
    return json(request, 500, { error: "Unexpected server error." });
  }
}
