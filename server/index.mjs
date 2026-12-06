import { createServer as createHttpServer } from "node:http";
import { createHash, createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MAX_BODY_BYTES = 16 * 1024;
const SESSION_SECONDS = 8 * 60 * 60;
const limits = new Map();

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function getConfig(env = process.env) {
  let supabaseUrl;
  try {
    supabaseUrl = new URL(env.SUPABASE_URL || "");
    if (!["https:", "http:"].includes(supabaseUrl.protocol)) supabaseUrl = null;
  } catch {
    supabaseUrl = null;
  }
  const adminEmails = new Set(
    (env.PORTAL_ADMIN_EMAILS || "").split(",").map(value => value.trim().toLowerCase()).filter(Boolean)
  );
  const sessionSecret = env.SESSION_SECRET || "";
  const configured = Boolean(supabaseUrl && env.SUPABASE_ANON_KEY && sessionSecret.length >= 32);
  return {
    configured,
    supabaseUrl: supabaseUrl?.origin,
    anonKey: env.SUPABASE_ANON_KEY,
    adminEmails,
    sessionKey: sessionSecret.length >= 32 ? createHash("sha256").update(sessionSecret).digest() : null,
    secureCookie: env.NODE_ENV === "production",
  };
}

function json(response, status, value, headers = {}) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...headers,
  });
  response.end(JSON.stringify(value));
}

function clearCookie(config) {
  return `grinders_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${config.secureCookie ? "; Secure" : ""}`;
}

function sealSession(session, config) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", config.sessionKey, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(session)), cipher.final()]);
  const tag = cipher.getAuthTag();
  const value = Buffer.concat([iv, tag, encrypted]).toString("base64url");
  return `grinders_session=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_SECONDS}${config.secureCookie ? "; Secure" : ""}`;
}

function readSession(request, config) {
  const cookie = request.headers.cookie || "";
  const item = cookie.split(";").map(part => part.trim()).find(part => part.startsWith("grinders_session="));
  if (!item || !config.sessionKey) return null;
  try {
    const data = Buffer.from(item.slice("grinders_session=".length), "base64url");
    if (data.length < 29 || data.length > 12_000) return null;
    const decipher = createDecipheriv("aes-256-gcm", config.sessionKey, data.subarray(0, 12));
    decipher.setAuthTag(data.subarray(12, 28));
    const session = JSON.parse(Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString("utf8"));
    if (!session.expiresAt || session.expiresAt < Date.now()) return null;
    return session;
  } catch {
    return null;
  }
}

function bearerLevel(token) {
  try {
    const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
    return payload.aal;
  } catch {
    return null;
  }
}

function originIsSame(request) {
  const origin = request.headers.origin;
  const host = request.headers.host;
  if (!origin || !host) return false;
  try {
    const parsed = new URL(origin);
    return ["http:", "https:"].includes(parsed.protocol) && parsed.host.toLowerCase() === host.toLowerCase();
  } catch {
    return false;
  }
}

function rateLimit(request, key, max = 5, windowMs = 15 * 60_000) {
  const now = Date.now();
  const ip = request.socket.remoteAddress || "unknown";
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
  let size = 0;
  const chunks = [];
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new HttpError(413, "Request body is too large.");
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
  } catch {
    throw new HttpError(400, "Invalid JSON request.");
  }
}

async function provider(config, endpoint, { method = "GET", token, body } = {}) {
  const headers = {
    apikey: config.anonKey,
    Accept: "application/json",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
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
    throw new HttpError(503, "Profile tracking is not ready. Apply the Supabase profile migration.");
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
  if (!session?.accessToken) {
    throw new HttpError(401, "Please authenticate again.");
  }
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
  return session;
}

async function sessionForRequest(request, config, response) {
  const session = readSession(request, config);
  if (!session) throw new HttpError(401, "Authentication required.");
  await authenticateUser(session, config);
  if (session.stage !== "authenticated" || bearerLevel(session.accessToken) !== "aal2") {
    throw new HttpError(403, "Complete multi-factor authentication first.");
  }
  response.setHeader("Set-Cookie", sealSession(session, config));
  return session;
}

function appHeaders(response, env = process.env) {
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("X-Frame-Options", "DENY");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=()");
  response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  const csp = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'";
  response.setHeader("Content-Security-Policy", env.NODE_ENV === "production" ? `${csp}; upgrade-insecure-requests` : csp);
  if (env.NODE_ENV === "production") response.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
}

const mimeTypes = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

async function staticFile(request, response, pathname) {
  const route = pathname === "/" ? "/index.html" : pathname;
  if (route === "/assets/data/tools.json") {
    json(response, 404, { error: "Not found." });
    return;
  }
  let decoded;
  try { decoded = decodeURIComponent(route); } catch {
    json(response, 400, { error: "Invalid path." });
    return;
  }
  if (decoded !== "/index.html" && !/^\/assets\/(?:css|js|images)\/[a-z0-9._/-]+$/i.test(decoded)) {
    json(response, 404, { error: "Not found." });
    return;
  }
  const file = path.resolve(ROOT, `.${decoded}`);
  if (!file.startsWith(`${ROOT}${path.sep}`)) {
    json(response, 404, { error: "Not found." });
    return;
  }
  try {
    const content = await readFile(file);
    response.writeHead(200, {
      "Content-Type": mimeTypes[path.extname(file)] || "application/octet-stream",
      "Cache-Control": file.endsWith("index.html") ? "no-store" : "public, max-age=300",
      "X-Content-Type-Options": "nosniff",
    });
    response.end(content);
  } catch {
    json(response, 404, { error: "Not found." });
  }
}

export function createAppServer({ env = process.env } = {}) {
  const config = getConfig(env);
  return createHttpServer(async (request, response) => {
    appHeaders(response, env);
    const base = `http://${request.headers.host || "localhost"}`;
    let url;
    try { url = new URL(request.url || "/", base); }
    catch {
      json(response, 400, { error: "Invalid request URL." });
      return;
    }

    try {
      if (url.pathname.startsWith("/api/")) {
        if (url.pathname !== "/api/config" && !config.configured) {
          json(response, 503, { error: "Authentication is not configured. Follow the setup guide." });
          return;
        }

        if (request.method === "GET" && url.pathname === "/api/config") {
          json(response, 200, {
            configured: config.configured,
            publicSignup: true,
            emailVerificationRequired: true,
            mfaRequired: true,
          });
          return;
        }

        if (request.method === "GET" && url.pathname === "/api/session") {
          const session = readSession(request, config);
          if (!session) {
            json(response, 200, { configured: config.configured, authenticated: false });
            return;
          }
          const user = await authenticateUser(session, config);
          response.setHeader("Set-Cookie", sealSession(session, config));
          if (session.stage === "authenticated" && bearerLevel(session.accessToken) === "aal2") {
            json(response, 200, {
              configured: true,
              authenticated: true,
              email: user.email,
              isAdmin: config.adminEmails.has(session.email),
            });
          } else {
            json(response, 200, {
              configured: true,
              authenticated: false,
              stage: session.stage,
              email: user.email,
              factorId: session.factorId,
              enrollment: session.stage === "mfa-enroll" ? session.enrollment : undefined,
            });
          }
          return;
        }

        if (request.method === "POST" && !originIsSame(request)) {
          json(response, 403, { error: "Cross-origin request rejected." });
          return;
        }

        if (request.method === "POST" && url.pathname === "/api/auth/otp") {
          const body = await readJson(request);
          const email = String(body.email || "").trim().toLowerCase();
          if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            json(response, 400, { error: "Enter a valid email address." });
            return;
          }
          rateLimit(request, "otp-ip", 8);
          rateLimit(request, `otp-email:${email}`, 4);
          await provider(config, "otp", { method: "POST", body: { email, create_user: true } });
          json(response, 200, { ok: true, message: "If this address can receive email, a verification code has been sent." });
          return;
        }

        if (request.method === "POST" && url.pathname === "/api/auth/verify-otp") {
          const body = await readJson(request);
          const email = String(body.email || "").trim().toLowerCase();
          const token = String(body.token || "").trim();
          if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6,8}$/.test(token)) {
            json(response, 401, { error: "Identity verification failed." });
            return;
          }
          rateLimit(request, `verify:${email}`, 8);
          const result = await provider(config, "verify", {
            method: "POST",
            body: { type: "email", email, token },
          });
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
                await provider(config, `factors/${encodeURIComponent(factor.id)}`, {
                  method: "DELETE",
                  token: session.accessToken,
                });
              }
            }
            await createTotpFactor(session, config);
          }
          response.setHeader("Set-Cookie", sealSession(session, config));
          json(response, 200, {
            stage: session.stage,
            enrollment: session.enrollment,
            message: session.stage === "mfa-enroll" ? "Set up an authenticator app to continue." : "Enter your authenticator code to continue.",
          });
          return;
        }

        if (request.method === "POST" && url.pathname === "/api/auth/mfa/enroll") {
          const session = readSession(request, config);
          if (!session || session.stage !== "mfa-enroll") throw new HttpError(401, "Verify your invited email first.");
          await authenticateUser(session, config);
          response.setHeader("Set-Cookie", sealSession(session, config));
          json(response, 200, { enrollment: session.enrollment });
          return;
        }

        if (request.method === "POST" && url.pathname === "/api/auth/mfa/complete") {
          const body = await readJson(request);
          const code = String(body.code || "").trim();
          const session = readSession(request, config);
          if (!session || !["mfa-enroll", "mfa-challenge"].includes(session.stage) || !session.factorId) {
            throw new HttpError(401, "Verify your invited email first.");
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
          response.setHeader("Set-Cookie", sealSession(verified, config));
          json(response, 200, {
            authenticated: true,
            email: session.email,
            isAdmin: config.adminEmails.has(session.email),
          });
          return;
        }

        if (request.method === "POST" && url.pathname === "/api/auth/logout") {
          const session = readSession(request, config);
          if (session?.accessToken) await provider(config, "logout", { method: "POST", token: session.accessToken });
          response.setHeader("Set-Cookie", clearCookie(config));
          json(response, 200, { ok: true });
          return;
        }

        if (request.method === "GET" && url.pathname === "/api/tools") {
          await sessionForRequest(request, config, response);
          const catalog = await readFile(path.join(ROOT, "assets", "data", "tools.json"), "utf8");
          json(response, 200, JSON.parse(catalog));
          return;
        }

        if (request.method === "POST" && url.pathname === "/api/activity") {
          const session = await sessionForRequest(request, config, response);
          await databaseRpc(config, session.accessToken, "record_my_activity");
          json(response, 200, { recorded: true });
          return;
        }

        if (request.method === "GET" && url.pathname === "/api/metrics") {
          const session = await sessionForRequest(request, config, response);
          if (!config.adminEmails.has(session.email)) throw new HttpError(403, "Admin access is required.");
          const result = await databaseRpc(config, session.accessToken, "portal_usage_summary");
          const summary = Array.isArray(result) ? result[0] : result;
          if (!summary || !Number.isFinite(Number(summary.total_profiles)) ||
              !Number.isFinite(Number(summary.active_users))) {
            throw new HttpError(502, "Profile metrics returned an invalid response.");
          }
          json(response, 200, {
            totalProfiles: Number(summary.total_profiles),
            activeUsers: Number(summary.active_users),
          });
          return;
        }

        json(response, 404, { error: "Not found." });
        return;
      }

      if (request.method !== "GET" && request.method !== "HEAD") {
        json(response, 405, { error: "Method not allowed." });
        return;
      }
      if (request.method === "HEAD") {
        response.writeHead(405, { Allow: "GET" });
        response.end();
        return;
      }
      await staticFile(request, response, url.pathname);
    } catch (error) {
      if (error instanceof HttpError) {
        const headers = error.status === 429 ? { "Retry-After": "900" } : {};
        json(response, error.status, { error: error.message }, headers);
        return;
      }
      console.error("Request failed:", error?.message || "unknown error");
      json(response, 500, { error: "Unexpected server error." });
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const server = createAppServer();
  const port = Number(process.env.PORT) || 8000;
  const host = process.env.NODE_ENV === "production" ? (process.env.HOST || "0.0.0.0") : "127.0.0.1";
  server.listen(port, host, () => {
    console.log(`Grinders Security listening on http://localhost:${port}`);
    if (!getConfig().configured) {
      console.warn("Authentication is locked until Supabase and the session secret are configured.");
    }
  });
}
