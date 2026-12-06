const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const catalogPath = path.join(__dirname, "..", "assets", "data", "tools.json");
const catalog = JSON.parse(fs.readFileSync(catalogPath, "utf8"));
const profileMigration = fs.readFileSync(
  path.join(__dirname, "..", "supabase", "migrations", "202612060001_profiles_and_usage.sql"),
  "utf8"
);
const publicMemberMigration = fs.readFileSync(
  path.join(__dirname, "..", "supabase", "migrations", "202612060002_track_public_members.sql"),
  "utf8"
);

test("catalog contains 55 uniquely identified defensive entries", () => {
  assert.equal(catalog.tools.length, 55);
  assert.equal(new Set(catalog.tools.map(tool => tool.id)).size, 55);
  assert.ok(catalog.tools.every(tool => tool.name && tool.category && tool.summary && tool.details));
});

test("catalog actions only route to supported defensive views", () => {
  const allowed = new Set([
    "link", "password", "scam", "privacy", "hash", "vault", "header-audit",
    "password-hash", "connection", "checklist",
  ]);
  assert.ok(catalog.tools.every(tool => !tool.action || allowed.has(tool.action)));
});

test("all catalog entries are labeled as local tools or guides", () => {
  assert.ok(catalog.tools.every(tool => ["utility", "guide"].includes(tool.kind)));
});

test("profile metrics schema is MFA-gated, private, and administrator-only", () => {
  assert.match(profileMigration, /references auth\.users\s*\(id\)\s*on delete cascade/i);
  assert.match(profileMigration, /alter table public\.profiles enable row level security/i);
  assert.match(profileMigration, /alter table public\.portal_members enable row level security/i);
  assert.match(profileMigration, /auth\.jwt\(\)\s*->>\s*'aal'.*'aal2'/is);
  assert.match(profileMigration, /interval '5 minutes'/i);
  assert.match(profileMigration, /portal_usage_summary/);
});

test("public verified users can record profiles after MFA without admin approval", () => {
  assert.match(publicMemberMigration, /auth\.jwt\(\)\s*->>\s*'aal'.*'aal2'/is);
  assert.match(publicMemberMigration, /insert into public\.profiles/i);
  assert.doesNotMatch(publicMemberMigration, /Approved portal member required/i);
  assert.match(publicMemberMigration, /grant execute on function public\.record_my_activity\(\) to authenticated/i);
});
