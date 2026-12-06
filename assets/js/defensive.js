function renderHeaderAudit() {
  const raw = document.getElementById("headersInput").value.trim();
  const output = document.getElementById("headersResult");
  if (!raw) {
    showToast("Paste response headers to audit.");
    return;
  }

  const parsed = new Map();
  raw.split(/\r?\n/).forEach(line => {
    const separator = line.indexOf(":");
    if (separator <= 0) return;
    parsed.set(line.slice(0, separator).trim().toLowerCase(), line.slice(separator + 1).trim());
  });

  const headers = [
    ["content-security-policy", "Content-Security-Policy"],
    ["strict-transport-security", "Strict-Transport-Security"],
    ["x-content-type-options", "X-Content-Type-Options"],
    ["x-frame-options", "X-Frame-Options"],
    ["referrer-policy", "Referrer-Policy"],
  ];
  const results = headers.map(([key, label]) => ({
    label,
    value: parsed.get(key),
    valid: Boolean(parsed.get(key)),
  }));
  output.className = `result-empty ${results.every(item => item.valid) ? "good" : "bad"}`;
  const details = document.createElement("div");
  details.className = "risk-details";
  const heading = document.createElement("h3");
  heading.textContent = `${results.filter(item => item.valid).length}/5 recommended headers present`;
  details.append(heading);
  const list = document.createElement("ul");
  results.forEach(item => {
    const row = document.createElement("li");
    row.textContent = item.valid ? `${item.label}: present` : `${item.label}: missing`;
    list.append(row);
  });
  details.append(list);
  output.replaceChildren(details);
  recordTool();
}

async function derivePasswordHash() {
  const input = document.getElementById("hashPasswordInput");
  const value = input.value;
  const output = document.getElementById("passwordHashResult");
  if (!value) {
    showToast("Enter a throwaway test value.");
    input.focus();
    return;
  }
  if (!crypto.subtle) {
    showToast("Web Crypto is unavailable; open the app on localhost or HTTPS.");
    return;
  }

  output.className = "result-empty";
  output.innerHTML = "<div class='result-icon'>…</div><h3>Deriving PBKDF2 hash</h3><p>This intentionally takes a moment.</p>";
  try {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(value),
      { name: "PBKDF2" },
      false,
      ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: 310000, hash: "SHA-256" },
      keyMaterial,
      256
    );
    const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
    const result = document.createElement("div");
    result.className = "risk-details";
    const title = document.createElement("h3");
    title.textContent = "PBKDF2-HMAC-SHA-256 complete";
    const saltLine = document.createElement("p");
    saltLine.textContent = `Random salt: ${hex(salt)}`;
    const hashLine = document.createElement("p");
    hashLine.textContent = `Derived key: ${hex(new Uint8Array(bits))}`;
    result.append(title, saltLine, hashLine);
    output.className = "result-empty good";
    output.replaceChildren(result);
    input.value = "";
    recordTool();
  } catch (error) {
    output.className = "result-empty bad";
    output.textContent = "Hash derivation failed. Verify Web Crypto support and retry.";
    console.error("PBKDF2 derivation failed:", error);
  }
}

function runConnectionDiagnostics() {
  const grid = document.getElementById("connectionResults");
  const connection = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
  const checks = [
    ["Browser network state", navigator.onLine ? "Browser reports online" : "Browser reports offline"],
    ["Connection type", connection?.effectiveType || "Not exposed by this browser"],
    ["Data saver", connection?.saveData === undefined ? "Not exposed by this browser" : connection.saveData ? "Enabled" : "Disabled"],
    ["Secure context", window.isSecureContext ? "Yes" : "No — use localhost or HTTPS"],
  ];
  grid.replaceChildren();
  checks.forEach(([label, value]) => {
    const card = document.createElement("article");
    card.className = "audit-item";
    const icon = document.createElement("span");
    icon.className = "audit-symbol";
    icon.textContent = "•";
    const text = document.createElement("div");
    const heading = document.createElement("h3");
    heading.textContent = label;
    const detail = document.createElement("p");
    detail.textContent = value;
    text.append(heading, detail);
    const badge = document.createElement("span");
    badge.className = "audit-state ok";
    badge.textContent = "LOCAL";
    card.append(icon, text, badge);
    grid.append(card);
  });
  recordTool();
}

document.getElementById("auditHeaders").addEventListener("click", renderHeaderAudit);
document.getElementById("derivePasswordHash").addEventListener("click", derivePasswordHash);
document.getElementById("runConnectionCheck").addEventListener("click", runConnectionDiagnostics);
