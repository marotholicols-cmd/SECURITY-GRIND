const state = {
  score: 0,
  toolsRun: 0,
  currentView: "overview",
};

const safeGet = (key, fallback) => {
  try { return JSON.parse(localStorage.getItem(key)) ?? fallback; }
  catch { return fallback; }
};

const safeSet = (key, value) => {
  try { localStorage.setItem(key, JSON.stringify(value)); }
  catch { showToast("Storage is unavailable in this browser."); }
};

function showToast(message) {
  const toast = document.getElementById("toast");
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove("show"), 2600);
}

function openView(viewId) {
  const view = document.getElementById(viewId);
  if (!view) return;
  document.querySelectorAll(".view").forEach(el => el.classList.remove("active"));
  view.classList.add("active");
  document.querySelectorAll(".nav-item").forEach(el => el.classList.toggle("active", el.dataset.view === viewId));
  state.currentView = viewId;
  document.getElementById("sidebar").classList.remove("open");
  document.getElementById("menuButton").setAttribute("aria-expanded", "false");
  if (viewId === "metrics") loadUsageMetrics();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

async function syncProfileActivity() {
  const notice = document.getElementById("profileTrackingNotice");
  try {
    const response = await fetch("/api/activity", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Activity sync failed (${response.status}).`);
    notice.hidden = true;
  } catch (error) {
    notice.textContent = `Profile tracking is not active: ${error.message} Follow the profile setup guide in supabase/ADMIN_SETUP.md.`;
    notice.hidden = false;
  }
}

async function loadUsageMetrics() {
  const status = document.getElementById("metricsStatus");
  status.classList.remove("error");
  status.textContent = "Loading protected usage counts…";
  try {
    const response = await fetch("/api/metrics", { credentials: "same-origin", cache: "no-store" });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Metrics request failed (${response.status}).`);
    document.getElementById("metricProfiles").textContent = result.totalProfiles;
    document.getElementById("metricActive").textContent = result.activeUsers;
    status.textContent = "Counts refresh on demand. Active = last five minutes.";
  } catch (error) {
    status.textContent = error.message;
    status.classList.add("error");
  }
}

function recordTool() {
  state.toolsRun += 1;
  safeSet("grindersProgress", { toolsRun: state.toolsRun });
  updateProgress();
}

function updateProgress() {
  document.getElementById("defenseScore").textContent = state.score;
  document.getElementById("scorePercent").textContent = `${state.score}%`;
  document.getElementById("scoreRing").style.setProperty("--score", state.score);
  document.getElementById("scoreProgress").style.width = `${state.score}%`;
  document.getElementById("toolsRun").textContent = state.toolsRun;
  document.getElementById("readinessText").textContent =
    state.score >= 100 ? "All checklist items marked complete. Keep reviewing them regularly." :
    `${Math.round(state.score / 20)} of 5 checklist items complete. This is a checklist, not a security rating.`;
}

function analyzeUrl(raw) {
  const output = document.getElementById("urlResult");
  let url;
  try {
    url = new URL(/^[a-z][a-z\d+\-.]*:/i.test(raw) ? raw : `https://${raw}`);
  } catch {
    output.className = "result-empty bad";
    output.innerHTML = "<div class='result-icon'>×</div><h3>Invalid URL</h3><p>Enter a complete domain or web address.</p>";
    return;
  }

  let risk = 0;
  const flags = [];
  const host = url.hostname.toLowerCase();
  if (url.protocol !== "https:") { risk += 35; flags.push("The link does not use HTTPS."); }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) { risk += 45; flags.push("The destination uses a raw IP address."); }
  if (url.username || url.password) { risk += 40; flags.push("The URL contains embedded credentials."); }
  if (/(?:paypa1|paypai|arnazon|amaz0n|g00gle|faceb00k|micr0soft|app1e)/.test(host)) { risk += 45; flags.push("The domain resembles a brand with altered characters."); }
  if (/(?:bit\.ly|tinyurl|t\.co|cutt\.ly|is\.gd)/.test(host)) { risk += 20; flags.push("A URL shortener hides the real destination."); }
  if (host.includes("xn--")) { risk += 35; flags.push("The domain uses punycode and may be visually deceptive."); }
  if (host.split(".").length > 4) { risk += 15; flags.push("The domain has an unusually long subdomain chain."); }
  if (/(?:login|verify|secure|update|wallet|signin)/.test(url.pathname.toLowerCase()) && url.protocol !== "https:") {
    risk += 20; flags.push("A sensitive action appears on an insecure connection.");
  }
  risk = Math.min(100, risk);
  const score = 100 - risk;
  const level = score >= 80 ? "Low risk" : score >= 50 ? "Review carefully" : "High risk";
  const tone = score >= 80 ? "good" : "bad";
  output.className = `result-empty ${tone}`;
  output.innerHTML = `
    <div class="risk-details">
      <h3>${level} — ${score}/100</h3>
      <p><strong>Host:</strong> ${escapeHtml(host)}</p>
      ${flags.length ? `<ul>${flags.map(flag => `<li>${escapeHtml(flag)}</li>`).join("")}</ul>` : "<p>No common deception patterns were found.</p>"}
    </div>`;
  recordTool();
}

function escapeHtml(value) {
  const div = document.createElement("div");
  div.textContent = value;
  return div.innerHTML;
}

function generatePassword() {
  const length = Number(document.getElementById("passwordLength").value);
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";
  const values = new Uint32Array(length);
  crypto.getRandomValues(values);
  const password = Array.from(values, value => alphabet[value % alphabet.length]).join("");
  let pool = 26 + 26 + 10 + 32;
  const entropy = Math.round(length * Math.log2(pool));
  document.getElementById("generatedPassword").textContent = password;
  document.getElementById("strengthBar").style.width = `${Math.min(100, Math.round(entropy / 1.28))}%`;
  document.getElementById("entropyOutput").textContent = `Estimated entropy: ${entropy} bits — Strong for general account use`;
  recordTool();
  showToast("Strong password generated locally.");
}

function scanScam() {
  const text = document.getElementById("scamText").value.trim();
  const output = document.getElementById("scamResult");
  if (!text) {
    showToast("Paste a message to scan.");
    document.getElementById("scamText").focus();
    return;
  }
  const patterns = [
    [/otp|one-time|verification code|password/i, "Requests a secret code or password"],
    [/urgent|immediately|within \d+\s*(minute|hour)|act now/i, "Creates artificial urgency"],
    [/won|winner|prize|lottery|free money/i, "Promises an unexpected prize or payment"],
    [/gift card|crypto|bitcoin|investment/i, "Uses a payment or investment lure"],
    [/account (?:blocked|suspended)|verify now|click here/i, "Claims an account needs immediate action"],
    [/send money|bank details|refund|tax fee/i, "Requests money or financial information"],
  ];
  const flags = [];
  patterns.forEach(([regex, label]) => { if (regex.test(text)) flags.push(label); });
  if (flags.length >= 3) {
    output.className = "result-empty bad";
  } else if (flags.length) {
    output.className = "result-empty bad";
  } else {
    output.className = "result-empty good";
  }
  output.innerHTML = `
    <div class="risk-details">
      <h3>${flags.length >= 3 ? "Likely scam" : flags.length ? "Suspicious message" : "No common scam patterns"}</h3>
      ${flags.length ? `<ul>${flags.map(flag => `<li>${escapeHtml(flag)}</li>`).join("")}</ul>` : "<p>No urgent, financial, or secret-sharing language was detected. Unusual links should still be checked.</p>"}
    </div>`;
  recordTool();
}

async function hashFile(file) {
  if (!file) return;
  const output = document.getElementById("hashResult");
  output.className = "result-empty";
  output.innerHTML = "<div class='result-icon'>#</div><h3>Calculating SHA-256…</h3><p>Large files may take a moment.</p>";
  try {
    const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
    const hash = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
    output.className = "result-empty good";
    output.innerHTML = `
      <div class="risk-details">
        <h3>SHA-256 complete</h3>
        <p><strong>File:</strong> ${escapeHtml(file.name)}<br><strong>Size:</strong> ${formatBytes(file.size)}</p>
        <p><code style="color:var(--mint);word-break:break-all">${hash}</code></p>
      </div>`;
    recordTool();
  } catch {
    output.className = "result-empty bad";
    output.innerHTML = "<div class='result-icon'>×</div><h3>Unable to read file</h3><p>Try a smaller file or a different browser.</p>";
  }
}

function formatBytes(bytes) {
  if (!bytes) return "0 bytes";
  const units = ["bytes", "KB", "MB", "GB"];
  const size = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / (1024 ** size)).toFixed(size ? 1 : 0)} ${units[size]}`;
}

async function deriveKey(passphrase, salt) {
  const base = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 150000, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptVault() {
  const passphrase = document.getElementById("vaultPass").value;
  const note = document.getElementById("vaultNote").value;
  if (!passphrase || !note) {
    showToast("Add a passphrase and note.");
    return;
  }
  try {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(passphrase, salt);
    const cipher = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      new TextEncoder().encode(note)
    );
    localStorage.setItem("grindersVault", JSON.stringify({
      salt: Array.from(salt),
      iv: Array.from(iv),
      data: Array.from(new Uint8Array(cipher)),
    }));
    document.getElementById("vaultPass").value = "";
    document.getElementById("vaultNote").value = "";
    document.getElementById("vaultStatus").textContent = "Vault encrypted";
    document.getElementById("vaultResult").textContent = "AES-256-GCM data is saved in this browser.";
    recordTool();
  } catch {
    showToast("Encryption is not available in this browser.");
  }
}

async function decryptVault() {
  const passphrase = document.getElementById("vaultPass").value;
  const raw = localStorage.getItem("grindersVault");
  if (!passphrase) { showToast("Enter the vault passphrase."); return; }
  if (!raw) { showToast("There is no saved vault."); return; }
  try {
    const payload = JSON.parse(raw);
    const key = await deriveKey(passphrase, new Uint8Array(payload.salt));
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: new Uint8Array(payload.iv) },
      key,
      new Uint8Array(payload.data)
    );
    document.getElementById("vaultNote").value = new TextDecoder().decode(plain);
    document.getElementById("vaultStatus").textContent = "Vault decrypted";
    document.getElementById("vaultResult").textContent = "The note is visible in the text field.";
    document.getElementById("vaultPass").value = "";
    recordTool();
  } catch {
    document.getElementById("vaultStatus").textContent = "Decryption failed";
    document.getElementById("vaultResult").textContent = "The passphrase is incorrect or the vault was changed.";
  }
}

function runPrivacyAudit() {
  const secure = location.protocol === "https:" || ["localhost", "127.0.0.1", "::1"].includes(location.hostname);
  const items = [
    { index: 0, state: navigator.onLine ? "OK" : "OFFLINE", tone: navigator.onLine ? "ok" : "warn", detail: navigator.onLine ? "Network available" : "Working offline" },
    { index: 1, state: navigator.doNotTrack === "1" ? "ON" : "CHECK", tone: navigator.doNotTrack === "1" ? "ok" : "warn", detail: navigator.doNotTrack === "1" ? "Do Not Track requested" : "Browser setting not confirmed" },
    { index: 2, state: navigator.webdriver ? "WARN" : "OK", tone: navigator.webdriver ? "warn" : "ok", detail: navigator.webdriver ? "Automation detected" : "No automation flag detected" },
    { index: 3, state: secure ? "OK" : "CHECK", tone: secure ? "ok" : "warn", detail: secure ? "HTTPS or trusted localhost" : "Use HTTPS outside local development" },
  ];
  const cards = document.querySelectorAll(".audit-item");
  items.forEach(item => {
    cards[item.index].querySelector(".audit-state").textContent = item.state;
    cards[item.index].querySelector(".audit-state").className = `audit-state ${item.tone}`;
    cards[item.index].querySelector("p").textContent = item.detail;
  });
  recordTool();
  showToast("Privacy audit complete.");
}

function updateChecklist() {
  const checked = [];
  for (let i = 1; i <= 5; i++) {
    if (document.getElementById(`check${i}`).checked) checked.push(i);
  }
  document.getElementById("checklistCount").textContent = checked.length;
  state.score = Math.round((checked.length / 5) * 100);
  safeSet("grindersChecklist", checked);
  updateProgress();
}

function loadChecklist() {
  const saved = safeGet("grindersChecklist", []);
  saved.forEach(index => {
    const checkbox = document.getElementById(`check${index}`);
    if (checkbox) checkbox.checked = true;
  });
  updateChecklist();
  const progress = safeGet("grindersProgress", null);
  if (progress) {
    state.toolsRun = progress.toolsRun || 0;
  }
  updateProgress();
}

function updateClock() {
  document.getElementById("currentTime").textContent =
    new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const hour = new Date().getHours();
  document.getElementById("daypart").textContent = hour < 12 ? "morning" : hour < 18 ? "afternoon" : "evening";
}

document.querySelectorAll(".nav-item").forEach(button => {
  button.addEventListener("click", () => openView(button.dataset.view));
});
document.querySelectorAll("[data-view-action]").forEach(button => {
  button.addEventListener("click", () => openView(button.dataset.viewAction));
});

document.getElementById("menuButton").addEventListener("click", event => {
  const sidebar = document.getElementById("sidebar");
  sidebar.classList.toggle("open");
  event.currentTarget.setAttribute("aria-expanded", sidebar.classList.contains("open"));
});

document.getElementById("toolSearch").addEventListener("input", event => {
  const query = event.target.value.toLowerCase().trim();
  if (query && state.currentView !== "library") openView("library");
});

document.getElementById("scanLink").addEventListener("click", () => analyzeUrl(document.getElementById("urlInput").value.trim()));
document.getElementById("urlInput").addEventListener("keydown", event => {
  if (event.key === "Enter") analyzeUrl(event.currentTarget.value.trim());
});
document.getElementById("passwordLength").addEventListener("input", event => {
  document.getElementById("lengthValue").textContent = `${event.target.value} characters`;
});
document.getElementById("forgePassword").addEventListener("click", generatePassword);
document.getElementById("copyPassword").addEventListener("click", async () => {
  const password = document.getElementById("generatedPassword").textContent;
  if (!password.includes("•")) {
    await navigator.clipboard.writeText(password);
    showToast("Password copied.");
  }
});
document.getElementById("scanScam").addEventListener("click", scanScam);
document.getElementById("runPrivacyAudit").addEventListener("click", runPrivacyAudit);
document.getElementById("fileInput").addEventListener("change", event => hashFile(event.target.files[0]));
document.getElementById("encryptVault").addEventListener("click", encryptVault);
document.getElementById("decryptVault").addEventListener("click", decryptVault);
document.getElementById("clearVault").addEventListener("click", () => {
  localStorage.removeItem("grindersVault");
  document.getElementById("vaultStatus").textContent = "No saved vault";
  document.getElementById("vaultResult").textContent = "Your note will be encrypted on this device only.";
  showToast("Saved vault cleared.");
});

const dropZone = document.getElementById("dropZone");
["dragenter", "dragover"].forEach(type => dropZone.addEventListener(type, event => {
  event.preventDefault();
  dropZone.style.borderColor = "#69e3ad";
}));
["dragleave", "drop"].forEach(type => dropZone.addEventListener(type, event => {
  event.preventDefault();
  dropZone.style.borderColor = "";
}));
dropZone.addEventListener("drop", event => hashFile(event.dataTransfer.files[0]));

const modal = document.getElementById("checklistModal");
document.getElementById("checklistButton").addEventListener("click", () => {
  modal.classList.add("open");
  modal.setAttribute("aria-hidden", "false");
});
document.getElementById("closeChecklist").addEventListener("click", () => {
  modal.classList.remove("open");
  modal.setAttribute("aria-hidden", "true");
});
modal.addEventListener("click", event => {
  if (event.target === modal) document.getElementById("closeChecklist").click();
});
for (let i = 1; i <= 5; i++) document.getElementById(`check${i}`).addEventListener("change", updateChecklist);
document.getElementById("saveChecklist").addEventListener("click", () => {
  updateChecklist();
  document.getElementById("closeChecklist").click();
  showToast("Defense checklist saved.");
});

document.getElementById("refreshMetrics").addEventListener("click", loadUsageMetrics);
window.addEventListener("grinders:authenticated", () => {
  void syncProfileActivity();
  if (!state.activityInterval) {
    state.activityInterval = setInterval(() => {
      if (document.body.classList.contains("authenticated")) void syncProfileActivity();
    }, 60_000);
  }
});

loadChecklist();
updateClock();
setInterval(updateClock, 30000);
window.GrindersApp = { openView };
