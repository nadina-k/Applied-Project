const THEME_KEY = "sast_theme";
const severityOrder = ["Critical", "High", "Medium", "Low", "Info"];
const severityColors = {
  Critical: "var(--critical)",
  High: "var(--high)",
  Medium: "var(--medium)",
  Low: "var(--low)",
  Info: "var(--info)",
};

const state = {
  currentUser: null,
  currentScan: null,
  selectedFile: null,
  scanTicker: null,
  scanTickIndex: 0,
  authMode: "login",
  scanAbortController: null,
};

const themeToggle = document.getElementById("themeToggle");
const themeLabel = document.getElementById("themeLabel");
const authShell = document.getElementById("authShell");
const workspace = document.getElementById("workspace");
const userBadge = document.getElementById("userBadge");
const logoutBtn = document.getElementById("logoutBtn");

const authForm = document.getElementById("authForm");
const authUsername = document.getElementById("authUsername");
const authPassword = document.getElementById("authPassword");
const authModeTitle = document.getElementById("authModeTitle");
const authModeHint = document.getElementById("authModeHint");
const authSubmitText = document.getElementById("authSubmitText");
const authSubmitIcon = document.getElementById("authSubmitIcon");
const authModeToggle = document.getElementById("authModeToggle");
const authMessage = document.getElementById("authMessage");

const navScan = document.getElementById("navScan");
const navAdmin = document.getElementById("navAdmin");
const scanView = document.getElementById("scanView");
const adminView = document.getElementById("adminView");
const backToScan = document.getElementById("backToScan");

const form = document.getElementById("scanForm");
const dropZone = document.getElementById("dropZone");
const sourceFile = document.getElementById("sourceFile");
const selectedFile = document.getElementById("selectedFile");
const sourceCode = document.getElementById("sourceCode");
const codeFilename = document.getElementById("codeFilename");
const languageSelect = document.getElementById("languageSelect");
const runScanBtn = document.getElementById("runScanBtn");
const stopScanBtn = document.getElementById("stopScanBtn");
const scanProgress = document.getElementById("scanProgress");
const scanProgressText = document.getElementById("scanProgressText");
const scanMessage = document.getElementById("scanMessage");

const totalFindings = document.getElementById("totalFindings");
const riskScore = document.getElementById("riskScore");
const scannedLanguage = document.getElementById("scannedLanguage");
const scannedFiles = document.getElementById("scannedFiles");
const scannedFile = document.getElementById("scannedFile");
const severityBars = document.getElementById("severityBars");
const severityPie = document.getElementById("severityPie");
const severityLegend = document.getElementById("severityLegend");
const cweBars = document.getElementById("cweBars");
const owaspBars = document.getElementById("owaspBars");
const findingsBody = document.querySelector("#findingsTable tbody");
const historyList = document.getElementById("historyList");
const historyOwnerFilter = document.getElementById("historyOwnerFilter");
const codePreview = document.getElementById("codePreview");
const pdfExportBtn = document.getElementById("pdfExportBtn");
const refreshHistory = document.getElementById("refreshHistory");

const createUserForm = document.getElementById("createUserForm");
const adminNewUsername = document.getElementById("adminNewUsername");
const adminNewPassword = document.getElementById("adminNewPassword");
const adminRoleSelect = document.getElementById("adminRoleSelect");
const roleFieldWrapper = document.getElementById("roleFieldWrapper");
const usersTableBody = document.querySelector("#usersTable tbody");
const adminMessage = document.getElementById("adminMessage");

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function shortText(value, maxLen = 220) {
  const text = String(value || "");
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 3)}...`;
}

function truncateFilename(name, maxLen = 56) {
  if (!name || name.length <= maxLen) return name || "-";
  return `${name.slice(0, maxLen - 3)}...`;
}

function setMessage(message, isError = false) {
  if (!scanMessage) return;
  scanMessage.textContent = message;
  scanMessage.classList.toggle("error", isError);
}

function setAdminMessage(message, isError = false) {
  if (!adminMessage) return;
  adminMessage.textContent = message;
  adminMessage.classList.toggle("error", isError);
}

function setAuthMessage(message, isError = false) {
  if (!authMessage) return;
  authMessage.textContent = message;
  authMessage.classList.toggle("error", isError);
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem(THEME_KEY, theme);
  const label = theme === "dark" ? "Light Mode" : "Dark Mode";
  if (themeLabel) {
    themeLabel.textContent = label;
  } else if (themeToggle) {
    themeToggle.textContent = label;
  }
}

function initTheme() {
  const saved = localStorage.getItem(THEME_KEY);
  if (saved === "dark" || saved === "light") {
    applyTheme(saved);
    return;
  }
  applyTheme("light");
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      ...(options.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...(options.headers || {}),
    },
  });

  let data = {};
  try {
    data = await response.json();
  } catch (_err) {
    data = {};
  }

  if (!response.ok) {
    const message = data.detail || "Request failed.";
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }

  return data;
}

function isSuperAdmin() {
  return state.currentUser?.role === "superadmin";
}

function isAdminUser() {
  return state.currentUser?.role === "admin" || isSuperAdmin();
}

function showAuthOnly() {
  if (authShell) authShell.classList.remove("hidden");
  if (workspace) workspace.classList.add("hidden");
  if (userBadge) userBadge.classList.add("hidden");
  if (logoutBtn) logoutBtn.classList.add("hidden");
  if (navAdmin) navAdmin.classList.add("hidden");
  state.currentUser = null;
  setAuthMode("login");
  setAuthMessage("Sign in to continue.");
}

function showWorkspace() {
  if (!state.currentUser) return;
  if (authShell) authShell.classList.add("hidden");
  if (workspace) workspace.classList.remove("hidden");
  if (userBadge) {
    userBadge.classList.remove("hidden");
    userBadge.textContent = `${state.currentUser.username} (${state.currentUser.role})`;
  }
  if (logoutBtn) logoutBtn.classList.remove("hidden");

  if (isAdminUser()) {
    if (navAdmin) navAdmin.classList.remove("hidden");
  } else {
    if (navAdmin) navAdmin.classList.add("hidden");
  }

  if (roleFieldWrapper) roleFieldWrapper.classList.toggle("hidden", !isSuperAdmin());
  if (historyOwnerFilter) historyOwnerFilter.classList.toggle("hidden", !isSuperAdmin());

  showScanView();
}

function showScanView() {
  if (navScan) navScan.classList.add("active");
  if (navAdmin) navAdmin.classList.remove("active");
  if (scanView) scanView.classList.remove("hidden");
  if (adminView) adminView.classList.add("hidden");
}

function showAdminView() {
  if (!isAdminUser()) return;
  if (navScan) navScan.classList.remove("active");
  if (navAdmin) navAdmin.classList.add("active");
  if (scanView) scanView.classList.add("hidden");
  if (adminView) adminView.classList.remove("hidden");
}

function setSelectedFile(file) {
  state.selectedFile = file || null;
  if (selectedFile) {
    selectedFile.textContent = file ? truncateFilename(file.name, 80) : "No file selected";
  }
}

function setScanning(active) {
  if (runScanBtn) {
    runScanBtn.disabled = active;
    runScanBtn.classList.toggle("loading", active);
  }
  if (stopScanBtn) {
    stopScanBtn.classList.toggle("hidden", !active);
    stopScanBtn.disabled = !active;
  }
  if (scanProgress) scanProgress.classList.toggle("hidden", !active);

  const steps = [
    "Parsing input and matching rules.",
    "Evaluating CWE and OWASP mapping.",
    "Scoring severity and preparing report data.",
  ];

  if (active) {
    state.scanTickIndex = 0;
    if (scanProgressText) scanProgressText.textContent = steps[state.scanTickIndex];
    state.scanTicker = window.setInterval(() => {
      state.scanTickIndex = (state.scanTickIndex + 1) % steps.length;
      if (scanProgressText) scanProgressText.textContent = steps[state.scanTickIndex];
    }, 900);
  } else if (state.scanTicker) {
    window.clearInterval(state.scanTicker);
    state.scanTicker = null;
  }
}

function renderBars(container, pairs, colorResolver) {
  container.innerHTML = "";
  const maxVal = Math.max(1, ...pairs.map(([, count]) => Number(count) || 0));

  if (!pairs.length) {
    container.innerHTML = `<p class="history-meta">No data yet.</p>`;
    return;
  }

  pairs.forEach(([label, count]) => {
    const safeLabel = escapeHtml(label);
    const safeCount = Number(count) || 0;
    const width = Math.max(2, Math.round((safeCount / maxVal) * 100));
    const color = colorResolver(label);

    container.insertAdjacentHTML(
      "beforeend",
      `
      <div class="bar-row">
        <span>${safeLabel}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${width}%;background:${color};"></div></div>
        <strong>${safeCount}</strong>
      </div>
    `,
    );
  });
}

function renderSeverityPie(severity) {
  const entries = severityOrder.map((level) => [level, Number(severity[level] || 0)]);
  const total = entries.reduce((sum, [, value]) => sum + value, 0);

  if (total === 0) {
    severityPie.style.background = "conic-gradient(var(--bar-track) 0deg 360deg)";
    severityLegend.innerHTML = `<span class="history-meta">No findings yet.</span>`;
    return;
  }

  let cursor = 0;
  const slices = [];
  entries.forEach(([level, count]) => {
    if (!count) return;
    const deg = (count / total) * 360;
    const next = cursor + deg;
    slices.push(`${severityColors[level]} ${cursor.toFixed(2)}deg ${next.toFixed(2)}deg`);
    cursor = next;
  });
  severityPie.style.background = `conic-gradient(${slices.join(",")})`;

  severityLegend.innerHTML = entries
    .filter(([, count]) => count > 0)
    .map(
      ([level, count]) => `
      <div class="legend-item">
        <span class="legend-key">
          <span class="legend-dot" style="background:${severityColors[level]}"></span>
          ${escapeHtml(level)}
        </span>
        <strong>${count}</strong>
      </div>
    `,
    )
    .join("");
}

function renderSummary(payload) {
  const summary = payload.summary;
  totalFindings.textContent = summary.total_findings;
  riskScore.textContent = summary.risk_score;
  scannedLanguage.textContent = summary.language;
  scannedFiles.textContent = summary.files_scanned || 1;
  scannedFile.textContent = truncateFilename(summary.filename, 100);
  scannedFile.title = summary.filename;

  const severityPairs = severityOrder.map((name) => [name, summary.severity[name] || 0]);
  renderBars(severityBars, severityPairs, (label) => severityColors[label] || "#7a8a8f");
  renderSeverityPie(summary.severity);

  renderBars(cweBars, summary.top_cwe || [], () => "var(--accent)");
  renderBars(owaspBars, summary.top_owasp || [], () => "var(--accent-2)");
}

function highlightSnippet(snippet, column) {
  if (!snippet) return "";
  const safeSnippet = String(snippet);
  const start = Math.max(0, Math.min(safeSnippet.length - 1, (Number(column) || 1) - 1));
  let end = start;
  while (end < safeSnippet.length && /[A-Za-z0-9_.]/.test(safeSnippet[end])) {
    end += 1;
  }
  if (end <= start) {
    end = Math.min(safeSnippet.length, start + 1);
  }

  return `${escapeHtml(safeSnippet.slice(0, start))}<mark>${escapeHtml(
    safeSnippet.slice(start, end),
  )}</mark>${escapeHtml(safeSnippet.slice(end))}`;
}

function renderCodePreview(payload) {
  const findings = (payload.findings || []).slice(0, 12);
  if (!findings.length) {
    codePreview.textContent = "No vulnerable lines to preview yet.";
    return;
  }

  const previewHtml = findings
    .map((item) => {
      const location = `L${item.line_number}:${item.column_number}`;
      const header = `<span class="preview-meta">[${escapeHtml(item.severity)} | ${escapeHtml(
        item.cwe_id,
      )} | ${escapeHtml(item.source_path || payload.filename)} | ${escapeHtml(location)}]</span>`;
      const code = highlightSnippet(item.snippet, item.column_number);
      return `<span class="preview-line">${header}\n${code}</span>`;
    })
    .join("\n");

  codePreview.innerHTML = previewHtml;
}

function renderFindings(payload) {
  const findings = payload.findings || [];
  findingsBody.innerHTML = "";

  if (!findings.length) {
    findingsBody.innerHTML = `<tr><td colspan="7" class="history-meta">No findings detected.</td></tr>`;
    return;
  }

  findings.forEach((item) => {
    const mlFix = item.ml_resolution
      ? escapeHtml(shortText(item.ml_resolution, 180))
      : "ML fix unavailable for this finding.";
    const mlConfidence = Number(item.ml_confidence || 0).toFixed(2);
    const mlRefText = item.ml_reference ? ` | Ref: ${escapeHtml(String(item.ml_reference))}` : "";
    const rawLlmFix = String(item.llm_resolution || "").trim();
    const hasLlmFix = rawLlmFix !== "" && !rawLlmFix.toLowerCase().startsWith("llm fix unavailable");
    const llmFix = hasLlmFix ? escapeHtml(shortText(rawLlmFix, 180)) : "";
    const llmConfidence = Number(item.llm_confidence || 0).toFixed(2);
    const llmRefText = item.llm_reference ? ` | Ref: ${escapeHtml(String(item.llm_reference))}` : "";
    const llmActionText = hasLlmFix ? "Regenerate Code Fix" : "Generate Code Fix";
    const llmHtml = hasLlmFix
      ? `<span class="llm-tip"><strong>LLM fix (${llmConfidence}):</strong> ${llmFix}${llmRefText}</span><br />`
      : "";
    const detailUrl = `/finding?scan_id=${encodeURIComponent(payload.scan_id)}&finding_id=${encodeURIComponent(
      item.finding_id,
    )}`;

    findingsBody.insertAdjacentHTML(
      "beforeend",
      `
      <tr>
        <td><span class="badge ${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span></td>
        <td>${escapeHtml(item.cwe_id)}</td>
        <td>${escapeHtml(item.owasp_category)}</td>
        <td>${escapeHtml(item.source_path || payload.filename)}</td>
        <td>${item.line_number}:${item.column_number}</td>
        <td>
          <a class="finding-link" href="${detailUrl}">${escapeHtml(item.title)}</a><br />
          <span class="history-meta"><strong>Rule fix:</strong> ${escapeHtml(item.recommendation)}</span><br />
          <span class="ml-tip"><strong>ML fix (${mlConfidence}):</strong> ${mlFix}${mlRefText}</span><br />
          ${llmHtml}
          <button class="small-btn llm-generate-btn" type="button" data-scan-id="${payload.scan_id}" data-finding-id="${
            item.finding_id
          }">${llmActionText}</button>
        </td>
        <td><code>${escapeHtml(item.snippet)}</code></td>
      </tr>
    `,
    );
  });
}

function setPdfLink(scanId) {
  if (!pdfExportBtn) return;
  if (!scanId) {
    pdfExportBtn.classList.add("disabled");
    pdfExportBtn.setAttribute("aria-disabled", "true");
    pdfExportBtn.href = "#";
    return;
  }
  pdfExportBtn.classList.remove("disabled");
  pdfExportBtn.setAttribute("aria-disabled", "false");
  pdfExportBtn.href = `/api/scans/${scanId}/report.pdf`;
}

function renderScan(payload) {
  state.currentScan = payload;
  renderSummary(payload);
  renderFindings(payload);
  renderCodePreview(payload);
  setPdfLink(payload.scan_id);
}

function formatTime(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString();
}

function populateHistoryOwnerFilter(users) {
  if (!isSuperAdmin() || !historyOwnerFilter) return;
  historyOwnerFilter.innerHTML = `<option value="all">All Users</option>`;
  users
    .slice()
    .sort((a, b) => String(a.username).localeCompare(String(b.username)))
    .forEach((user) => {
      historyOwnerFilter.insertAdjacentHTML(
        "beforeend",
        `<option value="${user.id}">${escapeHtml(user.username)}</option>`,
      );
    });
}

async function loadHistory() {
  let url = "/api/scans";
  if (isSuperAdmin() && historyOwnerFilter.value && historyOwnerFilter.value !== "all") {
    url += `?user_id=${encodeURIComponent(historyOwnerFilter.value)}`;
  }

  const data = await fetchJson(url);
  const items = data.items || [];

  if (!items.length) {
    historyList.innerHTML = `<p class="history-meta">No scans yet for this view.</p>`;
    return;
  }

  historyList.innerHTML = "";
  items.forEach((item) => {
    const owner = isSuperAdmin() ? ` | Owner: ${escapeHtml(item.owner_username)}` : "";
    const block = document.createElement("div");
    block.className = "history-item";
    block.innerHTML = `
      <div>
        <strong>#${item.id} ${escapeHtml(truncateFilename(item.filename, 72))}</strong>
        <div class="history-meta">${escapeHtml(item.language)} | Files: ${item.files_scanned || 1} | Findings: ${item.total_findings} | Risk: ${item.risk_score}${owner}</div>
        <div class="history-meta">${escapeHtml(formatTime(item.scanned_at))}</div>
      </div>
      <button type="button">Open</button>
    `;
    const btn = block.querySelector("button");
    btn.addEventListener("click", async () => {
      try {
        const payload = await fetchJson(`/api/scans/${item.id}`);
        renderScan(payload);
        setMessage(`Loaded scan #${item.id}`);
      } catch (error) {
        setMessage(error.message || "Failed to load scan.", true);
      }
    });
    historyList.appendChild(block);
  });
}

async function loadUsers() {
  if (!isAdminUser()) {
    usersTableBody.innerHTML = "";
    return;
  }

  const data = await fetchJson("/api/admin/users");
  const users = data.items || [];

  usersTableBody.innerHTML = "";
  users.forEach((user) => {
    const canDelete = user.role !== "superadmin" && user.id !== state.currentUser.id;
    const canRoleEdit = isSuperAdmin() && user.role !== "superadmin";

    usersTableBody.insertAdjacentHTML(
      "beforeend",
      `
      <tr>
        <td>${escapeHtml(user.username)}</td>
        <td>
          ${
            canRoleEdit
              ? `<select class="role-select" data-user-id="${user.id}">
                  <option value="user" ${user.role === "user" ? "selected" : ""}>user</option>
                  <option value="admin" ${user.role === "admin" ? "selected" : ""}>admin</option>
                </select>`
              : escapeHtml(user.role)
          }
        </td>
        <td>${Number(user.scan_count || 0)}</td>
        <td>
          <button class="small-btn" type="button" data-delete-id="${user.id}" ${canDelete ? "" : "disabled"}>Delete</button>
        </td>
      </tr>
    `,
    );
  });

  if (isSuperAdmin()) {
    populateHistoryOwnerFilter(users);
  }
}

async function refreshWorkspaceData() {
  await loadHistory();
  if (isAdminUser()) {
    await loadUsers();
  }
}

async function handleAuthSuccess(user) {
  state.currentUser = user;
  showWorkspace();
  setPdfLink(null);
  try {
    await refreshWorkspaceData();
  } catch (error) {
    setMessage(error.message || "Signed in, but failed to load dashboard data.", true);
  }
  setMessage(`Welcome ${user.username}. Ready to scan.`);
}

async function bootSession() {
  try {
    const data = await fetchJson("/api/auth/me");
    await handleAuthSuccess(data.user);
  } catch (_error) {
    showAuthOnly();
    setPdfLink(null);
  }
}

function setAuthMode(mode) {
  state.authMode = mode === "signup" ? "signup" : "login";
  if (!authModeTitle || !authModeHint || !authSubmitText || !authSubmitIcon || !authModeToggle) return;
  if (state.authMode === "signup") {
    authModeTitle.innerHTML = `<svg class="icon"><use href="#i-userplus"></use></svg>Create Account`;
    authModeHint.textContent = "Create a new account to keep your own scan history.";
    authSubmitText.textContent = "Create Account";
    authSubmitIcon.innerHTML = `<use href="#i-userplus"></use>`;
    authModeToggle.textContent = "Already have an account? Sign in";
    authPassword.setAttribute("autocomplete", "new-password");
  } else {
    authModeTitle.innerHTML = `<svg class="icon"><use href="#i-login"></use></svg>Sign In`;
    authModeHint.textContent = "Use your account to access your private scan history.";
    authSubmitText.textContent = "Sign In";
    authSubmitIcon.innerHTML = `<use href="#i-login"></use>`;
    authModeToggle.textContent = "Need an account? Create one";
    authPassword.setAttribute("autocomplete", "current-password");
  }
}

if (authForm) {
  authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const endpoint = state.authMode === "signup" ? "/api/auth/signup" : "/api/auth/login";
  const failure = state.authMode === "signup" ? "Signup failed." : "Login failed.";
  const progress = state.authMode === "signup" ? "Creating account..." : "Signing in...";

  try {
    setAuthMessage(progress);
    const data = await fetchJson(endpoint, {
      method: "POST",
      body: JSON.stringify({ username: authUsername.value, password: authPassword.value }),
    });
    authForm.reset();
    setAuthMessage(
      state.authMode === "signup" ? "Account created successfully. Redirecting..." : "Signed in. Redirecting...",
    );
    await handleAuthSuccess(data.user);
  } catch (error) {
    setAuthMessage(error.message || failure, true);
  }
});
}

if (authModeToggle) {
  authModeToggle.addEventListener("click", () => {
    setAuthMode(state.authMode === "login" ? "signup" : "login");
    setAuthMessage(state.authMode === "signup" ? "Create a new account to continue." : "Sign in to continue.");
  });
}

if (logoutBtn) {
  logoutBtn.addEventListener("click", async () => {
  try {
    await fetchJson("/api/auth/logout", { method: "POST" });
  } catch (_error) {
    // ignore
  }
  showAuthOnly();
  state.currentScan = null;
  setSelectedFile(null);
  setPdfLink(null);
  setMessage("Signed out.");
});
}

if (themeToggle) {
  themeToggle.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme") || "light";
    applyTheme(current === "dark" ? "light" : "dark");
  });
}

if (navScan) navScan.addEventListener("click", showScanView);
if (navAdmin) {
  navAdmin.addEventListener("click", async () => {
  showAdminView();
  try {
    await loadUsers();
  } catch (error) {
    setAdminMessage(error.message || "Failed to load users.", true);
  }
});
}
if (backToScan) backToScan.addEventListener("click", showScanView);

if (sourceFile) {
  sourceFile.addEventListener("change", () => {
  const file = sourceFile.files[0];
  setSelectedFile(file || null);
});
}

if (dropZone && sourceFile) {
  dropZone.addEventListener("click", () => sourceFile.click());
  dropZone.addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    sourceFile.click();
  }
});

["dragenter", "dragover"].forEach((name) => {
  dropZone.addEventListener(name, (event) => {
    event.preventDefault();
    dropZone.classList.add("drag-over");
  });
});
["dragleave", "drop"].forEach((name) => {
  dropZone.addEventListener(name, (event) => {
    event.preventDefault();
    dropZone.classList.remove("drag-over");
  });
});

dropZone.addEventListener("drop", (event) => {
  const file = event.dataTransfer?.files?.[0];
  if (!file) return;
  const dt = new DataTransfer();
  dt.items.add(file);
  sourceFile.files = dt.files;
  setSelectedFile(file);
});
}

if (form) {
  form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!state.currentUser) {
    setMessage("Please sign in first.", true);
    return;
  }

  const pastedCode = (sourceCode.value || "").trim();
  if (!state.selectedFile && !pastedCode) {
    setMessage("Drop/select a file or paste code to scan.", true);
    return;
  }

  const formData = new FormData();
  if (state.selectedFile) {
    formData.append("file", state.selectedFile);
  } else {
    formData.append("code", pastedCode);
    formData.append("code_filename", (codeFilename.value || "snippet.py").trim());
  }

  if (languageSelect.value) {
    formData.append("language", languageSelect.value);
  }

  try {
    state.scanAbortController = new AbortController();
    setScanning(true);
    setMessage("Running scan...");

    const response = await fetch("/api/scan", {
      method: "POST",
      body: formData,
      signal: state.scanAbortController.signal,
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Scan failed.");
    }

    renderScan(data);
    await loadHistory();
    setMessage(`Scan #${data.scan_id} completed.`);
  } catch (error) {
    if (error && error.name === "AbortError") {
      setMessage("Scan stopped.");
    } else {
      setMessage(error.message || "Scan failed.", true);
    }
    if (error.status === 401) showAuthOnly();
  } finally {
    state.scanAbortController = null;
    setScanning(false);
  }
});
}

if (stopScanBtn) {
  stopScanBtn.addEventListener("click", () => {
    if (state.scanAbortController) {
      state.scanAbortController.abort();
      setMessage("Stopping scan...");
    }
  });
}

if (findingsBody) {
  findingsBody.addEventListener("click", async (event) => {
    const generateBtn = event.target.closest("button.llm-generate-btn");
    if (!generateBtn) return;

    const scanId = Number(generateBtn.dataset.scanId);
    const findingId = Number(generateBtn.dataset.findingId);
    if (!scanId || !findingId) return;

    const originalText = generateBtn.textContent;
    generateBtn.disabled = true;
    generateBtn.textContent = "Generating...";

    try {
      await fetchJson(`/api/scans/${scanId}/findings/${findingId}/llm-fix`, { method: "POST" });
      const refreshed = await fetchJson(`/api/scans/${scanId}`);
      renderScan(refreshed);
      setMessage(`Generated code-specific fix for finding #${findingId}.`);
    } catch (error) {
      setMessage(error.message || "Failed to generate code-specific fix.", true);
      generateBtn.disabled = false;
      generateBtn.textContent = originalText;
    }
  });
}

if (refreshHistory) {
  refreshHistory.addEventListener("click", async () => {
  try {
    await loadHistory();
    setMessage("History refreshed.");
  } catch (error) {
    setMessage(error.message || "Failed to refresh history.", true);
  }
});
}

if (historyOwnerFilter) {
  historyOwnerFilter.addEventListener("change", () => {
    loadHistory().catch((error) => setMessage(error.message || "Failed to filter history.", true));
  });
}

if (createUserForm) {
  createUserForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!isAdminUser()) {
    setAdminMessage("Admin access required.", true);
    return;
  }

  const role = isSuperAdmin() ? adminRoleSelect.value : "user";
  try {
    await fetchJson("/api/admin/users", {
      method: "POST",
      body: JSON.stringify({
        username: adminNewUsername.value,
        password: adminNewPassword.value,
        role,
      }),
    });
    createUserForm.reset();
    if (!isSuperAdmin()) adminRoleSelect.value = "user";
    await refreshWorkspaceData();
    setAdminMessage("User created.");
  } catch (error) {
    setAdminMessage(error.message || "Failed to create user.", true);
  }
});
}

if (usersTableBody) {
  usersTableBody.addEventListener("click", async (event) => {
  const deleteButton = event.target.closest("button[data-delete-id]");
  if (!deleteButton) return;

  const userId = Number(deleteButton.dataset.deleteId);
  if (!userId) return;

  try {
    await fetchJson(`/api/admin/users/${userId}`, { method: "DELETE" });
    await refreshWorkspaceData();
    setAdminMessage("User removed.");
  } catch (error) {
    setAdminMessage(error.message || "Failed to remove user.", true);
  }
});
}

if (usersTableBody) {
  usersTableBody.addEventListener("change", async (event) => {
  const roleSelect = event.target.closest(".role-select");
  if (!roleSelect) return;

  const userId = Number(roleSelect.dataset.userId);
  if (!userId) return;

  try {
    await fetchJson(`/api/admin/users/${userId}/role`, {
      method: "PATCH",
      body: JSON.stringify({ role: roleSelect.value }),
    });
    await refreshWorkspaceData();
    setAdminMessage("User role updated.");
  } catch (error) {
    setAdminMessage(error.message || "Failed to update role.", true);
  }
});
}

setPdfLink(null);
initTheme();
setAuthMode("login");
bootSession().catch(() => showAuthOnly());
