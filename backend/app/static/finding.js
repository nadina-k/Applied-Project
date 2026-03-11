const THEME_KEY = "sast_theme";

const detailTitle = document.getElementById("detailTitle");
const detailMeta = document.getElementById("detailMeta");
const detailSnippet = document.getElementById("detailSnippet");
const detailFixes = document.getElementById("detailFixes");
const detailMessage = document.getElementById("detailMessage");

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function applyThemeFromStorage() {
  const saved = localStorage.getItem(THEME_KEY);
  if (saved === "dark" || saved === "light") {
    document.documentElement.setAttribute("data-theme", saved);
  }
}

function setMessage(message, isError = false) {
  detailMessage.textContent = message;
  detailMessage.classList.toggle("error", isError);
}

async function fetchJson(url) {
  const response = await fetch(url);
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.detail || "Request failed.");
  }
  return data;
}

function highlightSnippet(snippet, column) {
  const source = String(snippet || "");
  if (!source) return "";
  const start = Math.max(0, Math.min(source.length - 1, (Number(column) || 1) - 1));
  let end = start;
  while (end < source.length && /[A-Za-z0-9_.]/.test(source[end])) {
    end += 1;
  }
  if (end <= start) {
    end = Math.min(source.length, start + 1);
  }

  return `${escapeHtml(source.slice(0, start))}<mark>${escapeHtml(source.slice(start, end))}</mark>${escapeHtml(
    source.slice(end),
  )}`;
}

function renderDetail(payload) {
  const finding = payload.finding;
  const scan = payload.scan;

  detailTitle.textContent = `[${finding.severity}] ${finding.title}`;
  detailMeta.innerHTML = `
    <div class="meta-chip"><strong>CWE:</strong> ${escapeHtml(finding.cwe_id)} - ${escapeHtml(finding.cwe_name)}</div>
    <div class="meta-chip"><strong>OWASP:</strong> ${escapeHtml(finding.owasp_category)}</div>
    <div class="meta-chip"><strong>Location:</strong> ${escapeHtml(finding.source_path || scan.filename)} @ ${finding.line_number}:${finding.column_number}</div>
    <div class="meta-chip"><strong>Scan:</strong> #${scan.scan_id} (${escapeHtml(scan.language)})</div>
    <div class="meta-chip"><strong>Owner:</strong> ${escapeHtml(scan.owner_username)}</div>
    <div class="meta-chip"><strong>Rule ID:</strong> ${escapeHtml(finding.rule_id)}</div>
  `;

  detailSnippet.innerHTML = highlightSnippet(finding.snippet, finding.column_number);

  const mlConfidence = Number(finding.ml_confidence || 0).toFixed(2);
  const llmConfidence = Number(finding.llm_confidence || 0).toFixed(2);
  const rawLlmFix = String(finding.llm_resolution || "").trim();
  const hasLlmFix = rawLlmFix !== "" && !rawLlmFix.toLowerCase().startsWith("llm fix unavailable");
  const llmFixBlock = hasLlmFix
    ? `<p><strong>LLM Fix (${llmConfidence}):</strong> ${escapeHtml(rawLlmFix)}</p>`
    : "";

  detailFixes.innerHTML = `
    <p><strong>ML Fix (${mlConfidence}):</strong> ${escapeHtml(finding.ml_resolution || "ML fix unavailable for this finding.")}</p>
    ${llmFixBlock}
    <p><strong>Rule Fix:</strong> ${escapeHtml(finding.recommendation || "-")}</p>
    <p><strong>Source:</strong> ${escapeHtml(finding.llm_reference || finding.ml_reference || finding.source || "dataset rule")}</p>
  `;
}

async function init() {
  applyThemeFromStorage();
  const params = new URLSearchParams(window.location.search);
  const scanId = Number(params.get("scan_id"));
  const findingId = Number(params.get("finding_id"));

  if (!scanId || !findingId) {
    setMessage("Missing scan_id or finding_id in URL.", true);
    return;
  }

  try {
    await fetchJson("/api/auth/me");
    const payload = await fetchJson(`/api/scans/${scanId}/findings/${findingId}`);
    renderDetail(payload);
    setMessage("Loaded vulnerability details.");
  } catch (error) {
    setMessage(error.message || "Failed to load details.", true);
  }
}

init().catch((error) => setMessage(error.message || "Failed to initialize detail page.", true));
