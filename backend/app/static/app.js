const form = document.getElementById("scanForm");
const sourceFile = document.getElementById("sourceFile");
const languageSelect = document.getElementById("languageSelect");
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
const codePreview = document.getElementById("codePreview");
const pdfExportBtn = document.getElementById("pdfExportBtn");
const refreshHistory = document.getElementById("refreshHistory");

let currentScan = null;

const severityOrder = ["Critical", "High", "Medium", "Low", "Info"];
const severityColors = {
  Critical: "var(--critical)",
  High: "var(--high)",
  Medium: "var(--medium)",
  Low: "var(--low)",
  Info: "var(--info)",
};

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function setMessage(message, isError = false) {
  scanMessage.textContent = message;
  scanMessage.style.color = isError ? "#b42318" : "var(--muted)";
}

function truncateFilename(name, maxLen = 42) {
  if (!name || name.length <= maxLen) return name || "-";
  return `${name.slice(0, maxLen - 3)}...`;
}

function shortText(value, maxLen = 220) {
  const text = String(value || "");
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 3)}...`;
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
    severityPie.style.background = "conic-gradient(#ced8d8 0deg 360deg)";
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
  scannedFile.textContent = truncateFilename(summary.filename);
  scannedFile.title = summary.filename;

  const severityPairs = severityOrder.map((name) => [name, summary.severity[name] || 0]);
  renderBars(severityBars, severityPairs, (label) => severityColors[label] || "#7a8a8f");
  renderSeverityPie(summary.severity);

  renderBars(cweBars, summary.top_cwe || [], () => "#0f766e");
  renderBars(owaspBars, summary.top_owasp || [], () => "#2f4f4f");
}

function renderFindings(payload) {
  const findings = payload.findings || [];
  findingsBody.innerHTML = "";

  if (!findings.length) {
    findingsBody.innerHTML = `<tr><td colspan="7" class="history-meta">No findings detected.</td></tr>`;
    return;
  }

  findings.forEach((item) => {
    const llmFix = item.llm_resolution
      ? escapeHtml(shortText(item.llm_resolution, 220))
      : "";
    const llmModel = item.llm_model ? escapeHtml(item.llm_model) : "";
    const llmStatus = item.llm_status ? escapeHtml(item.llm_status) : "";
    const llmRationale = item.llm_rationale ? escapeHtml(shortText(item.llm_rationale, 180)) : "";
    const mlFix = item.ml_resolution
      ? escapeHtml(shortText(item.ml_resolution, 220))
      : "ML remediation unavailable for this finding.";
    const mlConfidence = Number(item.ml_confidence || 0).toFixed(2);
    const mlReference = item.ml_reference ? ` | Ref: ${escapeHtml(item.ml_reference)}` : "";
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
          <strong>${escapeHtml(item.title)}</strong><br />
          <span class="history-meta"><strong>Rule fix:</strong> ${escapeHtml(item.recommendation)}</span><br />
          ${
            llmFix
              ? `<span class="llm-tip"><strong>LLM fix${llmModel ? ` (${llmModel})` : ""}:</strong> ${llmFix}${llmStatus ? ` | ${llmStatus}` : ""}${llmRationale ? `<br /><em>${llmRationale}</em>` : ""}</span><br />`
              : ""
          }
          <span class="ml-tip"><strong>ML fix (${mlConfidence}):</strong> ${mlFix}${mlReference}</span>
        </td>
        <td><code>${escapeHtml(item.snippet)}</code></td>
      </tr>
    `,
    );
  });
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

function setPdfLink(scanId) {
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
  currentScan = payload;
  renderSummary(payload);
  renderFindings(payload);
  renderCodePreview(payload);
  setPdfLink(payload.scan_id);
}

async function loadScan(scanId) {
  const response = await fetch(`/api/scans/${scanId}`);
  if (!response.ok) {
    throw new Error("Failed to load scan details");
  }
  const payload = await response.json();
  renderScan(payload);
  setMessage(`Loaded scan #${payload.scan_id}`);
}

function formatTime(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString();
}

async function loadHistory() {
  const response = await fetch("/api/scans");
  if (!response.ok) {
    historyList.innerHTML = `<p class="history-meta">Could not fetch scan history.</p>`;
    return;
  }
  const data = await response.json();
  const items = data.items || [];

  if (!items.length) {
    historyList.innerHTML = `<p class="history-meta">No scans yet. Upload a file to begin.</p>`;
    return;
  }

  historyList.innerHTML = "";
  items.forEach((item) => {
    const block = document.createElement("div");
    block.className = "history-item";
    block.innerHTML = `
      <div>
        <strong>#${item.id} ${escapeHtml(item.filename)}</strong>
        <div class="history-meta">${escapeHtml(item.language)} | Files: ${item.files_scanned || 1} | Findings: ${item.total_findings} | Risk: ${item.risk_score} | ${escapeHtml(formatTime(item.scanned_at))}</div>
      </div>
      <button type="button">Open</button>
    `;
    const btn = block.querySelector("button");
    btn.addEventListener("click", () => {
      loadScan(item.id).catch((err) => setMessage(err.message, true));
    });
    historyList.appendChild(block);
  });
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = sourceFile.files[0];
  if (!file) {
    setMessage("Choose a file to scan.", true);
    return;
  }

  const formData = new FormData();
  formData.append("file", file);
  if (languageSelect.value) {
    formData.append("language", languageSelect.value);
  }

  try {
    setMessage("Scanning file...");
    const response = await fetch("/api/scan", {
      method: "POST",
      body: formData,
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Scan failed.");
    }

    renderScan(data);
    await loadHistory();
    setMessage(`Scan #${data.scan_id} completed.`);
  } catch (error) {
    setMessage(error.message || "Scan failed.", true);
  }
});

refreshHistory.addEventListener("click", () => {
  loadHistory().catch((err) => setMessage(err.message, true));
});

setPdfLink(null);
loadHistory().catch((err) => setMessage(err.message, true));
