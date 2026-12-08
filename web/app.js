"use strict";

const API_KEY = "cve_triage_api_url";
const els = {
  apiUrl: document.getElementById("apiUrl"),
  demoMode: document.getElementById("demoMode"),
  chips: document.getElementById("chips"),
  form: document.getElementById("triageForm"),
  query: document.getElementById("query"),
  submitBtn: document.getElementById("submitBtn"),
  modeNote: document.getElementById("modeNote"),
  status: document.getElementById("status"),
  results: document.getElementById("results"),
  resultMeta: document.getElementById("resultMeta"),
  answer: document.getElementById("answer"),
  sources: document.getElementById("sources"),
};

let SAMPLES = {}; // normalized query -> result

// ---------- utilities ----------
function norm(s) { return (s || "").trim().toLowerCase(); }

function lsGet(k) { try { return localStorage.getItem(k); } catch { return null; } }
function lsSet(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } }

function escapeHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// Minimal, safe markdown: escape first, then headings / bold / code / lists.
function mdToHtml(md) {
  const inline = (t) => t
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");
  let html = "", list = null;
  const closeList = () => { if (list) { html += `</${list}>`; list = null; } };
  for (const raw of escapeHtml(md || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) { closeList(); continue; }
    let m;
    if ((m = line.match(/^#{2,}\s+(.*)/))) { closeList(); html += `<h3>${inline(m[1])}</h3>`; }
    else if ((m = line.match(/^#\s+(.*)/))) { closeList(); html += `<h2>${inline(m[1])}</h2>`; }
    else if ((m = line.match(/^[-*]\s+(.*)/))) { if (list !== "ul") { closeList(); html += "<ul>"; list = "ul"; } html += `<li>${inline(m[1])}</li>`; }
    else if ((m = line.match(/^\d+\.\s+(.*)/))) { if (list !== "ol") { closeList(); html += "<ol>"; list = "ol"; } html += `<li>${inline(m[1])}</li>`; }
    else { closeList(); html += `<p>${inline(line)}</p>`; }
  }
  closeList();
  return html;
}

// ---------- rendering ----------
function setStatus(msg, isError) {
  if (!msg) { els.status.hidden = true; return; }
  els.status.hidden = false;
  els.status.className = "status" + (isError ? " error" : "");
  els.status.innerHTML = msg;
}

function renderResult(result, source) {
  els.results.hidden = false;
  const score = result.top_score == null ? "" :
    `<span class="pill">top rerank ${Number(result.top_score).toFixed(2)}</span>`;
  const origin = source === "live"
    ? '<span class="pill live">live API</span>'
    : '<span class="pill sample">precomputed sample</span>';
  els.resultMeta.innerHTML = origin + score;

  if (result.no_match) {
    els.answer.innerHTML = "<p>No matching CVE or ATT&CK technique was found with sufficient confidence for this input.</p>";
    els.sources.innerHTML = "";
    return;
  }

  els.answer.innerHTML = mdToHtml(result.answer || "");

  const sources = result.sources || [];
  if (!sources.length) { els.sources.innerHTML = ""; return; }
  const rows = sources.map((s) => {
    const sev = s.doc_type === "technique" ? "technique" : (s.severity || "");
    const badge = sev ? `<span class="badge ${escapeHtml(sev)}">${escapeHtml(sev)}</span>` : "";
    const rs = s.rerank_score == null ? "" : `<span class="sscore">rerank ${Number(s.rerank_score).toFixed(2)}</span>`;
    return `<div class="source">
      <span class="sid">${escapeHtml(s.id)}</span>
      ${badge}
      <span class="sname">${escapeHtml(s.name || "")}</span>
      ${rs}
    </div>`;
  }).join("");
  els.sources.innerHTML = `<div class="sources"><h3>Sources (${sources.length})</h3>${rows}</div>`;
}

// ---------- data sources ----------
function sampleFor(query) { return SAMPLES[norm(query)] || null; }

async function callApi(base, query) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 30000);
  try {
    const res = await fetch(base.replace(/\/$/, "") + "/triage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query }),
      signal: ctrl.signal,
    });
    if (!res.ok) throw new Error("HTTP " + res.status);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

// ---------- flow ----------
async function handleSubmit(query) {
  const base = els.apiUrl.value.trim();
  const demo = els.demoMode.checked || !base;

  els.submitBtn.disabled = true;
  els.results.hidden = true;

  try {
    if (demo) {
      const s = sampleFor(query);
      if (s) { setStatus(null); renderResult(s, "sample"); }
      else setStatus("Demo mode only has precomputed results. Pick a sample query above, or add an API endpoint.", true);
      return;
    }

    setStatus('<span class="spinner"></span> Querying the triage API&hellip; (first call after idle can take a few seconds)');
    try {
      const data = await callApi(base, query);
      setStatus(null);
      renderResult(data, "live");
    } catch (err) {
      const s = sampleFor(query);
      if (s) { setStatus("API unavailable — showing a precomputed sample for this query.", false); renderResult(s, "sample"); }
      else setStatus("API request failed (" + escapeHtml(String(err.message || err)) + ") and no precomputed sample exists for this query.", true);
    }
  } finally {
    els.submitBtn.disabled = false;
  }
}

function renderChips() {
  const items = Object.values(SAMPLES);
  els.chips.innerHTML = "";
  for (const r of items) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip";
    btn.textContent = r.query;
    btn.addEventListener("click", () => { els.query.value = r.query; handleSubmit(r.query); });
    els.chips.appendChild(btn);
  }
}

function updateModeNote() {
  const demo = els.demoMode.checked || !els.apiUrl.value.trim();
  els.modeNote.textContent = demo ? "Demo mode (sample data)" : "Live API";
}

async function init() {
  const savedUrl = lsGet(API_KEY);
  if (savedUrl) els.apiUrl.value = savedUrl;
  els.apiUrl.addEventListener("input", () => { lsSet(API_KEY, els.apiUrl.value.trim()); updateModeNote(); });
  els.demoMode.addEventListener("change", updateModeNote);

  els.form.addEventListener("submit", (e) => {
    e.preventDefault();
    const q = els.query.value.trim();
    if (q) handleSubmit(q);
  });

  try {
    const res = await fetch("samples.json");
    const data = await res.json();
    for (const item of data.samples || []) SAMPLES[norm(item.query)] = item.result;
    renderChips();
  } catch {
    els.chips.innerHTML = '<span class="mode-note">Sample data unavailable.</span>';
  }

  updateModeNote();
}

init();
