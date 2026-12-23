/* =====================================================================
   PRIVATAR Frontend Logic
   Connects strictly to real Flask backend APIs — zero fake/mock results.
   ===================================================================== */

const EXAMPLES = {
  personal:
    "My name is Priya Sharma and my email is priya.sharma@example.com. Please draft a trip itinerary to Bengaluru and call me on +91 98765 43210.",
  secrets:
    "Can you debug this script? John Doe lives in Austin, uses API key sk-DemoTestKey1234567890abcdef, Aadhaar 2345 6789 0123, and PAN ABCDE1234F.",
  python:
    "Explain how decorators work in Python using Flask and Docker, and compare REST APIs in Java and JavaScript on Linux.",
  followup:
    "Also remind Priya Sharma at priya.sharma@example.com before her Bengaluru flight, or reach her on +91 98765 43210.",
};

const state = {
  activeConversationId: "",
  latestResult: null,
  showOriginals: false,
  llmConfigured: false,
};

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

function el(id) {
  return document.getElementById(id);
}

function escapeHtml(text) {
  return String(text ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function showToast(message) {
  const toast = el("toast");
  toast.textContent = message;
  toast.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => toast.classList.add("hidden"), 2800);
}

function sensitivityClass(level) {
  const lower = String(level || "LOW").toLowerCase();
  if (["low", "medium", "high", "critical"].includes(lower)) return lower;
  return "low";
}

function riskColor(score) {
  if (score >= 0.85) return "#F43F5E";
  if (score >= 0.65) return "#F97316";
  if (score >= 0.35) return "#F59E0B";
  return "#10B981";
}

// ---------------------------------------------------------------------------
// Navigation
// ---------------------------------------------------------------------------

function switchView(viewName) {
  document.querySelectorAll(".view").forEach((section) => {
    section.classList.toggle("active", section.id === `view-${viewName}`);
  });
  document.querySelectorAll(".nav-tab").forEach((tab) => {
    tab.classList.toggle("active", tab.dataset.nav === viewName);
  });
  if (viewName === "audit") {
    loadAuditLogs();
  } else if (viewName === "overview") {
    loadSystemStatus();
  } else if (viewName === "workspace") {
    loadConversations();
  }
  window.scrollTo({ top: 0, behavior: "smooth" });
}

// ---------------------------------------------------------------------------
// Workflow step indicator
// ---------------------------------------------------------------------------

function setWorkflowStates(stageMap) {
  document.querySelectorAll(".wf-step").forEach((node) => {
    const key = node.dataset.stage;
    const raw = (stageMap[key] || "IDLE").toUpperCase();
    const stateLabel = node.querySelector(".wf-state");

    node.classList.remove("state-running", "state-done", "state-local", "state-blocked");
    stateLabel.textContent = raw.replaceAll("_", " ");

    if (raw === "RUNNING") node.classList.add("state-running");
    else if (raw === "COMPLETE" || raw === "APPROVED" || raw === "SENT" || raw === "READY")
      node.classList.add("state-done");
    else if (raw === "LOCAL_ONLY") node.classList.add("state-local");
    else if (raw === "BLOCKED") node.classList.add("state-blocked");
  });
}

// ---------------------------------------------------------------------------
// Live System Status
// ---------------------------------------------------------------------------

async function loadSystemStatus() {
  try {
    const res = await fetch("/api/status");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    const pillDot = document.querySelector("#navStatusPill .status-dot");
    pillDot.className = "status-dot dot-ok";
    const llmMode = data.llm?.configured ? "External LLM Ready" : "Online · Local Mode";
    el("navStatusText").textContent = llmMode;

    state.llmConfigured = Boolean(data.llm?.configured);

    el("statAnalyses").textContent = data.stats.total_analyses;
    el("statEntities").textContent = data.stats.total_entities_protected;
    el("statVerdicts").textContent = `${data.stats.approved_count} / ${data.stats.blocked_count}`;
    el("statLlmMode").textContent = state.llmConfigured ? "Configured" : "Local Only";
    el("statLlmSub").textContent = state.llmConfigured
      ? `Provider: ${data.llm.provider}`
      : "No external API key set";

    el("cardGateModel").textContent = `Model: ${data.modules.privacy_gate.model}`;
    el("cardAvatarCount").textContent = `Encrypted mappings: ${data.modules.virtual_avatar.encrypted_mappings}`;
    const taLoaded = data.modules.trust_anchor.model_loaded ? "loaded" : "loads on first check";
    el("cardAnchorModel").textContent = `Model: ${data.modules.trust_anchor.model} (${taLoaded})`;

    const list = el("moduleStatusList");
    list.innerHTML = [
      {
        name: "Privacy Gate",
        ok: data.modules.privacy_gate.ready,
        detail: `${data.modules.privacy_gate.engine} · ${data.modules.privacy_gate.entity_types.length} entity types`,
      },
      {
        name: "Virtual Avatar",
        ok: data.modules.virtual_avatar.ready,
        detail: `${data.modules.virtual_avatar.engine}`,
      },
      {
        name: "Trust Anchor",
        ok: data.modules.trust_anchor.ready && !data.modules.trust_anchor.model_error,
        detail: `${data.modules.trust_anchor.model} · min similarity ${data.modules.trust_anchor.min_similarity_threshold}`,
      },
    ]
      .map(
        (m) => `
      <div class="ms-item">
        <strong>
          <span>${escapeHtml(m.name)}</span>
          <span class="badge ${m.ok ? "badge-low" : "badge-critical"}">${m.ok ? "READY" : "CHECK"}</span>
        </strong>
        <span class="muted">${escapeHtml(m.detail)}</span>
      </div>`
      )
      .join("");
  } catch (err) {
    const pillDot = document.querySelector("#navStatusPill .status-dot");
    pillDot.className = "status-dot dot-error";
    el("navStatusText").textContent = "Backend Offline";
  }
}

// ---------------------------------------------------------------------------
// Conversations
// ---------------------------------------------------------------------------

async function loadConversations() {
  try {
    const res = await fetch("/api/conversations");
    if (!res.ok) return;
    const data = await res.json();
    const select = el("conversationSelect");
    const current = state.activeConversationId;

    select.innerHTML = `<option value="">Auto-create new session</option>`;
    for (const conv of data.conversations || []) {
      const opt = document.createElement("option");
      opt.value = conv.id;
      opt.textContent = `${conv.title} (${conv.mapping_count} maps)`;
      if (conv.id === current) opt.selected = true;
      select.appendChild(opt);
    }
  } catch (_err) {
    // Non-fatal UI refresh failure.
  }
}

async function createNewConversation() {
  try {
    const res = await fetch("/api/conversations", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    if (!res.ok) throw new Error("Could not create session");
    const data = await res.json();
    state.activeConversationId = data.conversation_id;
    await loadConversations();
    el("conversationSelect").value = data.conversation_id;
    showToast(`Started session ${data.conversation_id}`);
  } catch (err) {
    showToast("Failed to create conversation session.");
  }
}

async function deleteActiveConversation() {
  const convId = el("conversationSelect").value || state.activeConversationId;
  if (!convId) {
    showToast("No active session selected to erase.");
    return;
  }
  if (!window.confirm(`Erase session "${convId}" and all its encrypted mappings from SQLite?`)) {
    return;
  }
  try {
    const res = await fetch(`/api/conversations/${encodeURIComponent(convId)}`, {
      method: "DELETE",
    });
    if (!res.ok) throw new Error("Erase failed");
    state.activeConversationId = "";
    state.latestResult = null;
    await loadConversations();
    await loadSystemStatus();
    el("resultsContainer").classList.add("hidden");
    el("emptyResults").classList.remove("hidden");
    setWorkflowStates({});
    showToast(`Erased session ${convId} securely.`);
  } catch (err) {
    showToast("Could not erase conversation.");
  }
}

// ---------------------------------------------------------------------------
// Analysis & Rendering
// ---------------------------------------------------------------------------

function buildHighlightedOriginal(text, entities) {
  if (!entities || entities.length === 0) {
    return escapeHtml(text);
  }
  const sorted = [...entities].sort((a, b) => a.start - b.start);
  let cursor = 0;
  let html = "";
  for (const ent of sorted) {
    html += escapeHtml(text.slice(cursor, ent.start));
    const cls = sensitivityClass(ent.sensitivity);
    html += `<span class="entity-hl hl-${cls}" title="${escapeHtml(ent.entity_type)} (${escapeHtml(ent.sensitivity)})">${escapeHtml(
      text.slice(ent.start, ent.end)
    )}</span>`;
    cursor = ent.end;
  }
  html += escapeHtml(text.slice(cursor));
  return html;
}

function renderPrivacyGate(pg, processingMs) {
  const highest = pg.highest_sensitivity || "NONE";
  const highestBadge = el("pgHighestBadge");
  highestBadge.textContent = highest === "NONE" ? "NO PII" : highest;
  highestBadge.className = `badge ${highest === "NONE" ? "badge-low" : `badge-${sensitivityClass(highest)}`}`;
  el("pgTimingBadge").textContent = `${processingMs} ms`;

  // Radial gauge (circumference = 2 * pi * 50 = 314.16)
  const score = Number(pg.risk_score || 0);
  const arc = el("riskGaugeArc");
  const circumference = 314.16;
  arc.style.strokeDashoffset = String(circumference * (1 - Math.max(0, Math.min(1, score))));
  arc.style.stroke = riskColor(score);
  el("pgRiskScore").textContent = score.toFixed(3);
  el("pgEntityTotal").textContent = pg.entity_count;

  // Category bar chart
  const chart = el("pgCategoryChart");
  const counts = pg.entity_counts || {};
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) {
    chart.innerHTML = `<p class="muted" style="margin:0;font-size:0.86rem;">No sensitive entity categories detected in this prompt.</p>`;
  } else {
    const maxVal = entries[0][1];
    chart.innerHTML = entries
      .map(
        ([type, count]) => `
      <div class="bar-row">
        <span class="bar-label">${escapeHtml(type)}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${(count / maxVal) * 100}%"></div></div>
        <span class="bar-count">${count}</span>
      </div>`
      )
      .join("");
  }

  // Highlighted original vs sanitized preview
  el("pgOriginalHighlighted").innerHTML = buildHighlightedOriginal(
    pg.original_text || "",
    pg.entities || []
  );
  el("pgSanitizedPreview").textContent = pg.redacted_preview || "";

  // Entities table
  const tbody = el("pgEntityTableBody");
  if (!pg.entities || pg.entities.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No sensitive entities detected.</td></tr>`;
    return;
  }

  tbody.innerHTML = pg.entities
    .map((ent) => {
      const pct = Math.round(Number(ent.score || 0) * 100);
      const cls = sensitivityClass(ent.sensitivity);
      return `
      <tr>
        <td class="mono">${escapeHtml(ent.text)}</td>
        <td><span class="badge badge-neutral">${escapeHtml(ent.entity_type)}</span></td>
        <td>
          <div class="conf-wrap">
            <div class="conf-bar"><span style="width:${pct}%"></span></div>
            <span class="mono" style="font-size:0.78rem;">${Number(ent.score).toFixed(2)}</span>
          </div>
        </td>
        <td><span class="badge badge-${cls}">${escapeHtml(ent.sensitivity)}</span></td>
        <td class="muted">${escapeHtml(ent.recognizer_name)}</td>
      </tr>`;
    })
    .join("");
}

function renderVirtualAvatar(va) {
  el("vaNewBadge").textContent = `${va.new_count} NEW`;
  el("vaReusedBadge").textContent = `${va.reused_count} REUSED`;
  el("vaProtectedPreview").textContent = va.protected_text || "";

  const tbody = el("vaReplacementTableBody");
  if (!va.replacements || va.replacements.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No replacements needed — prompt contains no detected sensitive entities.</td></tr>`;
    return;
  }

  tbody.innerHTML = va.replacements
    .map((rep) => {
      const originalCell = state.showOriginals
        ? `<span class="mono">${escapeHtml(rep.original_value)}</span>`
        : `<span class="masked-pill">••••••••</span>`;
      const cls = sensitivityClass(rep.sensitivity);
      const consBadge = rep.reused
        ? `<span class="badge badge-cyan">REUSED</span>`
        : `<span class="badge badge-violet">NEW</span>`;
      return `
      <tr>
        <td><span class="badge badge-neutral">${escapeHtml(rep.entity_type)}</span></td>
        <td>${originalCell}</td>
        <td class="mono" style="color:#a5f3fc;">${escapeHtml(rep.fake_value)}</td>
        <td>${consBadge}</td>
        <td><span class="badge badge-${cls}">${escapeHtml(rep.sensitivity)}</span></td>
      </tr>`;
    })
    .join("");
}

function renderTrustAnchor(ta, llmStatus) {
  const verdictPill = el("taVerdictPill");
  verdictPill.textContent = ta.decision;
  verdictPill.className = `verdict-pill ${ta.approved ? "verdict-approved" : "verdict-blocked"}`;

  // Semantic similarity
  el("taSimilarityEngine").textContent = ta.similarity_engine;
  el("taSimilarityThreshold").textContent = `Threshold: ≥ ${Number(ta.min_similarity_threshold).toFixed(2)} (${ta.embedding_model})`;
  if (ta.semantic_similarity === null || ta.semantic_similarity === undefined) {
    el("taSimilarityValue").textContent = "UNAVAILABLE";
    el("taSimilarityBar").style.width = "0%";
  } else {
    const sim = Number(ta.semantic_similarity);
    el("taSimilarityValue").textContent = `${sim.toFixed(4)} (${(sim * 100).toFixed(1)}%)`;
    el("taSimilarityBar").style.width = `${Math.max(0, Math.min(100, sim * 100))}%`;
  }

  // Leakage score
  const leak = Number(ta.leakage_score || 0);
  el("taLeakageValue").textContent = leak.toFixed(3);
  el("taLeakageBar").style.width = `${Math.max(0, Math.min(100, leak * 100))}%`;
  el("taLeakSummary").textContent = `${ta.original_leak_count} original · ${ta.untracked_entity_count} residual`;
  el("taLeakageThreshold").textContent = `Allowed: ≤ ${Number(ta.max_leakage_threshold).toFixed(3)}`;

  // Checks list
  el("taChecksList").innerHTML = (ta.checks || [])
    .map(
      (chk) => `
    <div class="check-item ${chk.passed ? "pass" : "fail"}">
      <div class="check-title">
        <span class="check-icon">${chk.passed ? "✓" : "✕"}</span>
        <span>${escapeHtml(chk.label)}</span>
      </div>
      <div class="check-detail">${escapeHtml(chk.detail)}</div>
    </div>`
    )
    .join("");

  // Reasons
  const reasons = ta.reasons || [];
  el("taReasonsBox").innerHTML = `<ul>${reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>`;

  // Dispatch Gate state
  const checkbox = el("consentCheckbox");
  const sendBtn = el("sendLlmBtn");
  const modeBadge = el("dispatchModeBadge");
  const lockReason = el("dispatchLockReason");
  const responseBox = el("dispatchResponseBox");

  responseBox.classList.add("hidden");
  responseBox.innerHTML = "";
  checkbox.checked = false;

  const isConfigured = Boolean(llmStatus?.configured);
  modeBadge.textContent = isConfigured ? `EXTERNAL · ${llmStatus.provider.toUpperCase()}` : "LOCAL MODE ONLY";
  modeBadge.className = `badge ${isConfigured ? "badge-cyan" : "badge-neutral"}`;

  if (!ta.approved) {
    checkbox.disabled = true;
    sendBtn.disabled = true;
    lockReason.textContent = "Submission locked: Trust Anchor BLOCKED this prompt.";
  } else {
    checkbox.disabled = false;
    sendBtn.disabled = true;
    lockReason.textContent = isConfigured
      ? "Tick consent box to transmit protected prompt."
      : "No API key set — you can preview the exact safe outbound payload after consenting.";
  }
}

async function runAnalyze() {
  const prompt = el("promptInput").value.trim();
  const errorBox = el("workspaceError");
  errorBox.classList.add("hidden");

  if (!prompt) {
    errorBox.textContent = "Please enter a prompt before clicking Analyze Privacy.";
    errorBox.classList.remove("hidden");
    return;
  }

  const analyzeBtn = el("analyzeBtn");
  const spinner = el("analyzeSpinner");
  const label = el("analyzeBtnLabel");
  analyzeBtn.disabled = true;
  spinner.classList.remove("hidden");
  label.textContent = "Analyzing…";

  setWorkflowStates({
    user_prompt: "COMPLETE",
    privacy_gate: "RUNNING",
    virtual_avatar: "RUNNING",
    trust_anchor: "RUNNING",
    external_llm: "IDLE",
  });

  try {
    const convId = el("conversationSelect").value || state.activeConversationId || null;
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt, conversation_id: convId }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `Request failed (HTTP ${res.status})`);
    }

    state.latestResult = data;
    state.activeConversationId = data.conversation_id;

    el("emptyResults").classList.add("hidden");
    el("resultsContainer").classList.remove("hidden");

    setWorkflowStates(data.workflow);
    renderPrivacyGate(data.privacy_gate, data.processing_ms);
    renderVirtualAvatar(data.virtual_avatar);
    renderTrustAnchor(data.trust_anchor, data.llm_status);

    await loadConversations();
    el("conversationSelect").value = data.conversation_id;
    await loadSystemStatus();

    showToast(`Trust Anchor: ${data.trust_anchor.decision}`);
  } catch (err) {
    errorBox.textContent = err.message || "Unexpected error while analyzing prompt.";
    errorBox.classList.remove("hidden");
    setWorkflowStates({ user_prompt: "COMPLETE", privacy_gate: "BLOCKED" });
  } finally {
    analyzeBtn.disabled = false;
    spinner.classList.add("hidden");
    label.textContent = "Analyze Privacy";
  }
}

async function handleSendToLlm() {
  if (!state.latestResult) return;
  const consented = el("consentCheckbox").checked;
  const sendBtn = el("sendLlmBtn");
  const responseBox = el("dispatchResponseBox");

  sendBtn.disabled = true;
  responseBox.classList.remove("hidden");
  responseBox.innerHTML = `<span class="muted">Checking Trust Anchor authorization…</span>`;

  try {
    const res = await fetch("/api/send-llm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        analysis_token: state.latestResult.analysis_token,
        user_consent: consented,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      responseBox.innerHTML = `<strong style="color:#fda4af;">Blocked:</strong> ${escapeHtml(
        data.message || data.error || "Dispatch rejected."
      )}`;
      return;
    }

    const previewJson = data.outbound_payload_preview
      ? `<pre>${escapeHtml(JSON.stringify(data.outbound_payload_preview, null, 2))}</pre>`
      : "";

    if (data.status === "LOCAL_MODE_ONLY") {
      setWorkflowStates({ ...state.latestResult.workflow, external_llm: "LOCAL_ONLY" });
      responseBox.innerHTML = `
        <strong style="color:#67e8f9;">Local Verification Mode (Not Sent Externally)</strong>
        <p class="muted" style="margin:0.35rem 0 0;">${escapeHtml(data.message)}</p>
        <p style="margin:0.55rem 0 0;font-size:0.8rem;">Safe outbound payload that <em>would</em> be transmitted if an LLM API key is configured:</p>
        ${previewJson}
      `;
    } else if (data.sent) {
      setWorkflowStates({ ...state.latestResult.workflow, external_llm: "SENT" });
      responseBox.innerHTML = `
        <strong style="color:#6ee7b7;">Sent Safely (${escapeHtml(data.provider)})</strong>
        <p style="margin:0.5rem 0 0.25rem;font-size:0.8rem;color:#94a3b8;">Locally rehydrated response:</p>
        <div class="prompt-preview" style="padding:0.65rem;background:rgba(0,0,0,0.28);border-radius:8px;">${escapeHtml(
          data.rehydrated_response || data.response_text || ""
        )}</div>
      `;
      await loadSystemStatus();
    } else {
      responseBox.innerHTML = `<strong style="color:#fcd34d;">${escapeHtml(data.status)}:</strong> ${escapeHtml(data.message)}`;
    }
  } catch (err) {
    responseBox.innerHTML = `<strong style="color:#fda4af;">Error:</strong> Could not reach /api/send-llm.`;
  } finally {
    sendBtn.disabled = !(
      state.latestResult?.trust_anchor?.approved && el("consentCheckbox").checked
    );
  }
}

// ---------------------------------------------------------------------------
// Audit Log
// ---------------------------------------------------------------------------

async function loadAuditLogs() {
  const tbody = el("auditTableBody");
  try {
    const res = await fetch("/api/audit-logs?limit=50");
    if (!res.ok) throw new Error("Failed");
    const data = await res.json();
    const logs = data.logs || [];

    if (logs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="11" class="empty-cell">No audit logs yet. Run an analysis in the Workspace.</td></tr>`;
      return;
    }

    tbody.innerHTML = logs
      .map((row) => {
        const riskBadge = row.highest_sensitivity
          ? `<span class="badge badge-${sensitivityClass(row.highest_sensitivity)}">${escapeHtml(row.highest_sensitivity)}</span>`
          : `<span class="badge badge-low">NONE</span>`;
        const decisionBadge = `<span class="badge ${
          row.gate_decision === "APPROVED" ? "badge-low" : "badge-critical"
        }">${escapeHtml(row.gate_decision)}</span>`;
        const sim = row.semantic_similarity !== null ? Number(row.semantic_similarity).toFixed(4) : "—";
        return `
        <tr>
          <td class="mono" style="font-size:0.76rem;white-space:nowrap;">${escapeHtml(row.created_at.replace("T", " ").replace("+00:00", ""))}</td>
          <td class="mono" style="font-size:0.76rem;">${escapeHtml(row.conversation_id)}</td>
          <td>${row.entity_count}</td>
          <td class="mono">${row.new_replacements} / ${row.reused_replacements}</td>
          <td>${riskBadge}</td>
          <td class="mono">${Number(row.risk_score).toFixed(3)}</td>
          <td class="mono">${sim}</td>
          <td class="mono">${Number(row.leakage_score).toFixed(3)}</td>
          <td>${decisionBadge}</td>
          <td>${row.sent_to_llm ? "Yes" : "No"}</td>
          <td class="mono">${row.processing_ms} ms</td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="11" class="empty-cell">Unable to load audit logs.</td></tr>`;
  }
}

// ---------------------------------------------------------------------------
// Wire up events
// ---------------------------------------------------------------------------

document.addEventListener("DOMContentLoaded", () => {
  // Navigation
  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.nav));
  });

  // Char counter
  const promptInput = el("promptInput");
  const updateCounter = () => {
    el("charCounter").textContent = `${promptInput.value.length} / 8000`;
  };
  promptInput.addEventListener("input", updateCounter);

  // Example chips
  document.querySelectorAll(".chip[data-example]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const text = EXAMPLES[chip.dataset.example] || "";
      promptInput.value = text;
      updateCounter();
      promptInput.focus();
    });
  });

  // Analyze & Clear
  el("analyzeBtn").addEventListener("click", runAnalyze);
  el("clearBtn").addEventListener("click", () => {
    promptInput.value = "";
    updateCounter();
    el("workspaceError").classList.add("hidden");
    el("resultsContainer").classList.add("hidden");
    el("emptyResults").classList.remove("hidden");
    state.latestResult = null;
    setWorkflowStates({});
  });

  // Show/hide originals in Virtual Avatar table
  el("toggleOriginalsBtn").addEventListener("click", () => {
    state.showOriginals = !state.showOriginals;
    el("toggleOriginalsBtn").textContent = state.showOriginals
      ? "Hide Originals"
      : "Show Originals";
    if (state.latestResult) {
      renderVirtualAvatar(state.latestResult.virtual_avatar);
    }
  });

  // Copy protected prompt
  el("copyProtectedBtn").addEventListener("click", async () => {
    const text = el("vaProtectedPreview").textContent || "";
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast("Protected prompt copied to clipboard.");
    } catch (_err) {
      showToast("Clipboard unavailable — select and copy manually.");
    }
  });

  // Consent checkbox unlocks send button ONLY when APPROVED
  el("consentCheckbox").addEventListener("change", (ev) => {
    const approved = Boolean(state.latestResult?.trust_anchor?.approved);
    el("sendLlmBtn").disabled = !(approved && ev.target.checked);
  });

  el("sendLlmBtn").addEventListener("click", handleSendToLlm);

  // Session controls
  el("conversationSelect").addEventListener("change", (ev) => {
    state.activeConversationId = ev.target.value;
  });
  el("newConversationBtn").addEventListener("click", createNewConversation);
  el("deleteConversationBtn").addEventListener("click", deleteActiveConversation);

  // Refresh controls
  el("refreshStatusBtn").addEventListener("click", loadSystemStatus);
  el("refreshAuditBtn").addEventListener("click", loadAuditLogs);

  // Initial load
  loadSystemStatus();
  loadConversations();
});
