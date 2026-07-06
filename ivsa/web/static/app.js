/* IVSA Web — SPA locale (vanilla JS, aucune dépendance externe).
   Coordonne les analyses : captures, KPI, topologie, conformité, campagne
   d'interopérabilité, dérive et rapport IA Ollama. */

"use strict";

const state = {
  captures: [],
  selectedId: null,
  snapshot: null,
  campaign: null,
  audit: null,
  aiMarkdown: null,
  pollTimer: null,
};

/* ------------------------------------------------------------- Utilitaires */

const $ = (sel) => document.querySelector(sel);

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function toast(message, kind = "info") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = message;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), 6000);
}

async function api(path, options = {}) {
  const response = await fetch(path, options);
  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`;
    try {
      const body = await response.json();
      detail = body.detail || body.message || detail;
    } catch (_) { /* réponse non JSON */ }
    throw new Error(detail);
  }
  return response.json();
}

function badge(status) {
  const map = {
    OK: ["ok", "OK"], PASS: ["ok", "PASS"], done: ["ok", "Analysée"],
    NOK: ["nok", "NOK"], FAIL: ["nok", "FAIL"], error: ["nok", "Erreur"],
    OBSERVATION: ["obs", "Observation"], WARNING: ["obs", "WARNING"],
    processing: ["info", "Analyse..."],
    NON_TESTE: ["na", "Non testé"], NOT_APPLICABLE: ["na", "N/A"],
  };
  const [cls, label] = map[status] || ["na", status];
  return `<span class="badge ${cls}">${esc(label)}</span>`;
}

function selectedCapture() {
  return state.captures.find((c) => c.id === state.selectedId) || null;
}

function requireSelected(needDone = true) {
  const capture = selectedCapture();
  if (!capture) {
    toast("Sélectionner d'abord une capture dans l'onglet Captures.", "error");
    return null;
  }
  if (needDone && capture.status !== "done") {
    toast("L'analyse de cette capture n'est pas terminée.", "error");
    return null;
  }
  return capture;
}

function download(filename, text, type = "text/markdown") {
  const blob = new Blob([text], { type });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

/* Mini-rendu Markdown (titres, gras, code, listes, tableaux) — contenu échappé. */
function renderMarkdown(md) {
  const lines = md.split("\n");
  let html = "";
  let inList = false;
  let inTable = false;
  const closeAll = () => {
    if (inList) { html += "</ul>"; inList = false; }
    if (inTable) { html += "</tbody></table></div>"; inTable = false; }
  };
  const inline = (text) => esc(text)
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/\*(.+?)\*/g, "<em>$1</em>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");

  for (const line of lines) {
    const heading = line.match(/^(#{1,4})\s+(.*)$/);
    if (heading) {
      closeAll();
      const level = heading[1].length;
      html += `<h${level}>${inline(heading[2])}</h${level}>`;
      continue;
    }
    if (/^\s*[-*•]\s+/.test(line)) {
      if (inTable) { html += "</tbody></table></div>"; inTable = false; }
      if (!inList) { html += "<ul>"; inList = true; }
      html += `<li>${inline(line.replace(/^\s*[-*•]\s+/, ""))}</li>`;
      continue;
    }
    if (/^\s*\|/.test(line)) {
      if (/^\s*\|[\s\-|:]+\|\s*$/.test(line)) continue; // séparateur
      const cells = line.trim().replace(/^\||\|$/g, "").split("|").map((c) => inline(c.trim()));
      if (!inTable) {
        if (inList) { html += "</ul>"; inList = false; }
        html += `<div class="table-wrap"><table><thead><tr>${cells.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>`;
        inTable = true;
      } else {
        html += `<tr>${cells.map((c) => `<td>${c}</td>`).join("")}</tr>`;
      }
      continue;
    }
    closeAll();
    if (line.trim()) html += `<p>${inline(line)}</p>`;
  }
  closeAll();
  return `<div class="markdown">${html}</div>`;
}

/* ------------------------------------------------------------------- Santé */

async function refreshHealth() {
  try {
    const health = await api("/api/health");
    $("#health").innerHTML = `
      <span class="pill ${health.tshark_available ? "ok" : "ko"}"><span class="dot"></span>
        TShark ${health.tshark_available ? "disponible" : "absent"}</span>
      <span class="pill ${health.ollama_available ? "ok" : "ko"}"><span class="dot"></span>
        Ollama ${health.ollama_available ? "disponible" : "hors ligne"}</span>`;
    if (!health.tshark_available) {
      $("#health").innerHTML += `<span class="pill" title="Installer Wireshark/TShark pour analyser des captures">⚠ analyse indisponible sans TShark</span>`;
    }
  } catch (_) { /* silencieux */ }
}

/* ---------------------------------------------------------------- Captures */

async function refreshCaptures() {
  try {
    state.captures = await api("/api/captures");
  } catch (err) {
    toast(`Chargement des captures impossible : ${err.message}`, "error");
    return;
  }
  const tbody = $("#captures-table tbody");
  tbody.innerHTML = "";
  $("#captures-empty").style.display = state.captures.length ? "none" : "block";

  for (const capture of state.captures) {
    const summary = capture.summary || {};
    const tr = document.createElement("tr");
    tr.className = "selectable" + (capture.id === state.selectedId ? " selected" : "");
    tr.innerHTML = `
      <td><strong>${esc(capture.filename)}</strong><br>
        <span class="hint">${esc(capture.id)} · ${esc((capture.uploaded_at || "").replace("T", " "))}</span></td>
      <td>${badge(capture.status)}${capture.error ? `<br><span class="hint">${esc(capture.error)}</span>` : ""}</td>
      <td class="num">${summary.total_packets ?? "—"}</td>
      <td class="num">${summary.sip_messages ?? "—"}</td>
      <td class="num">${summary.sip_dialogs ?? "—"}</td>
      <td class="num">${summary.invite_success_rate != null ? summary.invite_success_rate + " %" : "—"}</td>
      <td><button class="ghost danger" data-del="${esc(capture.id)}">Supprimer</button></td>`;
    tr.addEventListener("click", (event) => {
      if (event.target.closest("button")) return;
      selectCapture(capture.id);
    });
    tbody.appendChild(tr);
  }

  tbody.querySelectorAll("button[data-del]").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!confirm("Supprimer cette capture et ses analyses ?")) return;
      try {
        await api(`/api/captures/${button.dataset.del}`, { method: "DELETE" });
        if (state.selectedId === button.dataset.del) {
          state.selectedId = null;
          state.snapshot = null;
        }
        refreshCaptures();
      } catch (err) { toast(err.message, "error"); }
    });
  });

  fillDiffSelects();
  schedulePolling();
}

function schedulePolling() {
  const processing = state.captures.some((c) => c.status === "processing");
  clearTimeout(state.pollTimer);
  if (processing) state.pollTimer = setTimeout(refreshCaptures, 2500);
}

async function selectCapture(id) {
  state.selectedId = id;
  state.snapshot = null;
  state.campaign = null;
  state.audit = null;
  $("#campaign-dl-md").disabled = true;
  $("#campaign-dl-docx").disabled = true;
  $("#campaign-guide").disabled = true;
  $("#audit-dl-docx").disabled = true;
  $("#audit-dl-ecs").disabled = true;
  refreshCaptures();
  const capture = selectedCapture();
  if (capture && capture.status === "done") {
    try {
      const detail = await api(`/api/captures/${id}`);
      state.snapshot = detail.snapshot;
      // Recharge silencieuse d'une éventuelle campagne déjà exécutée.
      try {
        state.campaign = await api(`/api/captures/${id}/campaign`);
        enableCampaignDownloads();
      } catch (_) { /* pas de campagne stockée */ }
      // Recharge silencieuse d'un éventuel audit déjà exécuté.
      try {
        state.audit = await api(`/api/captures/${id}/audit`);
        enableAuditDownloads();
      } catch (_) { /* pas d'audit stocké */ }
    } catch (err) { toast(err.message, "error"); }
  }
  renderOverview();
  renderTopology();
  renderCampaign();
  $("#audit-results").innerHTML = "";
  if (state.audit) renderAudit(state.audit);
  toast(`Capture sélectionnée : ${capture ? capture.filename : id}`, "success");
}

async function uploadFiles(files) {
  for (const file of files) {
    const data = new FormData();
    data.append("pcap", file, file.name);
    try {
      await api("/api/captures", { method: "POST", body: data });
      toast(`Capture « ${file.name} » uploadée — analyse en cours.`, "success");
    } catch (err) {
      toast(`Upload de ${file.name} impossible : ${err.message}`, "error");
    }
  }
  refreshCaptures();
}

/* ---------------------------------------------------------- Vue d'ensemble */

function renderOverview() {
  const host = $("#overview-content");
  const capture = selectedCapture();
  if (!capture || !state.snapshot) {
    host.innerHTML = `<div class="card"><div class="empty">Sélectionner une capture analysée dans l'onglet Captures.</div></div>`;
    return;
  }
  const snap = state.snapshot;
  const kpi = snap.kpi || {};
  const invite = kpi.invite || {};
  const register = kpi.registration || {};
  const errorCodes = kpi.error_codes || [];
  const codecs = kpi.codecs || [];
  const maxCodec = Math.max(1, ...codecs.map((c) => c.occurrences));

  host.innerHTML = `
    <div class="card">
      <h2>${esc(capture.filename)}</h2>
      <div class="tiles">
        <div class="tile"><div class="value">${snap.metadata.total_packets_captured}</div><div class="label">Paquets capturés</div></div>
        <div class="tile"><div class="value">${snap.metadata.total_sip_messages}</div><div class="label">Messages SIP</div></div>
        <div class="tile"><div class="value">${snap.metadata.total_sip_dialogs}</div><div class="label">Dialogues SIP</div></div>
        <div class="tile"><div class="value">${(snap.topology.nodes || []).length}</div><div class="label">Équipements</div></div>
        <div class="tile"><div class="value">${(snap.topology.trunks || []).length}</div><div class="label">Liens de trunk</div></div>
      </div>
    </div>
    <div class="grid cols-2">
      <div class="card">
        <h2>Taux de succès des transactions</h2>
        ${[["INVITE", invite], ["REGISTER", register]].map(([name, stats]) => `
          <div class="bar-row">
            <span class="name">${name} (${stats.successful ?? 0}/${stats.total_transactions ?? 0})</span>
            <div class="bar-track"><div class="bar-fill" style="width:${stats.success_rate_percent ?? 0}%"></div></div>
            <span class="val">${stats.success_rate_percent ?? 0} %</span>
          </div>`).join("")}
        <h3>Codes d'erreur observés</h3>
        ${errorCodes.length ? `<div class="table-wrap"><table>
            <thead><tr><th>Code</th><th>Raison</th><th class="num">Occurrences</th></tr></thead>
            <tbody>${errorCodes.map((e) => `
              <tr><td><strong>${e.status_code}</strong></td><td>${esc(e.reason_phrase || "")}</td>
              <td class="num">${e.count}</td></tr>`).join("")}</tbody>
          </table></div>`
      : `<p class="hint">Aucun code d'erreur observé.</p>`}
      </div>
      <div class="card">
        <h2>Codecs négociés (SDP)</h2>
        ${codecs.length ? codecs.map((c) => `
          <div class="bar-row">
            <span class="name">${esc(c.encoding_name)}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${(c.occurrences / maxCodec) * 100}%"></div></div>
            <span class="val">${c.occurrences}</span>
          </div>`).join("") : `<p class="hint">Aucun codec négocié observé.</p>`}
      </div>
    </div>`;
}

/* -------------------------------------------------------------- Topologie */

function renderTopology() {
  const host = $("#topology-content");
  if (!state.snapshot) {
    host.innerHTML = `<div class="card"><div class="empty">Sélectionner une capture analysée.</div></div>`;
    return;
  }
  const nodes = state.snapshot.topology.nodes || [];
  const trunks = state.snapshot.topology.trunks || [];
  const columns = [
    ["Terminal SIP", "Terminaux SIP"],
    ["IPBX", "IPBX"],
    ["SBC / Opérateur", "SBC / Opérateur"],
    ["Inconnu", "Autres"],
  ];
  const width = 1080;
  const nodeW = 215;
  const nodeH = 64;
  const colX = (i) => 30 + i * ((width - 60 - nodeW) / (columns.length - 1));
  const positions = {};
  let maxRows = 1;

  let svgNodes = "";
  columns.forEach(([role, label], colIndex) => {
    const inColumn = nodes.filter((n) => n.role === role);
    maxRows = Math.max(maxRows, inColumn.length);
    svgNodes += `<text class="topo-col-label" x="${colX(colIndex) + nodeW / 2}" y="24" text-anchor="middle">${esc(label)} (${inColumn.length})</text>`;
    inColumn.forEach((node, rowIndex) => {
      const x = colX(colIndex);
      const y = 44 + rowIndex * (nodeH + 18);
      positions[node.ip] = { x, y };
      const fp = node.fingerprint;
      const title = fp ? `${fp.vendor}${fp.model ? " " + fp.model : ""}` : "Empreinte inconnue";
      svgNodes += `
        <g class="topo-node" data-ip="${esc(node.ip)}">
          <rect x="${x}" y="${y}" width="${nodeW}" height="${nodeH}" rx="8"></rect>
          <text class="title" x="${x + 12}" y="${y + 21}">${esc(title.slice(0, 28))}</text>
          <text x="${x + 12}" y="${y + 38}">${esc(node.ip)}${node.is_private_ip ? "" : " (publique)"}</text>
          <text x="${x + 12}" y="${y + 53}">${esc(node.mac_address || "MAC non observée")}</text>
        </g>`;
    });
  });

  let svgLinks = "";
  trunks.forEach((trunk) => {
    const a = positions[trunk.local_endpoint.ip];
    const b = positions[trunk.remote_endpoint.ip];
    if (!a || !b) return;
    const x1 = a.x + nodeW, y1 = a.y + nodeH / 2, x2 = b.x, y2 = b.y + nodeH / 2;
    svgLinks += `
      <line class="topo-link" x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}"></line>
      <text class="topo-link-label" x="${(x1 + x2) / 2}" y="${(y1 + y2) / 2 - 6}" text-anchor="middle">
        ${esc(trunk.transport)} :${trunk.remote_endpoint.port}</text>`;
  });

  const height = 44 + maxRows * (nodeH + 18) + 20;
  host.innerHTML = `
    <div class="card">
      <h2>Topologie VoIP observée</h2>
      <svg id="topology-svg" viewBox="0 0 ${width} ${height}" role="img"
           aria-label="Topologie VoIP : terminaux, IPBX, SBC opérateur et liens de trunk SIP">
        ${svgLinks}${svgNodes}
      </svg>
      <div id="topology-detail"></div>
    </div>`;

  host.querySelectorAll(".topo-node").forEach((g) => {
    g.addEventListener("click", () => {
      host.querySelectorAll(".topo-node").forEach((n) => n.classList.remove("selected"));
      g.classList.add("selected");
      const node = nodes.find((n) => n.ip === g.dataset.ip);
      const fp = node.fingerprint;
      $("#topology-detail").innerHTML = `
        <h3>${esc(node.ip)} — ${esc(node.role)}</h3>
        <div class="table-wrap"><table><tbody>
          <tr><th>Empreinte</th><td>${fp ? esc(`${fp.vendor} ${fp.model || ""} ${fp.firmware ? "(fw " + fp.firmware + ")" : ""}`) : "Inconnue"}</td></tr>
          <tr><th>En-tête brut</th><td>${fp ? `<code>${esc(fp.raw_header)}</code>` : "—"}</td></tr>
          <tr><th>MAC</th><td>${esc(node.mac_address || "non observée")}</td></tr>
          <tr><th>Ports observés</th><td>${(node.ports_observed || []).join(", ") || "—"}</td></tr>
          <tr><th>Adressage</th><td>${node.is_private_ip ? "Privé (RFC 1918 / documentation)" : "Public"}</td></tr>
        </tbody></table></div>`;
    });
  });
}

/* -------------------------------------------------------------- Conformité */

async function runAudit() {
  const capture = requireSelected();
  if (!capture) return;
  const host = $("#audit-results");
  host.innerHTML = `<div class="card"><span class="spinner"></span>Audit en cours (analyse de la capture)...</div>`;
  const parseIps = (value) => value.split(",").map((s) => s.trim()).filter(Boolean);
  try {
    state.audit = await api(`/api/captures/${capture.id}/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sbc_sip_ips: parseIps($("#audit-sbc-sip").value),
        sbc_rtp_ips: parseIps($("#audit-sbc-rtp").value),
        client_name: $("#audit-client").value || null,
        site_name: $("#audit-site").value || null,
        ipbx_vendor: $("#audit-ipbx-vendor").value || null,
        ipbx_version: $("#audit-ipbx-version").value || null,
        operator: $("#audit-operator").value || null,
        trunk_type: $("#audit-trunk-type").value || null,
      }),
    });
    enableAuditDownloads();
    renderAudit(state.audit);
  } catch (err) {
    host.innerHTML = "";
    toast(`Audit impossible : ${err.message}`, "error");
  }
}

function enableAuditDownloads() {
  $("#audit-dl-docx").disabled = false;
  $("#audit-dl-ecs").disabled = false;
}

function renderAudit(result) {
  const severityBadge = { CRITICAL: "nok", HIGH: "nok", MEDIUM: "obs", LOW: "obs", INFO: "info" };
  $("#audit-results").innerHTML = `
    <div class="card">
      <h2>Résultat de l'audit — ${esc(result.metadata.ruleset_name)} v${esc(result.metadata.ruleset_version)}</h2>
      <div class="tiles">
        <div class="tile"><div class="value">${result.pass_count}</div><div class="label">PASS</div></div>
        <div class="tile"><div class="value">${result.fail_count}</div><div class="label">FAIL</div></div>
        <div class="tile"><div class="value">${result.warning_count}</div><div class="label">WARNING</div></div>
      </div>
      ${result.checks.map((check) => `
        <details class="case" ${check.anomalies.length ? "open" : ""}>
          <summary>${badge(check.status)} <strong>${esc(check.rule_id)}</strong> ${esc(check.title)}</summary>
          ${check.anomalies.map((a) => `
            <div style="margin:10px 0 14px">
              <span class="badge ${severityBadge[a.severity] || "na"}">${esc(a.severity)}</span>
              <strong style="color:var(--ink)"> ${esc(a.title)}</strong>
              <p>${esc(a.description)}</p>
              <ul>
                <li><strong>Preuve :</strong> ${esc(a.technical_evidence)}</li>
                <li><strong>Risque :</strong> ${esc(a.cyber_risk)}</li>
                <li><strong>Remédiation :</strong> ${esc(a.remediation)}</li>
                ${a.frame_numbers.length ? `<li><strong>Trames :</strong> ${a.frame_numbers.join(", ")}</li>` : ""}
              </ul>
            </div>`).join("") || `<p class="hint">Aucune anomalie.</p>`}
        </details>`).join("")}
    </div>`;
}

/* ---------------------------------------------------------------- Campagne */

function campaignPayload() {
  const overrides = {};
  const codecOrder = $("#prof-codec-order").value.trim();
  if (codecOrder) overrides.codec_order = codecOrder.split(",").map((s) => s.trim()).filter(Boolean);
  if ($("#prof-dtmf").value) overrides.dtmf_mode = $("#prof-dtmf").value;
  if ($("#prof-fax").value) overrides.fax_transport = $("#prof-fax").value;
  if ($("#prof-options-period").value) {
    overrides.options_keepalive = { period_seconds: Number($("#prof-options-period").value) };
  }
  if ($("#prof-registration").value) overrides.registration = $("#prof-registration").value;
  return {
    environment: {
      organization: $("#env-organization").value || "Organisation",
      tester: $("#env-tester").value || "IVSA",
      operator: $("#env-operator").value || "Opérateur",
      trunk_type: $("#env-trunk-type").value || "Trunk SIP",
      ipbx_vendor: $("#env-ipbx-vendor").value || "IPBX",
      ipbx_version: $("#env-ipbx-version").value || null,
      site: $("#env-site").value || null,
    },
    profile_overrides: overrides,
  };
}

async function runCampaign() {
  const capture = requireSelected();
  if (!capture) return;
  const host = $("#campaign-results");
  host.innerHTML = `<div class="card"><span class="spinner"></span>Campagne en cours (analyse de la capture et exécution du plan de tests)...</div>`;
  try {
    state.campaign = await api(`/api/captures/${capture.id}/campaign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(campaignPayload()),
    });
    enableCampaignDownloads();
    renderCampaign();
  } catch (err) {
    host.innerHTML = "";
    toast(`Campagne impossible : ${err.message}`, "error");
  }
}

function enableCampaignDownloads() {
  $("#campaign-dl-md").disabled = false;
  $("#campaign-dl-docx").disabled = false;
  $("#campaign-guide").disabled = false;
}

function renderCampaign() {
  const host = $("#campaign-results");
  if (!state.campaign) { host.innerHTML = ""; return; }
  const report = state.campaign;
  const verdictClass = {
    "VALIDE": "ok", "VALIDE AVEC RESERVES": "warn", "NON VALIDE": "ko", "NON EVALUABLE": "na",
  }[report.verdict] || "na";
  const stats = report.stats || {};

  host.innerHTML = `
    <div class="verdict ${verdictClass}">Résultat de la campagne : ${esc(report.verdict)}
      <span class="hint" style="font-weight:400"> — ${stats.ok ?? 0} OK · ${stats.nok ?? 0} NOK ·
      ${stats.observation ?? 0} observation(s) · ${stats.non_teste ?? 0} non testé(s)</span>
    </div>
    ${report.categories.map((category) => `
      <div class="card">
        <h2>${badge(category.status)} ${esc(category.category_id)} — ${esc(category.name)}</h2>
        <p class="hint">${esc(category.scenario)}</p>
        ${category.cases.map((c) => `
          <details class="case" ${c.status === "NOK" ? "open" : ""}>
            <summary>${badge(c.status)} <strong>${esc(c.case_id)}</strong> ${esc(c.title)}
              ${c.blocking ? `<span class="badge info">bloquant</span>` : ""}</summary>
            <p style="margin:8px 0 0">${esc(c.summary)}</p>
            ${c.evidence.length ? `<ul>${c.evidence.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>` : ""}
            ${c.frame_numbers.length ? `<p class="hint">Trames : ${c.frame_numbers.join(", ")}</p>` : ""}
            ${c.recommendation ? `<p class="reco">${esc(c.recommendation)}</p>` : ""}
          </details>`).join("")}
      </div>`).join("")}`;
}

async function buildGuide() {
  const capture = requireSelected();
  if (!capture) return;
  const host = $("#guide-output");
  host.innerHTML = `<div class="card"><span class="spinner"></span>Génération du guide de configuration...</div>`;
  try {
    const result = await api(`/api/captures/${capture.id}/guide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(campaignPayload()),
    });
    host.innerHTML = `
      <div class="card">
        <div class="actions-row" style="margin-bottom:12px">
          <h2 style="margin:0">Guide de configuration généré</h2>
          <button class="ghost" id="guide-dl">Télécharger .md</button>
        </div>
        ${renderMarkdown(result.markdown)}
      </div>`;
    $("#guide-dl").addEventListener("click", () => download("guide_configuration.md", result.markdown));
  } catch (err) {
    host.innerHTML = "";
    toast(`Guide impossible : ${err.message}`, "error");
  }
}

/* ------------------------------------------------------------------ Dérive */

function fillDiffSelects() {
  const done = state.captures.filter((c) => c.status === "done");
  for (const sel of [$("#diff-baseline"), $("#diff-current")]) {
    const previous = sel.value;
    sel.innerHTML = done.map((c) => `<option value="${esc(c.id)}">${esc(c.filename)} (${esc(c.id)})</option>`).join("");
    if (previous) sel.value = previous;
  }
}

async function runDiff() {
  const baseline = $("#diff-baseline").value;
  const current = $("#diff-current").value;
  if (!baseline || !current) { toast("Deux captures analysées sont nécessaires.", "error"); return; }
  if (baseline === current) { toast("Choisir deux captures différentes.", "error"); return; }
  const host = $("#diff-results");
  host.innerHTML = `<div class="card"><span class="spinner"></span>Comparaison en cours...</div>`;
  try {
    const report = await api("/api/diff", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ baseline_id: baseline, current_id: current }),
    });
    renderDiff(report);
  } catch (err) {
    host.innerHTML = "";
    toast(`Comparaison impossible : ${err.message}`, "error");
  }
}

function renderDiff(report) {
  const nodeLine = (n) => `${n.ip} — ${n.role}${n.fingerprint ? ` (${n.fingerprint.vendor}${n.fingerprint.model ? " " + n.fingerprint.model : ""})` : ""}`;
  const sections = [];
  const listCard = (title, items, formatter) => {
    if (!items.length) return;
    sections.push(`<div class="card"><h2>${title} (${items.length})</h2>
      <ul>${items.map((i) => `<li>${esc(formatter(i))}</li>`).join("")}</ul></div>`);
  };
  listCard("Nouveaux équipements", report.new_devices, nodeLine);
  listCard("Équipements disparus", report.removed_devices, nodeLine);
  listCard("Changements d'adresse IP", report.ip_changes,
    (c) => `${c.role} : ${c.old_ip} → ${c.new_ip}`);
  listCard("Changements d'adresse MAC", report.mac_changes,
    (c) => `${c.ip} : ${c.old_mac} → ${c.new_mac}`);
  listCard("Changements d'empreinte (firmware/User-Agent)", report.fingerprint_changes,
    (c) => `${c.ip} — ${c.field} : ${c.old_value ?? "∅"} → ${c.new_value ?? "∅"}`);
  listCard("Changements de trunk", report.trunk_changes,
    (c) => `${c.kind} : ${c.local_ip} ↔ ${c.remote_ip}:${c.remote_port} (${c.transport})`);

  const kpi = report.kpi_drift || {};
  const fmtDelta = (d) => (d > 0 ? "+" : "") + d + " pts";
  $("#diff-results").innerHTML = `
    <div class="verdict ${report.has_drift ? "warn" : "ok"}">
      ${report.has_drift ? "Dérive détectée entre les deux captures." : "Aucune dérive structurelle détectée."}
    </div>
    ${sections.join("")}
    <div class="card"><h2>Dérive des KPI</h2>
      <div class="table-wrap"><table><tbody>
        <tr><th>Δ taux de succès INVITE</th><td class="num">${fmtDelta(kpi.invite_success_rate_delta ?? 0)}</td></tr>
        <tr><th>Δ taux de succès REGISTER</th><td class="num">${fmtDelta(kpi.registration_success_rate_delta ?? 0)}</td></tr>
        <tr><th>Nouveaux codes d'erreur</th><td class="num">${(kpi.new_error_codes || []).join(", ") || "aucun"}</td></tr>
      </tbody></table></div>
    </div>`;
}

/* -------------------------------------------------------------- Rapport IA */

async function runAiReport() {
  const capture = requireSelected();
  if (!capture) return;
  const host = $("#ai-results");
  host.innerHTML = `<div class="card"><span class="spinner"></span>
    Génération du rapport par le modèle local (60 à 120 s selon la machine)...</div>`;
  $("#ai-run").disabled = true;
  try {
    const result = await api(`/api/captures/${capture.id}/ai-report`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: $("#ai-model").value || null,
        ollama_url: $("#ai-url").value || null,
      }),
    });
    state.aiMarkdown = result.markdown;
    $("#ai-dl").disabled = false;
    host.innerHTML = renderMarkdown(result.markdown);
  } catch (err) {
    host.innerHTML = "";
    toast(`Rapport IA impossible : ${err.message}`, "error");
  } finally {
    $("#ai-run").disabled = false;
  }
}

/* -------------------------------------------------------------- Navigation */

function initTabs() {
  $("#tabs").querySelectorAll("button").forEach((button) => {
    button.addEventListener("click", () => {
      $("#tabs").querySelectorAll("button").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll("section.tab").forEach((s) => s.classList.remove("active"));
      button.classList.add("active");
      $(`#tab-${button.dataset.tab}`).classList.add("active");
    });
  });
}

function initUpload() {
  const dropzone = $("#dropzone");
  const input = $("#file-input");
  dropzone.addEventListener("click", () => input.click());
  input.addEventListener("change", () => { uploadFiles([...input.files]); input.value = ""; });
  for (const eventName of ["dragover", "dragenter"]) {
    dropzone.addEventListener(eventName, (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
  }
  for (const eventName of ["dragleave", "drop"]) {
    dropzone.addEventListener(eventName, (e) => { e.preventDefault(); dropzone.classList.remove("dragover"); });
  }
  dropzone.addEventListener("drop", (e) => uploadFiles([...e.dataTransfer.files]));
}

function initActions() {
  $("#audit-run").addEventListener("click", runAudit);
  $("#audit-dl-docx").addEventListener("click", () => {
    const capture = requireSelected();
    if (capture) window.open(`/api/captures/${capture.id}/audit/report.docx`, "_blank");
  });
  $("#audit-dl-ecs").addEventListener("click", () => {
    const capture = requireSelected();
    if (capture) window.open(`/api/captures/${capture.id}/audit/anomalies.ndjson`, "_blank");
  });
  $("#campaign-run").addEventListener("click", runCampaign);
  $("#campaign-guide").addEventListener("click", buildGuide);
  $("#campaign-dl-md").addEventListener("click", () => {
    const capture = requireSelected();
    if (capture) window.open(`/api/captures/${capture.id}/campaign/report.md`, "_blank");
  });
  $("#campaign-dl-docx").addEventListener("click", () => {
    const capture = requireSelected();
    if (capture) window.open(`/api/captures/${capture.id}/campaign/report.docx`, "_blank");
  });
  $("#diff-run").addEventListener("click", runDiff);
  $("#ai-run").addEventListener("click", runAiReport);
  $("#ai-dl").addEventListener("click", () => {
    if (state.aiMarkdown) download("rapport_audit_ia.md", state.aiMarkdown);
  });
}

initTabs();
initUpload();
initActions();
refreshHealth();
refreshCaptures();
setInterval(refreshHealth, 30000);
