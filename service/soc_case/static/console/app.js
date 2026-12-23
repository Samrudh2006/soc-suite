/* BeaconHunter console.
 * Corpus captures are pre-analysed JSON; uploaded captures run through the
 * real Python engine compiled to WebAssembly (Pyodide) inside a worker.
 */
const state = {
  captures: [], eval: null, data: null, meta: null,
  tab: "beacons", q: "", filter: "all",
  selected: null, cases: {}, userCaptures: [],
  replay: { active: false, playing: false, t: 0, speed: 600, start: 0, end: 0, last: 0 },
  engine: "idle",
};
const API = { index: "/api/index.json", eval: "/api/eval.json", capture: (id) => `/api/capture/${id}.json`, live: true };
const CASES_KEY = "beaconhunter.cases.v1";
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const num = (v, d = 1) => (v == null || Number.isNaN(v) ? "–" : Number(v).toFixed(d));
function dur(s) {
  if (s == null) return "–";
  if (s < 120) return s.toFixed(0) + "s";
  if (s < 7200) return (s / 60).toFixed(0) + "m";
  if (s < 172800) return (s / 3600).toFixed(1) + "h";
  return (s / 86400).toFixed(1) + "d";
}
function clock(ts) {
  if (!ts) return "–";
  const d = new Date(ts * 1000);
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}
function loadCases() { try { state.cases = JSON.parse(localStorage.getItem(CASES_KEY) || "{}"); } catch (e) { state.cases = {}; } }
function saveCases() { try { localStorage.setItem(CASES_KEY, JSON.stringify(state.cases)); } catch (e) { /* private mode */ } }

/* ---------------------------------------------------------------- engine */
const engine = { worker: null, ready: false, loading: false, pending: null };
function setEngine(s, note) {
  state.engine = s;
  const pill = $("#engine-pill");
  if (pill) {
    pill.textContent = "engine " + s;
    pill.title = note || "";
    pill.className = "pill " + (s === "ready" ? "ok" : s === "error" ? "bad" : s === "loading" ? "busy" : "");
  }
}
function startEngine() {
  if (engine.worker || engine.loading) return;
  engine.loading = true;
  setEngine("loading", "Pyodide");
  try {
    engine.worker = new Worker("engine.worker.js");
  } catch (err) {
    setEngine("error", "worker blocked");
    return;
  }
  engine.worker.onmessage = (e) => {
    const m = e.data || {};
    if (m.type === "status") setEngine("loading", m.text);
    if (m.type === "ready") { engine.ready = true; engine.loading = false; setEngine("ready", "local"); }
    if (m.type === "error") { engine.loading = false; setEngine("error", "load failed"); if (engine.pending) { engine.pending.reject(new Error(m.error)); engine.pending = null; } toast("Engine failed to load: " + m.error, "bad"); }
    if (m.type === "result" && engine.pending) {
      const p = engine.pending; engine.pending = null; p.resolve(m);
    }
  };
  engine.worker.postMessage({ type: "init" });
}
function engineAnalyze(name, buffer) {
  return new Promise((resolve, reject) => {
    if (!engine.worker) { reject(new Error("engine not started")); return; }
    engine.pending = { resolve, reject };
    engine.worker.postMessage({ type: "analyze", name, buffer }, [buffer]);
  });
}

/* ------------------------------------------------------------------ boot */
async function resolveApi() {
  try {
    const probe = await fetch("/api/index.json");
    if (probe.ok) return;
  } catch (e) { /* static build */ }
  API.index = "index.json"; API.eval = "eval.json"; API.capture = (id) => `captures/${id}.json`; API.live = false;
}

async function boot() {
  loadCases();
  await resolveApi();
  const [index, ev] = await Promise.all([
    fetch(API.index).then((r) => r.json()).catch(() => ({ captures: [] })),
    fetch(API.eval).then((r) => r.json()).catch(() => null),
  ]);
  state.captures = index.captures || [];
  state.eval = ev;
  renderCorpus();
  renderSidebar();
  setEngine("idle", "loads on first pcap");
  const hash = location.hash.replace(/^#\/?/, "").split("/");
  if (hash.length >= 2 && state.captures.some((c) => c.id === hash[1])) {
    await openCapture(hash[1]);
    if (hash[2]) setTab(hash[2]);
    if (hash[3]) selectRow(Number(hash[3]));
    return;
  }
  if (state.captures.length) {
    const best = [...state.captures].sort((a, b) =>
      (b.flagged_beacons + b.flagged_sessions + b.flagged_dns) - (a.flagged_beacons + a.flagged_sessions + a.flagged_dns)
      || b.top_score - a.top_score)[0];
    await openCapture(best.id);
  }
}

function renderCorpus() {
  const ev = state.eval;
  const el = $("#corpus");
  if (!ev) { el.innerHTML = ""; return; }
  const c = ev.combined;
  const stats = [
    [c.tp + "/" + (c.tp + c.fn), "C2 endpoints"],
    [c.captures_detected + "/" + c.malware_captures, "captures hit"],
    [c.precision.toFixed(2), "precision"],
    [ev.dns.detected + "/" + ev.dns.captures, "DNS tunnel"],
  ];
  el.innerHTML = stats.map(([v, k]) => `<div class="stat"><b>${esc(v)}</b><span>${esc(k)}</span></div>`).join("");
  $("#foot-stats").textContent = `measured on ${state.captures.length} public captures · beacon precision ${c.precision} / recall ${c.recall} · session precision ${ev.sessions.precision} / recall ${ev.sessions.recall}`;
}

/* --------------------------------------------------------------- sidebar */
function renderSidebar() {
  const ul = $("#capture-list");
  ul.innerHTML = state.captures.map((cap) => {
    const flags = cap.flagged_beacons + cap.flagged_sessions + cap.flagged_dns;
    return `<li data-id="${esc(cap.id)}" class="${state.meta && state.meta.id === cap.id ? "active" : ""}">
      <div class="cap-top"><span class="cap-name">${esc(cap.family || cap.file)}</span>
      <span class="badge ${esc(cap.kind)}">${esc(cap.kind)}</span></div>
      <div class="cap-sub">${esc(dur(cap.duration_s))} · ${cap.flows.toLocaleString()} flows · ${flags} flagged</div></li>`;
  }).join("");
  ul.querySelectorAll("li").forEach((li) => { li.onclick = () => openCapture(li.dataset.id); });
  const yours = $("#your-captures");
  if (!state.userCaptures.length) { yours.innerHTML = ""; return; }
  yours.innerHTML = `<div class="group-label">Your captures</div>` + state.userCaptures.map((c) =>
    `<div class="user-cap ${state.meta && state.meta.id === c.id ? "active" : ""}" data-id="${esc(c.id)}">
       <span class="cap-name">${esc(c.name)}</span><span class="cap-sub">${esc(c.note)}</span></div>`).join("");
  yours.querySelectorAll(".user-cap").forEach((el) => {
    el.onclick = () => {
      const cap = state.userCaptures.find((c) => c.id === el.dataset.id);
      state.meta = { id: cap.id, family: cap.name, kind: "upload" };
      state.data = cap.data;
      state.tab = "beacons"; state.selected = null; resetReplay();
      renderSidebar(); renderCapture();
    };
  });
}

/* ---------------------------------------------------------------- capture */
async function openCapture(id) {
  const meta = state.captures.find((c) => c.id === id) || { id, family: id, file: id };
  $("#detail").innerHTML = `<div class="state"><h3>${esc(meta.family || meta.file)}</h3>
    <div style="width:min(420px,100%)"><div class="skeleton" style="width:70%"></div><div class="skeleton" style="width:90%"></div><div class="skeleton" style="width:55%"></div></picture>
    <p><span class="spinner"></span> loading the measured result</p></div>`;
  let data;
  try {
    const res = await fetch(API.capture(id));
    if (!res.ok) throw new Error("HTTP " + res.status);
    data = await res.json();
  } catch (err) {
    $("#detail").innerHTML = `<div class="error">Could not load this capture (${esc(err.message)}).
      <div style="margin-top:12px"><button class="ghost" id="retry">retry</button></div></div>`;
    const b = $("#retry");
    if (b) b.onclick = () => openCapture(id);
    return;
  }
  state.meta = meta; state.data = data;
  state.tab = "beacons"; state.selected = null; state.q = ""; state.filter = "all";
  resetReplay();
  renderSidebar();
  renderCapture();
}

function findings() {
  const d = state.data || {};
  const out = [];
  (d.beacons || []).filter((b) => b.score >= 45).forEach((b) => out.push({
    det: "beacon", id: `${b.server}:${b.server_port}`, score: b.score, tier: b.tier,
    time: b.first_seen, label: `${b.client} → ${b.server}`, port: b.server_port,
    context: b.sni || (b.asn && b.asn.org) || "", raw: b,
  }));
  (d.sessions || []).filter((s) => s.score >= 50).forEach((s) => out.push({
    det: "session", id: `${s.server}:${s.server_port}`, score: s.score, tier: s.tier,
    time: s.first_seen, label: `${s.client} → ${s.server}`, port: s.server_port,
    context: s.sni || "", raw: s,
  }));
  (d.dns_tunnels || []).filter((t) => t.score >= 45).forEach((t) => out.push({
    det: "dns", id: t.domain, score: t.score, tier: t.tier, time: t.first_seen,
    label: `${t.client} → ${t.domain}`, port: 53, context: `${t.queries} queries`, raw: t,
  }));
  return out.sort((a, b) => (a.time || 0) - (b.time || 0));
}
const keyOf = (f) => `${state.meta.id}|${f.det}|${f.id}`;
function caseOf(f) { return state.cases[keyOf(f)] || { status: "new" }; }

/* When this page is served by `beaconhunter serve`, a decision is written to
   the case file through the server, so it survives a different browser and is
   the same record the CLI reads. On the static site there is no server and the
   decision stays in this browser's storage, which the drawer says out loud. */
const CASE_API = "/api/cases";
/* The panel's own statuses are not the store's states: a false positive is a
   benign decision, an assignment is a triage, and the store refuses anything it
   does not know rather than storing a word it cannot act on. */
const CASE_STATES = { fp: "benign", assigned: "triaged", closed: "closed", new: "new" };
async function caseApiOpen(f, patch) {
  try {
    const openRes = await fetch(CASE_API + "/open", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: keyOf(f), sensor: state.meta.id, client: f.raw.client,
        server: f.raw.server, server_port: f.port, score: f.raw.score || 0,
        by: "console", reason: patch.reason || "",
      }),
    });
    if (!openRes.ok) return null;
    const opened = await openRes.json();
    const markRes = await fetch(CASE_API + "/mark", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: opened.case.id, state: CASE_STATES[patch.status] || patch.status,
        reason: patch.reason || "set in the console", by: "console", scope: "endpoint",
      }),
    });
    return markRes.ok ? (await markRes.json()).stats : null;
  } catch (err) {
    return null;
  }
}
function setCase(f, patch) {
  const k = keyOf(f);
  const prev = state.cases[k] || { status: "new" };
  state.cases[k] = { ...prev, ...patch, at: new Date().toISOString() };
  saveCases();
  if (patch.status && window.location.protocol.startsWith("http")) caseApiOpen(f, patch);
  renderTable(); renderDetail(); renderDrawer(); renderCaseCount();
}

function resetReplay() {
  const d = state.data || {};
  state.replay = { active: false, playing: false, t: d.start_ts || 0, speed: 600, start: d.start_ts || 0, end: d.end_ts || 0, last: 0 };
}

function renderCapture() {
  const d = state.data, meta = state.meta || {};
  const all = findings();
  const flagged = all.length;
  $("#detail").innerHTML = `
    <div class="detail-head">
      <div><h2>${esc(meta.family || d.file)}</h2><div class="file">${esc(d.file)}</div></picture>
      <span class="badge ${esc(meta.kind || "malware")}">${esc(meta.kind || "")}</span>
    </div>
    <div class="chips">
      <span class="chip">packets <b>${(d.packets_total || 0).toLocaleString()}</b></span>
      <span class="chip">flows <b>${(d.flows || 0).toLocaleString()}</b></span>
      <span class="chip">duration <b>${dur(d.duration_s)}</b></span>
      <span class="chip">hosts <b>${esc((d.monitored_hosts || []).join(", ") || "–")}</b></span>
      <span class="chip">findings <b>${flagged}</b></span>
      ${verdictChip(meta.id)}
    </div>
    <div class="toolbar">
      <input id="search" class="search" type="search" placeholder="Search host, port, SNI, reason…  ( / )" value="${esc(state.q)}">
      <div class="filters" id="filters">
        ${["all", "new", "assigned", "fp", "closed"].map((f) => `<button class="fchip ${state.filter === f ? "on" : ""}" data-filter="${f}">${f === "fp" ? "false positive" : f}</button>`).join("")}
      </div>
      <div class="replay">
        <button id="replay-btn" class="ghost" title="Replay alerts (R)">${icon(state.replay.playing ? "close" : "replay", 13)} replay</button>
        <select id="speed" title="Replay speed">
          ${[60, 600, 3600, 86400].map((s) => `<option value="${s}" ${state.replay.speed === s ? "selected" : ""}>${s}×</option>`).join("")}
        </select>
        <div class="progress" id="progress" title="Seek"><i id="progress-fill"></i></div>
        <span class="clock mono" id="clock">${clock(d.start_ts)}</span>
      </div>
      <button class="ghost" id="cases-btn">${icon("case", 13)} cases <b id="case-count">0</b></button>
    </div>
    <div class="tabs" id="tabs">
      ${[["overview", "Overview", "overview"], ["beacons", "Beacons", "beacon"], ["sessions", "Sessions", "session"],
         ["dns", "DNS tunnels", "dns"], ["tls", "TLS / JA3", "tls"]].map(([k, label, ico]) =>
        `<button data-tab="${k}" class="${state.tab === k ? "active" : ""}">${icon(ico, 14)}<span>${label}</span></button>`).join("")}
    </div>
    <div id="table-wrap"></div>
    <div id="detail-panel"></div>`;

  $("#search").oninput = (e) => { state.q = e.target.value; renderTable(); };
  $("#filters").querySelectorAll("button").forEach((b) => { b.onclick = () => { state.filter = b.dataset.filter; renderCapture(); }; });
  $("#tabs").querySelectorAll("button").forEach((b) => { b.onclick = () => setTab(b.dataset.tab); });
  const tb = document.querySelector(".toolbar");
  if (tb) tb.style.display = state.tab === "overview" ? "none" : "";
  $("#replay-btn").onclick = toggleReplay;
  $("#speed").onchange = (e) => { state.replay.speed = Number(e.target.value); };
  $("#progress").onclick = (e) => {
    const r = e.currentTarget.getBoundingClientRect();
    const frac = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
    state.replay.t = state.replay.start + frac * (state.replay.end - state.replay.start);
    renderTable(); renderReplayUI();
  };
  $("#cases-btn").onclick = openDrawer;
  renderCaseCount();
  renderTable();
  renderDetail();
  if (state.replay.active) renderReplayUI();
}

function verdictChip(id) {
  const eps = ((state.eval && state.eval.combined && state.eval.combined.endpoints) || []).filter((e) => e.capture === id);
  if (!eps.length) return `<span class="chip">labelled C2 <b>none expected</b></span>`;
  const hit = eps.filter((e) => e.detected).length;
  const cls = hit === eps.length ? "score high" : hit ? "score medium" : "score low";
  return `<span class="chip">labelled C2 <b class="${cls}" style="padding:1px 6px">${hit}/${eps.length}</b> detected</span>`;
}

function setTab(tab) {
  state.tab = tab;
  const tb = document.querySelector(".toolbar");
  if (tb) tb.style.display = tab === "overview" ? "none" : "";
  const panel = $("#detail-panel");
  if (panel) panel.style.display = tab === "overview" ? "none" : "";
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  state.selected = null;
  renderTable(); renderDetail();
}

/* ------------------------------------------------------------------ table */
function visibleFindings() {
  const now = state.replay.active ? state.replay.t : Infinity;
  const q = state.q.trim().toLowerCase();
  return findings().filter((f) => {
    const detForTab = { beacons: "beacon", sessions: "session", dns: "dns" }[state.tab];
    if (detForTab && f.det !== detForTab) return false;
    if (f.time && f.time > now) return false;
    const c = caseOf(f).status;
    if (state.filter !== "all" && c !== state.filter) return false;
    if (!q) return true;
    const hay = [f.label, f.port, f.context, f.tier, (state.meta && (state.meta.family + " " + state.meta.file)) || "",
      ...(f.raw.reasons || []), f.raw.sni, f.raw.org, f.raw.domain, f.raw.ja3].join(" ").toLowerCase();
    return hay.includes(q);
  }).sort((a, b) => b.score - a.score);
}

function statusBadge(f) {
  const c = caseOf(f);
  const map = { new: ["new", ""], assigned: ["assigned", "warn"], closed: ["closed", "ok"], fp: ["false positive", "muted"] };
  const [label, cls] = map[c.status] || map.new;
  return `<span class="status ${cls}" title="${esc(c.reason || "")}">${label}</span>`;
}

function renderTable() {
  const wrap = $("#table-wrap");
  if (!wrap) return;
  if (state.tab === "overview") return renderOverview(wrap);
  if (state.tab === "tls") return renderTls(wrap);
  const rows = visibleFindings();
  if (!rows.length) {
    const hasAny = state.data && ((state.data.beacons || []).length || (state.data.sessions || []).length || (state.data.dns_tunnels || []).length);
    wrap.innerHTML = `<div class="state">${icon("empty", 28)}<h3>${hasAny ? "No findings match this filter" : "No findings in this capture"}</h3>
      <p>${hasAny ? "Clear the search or switch the status filter to see the rest." : "Beacon detection needs repeated, evenly spaced check-ins. An interactive RAT session can be real C2 and still not look periodic."}</p></div>`;
    return;
  }
  wrap.innerHTML = `<table><thead><tr>
    <th>score</th><th>detector</th><th>flow</th><th>port</th><th>interval</th><th>context</th><th>status</th><th class="actions-col">actions</th>
  </tr></thead><tbody>${rows.map((f, i) => {
    const extra = f.det === "beacon" ? `${num(f.raw.interval_median, 2)}s` : f.det === "session" ? `${(f.raw.packets || 0).toLocaleString()} pkts` : `${f.raw.queries} q`;
    return `<tr data-i="${i}" class="${state.selected === i ? "sel" : ""}">
      <td data-label="score"><span class="score ${esc(f.tier)}">${num(f.score)}</span></td>
      <td data-label="detector">${esc(f.det)}</td>
      <td data-label="flow" class="mono">${esc(f.label)}</td>
      <td data-label="port" class="mono">${f.port}</td>
      <td data-label="evidence" class="mono">${esc(extra)}</td>
      <td data-label="context">${esc((f.context || "").slice(0, 46))}</td>
      <td data-label="status">${statusBadge(f)}</td>
      <td class="actions-col">${rowActions()}</td></tr>`;
  }).join("")}</tbody></table>`;
  wrap.querySelectorAll("tbody tr").forEach((tr) => {
    tr.onclick = (e) => {
      if (e.target.closest("button")) return;
      selectRow(Number(tr.dataset.i));
    };
  });
  wrap.querySelectorAll("button[data-act]").forEach((b) => {
    b.onclick = (e) => {
      e.stopPropagation();
      const i = Number(b.closest("tr").dataset.i);
      state.selected = i;
      doAction(rows[i], b.dataset.act);
    };
  });
}

function rowActions() {
  return `<button class="rowbtn" data-act="fp" title="Mark false positive (F)">FP</button>
          <button class="rowbtn" data-act="assign" title="Assign to me (A)">assign</button>
          <button class="rowbtn" data-act="close" title="Close (C)">close</button>
          <button class="rowbtn" data-act="export" title="Export ticket (E)">ticket</button>`;
}

function selectRow(i) {
  state.selected = i;
  document.querySelectorAll("#table-wrap tbody tr").forEach((tr) => tr.classList.toggle("sel", Number(tr.dataset.i) === i));
  renderDetail();
}

function renderTls(wrap) {
  const ja3 = (state.data && state.data.ja3) || [];
  const ja3s = (state.data && state.data.ja3s) || [];
  const quic = (state.data && state.data.quic) || {};
  const client = ja3.length ? `<table><thead><tr><th>JA3</th><th>JA4</th><th>flows</th><th>SNI seen</th><th>intel</th></tr></thead><tbody>
    ${ja3.map((j) => `<tr><td data-label="JA3" class="mono">${esc(j.ja3)}</td>
      <td data-label="JA4" class="mono">${esc(j.ja4 || "-")}</td>
      <td data-label="flows" class="mono">${j.count}</td>
      <td data-label="SNI seen">${esc((j.snis || []).join(", ") || "-")}</td>
      <td data-label="intel">${j.blocklisted ? '<span class="score high">blocklisted</span>' : "-"}</td></tr>`).join("")}
    </tbody></table><p class="note">JA3 hashes the order of the client's lists, so Chrome's per-connection shuffling gives one browser many values. JA4 sorts before hashing and keeps one value per client build. A blocklist match is strong evidence; a missing match means nothing.</p>`
    : `<p class="note">No TLS ClientHello parsed in this capture.</p>`;
  const server = ja3s.length ? `<h3 class="sub">Server fingerprints</h3><table><thead><tr><th>JA3S</th><th>version</th><th>cipher</th><th>flows</th><th>servers seen</th></tr></thead><tbody>
    ${ja3s.map((j) => `<tr><td data-label="JA3S" class="mono">${esc(j.ja3s)}</td>
      <td data-label="version" class="mono">${esc(String(j.version))}</td>
      <td data-label="cipher" class="mono">${esc(String(j.cipher))}</td>
      <td data-label="flows" class="mono">${j.count}</td>
      <td data-label="servers seen" class="mono">${esc((j.servers || []).slice(0, 3).join(", ") || "-")}</td></tr>`).join("")}
    </tbody></table><p class="note">JA3S is the server's answer: version, chosen cipher and extension list. A server keeps one value across every connection it accepts.</p>` : "";
  const ja4 = (state.data && state.data.ja4) || [];
  const clientJa4 = ja4.length ? `<h3 class="sub">Client fingerprints (JA4)</h3><table><thead><tr><th>JA4</th><th>flows</th><th>JA3 behind it</th><th>SNI seen</th></tr></thead><tbody>
    ${ja4.map((j) => `<tr><td data-label="JA4" class="mono">${esc(j.ja4)}</td>
      <td data-label="flows" class="mono">${j.count}</td>
      <td data-label="JA3 behind it" class="mono">${esc(j.ja3 || "-")}</td>
      <td data-label="SNI seen">${esc((j.snis || []).slice(0, 2).join(", ") || "-")}</td></tr>`).join("")}
    </tbody></table><p class="note">JA4 sorts the cipher and extension lists before hashing and folds in ALPN, the supported versions and the signature algorithms, so a client build keeps one value where JA3 drifts. One JA3 can cover several JA4s, which is why this table is counted on its own.</p>` : "";
  const quicNote = quic.flows
    ? `<p class="note">${quic.flows} QUIC flow${quic.flows === 1 ? "" : "s"} (${esc((quic.versions || []).join(", ") || "unknown version")}), ${quic.initial} of them Initial. The header is read; the handshake inside it is encrypted, so these flows are scored on timing and packet sizes and carry no TLS fingerprint.</p>`
    : (quic.unparsed_udp ? `<p class="note">${quic.unparsed_udp} UDP flow(s) to a QUIC port did not parse as QUIC and were not fingerprinted.</p>` : "");
  wrap.innerHTML = client + server + clientJa4 + quicNote;
}

/* ----------------------------------------------------------------- detail */
function renderDetail() {
  const panel = $("#detail-panel");
  if (!panel || state.tab === "overview") { if (panel) panel.innerHTML = ""; return; }
  const rows = visibleFindings();
  const f = rows[state.selected == null ? 0 : state.selected] || rows[0];
  if (!f) { panel.innerHTML = ""; return; }
  const c = caseOf(f);
  const reasons = (f.raw.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("");
  const comp = f.raw.components || null;
  const bars = comp ? `<div class="bars">${["regularity", "volume", "payload", "rarity", "anomaly"].map((k) =>
    `<div class="bar"><span>${k}</span><i class="${comp[k] < 0.4 ? "low" : ""}" style="width:${Math.round((comp[k] || 0) * 100)}%"></i><span>${num(comp[k], 2)}</span></div>`).join("")}</div>` : "";
  const facts = f.det === "beacon" ? `
      <dt>interval</dt><dd>${num(f.raw.interval_median, 2)} s · jitter ${num(f.raw.jitter_pct)}%</dd>
      <dt>events / span</dt><dd>${f.raw.events} over ${dur(f.raw.span_seconds)} · on-beat ${(100 * f.raw.beat_coverage).toFixed(0)}%</dd>
      <dt>method</dt><dd>${esc(f.raw.method)}${f.raw.sessions > 1 ? " · " + f.raw.sessions + " sessions" : ""}</dd>
      <dt>server</dt><dd>${esc(f.raw.sni || "no SNI")}${f.raw.asn && f.raw.asn.asn ? " · AS" + f.raw.asn.asn + " " + esc(f.raw.asn.org || "") : ""}</dd>`
    : f.det === "session" ? `
      <dt>packets / duration</dt><dd>${(f.raw.packets || 0).toLocaleString()} · ${dur(f.raw.duration_s)}</dd>
      <dt>bytes</dt><dd>${(f.raw.client_bytes || 0).toLocaleString()} out / ${(f.raw.server_bytes || 0).toLocaleString()} in</dd>
      <dt>server</dt><dd>${esc(f.raw.sni || "no SNI")}</dd>`
    : `
      <dt>queries</dt><dd>${f.raw.queries} for ${f.raw.unique_names} unique names</dd>
      <dt>labels</dt><dd>mean ${num(f.raw.mean_subdomain_len)} chars · entropy ${num(f.raw.mean_entropy, 2)}</dd>
      <dt>record types</dt><dd>${(100 * f.raw.txt_share).toFixed(0)}% TXT/NULL/CNAME</dd>`;
  panel.innerHTML = `<div class="panel">
    <div class="panel-head">
      <h3>${esc(f.label)}${f.det !== "dns" ? ":" + f.port : ""} · ${num(f.score)} / 100 · ${esc(f.tier)}</h3>
      ${statusBadge(f)}
    </div>
    <dl class="kv">${facts}</dl>
    ${f.det === "beacon" ? `<h3 style="margin-top:14px">Interval histogram</h3><canvas id="hist" height="110"></canvas>
      <h3 style="margin-top:14px">Check-in timeline</h3><canvas id="time" height="70"></canvas>` : ""}
    ${bars}
    <ul class="reasons">${reasons}</ul>
    ${f.det === "dns" && f.raw.sample_names ? `<p class="note mono">${f.raw.sample_names.map(esc).join("<br>")}</p>` : ""}
    <div class="casebar">
      <button class="rowbtn" data-act="fp">mark false positive</button>
      <button class="rowbtn" data-act="assign">assign to me</button>
      <button class="rowbtn" data-act="close">close</button>
      <button class="rowbtn" data-act="export">${icon("export", 12)} export ticket</button>
      ${c.status !== "new" ? `<span class="case-note">${esc(c.status)}${c.owner ? " · " + esc(c.owner) : ""}${c.reason ? " · " + esc(c.reason) : ""}</span>` : ""}
    </div>
  </div>`;
  panel.querySelectorAll("button[data-act]").forEach((b) => { b.onclick = () => doAction(f, b.dataset.act); });
  if (f.det === "beacon") { drawHistogram(f.raw); drawTimeline(f.raw); }
}

function drawHistogram(b) {
  const c = $("#hist");
  if (!c) return;
  const dpr = window.devicePixelRatio || 1;
  c.width = c.clientWidth * dpr; c.height = 110 * dpr;
  const ctx = c.getContext("2d"); ctx.scale(dpr, dpr);
  const W = c.clientWidth, H = 110, pad = 16;
  ctx.clearRect(0, 0, W, H);
  const hist = b.histogram || [];
  const max = Math.max(1, ...hist.map((h) => h.count));
  const slot = Math.min(110, (W - pad * 2) / Math.max(1, hist.length));
  const bw = Math.max(24, Math.min(64, slot - 16));
  ctx.font = "11px ui-monospace,monospace";
  hist.forEach((h, i) => {
    const x = pad + i * slot + Math.max(0, (slot - bw) / 2);
    const hgt = (H - 42) * (h.count / max);
    ctx.fillStyle = h.beats === 1 ? "#2dd4bf" : "#1f6f6a";
    ctx.fillRect(x, H - 24 - hgt, bw, hgt);
    ctx.fillStyle = "#8494a7"; ctx.fillText(h.beats + "×", x + 2, H - 8);
    ctx.fillStyle = "#dbe4ee"; ctx.fillText(String(h.count), x + 2, H - 30 - hgt);
  });
  ctx.strokeStyle = "#1f2b38"; ctx.beginPath(); ctx.moveTo(pad, H - 24); ctx.lineTo(W - pad, H - 24); ctx.stroke();
}

function drawTimeline(b) {
  const c = $("#time");
  if (!c) return;
  const dpr = window.devicePixelRatio || 1;
  c.width = c.clientWidth * dpr; c.height = 70 * dpr;
  const ctx = c.getContext("2d"); ctx.scale(dpr, dpr);
  const W = c.clientWidth, H = 70, pad = 10;
  ctx.clearRect(0, 0, W, H);
  const pts = b.timeline || [];
  if (!pts.length) return;
  const span = Math.max(1, b.span_seconds);
  ctx.strokeStyle = "#1f2b38";
  for (let i = 0; i <= 4; i++) {
    const x = pad + (W - pad * 2) * (i / 4);
    ctx.beginPath(); ctx.moveTo(x, 12); ctx.lineTo(x, H - 16); ctx.stroke();
    ctx.fillStyle = "#6b7c8f"; ctx.font = "10px ui-monospace,monospace";
    const label = dur(span * (i / 4));
    ctx.fillText(label, Math.min(W - 30, x + 2), H - 4);
  }
  pts.forEach((t) => { ctx.fillStyle = "#2dd4bf"; ctx.fillRect(pad + (W - pad * 2) * (t / span), 16, 2, H - 36); });
}

/* ------------------------------------------------------------------ cases */
function doAction(f, act) {
  if (!f) return;
  if (act === "fp") return askReason(f);
  if (act === "assign") return setCase(f, { status: "assigned", owner: "me" });
  if (act === "close") return setCase(f, { status: "closed", owner: caseOf(f).owner || "me" });
  if (act === "export") return exportTicket(f);
}

function askReason(f) {
  const c = caseOf(f);
  openModal(`<h3>Mark false positive</h3>
    <p class="note">${esc(f.label)}${f.det !== "dns" ? ":" + f.port : ""} · score ${num(f.score)}</p>
    <textarea id="fp-reason" rows="4" placeholder="Why is this benign? e.g. Windows telemetry, NTP, backup agent…">${esc(c.reason || "")}</textarea>
    <div class="modal-actions"><button class="ghost" id="fp-cancel">cancel</button>
    <button class="primary" id="fp-save">save as false positive</button></div>`);
  $("#fp-cancel").onclick = closeModal;
  $("#fp-save").onclick = () => {
    const reason = $("#fp-reason").value.trim() || "no reason given";
    setCase(f, { status: "fp", reason, owner: "me" });
    closeModal();
  };
  $("#fp-reason").focus();
}

function renderCaseCount() {
  const el = $("#case-count");
  if (!el) return;
  const n = findings().filter((f) => caseOf(f).status !== "new").length;
  el.textContent = String(n);
}

function openDrawer() {
  renderDrawer();
  $("#drawer").classList.add("on");
  $("#drawer").setAttribute("aria-hidden", "false");
}
function closeDrawer() { $("#drawer").classList.remove("on"); $("#drawer").setAttribute("aria-hidden", "true"); }

function renderDrawer() {
  const body = $("#drawer-body");
  if (!body) return;
  const rows = findings().filter((f) => caseOf(f).status !== "new");
  if (!rows.length) { body.innerHTML = `<p class="note">No cases yet. Mark a finding false positive, assign it, or close it and it lands here.</p>`; return; }
  body.innerHTML = rows.map((f) => {
    const c = caseOf(f);
    return `<div class="case">
      <div class="case-top"><span class="score ${esc(f.tier)}">${num(f.score)}</span>
        <b>${esc(f.label)}${f.det !== "dns" ? ":" + f.port : ""}</b>${statusBadge(f)}</div>
      <div class="case-sub">${esc(f.det)} · ${esc(c.owner || "")} ${c.reason ? "· " + esc(c.reason) : ""}</div>
      <div class="case-actions">
        <button class="rowbtn" data-open="${esc(keyOf(f))}">open</button>
        <button class="rowbtn" data-reopen="${esc(keyOf(f))}">reopen</button>
        <button class="rowbtn" data-ticket="${esc(keyOf(f))}">ticket</button>
      </div></div>`;
  }).join("");
  body.querySelectorAll("[data-open]").forEach((b) => {
    b.onclick = () => {
      const f = findings().find((x) => keyOf(x) === b.dataset.open);
      if (!f) return;
      state.tab = f.det === "beacon" ? "beacons" : f.det === "session" ? "sessions" : "dns";
      closeDrawer(); renderCapture();
      const rows = visibleFindings();
      const idx = rows.findIndex((x) => keyOf(x) === b.dataset.open);
      if (idx >= 0) selectRow(idx);
    };
  });
  body.querySelectorAll("[data-reopen]").forEach((b) => {
    b.onclick = () => {
      const k = b.dataset.reopen;
      if (state.cases[k]) { delete state.cases[k]; saveCases(); renderDrawer(); renderTable(); renderDetail(); renderCaseCount(); }
    };
  });
  body.querySelectorAll("[data-ticket]").forEach((b) => {
    b.onclick = () => {
      const f = findings().find((x) => keyOf(x) === b.dataset.ticket);
      if (f) exportTicket(f);
    };
  });
}

function ticketFor(f) {
  const c = caseOf(f);
  const d = state.data;
  const lines = [
    `# BeaconHunter ticket — ${state.meta.family || state.meta.file || "capture"}`,
    "",
    `- capture: \`${d.file}\``,
    `- sha256: \`${d.sha256}\``,
    `- analysed: ${d.packets_total} packets, ${d.flows} flows, ${dur(d.duration_s)}`,
    `- detector: ${f.det}`,
    `- finding: \`${f.label}${f.det !== "dns" ? ":" + f.port : ""}\``,
    `- score: ${num(f.score)} (${f.tier})`,
    `- first seen: ${clock(f.time)}`,
    "",
    "## Evidence",
    ...(f.raw.reasons || []).map((r) => `- ${r}`),
    "",
    "## Analyst",
    `- status: ${c.status}`,
    `- owner: ${c.owner || "unassigned"}`,
    `- reason: ${c.reason || "—"}`,
    `- updated: ${c.at || "—"}`,
    "",
    "_Generated by BeaconHunter from the capture above; scores are reproducible with `python3 -m beaconhunter analyze <pcap>`._",
  ];
  return lines.join("\n");
}

function exportTicket(f) {
  const blob = new Blob([ticketFor(f)], { type: "text/markdown" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `beaconhunter-${(state.meta.id || "capture")}-${f.det}-${String(f.id).replace(/[^a-zA-Z0-9.-]/g, "_")}.md`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  toast("Ticket exported", "ok");
}

/* ----------------------------------------------------------------- replay */
function toggleReplay() {
  const r = state.replay;
  if (!r.active) {
    r.active = true; r.t = r.start; r.playing = true; r.last = performance.now();
    state.selected = null;
    renderTable(); renderDetail(); renderReplayUI();
    requestAnimationFrame(tick);
    return;
  }
  r.playing = !r.playing;
  if (r.playing) { r.last = performance.now(); requestAnimationFrame(tick); }
  renderReplayUI();
}

function tick(now) {
  const r = state.replay;
  if (!r.active || !r.playing) return;
  const dt = Math.min(2, (now - r.last) / 1000);
  r.last = now;
  r.t += dt * r.speed;
  if (r.t >= r.end) { r.t = r.end; r.playing = false; }
  const fire = findings().filter((f) => f.time && f.time <= r.t && f.time > r.t - dt * r.speed - 1);
  fire.forEach((f) => toast(`ALERT ${num(f.score)} · ${f.det} · ${f.label}`, f.tier === "high" ? "bad" : "warn"));
  renderTable(); renderReplayUI();
  if (r.playing) requestAnimationFrame(tick);
}

function renderReplayUI() {
  const r = state.replay;
  const fill = $("#progress-fill");
  if (!fill) return;
  const span = Math.max(1, r.end - r.start);
  fill.style.width = `${Math.min(100, 100 * (r.t - r.start) / span)}%`;
  $("#clock").textContent = r.active ? clock(r.t) : clock(r.start);
  const btn = $("#replay-btn");
  btn.textContent = r.active ? (r.playing ? "❚❚ pause" : "▶ resume") : "▶ replay";
  btn.classList.toggle("on", r.active);
}

/* ----------------------------------------------------------------- upload */
async function analyseFile(file) {
  const name = file.name.replace(/[^A-Za-z0-9._-]/g, "_");
  const drop = $("#drop");
  drop.classList.add("on");
  drop.innerHTML = `<div class="drop-card"><b>Analysing ${esc(file.name)}</b><span id="drop-status">starting engine…</span></div>`;
  const t0 = performance.now();
  const timer = setInterval(() => {
    const el = $("#drop-status");
    if (el) el.textContent = `${state.engine} · ${((performance.now() - t0) / 1000).toFixed(0)}s · the file never leaves this tab`;
  }, 250);
  try {
    startEngine();
    const buffer = await file.arrayBuffer();
    // Wait for the worker to finish loading Pyodide.
    while (!engine.ready && state.engine !== "error") await new Promise((res) => setTimeout(res, 200));
    if (state.engine === "error") throw new Error("engine could not load (no network for Pyodide?)");
    const res = await engineAnalyze(name, buffer);
    const data = JSON.parse(res.json);
    data.file = file.name;
    const id = "upload-" + Date.now();
    state.userCaptures.unshift({ id, name: file.name, note: `${(file.size / 1e6).toFixed(1)} MB · ${((res.ms || 0) / 1000).toFixed(1)}s in browser`, data });
    state.meta = { id, family: file.name, kind: "upload" };
    state.data = data;
    // open on the detector that actually found something, so an upload never lands on an empty tab
    state.tab = data.flagged_beacons ? "beacons"
      : data.flagged_sessions ? "sessions"
      : data.flagged_dns ? "dns" : "beacons";
    state.selected = null; state.q = ""; state.filter = "all";
    resetReplay(); renderSidebar(); renderCapture();
    toast(`Analysed ${file.name}: ${data.flagged_beacons} beacons, ${data.flagged_sessions} sessions, ${data.flagged_dns} DNS`, "ok");
  } catch (err) {
    toast("Analysis failed: " + err.message, "bad");
    $("#detail").innerHTML = `<div class="error">Analysis failed: ${esc(err.message)}.
      <p class="note" style="margin-top:8px">The engine runs locally; if it could not start, check that the page could download Pyodide, then try again.</p>
      <div style="margin-top:12px"><button class="ghost" id="retry-upload">load another pcap</button></div></div>`;
    const b = $("#retry-upload");
    if (b) b.onclick = () => $("#file-input").click();
  } finally {
    clearInterval(timer);
    drop.classList.remove("on");
    drop.innerHTML = `<div class="drop-card"><b>Drop a pcap</b><span>analysed locally with Pyodide</span></div>`;
  }
}

/* -------------------------------------------------------------- overlays */
function toast(msg, kind) {
  const el = document.createElement("div");
  el.className = "toast " + (kind || "");
  el.textContent = msg;
  $("#toasts").appendChild(el);
  setTimeout(() => el.classList.add("out"), 4200);
  setTimeout(() => el.remove(), 5200);
}

function openModal(html) { $("#modal-card").innerHTML = html; $("#modal").classList.add("on"); $("#modal").setAttribute("aria-hidden", "false"); }
function closeModal() { $("#modal").classList.remove("on"); $("#modal").setAttribute("aria-hidden", "true"); }

const HELP = [
  ["L", "load a pcap"], ["/", "search findings"], ["j / k", "next / previous finding"],
  ["1 – 4", "switch tab"], ["F", "mark false positive"], ["A", "assign to me"],
  ["C", "close case"], ["E", "export ticket"], ["R", "start / pause replay"],
  ["T", "open cases"], ["?", "this help"], ["Esc", "close overlay"],
];
function toggleHelp(force) {
  const el = $("#help");
  const on = force != null ? force : !el.classList.contains("on");
  el.innerHTML = `<div class="help-card"><h3>Keyboard</h3><dl>${HELP.map(([k, v]) => `<dt><kbd>${k}</kbd></dt><dd>${v}</dd>`).join("")}</dl>
    <p class="note">Replay runs the alert timeline of the loaded capture at the selected speed. Uploads run the real Python engine in a Web Worker.</p></div>`;
  el.classList.toggle("on", on);
  el.setAttribute("aria-hidden", on ? "false" : "true");
}

function currentFinding() {
  const rows = visibleFindings();
  return rows[state.selected == null ? 0 : state.selected];
}

document.addEventListener("keydown", (e) => {
  const typing = /input|textarea|select/i.test((e.target.tagName || "")) || e.target.isContentEditable;
  if (e.key === "Escape") { closeModal(); closeDrawer(); toggleHelp(false); return; }
  if (typing) return;
  const k = e.key;
  if (k === "?") { toggleHelp(); return; }
  if (k === "/") { e.preventDefault(); const s = $("#search"); if (s) s.focus(); return; }
  if (k === "l" || k === "L") { $("#file-input").click(); return; }
  if (k === "r" || k === "R") { toggleReplay(); return; }
  if (k === "t" || k === "T") { openDrawer(); return; }
  if (["1", "2", "3", "4"].includes(k)) { setTab(["beacons", "sessions", "dns", "tls"][Number(k) - 1]); return; }
  const f = currentFinding();
  if (!f) return;
  if (k === "j" || k === "k") {
    const rows = visibleFindings();
    const i = state.selected == null ? 0 : state.selected;
    const n = Math.min(rows.length - 1, Math.max(0, i + (k === "j" ? 1 : -1)));
    selectRow(n);
  }
  if (k === "f" || k === "F") askReason(f);
  if (k === "a" || k === "A") setCase(f, { status: "assigned", owner: "me" });
  if (k === "c" || k === "C") setCase(f, { status: "closed", owner: caseOf(f).owner || "me" });
  if (k === "e" || k === "E") exportTicket(f);
});

$("#load-btn").onclick = () => $("#file-input").click();
async function loadSampleCapture() {
  const name = "dns-tunnel-iodine.pcap";
  try {
    const res = await fetch("captures/" + name, { cache: "no-cache" });
    if (!res.ok) throw new Error(name + " -> " + res.status);
    const buf = await res.arrayBuffer();
    await analyseFile(new File([buf], name, { type: "application/vnd.tcpdump.pcap" }));
  } catch (err) {
    toast("Sample capture not available: " + err.message, "bad");
  }
}
const sampleBtn = $("#sample-btn");
if (sampleBtn) sampleBtn.onclick = () => loadSampleCapture();
if (new URLSearchParams(location.search).has("sample")) setTimeout(loadSampleCapture, 300);
$("#help-btn").onclick = () => toggleHelp();
$("#drawer-close").onclick = closeDrawer;
$("#file-input").onchange = (e) => { if (e.target.files[0]) analyseFile(e.target.files[0]); };
$("#engine-pill").onclick = () => { if (!engine.ready && !engine.loading) startEngine(); };
$("#modal").onclick = (e) => { if (e.target.id === "modal") closeModal(); };
["dragenter", "dragover"].forEach((ev) => document.addEventListener(ev, (e) => { e.preventDefault(); $("#drop").classList.add("on"); }));
document.addEventListener("dragleave", (e) => { if (e.relatedTarget === null) $("#drop").classList.remove("on"); });
document.addEventListener("drop", (e) => {
  e.preventDefault();
  if (e.dataTransfer.files && e.dataTransfer.files[0]) analyseFile(e.dataTransfer.files[0]);
  else $("#drop").classList.remove("on");
});
window.addEventListener("resize", () => { if (state.data && state.tab === "beacons") renderDetail(); });


/* ---------------------------------------------------------------- overview */
function renderOverview(wrap) {
  const ev = state.eval;
  if (!ev) {
    wrap.innerHTML = `<div class="state">${icon("alert", 26)}<h3>No evaluation data</h3><p>This build has no results/eval.json next to it.</p></div>`;
    return;
  }
  wrap.innerHTML = `<div class="panel"><picture><source media="(max-width:760px)" srcset="charts/mobile/precision-recall.svg"><img class="chart" src="charts/precision-recall.svg" alt="Precision and recall for the beacon, session and DNS detectors on the 18-capture corpus"></div></picture>
    <div class="panel"><picture><source media="(max-width:760px)" srcset="charts/mobile/threshold-sweep.svg"><img class="chart" src="charts/threshold-sweep.svg" alt="Precision and recall as the beacon threshold moves from 40 to 90"></div></picture>
    <div class="panel"><picture><source media="(max-width:760px)" srcset="charts/mobile/per-capture.svg"><img class="chart" src="charts/per-capture.svg" alt="Labelled C2 endpoints per capture and whether either detector flagged them"></div></picture>
    <div class="panel"><h3>${icon("overview", 15)} Corpus in this build</h3>
      <div class="stats" id="ov-stats"></div>
      <p class="note">Capture counts from results/index.json, scores from results/captures/, precision and recall from results/eval.json. The figures are drawn from those same files by scripts/charts.py, so the pictures and the tables cannot drift. Narrow screens get a compact variant of each figure with shorter labels, not a sideways scroll.</p></div>
    <div class="panel"><h3>${icon("case", 15)} How a capture becomes a finding</h3>
      <picture><source media="(max-width:760px)" srcset="charts/mobile/pipeline.svg"><img class="chart" src="charts/pipeline.svg" alt="Pipeline: pcap reader, packet parser, flow builder, four detectors, scoring, then CLI, console, evaluation and CI gate"></picture>
      <p class="note">Same engine in the CLI and in this page: the browser runs beaconhunter/ through Pyodide, no server involved.</p></div>`;
  const caps = state.captures || [];
  const sum = (k) => caps.reduce((a, c) => a + (c[k] || 0), 0);
  const kinds = caps.reduce((a, c) => { a[c.kind] = (a[c.kind] || 0) + 1; return a; }, {});
  const cells = [
    ["captures", caps.length],
    ["malware traffic", kinds.malware || 0],
    ["benign", kinds.benign || 0],
    ["DNS tunnel", kinds.dnstunnel || 0],
    ["packets", sum("packets").toLocaleString()],
    ["flows", sum("flows").toLocaleString()],
  ];
  const el = document.querySelector("#ov-stats");
  if (el) el.innerHTML = cells.map(([k, v]) => `<div><b>${v}</b><span>${k}</span></div>`).join("");
}

boot();


/* ------------------------------------------------------------ detector lab */
const LAB_EXAMPLE = {
  name: "smb-from-a-new-host",
  description: "A host contacting SMB on 445 with a repeatable interval is worth a look.",
  severity: "medium",
  match: "all",
  conditions: [
    { field: "server_port", op: "eq", value: 445 },
    { field: "events", op: "gte", value: 4 },
  ],
};

function labSpec() {
  const box = document.querySelector("#lab-spec");
  if (!box) return null;
  try {
    return JSON.parse(box.value);
  } catch (err) {
    labSay("That is not valid JSON: " + err.message);
    return null;
  }
}

function labSay(text) {
  const out = document.querySelector("#lab-out");
  if (out) out.textContent = text;
}

function labAsk(action, spec) {
  return new Promise((resolve) => {
    if (!engine.worker || !engine.ready) {
      labSay("The engine is still starting. Load a capture first: the rule runs on the capture in this tab.");
      resolve(null);
      return;
    }
    const handler = (e) => {
      const m = e.data || {};
      if (m.type !== "detector") return;
      engine.worker.removeEventListener("message", handler);
      resolve(m.result);
    };
    engine.worker.addEventListener("message", handler);
    engine.worker.postMessage({ type: "detector", action, spec });
  });
}

function labRender(result) {
  if (!result) return;
  if (result.problems && result.problems.length) {
    labSay("Refused by the validator:\n" + result.problems.map((p) => "  - " + p).join("\n"));
    return;
  }
  if (typeof result.matches === "number" && result.hits) {
    const lines = result.hits.slice(0, 8).map((h) =>
      `  ${(h.score ?? 0).toFixed(1)}  ${h.client || ""} -> ${h.server || ""}:${h.server_port || ""}  ${h.method || ""}`);
    labSay(`Valid. ${result.matches} match(es) in this capture.\n` + lines.join("\n"));
    return;
  }
  labSay("Valid: the engine knows every field and operator in this rule.");
}

function labBoot() {
  const box = document.querySelector("#lab-spec");
  if (!box) return;
  box.value = JSON.stringify(LAB_EXAMPLE, null, 1);
  const validate = document.querySelector("#lab-validate");
  const run = document.querySelector("#lab-run");
  const download = document.querySelector("#lab-download");
  if (validate) validate.addEventListener("click", async () => {
    const spec = labSpec();
    if (spec) labRender(await labAsk("validate", spec));
  });
  if (run) run.addEventListener("click", async () => {
    const spec = labSpec();
    if (spec) labRender(await labAsk("run", spec));
  });
  if (download) download.addEventListener("click", () => {
    const spec = labSpec();
    if (!spec) return;
    const name = (spec.name || "detector") + ".json";
    const blob = new Blob([JSON.stringify(spec, null, 1) + "\n"], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    link.click();
    URL.revokeObjectURL(link.href);
    labSay(`Downloaded ${name}.\n\nCommit it with:\n  git add detectors/${name} && git commit -m 'feat(detectors): add ${spec.name || "detector"}'`);
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", labBoot);
} else {
  labBoot();
}
