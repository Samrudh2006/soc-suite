/* The console's front end: one worker, three tabs, one result panel. */
(() => {
  const $ = (id) => document.getElementById(id);
  const state = { tool: "loghawk", file: null, buffer: null, ready: false, busy: false };
  const worker = new Worker("console/worker.js");

  const status = (text) => { $("status").textContent = text; };
  const escape = (value) => String(value ?? "").replace(/[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  // "1 incidents" reads as a bug to anyone looking at the page, and the count is
  // the first thing they read. One helper, used by every headline.
  const count = (n, word) => `${n ?? "?"} ${word}${n === 1 ? "" : "s"}`;

  // A stranger should be able to see the tool work without hunting for a file, so
  // each tab carries one real sample that ships with the repository.
  const samples = {
    loghawk: { path: "console/samples/loghawk-sample.log", name: "loghawk-sample.log",
               what: "a real OpenSSH log" },
    phishscope: { path: "console/samples/phishscope-sample.eml", name: "phishscope-sample.eml",
                  what: "a real phishing message" },
    // The packets tab had no sample, so the one tab that needs a file a stranger is
    // least likely to have on hand was also the one tab with nothing to click. This
    // is the capture BeaconHunter's own walkthrough opens with: 24 connections to one
    // address, sixty seconds apart, which the engine scores 70.1 on method "reconnect".
    beaconhunter: { path: "console/samples/beaconhunter-sample.pcap", name: "beaconhunter-sample.pcap",
                    what: "the capture BeaconHunter's walkthrough starts from - 24 check-ins to one address, 60s apart" },
  };

  const expected = {
    loghawk: ".log, .txt, .json, .evtx-derived text",
    beaconhunter: ".pcap, .pcapng, .cap",
    phishscope: ".eml, .txt",
  };

  function selectTab(tool) {
    state.tool = tool;
    for (const tab of document.querySelectorAll(".tab")) {
      tab.setAttribute("aria-selected", String(tab.dataset.tool === tool));
    }
    $("dropText").textContent = `Drop a file here (${expected[tool]}), or choose one`;
    const sample = samples[tool];
    const button = $("sample");
    if (button) {
      if (sample) { button.textContent = "Try " + sample.name; button.hidden = false; }
      else { button.hidden = true; }
    }
    $("result").innerHTML = "";
  }

  function setFile(file) {
    state.file = file;
    state.buffer = null;
    $("dropText").textContent = `${file.name} · ${(file.size / 1024).toFixed(1)} KB`;
    $("run").disabled = false;
    status("loaded, not run yet");
  }

  function startWorker() {
    if (state.ready || state.busy) return;
    state.busy = true;
    status("loading the runtime and the engines, once");
    worker.postMessage({ type: "init" });
  }

  worker.onmessage = (event) => {
    const m = event.data || {};
    if (m.type === "status") { status(m.text); return; }
    if (m.type === "ready") {
      state.ready = true; state.busy = false;
      status("runtime ready");
      return;
    }
    if (m.type === "error") {
      state.busy = false;
      status("that did not run");
      $("result").innerHTML = `<p class="headline err">${escape(m.error)}</p>`;
      return;
    }
    if (m.type === "result") {
      state.busy = false;
      $("run").disabled = false;
      status(`${m.tool} ran in ${(m.ms / 1000).toFixed(1)}s`);
      render(m.tool, m.payload);
    }
  };

  const table = (headers, rows) => `
    <table><thead><tr>${headers.map((h) => `<th>${escape(h)}</th>`).join("")}</tr></thead>
    <tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`;

  function render(tool, payload) {
    let headline = "";
    let body = "";
    if (tool === "loghawk") {
      const incidents = payload.incidents || [];
      const alerts = payload.alerts || [];
      headline = `${count(payload.stats?.events ?? 0, "event")} · ${count(alerts.length, "alert")} · `
        + `${count(incidents.length, "incident")} · ${count(payload.rules ?? 0, "rule")}`;
      body = incidents.length
        ? table(["Incident", "Priority", "Risk", "What it is", "ATT&CK"], incidents.slice(0, 12).map((i) => [
            `<span class="mono">${escape(i.incident_id)}</span>`, escape(i.priority),
            escape(Number(i.risk).toFixed(1)), escape(i.title),
            escape((i.techniques || []).join(", "))]))
        : `<p>No incident crossed the correlation window. ${count(alerts.length, "alert")} fired and none of them correlated.</p>`;
    } else if (tool === "beaconhunter") {
      const flagged = ["beacons", "sessions", "dns_tunnels"].flatMap((key) =>
        (payload[key] || []).filter((row) => Number(row.score) >= 45).map((row) => [key, row]));
      const packets = payload.packets_total ?? payload.packets ?? payload.packets_parsed;
      const flows = payload.flows;
      headline = `${count(packets, "packet")} · ${count(flows, "flow")} · `
        + `${count(flagged.length, "finding")} above the ranking floor`;
      body = flagged.length
        ? table(["Kind", "Score", "Client", "Server", "Port", "Why"], flagged.slice(0, 12).map(([kind, row]) => [
            escape(kind), escape(Number(row.score).toFixed(1)), `<span class="mono">${escape(row.client)}</span>`,
            `<span class="mono">${escape(kind === "dns_tunnels" ? (row.domain || row.server || "") : (row.server || ""))}</span>`,
            escape(kind === "dns_tunnels" ? "" : (row.server_port ?? row.port ?? "")),
            escape((row.reasons || []).slice(0, 1).join(""))]))
        : "<p>Nothing in this capture scored above the floor.</p>";
    } else {
      const verdict = payload.verdict ?? payload.label ?? "unknown";
      const score = payload.score ?? payload.risk_score ?? "";
      const signals = payload.findings || payload.signals || [];
      const detail = payload.score_detail || {};
      headline = `Verdict: ${verdict} · score ${Number(score).toFixed(1)}`
        + (payload.action ? ` · ${payload.action}` : "")
        + (detail.model ? ` · ${detail.model} model` : "");
      // `points` is the rule's own size and is always positive; `contribution` is
      // what the fitted model actually added or removed, and it is signed. Three
      // signals on this message subtract, so printing points made the table read
      // as if they added to a score they pushed down.
      const signed = (f) => {
        const value = f.contribution ?? f.points ?? 0;
        return (Number(value) > 0 ? "+" : "") + Number(value).toFixed(2);
      };
      body = signals.length
        ? table(["Signal", "Category", "Signed points", "Why"], signals.slice(0, 12).map((f) => [
            `<span class="mono">${escape(f.code ?? f.name ?? "")}</span>`,
            escape(f.category ?? ""),
            escape(signed(f)),
            escape(f.note ?? f.detail ?? "")]))
        : "<p>No individual signal fired. The JSON below carries the whole analysis.</p>";
    }
    // The engines write the explanation themselves, from the analysis that produced
    // the finding, so this renders text rather than composing sentences here.
    const explain = (payload.explain || "").trim();
    const explanation = explain
      ? `<h3>Why, in the engine's own words</h3><pre class="explain">${escape(explain)}</pre>`
      : "";
    const json = JSON.stringify(payload, null, 2);
    $("result").innerHTML = `<p class="headline">${escape(headline)}</p>${body}${explanation}
      <p><button class="primary" id="download" type="button">Download the JSON</button></p>`;
    $("download").onclick = () => {
      const blob = new Blob([json], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `${tool}-result.json`;
      a.click();
      URL.revokeObjectURL(a.href);
    };
  }

  // Loading a sample and then asking someone to press Run was two clicks where
  // one will do: the sample exists so a stranger can watch the tool work, not so
  // they can prove they can find a second button.
  async function loadSample(tool) {
    const spec = samples[tool];
    if (!spec) return false;
    status("loading " + spec.name);
    try {
      const res = await fetch(spec.path);
      if (!res.ok) throw new Error(spec.path + " answered " + res.status);
      const blob = await res.blob();
      setFile(new File([blob], spec.name, { type: blob.type || "application/octet-stream" }));
      status(spec.name + " loaded - " + spec.what);
      return true;
    } catch (err) {
      status("the sample did not load: " + (err && err.message || err));
      return false;
    }
  }

  const sampleButton = $("sample");
  if (sampleButton) {
    sampleButton.onclick = async () => {
      if (await loadSample(state.tool)) await runCurrent();
    };
  }

  for (const tab of document.querySelectorAll(".tab")) {
    tab.onclick = () => selectTab(tab.dataset.tool);
  }

  $("choose").onclick = () => $("file").click();
  $("file").onchange = (e) => { if (e.target.files[0]) setFile(e.target.files[0]); };

  const drop = $("drop");
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = (e) => {
    e.preventDefault(); drop.classList.remove("over");
    if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]);
  };

  async function runCurrent() {
    if (!state.file) return;
    $("run").disabled = true;
    try {
      state.buffer = state.buffer || await state.file.arrayBuffer();
    } catch (err) {
      // A File that cannot be read is worth saying out loud rather than
      // leaving the page looking frozen: a dropped file can be a directory, or
      // a handle that went away between the drop and the run.
      state.busy = false;
      $("run").disabled = false;
      status("that file could not be read");
      $("result").innerHTML = `<p class="headline err">Could not read ${escape(state.file.name)}: ${escape(err.message)}</p>`;
      return;
    }
    if (!state.ready) {
      // The runtime loads on the first run and stays loaded; the tab switch does
      // not reload it, which is the whole point of one worker.
      startWorker();
      const wait = setInterval(() => {
        if (state.ready) {
          clearInterval(wait);
          worker.postMessage({ type: "run", tool: state.tool, name: state.file.name, buffer: state.buffer });
        }
      }, 200);
      return;
    }
    status(`running ${state.tool}`);
    worker.postMessage({ type: "run", tool: state.tool, name: state.file.name, buffer: state.buffer });
  }

  $("run").onclick = runCurrent;

  // A link can carry the whole demonstration: console.html?sample=loghawk lands
  // on the log tab, fills in the sample and runs it, so the first thing a reader
  // sees is an incident rather than a drop zone and two buttons.
  const asked = new URLSearchParams(location.search).get("sample");
  const first = samples[asked] ? asked : "loghawk";
  selectTab(first);
  if (samples[asked]) {
    loadSample(asked).then((ok) => { if (ok) runCurrent(); });
  }
})();
