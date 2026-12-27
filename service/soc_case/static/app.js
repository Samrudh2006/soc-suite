'use strict';
const get = id => document.getElementById(id);
const state = { wid: null, members: [], cursor: null, active: null, queueEpoch: 0, caseEpoch: 0, searchEpoch: 0,
  cases: [], hasMore: false, filter: {status: 'all', tool: 'all'} };
const labels = { open: 'Open', in_review: 'In review', closed: 'Closed' };
const verdicts = { true_positive: 'a true positive', false_positive: 'a false positive', benign: 'benign' };
// The queue chip carries the qualifier the case page gives the same number: it is the
// highest alert or candidate risk inside the report, not a risk the case itself was given.
const riskQualifier = { loghawk: 'highest alert', beaconhunter: 'highest candidate', phishscope: 'report score' };
const engines = { phishscope: 'PhishScope', loghawk: 'LogHawk', beaconhunter: 'BeaconHunter' };
const DOT = '·';
const scanners = {
  phishscope: {label: 'Analyze an email', accept: '.eml,message/rfc822', suffix: /\.eml$/i, limit: 1,
    help: 'Upload one .eml (up to 1 MiB). Only the analysis report is saved, not the original file. Reports can contain email metadata, links and text excerpts. Links in reports are shown as text. DNS checks are off.'},
  loghawk: {label: 'Analyze a log file', accept: '.log,.txt,.csv,.xml,text/plain', suffix: /\.(log|txt|csv|xml)$/i, limit: 2,
    help: 'Upload one text log or XML export (up to 2 MiB). Choose the log format if it is known. The report stores alert evidence, which may include log excerpts; the original file is not saved.'},
  beaconhunter: {label: 'Analyze a packet capture', accept: '.pcap,.pcapng,application/vnd.tcpdump.pcap', suffix: /\.(pcap|pcapng)$/i, limit: 8,
    help: 'Upload one uncompressed .pcap or .pcapng (up to 8 MiB). Processed offline. The report may contain IPs, domains and capture warnings; the original capture is not saved.'},
};
function count(n, singular, plural = `${singular}s`) { return `${n} ${n === 1 ? singular : plural}`; }
function caseResult(row) {
  if (row.tool === 'loghawk') {
    const c = row.tool_counts || row.findings.stats;
    return `${count(c.alerts, 'alert')} · ${count(c.incidents, 'incident')} · ${count(c.events, 'event')}`;
  }
  if (row.tool === 'beaconhunter') {
    const f = row.findings;
    const c = row.tool_counts || {beacons:f.flagged_beacons, sessions:f.flagged_sessions, dns:f.flagged_dns, packets:f.packets_parsed};
    return `${count(c.beacons, 'flagged beacon')} · ${count(c.sessions, 'flagged session')} · ${count(c.dns, 'flagged DNS finding')} · ${count(c.packets, 'parsed packet')}`;
  }
  const f = row.findings || row;
  return `${f.verdict} · ${f.score}/100`;
}
function engineSays(row) {
  // The engine's suggested response is never the case's conclusion. It gets its own block,
  // its own label, and a line saying whose words these are; the analyst's response is
  // recorded in the playbook and shown separately below it.
  const action = row.tool === 'phishscope' ? (row.findings || {}).action : null;
  if (!action) return null;
  const box = element('div', '', 'engineSays');
  box.append(
    element('p', 'PhishScope suggests', 'engineLabel'),
    element('p', action, 'engineAction'),
    element('p', "The analyzer's suggestion, not the analyst's decision. What the analyst decided is recorded in the playbook.", 'help'),
  );
  return box;
}
function showAnalystResponse(data) {
  const line = get('analystResponse');
  if (!line) return;
  const steps = data.steps || [];
  const answered = steps.find(step => step.id === 'response' && step.recorded && step.recorded.choice)
    || steps.filter(step => step.recorded && step.recorded.choice).pop();
  line.hidden = false;
  line.textContent = answered
    ? `Analyst recorded: ${answered.recorded.choice}${answered.recorded.actor ? ` · ${answered.recorded.actor}` : ''}`
    : 'Analyst response: not recorded yet.';
  line.classList.toggle('recorded', Boolean(answered));
}
function scoreTrace(row) {
  // Where the number in the queue comes from, in the engine's own terms: what it is out of,
  // which findings produced it, and how they add up. Nothing here is recomputed by us.
  const report = row.findings || {};
  const box = document.createElement('div');
  const head = (value, tail) => {
    const p = element('p', '', 'scoreHead');
    p.append(document.createTextNode('Score '), element('strong', String(value)),
             document.createTextNode(` out of 100${tail ? ` ${DOT} ${tail}` : ''}`));
    return p;
  };
  const table = (headers, rows, foot) => {
    const node = document.createElement('table');
    node.className = 'scoreTable';
    const thead = document.createElement('thead');
    const hr = document.createElement('tr');
    for (const [text, klass] of headers) hr.append(element('th', text, klass));
    thead.append(hr);
    const body = document.createElement('tbody');
    for (const row of rows) {
      const tr = document.createElement('tr');
      for (const [text, klass] of row) tr.append(element('td', String(text), klass || ''));
      body.append(tr);
    }
    node.append(thead, body);
    if (foot) {
      const tfoot = document.createElement('tfoot');
      const fr = document.createElement('tr');
      for (const [text, klass] of foot) fr.append(element('td', String(text), klass || ''));
      tfoot.append(fr);
      node.append(tfoot);
    }
    return node;
  };
  if (row.tool === 'phishscope') {
    const detail = report.score_detail || {};
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const contribution = item => Number(item.contribution || 0);
    const sum = findings.reduce((total, item) => total + contribution(item), 0);
    const points = findings.reduce((total, item) => total + Number(item.points || 0), 0);
    box.append(head(report.score, `verdict ${report.verdict}`));
    box.append(element('p', `PhishScope's ${detail.model || 'own'} model turns the contributions below into this score. `
      + "Each contribution is the model's own number for that finding; they add to the contributions total, and "
      + "the intercept is added to it for the raw points the score is mapped from. The arithmetic is printed under "
      + "the table, from the report's own numbers.", 'help'));
    box.append(table(
      [['Finding', ''], ['Points', 'num'], ['Contribution', 'num']],
      findings.map(item => [[`${item.code}: ${item.note}`, ''], [item.points ?? '', 'num'],
                            [contribution(item).toFixed(2), 'num']]),
      [[`Total from ${count(findings.length, 'finding')}`, ''], [points, 'num'], [sum.toFixed(2), 'num']],
    ));
    // The model's raw points are its intercept plus the contributions, and the report now
    // carries all three, so the arithmetic is on the page rather than implied.
    // Which model produced this, and under what DNS state: two reports that disagree on a
    // contribution are usually two weights files, and a report that cannot say which model
    // and which DNS state made it cannot be compared with another one.
    const digest = detail.model_digest;
    const dnsOff = findings.every(item => !String(item.code || '').startsWith('dns_'));
    box.append(element('p', `Model ${digest ? digest : 'not named by this report'} ${DOT} DNS lookups off: this service `
      + 'runs the analyzer offline, so DNS-derived findings (dns_no_spf, dns_no_dmarc, dns_no_mx) are not in this '
      + `report${dnsOff ? '' : ' - yet it carries one, which the engine should not do with DNS off'}.`, 'help'));
    const raw = Number(detail.raw_points);
    const intercept = Number(detail.intercept);
    const total = Number(detail.contributions_total);
    if (Number.isFinite(raw) && Number.isFinite(intercept) && Number.isFinite(total)) {
      box.append(element('p', `Raw points ${raw.toFixed(2)} = intercept ${intercept.toFixed(3)} + contributions `
        + `${total.toFixed(3)}. The intercept is the model's own baseline, the term that is there before any finding `
        + 'is; the score above is that raw total mapped onto 0-100.', 'help'));
      if (Math.abs((intercept + total) - raw) > 0.02) {
        box.append(element('p', `The engine's own three numbers do not add up: ${intercept.toFixed(3)} + ${total.toFixed(3)} `
          + `is ${(intercept + total).toFixed(3)}, and it reports ${raw.toFixed(3)} raw points. Printed as given, not adjusted.`,
          'help'));
      }
    }
    return box;
  }
  if (row.tool === 'loghawk') {
    const alerts = Array.isArray(report.alerts) ? report.alerts : [];
    const top = alerts.slice().sort((a, b) => Number(b.risk) - Number(a.risk))[0];
    if (!top) {
      box.append(head('none', 'no alert in this report carries a risk'));
      box.append(element('p', 'LogHawk reported no alerts, so there is no risk to take. That is the engine finding nothing '
        + 'in this log, not a missing number.', 'help'));
      return box;
    }
    box.append(head(Math.round(Number(top.risk)), row.risk_label || 'the highest alert risk in this report'));
    box.append(element('p', `Each alert carries the risk its own rule gave it, out of 100, and the case takes the highest: `
      + `${top.alert_id} (${top.rule_id}, ${top.severity}, ${top.priority}) at ${Math.round(Number(top.risk))}, seen `
      + `${count(top.count, 'time')}. Every alert and its risk is in the list below.`, 'help'));
    box.append(table(
      [['Alert', ''], ['Rule', ''], ['Severity', ''], ['Risk', 'num']],
      alerts.map(alert => [[`${alert.alert_id} ${alert.title}`, ''], [alert.rule_id, ''],
                           [`${alert.severity}, ${alert.priority}`, ''],
                           [`${Math.round(Number(alert.risk))}/100`, 'num']]),
    ));
    return box;
  }
  const candidates = [
    ...(report.dns_tunnels || []).map(item => ({label: `DNS candidate ${item.domain} from ${item.client}`, score: Number(item.score)})),
    ...(report.beacons || []).map(item => ({label: `Beacon candidate ${item.client} to ${item.server}:${item.server_port}`, score: Number(item.score)})),
    ...(report.sessions || []).map(item => ({label: `Session candidate ${item.client} to ${item.server}:${item.server_port}`, score: Number(item.score)})),
  ].filter(item => Number.isFinite(item.score)).sort((a, b) => b.score - a.score);
  if (!candidates.length) {
    box.append(head('none', 'nothing in this capture was scored'));
    box.append(element('p', 'No beacon, DNS or session candidate in this capture was scored, so the case has no risk number. '
      + 'That is the engine finding nothing to rank, not a missing number.', 'help'));
    return box;
  }
  const best = candidates[0];
  // The number is the case's stored risk, which the queue chip prints too, so the two
  // views cannot show different numbers for one case.
  const stored = row.risk === null || row.risk === undefined ? null : Math.round(Number(row.risk));
  box.append(head(stored === null ? Math.round(best.score) : stored,
    row.risk_label || 'the highest candidate score in this capture'));
  box.append(element('p', `Each candidate carries the engine's own score out of 100, and the case takes the highest: `
    + `${best.label} at ${Math.round(best.score)}. The candidates and their scores are in the list below.`, 'help'));
  if (stored !== null && stored !== Math.round(best.score)) {
    box.append(element('p', `This list's top candidate scores ${Math.round(best.score)} and the case carries ${stored}. `
      + 'Printed as found, not adjusted.', 'help'));
  }
  box.append(table(
    [['Candidate', ''], ['Score', 'num']],
    candidates.map(item => [[item.label, ''], [`${Math.round(item.score)}/100`, 'num']]),
  ));
  return box;
}
function describeFindings(row) {
  const report = row.findings;
  if (row.tool === 'loghawk') return [
    ...report.incidents.map(i => `Incident ${i.incident_id}: ${i.title} (${i.priority}, risk ${i.risk})`),
    ...report.alerts.map(a => `Alert ${a.alert_id}: ${a.title} (${a.severity}, risk ${a.risk})`),
  ];
  if (row.tool === 'beaconhunter') return [
    ...report.capture_warnings.map(warning => `Capture warning: ${warning}`),
    ...report.dns_tunnels.map(item => `DNS candidate: ${item.domain} from ${item.client} · score ${item.score}`),
    ...report.beacons.map(item => `Beacon candidate: ${item.client} → ${item.server}:${item.server_port} · score ${item.score}`),
    ...report.sessions.map(item => `Session candidate: ${item.client} → ${item.server}:${item.server_port} · score ${item.score}`),
  ];
  return report.findings.map(item => `${item.code}: ${item.note} (${item.points} points)`);
}
const name = id => state.members.find(person => person.user_id === id)?.name || (id ? 'Former member' : 'Unassigned');
const date = timestamp => new Date(timestamp).toLocaleString();
function element(tag, text, klass) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (klass) node.className = klass;
  return node;
}
function signedOut() {
  state.wid = null; state.queueEpoch++; state.caseEpoch++; state.active = null;
  resetQuery();
  showView('queue');
  for (const id of ['cases', 'caseSummary', 'findings', 'history', 'report', 'workspaceId', 'assignee']) get(id).replaceChildren();
  get('workspace').hidden = get('caseDetail').hidden = get('accountMenu').hidden = true;
  get('signIn').hidden = get('emptyDetail').hidden = false;
  get('ticket').removeAttribute('href');
}
function notice(text, error = false) {
  get('notice').textContent = text;
  get('notice').className = error ? 'error' : '';
}
async function request(path, options) {
  let res;
  try { res = await fetch(path, options); }
  catch (_) { throw new Error('Cannot reach the service. Try again.'); }
  const body = await res.json().catch(() => ({}));
  if (res.status === 401) signedOut();
  if (!res.ok) throw new Error(typeof body.detail === 'string' ? body.detail : 'The service could not complete the request.');
  return body;
}
const json = (method, data) => ({method, headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data)});
function shortLabel(name) {
  const base = String(name).replace(/^Workspace for /, '');
  const at = base.indexOf('@');
  const label = at > 0 ? base.slice(0, at) : base;
  return label.length > 32 ? label.slice(0, 31) + '…' : label;
}
function options(select, entries) {
  select.replaceChildren(...entries.map(([id, title]) => {
    const option = element('option', shortLabel(title)); option.value = id; option.title = title; return option;
  }));
}
function caseList(rows, append) {
  const node = get('cases');
  if (!append) node.replaceChildren();
  if (!rows.length) node.append(element('p', state.cases.length
    ? 'No case matches this filter.'
    : 'No cases yet. Choose an analyzer and upload a file to open the first one.', 'help'));
  for (const row of rows) {
    const button = element('button', '', 'caseRow');
    button.type = 'button';
    const title = element('strong', row.title);
    const status = element('span', `${labels[row.status]} · ${caseResult(row)}`, 'badge');
    const chips = element('span', '', 'chips');
    chips.append(element('span', row.tool, 'chip tool'));
    if (row.sample) chips.append(element('span', 'sample', 'chip sample'));
    if (row.source === 'ingest') chips.append(element('span', 'ingested', 'chip source'));
    const risk = row.risk === null || row.risk === undefined ? null : Math.round(Number(row.risk));
    if (risk !== null && !Number.isNaN(risk)) {
      const level = risk >= 80 ? 'high' : risk >= 50 ? 'medium' : 'low';
      const qualifier = riskQualifier[row.tool];
      chips.append(element('span', `risk ${risk}/100${qualifier ? ` ${DOT} ${qualifier}` : ''}`, `chip ${level}`));
    }
    const detail = element('span', `${name(row.assignee_id)} · ${date(row.created_at)}`, 'caseMeta');
    button.append(title, status, chips, detail);
    button.dataset.caseId = row.id;
    button.setAttribute('aria-current', row.id === state.active?.id ? 'true' : 'false');
    button.addEventListener('click', () => openCase(row.id, true).catch(err => notice(err.message, true)));
    node.append(button);
  }
}
async function loadQueue(append = false) {
  if (!state.wid) return;
  const epoch = ++state.queueEpoch;
  const query = append && state.cursor ? '?' + new URLSearchParams(state.cursor) : '';
  const data = await request(`/api/workspaces/${state.wid}/cases${query}`);
  if (epoch !== state.queueEpoch) return;
  state.members = data.members;
  loadActivity().catch(() => {});
  state.cases = append ? state.cases.concat(data.cases) : data.cases;
  state.hasMore = Boolean(data.has_more);
  const last = data.cases.at(-1);
  state.cursor = data.has_more && last ? {before: last.created_at, after_id: last.id} : null;
  get('older').hidden = !state.cursor;
  renderQueue();
}
const ACTION_LABEL = {
  'case.created': 'opened a case',
  'case.updated': 'changed a case',
  'case.closed': 'closed a case',
  'case.escalated': 'escalated a case',
  'case.benign': 'marked a case benign',
  'playbook.started': 'started a playbook',
  'playbook.step': 'recorded a playbook step',
};
async function loadActivity() {
  if (!state.wid) return;
  const data = await request(`/api/workspaces/${state.wid}/audit`);
  const entries = (data.entries || []).slice(0, 20);
  const list = get('activity');
  list.replaceChildren();
  get('activityCount').textContent = data.entries && data.entries.length > entries.length
    ? `last ${entries.length} of ${data.entries.length}` : count(entries.length, 'entry', 'entries');
  for (const entry of entries) {
    const item = document.createElement('li');
    item.className = 'activityItem';
    const line = document.createElement('p');
    line.className = 'activityLine';
    // An entry the pipeline wrote has no actor, and its own sentence already says who asked;
    // prefixing "A former member" would put a person in a record that had none.
    const named = state.members.find(person => person.user_id === entry.actor)?.name;
    const who = named || (entry.actor ? 'A former member' : null);
    if (who) line.append(element('strong', who), document.createTextNode(' '));
    line.append(document.createTextNode(entry.summary || ACTION_LABEL[entry.action] || entry.action));
    const payload = entry.payload || {};
    const caseId = payload.case;
    if (caseId) {
      const open = element('button', 'open', 'link');
      open.type = 'button';
      open.addEventListener('click', () => openCase(caseId, true).catch(err => notice(err.message, true)));
      line.append(document.createTextNode(' · '), open);
    }
    const known = caseId ? state.cases.find(row => row.id === caseId) : null;
    if (known && known.sample) line.append(element('span', 'sample', 'chip sample'));
    item.append(line, element('p', date(entry.happened_at), 'activityTime'));
    if (entry.detail) item.append(element('p', entry.detail, 'activityReason'));
    list.append(item);
  }
  get('activityNote').hidden = true;
  balanceRail();
}
function balanceRail() {
  // The activity feed takes the height the case detail leaves, so the two
  // columns end together, and scrolls when the workspace has more history.
  const rail = document.querySelector('.rail');
  const detail = document.querySelector('#caseQueue .detail');
  const list = get('activity');
  if (!rail || !detail || !list) return;
  list.style.maxHeight = 'none';
  const spare = detail.getBoundingClientRect().height - rail.getBoundingClientRect().height;
  const target = Math.max(240, list.getBoundingClientRect().height + spare);
  list.style.maxHeight = `${target}px`;
  // A short feed leaves the rail ending above the detail, which reads as an empty band.
  // Give the list the height the column has room for, so both columns end together.
  list.style.minHeight = `${target}px`;
}
if (typeof ResizeObserver !== 'undefined') {
  const detailColumn = document.querySelector('#caseQueue .detail');
  if (detailColumn) new ResizeObserver(() => balanceRail()).observe(detailColumn);
}
function statBlock(title, entries, scope) {
  const block = document.createElement('div');
  block.className = 'statBlock';
  block.append(element('p', title, 'statTitle'));
  const list = document.createElement('dl');
  for (const [label, value] of entries) list.append(element('dt', label), element('dd', String(value)));
  block.append(list);
  if (scope) block.append(element('p', scope, 'statScope'));
  return block;
}
function renderQueue() {
  // A workspace with no cases at all gets the first-run page instead of two empty columns.
  const firstRun = state.cases.length === 0 && !state.hasMore;
  get('firstRun').hidden = !firstRun;
  get('caseQueue').hidden = firstRun;
  const rows = state.cases.filter(row =>
    (state.filter.status === 'all' || row.status === state.filter.status) &&
    (state.filter.tool === 'all' || row.tool === state.filter.tool));
  const counts = {open: 0, in_review: 0, closed: 0};
  const tools = {loghawk: 0, phishscope: 0, beaconhunter: 0};
  for (const row of state.cases) {
    counts[row.status] = (counts[row.status] || 0) + 1;
    tools[row.tool] = (tools[row.tool] || 0) + 1;
  }
  const scope = state.hasMore ? 'Cases loaded so far, oldest pages not counted.' : 'Every case in this workspace.';
  const stats = get('queueStats');
  stats.replaceChildren(
    statBlock('By status', [['Open', counts.open], ['In review', counts.in_review], ['Closed', counts.closed]], ''),
    statBlock('By analyzer', [['LogHawk', tools.loghawk], ['PhishScope', tools.phishscope], ['BeaconHunter', tools.beaconhunter]], scope),
  );
  get('queueCount').textContent = rows.length === state.cases.length
    ? count(rows.length, 'case')
    : `${rows.length} of ${state.cases.length} cases shown`;
  caseList(rows, false);
  const foot = element('p', state.cursor
    ? 'More cases below: load older cases.'
    : (rows.length ? 'End of the list.' : 'Nothing to list here yet.'), 'queueFoot');
  get('cases').append(foot);
}
async function loadWorkspaces() {
  const list = await request('/api/workspaces');
  if (!list.length) { signedOut(); notice('This account is not a member of a case workspace.', true); return; }
  get('signIn').hidden = true;
  get('workspace').hidden = get('accountMenu').hidden = false;
  options(get('workspaceId'), list.map(row => [row.id, row.name]));
  state.wid = list[0].id;
  await loadQueue();
}
function changeText(event) {
  if (event.kind === 'created') return `${event.actor || 'Former member'} opened the case`;
  const c = event.changes;
  const changes = [];
  if (c.status_from !== c.status_to) changes.push(`${labels[c.status_from]} → ${labels[c.status_to]}`);
  if (c.assignee_from !== c.assignee_to) changes.push(`${name(c.assignee_from)} → ${name(c.assignee_to)}`);
  return `${event.actor || 'Former member'}: ${changes.join('; ')}`;
}
async function openCase(id, focus = false) {
  const epoch = ++state.caseEpoch;
  const data = await request(`/api/cases/${id}`);
  if (epoch !== state.caseEpoch) return;
  const row = data.case;
  state.active = row;
  for (const button of document.querySelectorAll('[data-case-id]')) button.setAttribute('aria-current', button.dataset.caseId === id ? 'true' : 'false');
  get('emptyDetail').hidden = true;
  get('caseDetail').hidden = false;
  const summary = row.tool === 'phishscope'
    ? [element('p', `${row.title} · ${row.findings.verdict} (${row.findings.score}/100)`, 'summary')]
    : [element('p', row.title, 'summary'), element('p', caseResult(row), 'badge')];
  if (row.findings && row.findings.sample) {
    summary.unshift(element('p', 'Sample case · real PhishScope output from a bundled email, loaded to show the workflow. Not one of your cases.',
      'sampleBanner'));
  }
  if (data.ingest) {
    // A case that arrived by ingest says so, with the engine's own alert id: nobody typed
    // this one in, and the page should not let a reader think somebody did.
    summary.push(element('p', `Received from ${engines[data.ingest.tool] || data.ingest.tool} alert `
      + `${data.ingest.alert_id} at ${date(data.ingest.received_at)}, posted with the token `
      + `"${data.ingest.label}".`, 'ingestLine'));
  }
  if (data.enrichment && data.enrichment.asked) {
    // The pipeline asked, not a person: the count says how many answered and the list says
    // what is still owed, so an outstanding source is never mistaken for one that answered
    // nothing.
    const e = data.enrichment;
    const word = {pending: 'still asking', no_key: 'no key', rate_limited: 'rate limited', error: 'failed'};
    const owed = e.outstanding.map(o => `${INTEL_LABEL[o.source] || o.source} on ${o.value}: ${word[o.state] || o.state}`);
    summary.push(element('p', `Outside sources, asked at ingest for this alert: `
      + `${e.answered} of ${count(e.asked, 'question')} answered`
      + (owed.length ? ` · outstanding: ${owed.join('; ')}` : ' · nothing outstanding'), 'ingestLine'));
  }
  const engine = engineSays(row);
  if (engine) summary.push(engine);
  const analyst = element('p', '', 'analystLine');
  analyst.id = 'analystResponse';
  analyst.hidden = true;
  if (engine) summary.push(analyst);
  get('caseSummary').replaceChildren(...summary);
  get('status').value = row.status;
  get('closeFields').hidden = row.status !== 'closed';
  get('reopenFields').hidden = true;
  get('reopenReason').value = '';
  get('reopenHelp').textContent = row.previous_disposition
    ? `Reopening keeps the disposition and the reason this case closed with, as the decision it replaced. Last time it was closed as ${verdicts[row.previous_disposition] || row.previous_disposition}. Say what changed.`
    : 'Reopening keeps the disposition and the reason this case closed with, as the decision it replaced. Say what changed.';
  get('disposition').value = row.disposition || '';
  get('closeReason').value = row.close_reason || '';
  options(get('assignee'), [['', 'Unassigned'], ...state.members.map(person => [person.user_id, person.name])]);
  get('assignee').value = row.assignee_id || '';
  get('ticket').href = `/api/cases/${id}/ticket`;
  const trace = scoreTrace(row);
  get('scoreTrace').replaceChildren(...(trace ? [trace] : []));
  const items = describeFindings(row);
  const shown = row.tool === 'phishscope' ? items : items.slice(0, 25);
  get('findings').replaceChildren(...(shown.length ? shown.map(item => element('li', item)) : [element('li', 'No findings returned.')]));
  get('findingNote').hidden = items.length <= shown.length;
  get('findingNote').textContent = 'Showing the first 25 items. See the full engine report for the rest.';
  get('report').textContent = JSON.stringify(row.findings, null, 2);
  loadPlaybook(id).catch(err => notice(err.message, true));
  balanceRail();
  get('history').replaceChildren(...data.history.map(event => {
    const who = event.actor_name || 'Former member';
    const li = element('li', `${date(event.happened_at)} · ${who} ${event.summary || changeText(event)}`);
    if (event.detail) li.append(element('p', event.detail, 'activityReason'));
    return li;
  }));
  get('moreHistory').hidden = !data.more_history;
  if (focus) get('caseHeading').focus();
}
function clearFieldErrors(form) {
  form.querySelectorAll('.fieldError').forEach(node => node.remove());
  form.querySelectorAll('[aria-invalid]').forEach(node => node.removeAttribute('aria-invalid'));
}
function fieldError(field, message) {
  // The refusal belongs beside the control that caused it, where the reader is looking.
  if (!field) { notice(message, true); return; }
  const holder = field.closest('div') || field.parentElement;
  let line = holder.querySelector('.fieldError');
  if (!line) {
    line = element('p', '', 'fieldError');
    line.setAttribute('role', 'alert');
    holder.append(line);
  }
  line.textContent = message;
  field.setAttribute('aria-invalid', 'true');
  field.focus();
}
async function submit(form, work) {
  const button = form.querySelector('button[type=submit]');
  button.disabled = true;
  clearFieldErrors(form);
  notice('');
  try { await work(); }
  catch (err) {
    if (err.field) fieldError(err.field, err.message);
    else notice(err.message, true);
  }
  finally { button.disabled = false; }
}
function withField(err, field) {
  err.field = field;
  return err;
}
get('login').addEventListener('submit', event => {
  event.preventDefault();
  submit(event.currentTarget, async () => {
    try { await request('/api/sign-in', json('POST', {email: get('email').value, password: get('password').value})); }
    finally { get('password').value = ''; }
    await loadWorkspaces();
  });
});
get('signupForm').addEventListener('submit', event => {
  event.preventDefault();
  submit(event.currentTarget, async () => {
    const form = event.currentTarget;
    try {
      await request('/api/sign-up', json('POST', {email: get('signupEmail').value,
        password: get('signupPassword').value, display_name: get('signupName').value}));
    } finally { get('signupPassword').value = ''; }
    await loadWorkspaces();
    notice('Account created. Your workspace is ready.');
  });
});
get('logoutAll').addEventListener('click', async () => {
  try { await request('/api/sign-out-all', {method: 'POST'}); signedOut(); notice('Signed out on every device.'); }
  catch (err) { notice(err.message, true); }
});
get('logout').addEventListener('click', async () => {
  try { await request('/api/sign-out', {method: 'POST'}); signedOut(); notice('Signed out.'); }
  catch (err) { notice(err.message, true); }
});
get('workspaceId').addEventListener('change', event => {
  state.wid = event.target.value; state.active = null; state.caseEpoch++;
  resetQuery();
  get('cases').replaceChildren(); get('older').hidden = true;
  get('caseDetail').hidden = true; get('emptyDetail').hidden = false;
  notice('');
  loadQueue().catch(err => notice(err.message, true));
  if (get('workspace').dataset.view === 'workflow') loadMetrics().catch(err => notice(err.message, true));
});
for (const button of document.querySelectorAll('#queueFilters [data-filter]')) {
  button.addEventListener('click', () => {
    state.filter.status = button.dataset.filter;
    for (const other of document.querySelectorAll('#queueFilters [data-filter]')) {
      other.setAttribute('aria-pressed', String(other === button));
    }
    renderQueue();
  });
}
get('analyzerFilter').addEventListener('change', event => {
  state.filter.tool = event.target.value;
  renderQueue();
});
get('older').addEventListener('click', async () => {
  get('older').disabled = true;
  try { await loadQueue(true); } catch (err) { notice(err.message, true); }
  finally { get('older').disabled = false; }
});
get('scanner').addEventListener('change', () => {
  const tool = get('scanner').value;
  const config = scanners[tool];
  get('emailFile').value = '';
  get('emailFile').accept = config.accept;
  get('uploadLabel').textContent = config.label;
  get('uploadHelp').textContent = config.help;
  get('logControls').hidden = tool !== 'loghawk';
});
get('upload').addEventListener('submit', event => {
  event.preventDefault();
  submit(event.currentTarget, async () => {
    const wid = state.wid;
    const tool = get('scanner').value;
    const config = scanners[tool];
    const file = get('emailFile').files[0];
    if (!file || !config.suffix.test(file.name)) throw new Error(`Choose a supported file for this analyzer (${config.accept.split(',').filter(s => s.startsWith('.')).join(', ')}).`);
    if (file.size > config.limit * 1024 * 1024) throw new Error(`Choose a file up to ${config.limit} MiB.`);
    notice(tool === 'phishscope' ? 'Analyzing email…' : 'Analyzing file…');
    const route = `/api/workspaces/${wid}/cases/${tool}`;
    const query = tool === 'loghawk' ? '?' + new URLSearchParams({format:get('logFormat').value}) : '';
    const headers = tool === 'phishscope' ? {'Content-Type':'message/rfc822'} :
      {'Content-Type':'application/octet-stream', 'X-Upload-Name':encodeURIComponent(file.name)};
    let row;
    try {
      row = await request(route + query, {method:'POST', headers, body:file});
    } catch (err) {
      throw withField(err, get('emailFile'));
    }
    get('emailFile').value = '';
    notice('Case saved.');
    if (wid === state.wid) { await loadQueue(); await openCase(row.id, true); }
  });
});
get('loadSample').addEventListener('click', async () => {
  const button = get('loadSample');
  button.disabled = true;
  notice('Running the bundled sample through PhishScope…');
  try {
    const row = await request(`/api/workspaces/${state.wid}/demo-case`, {method: 'POST'});
    notice('Sample case loaded. It is marked as a sample everywhere it appears.');
    await loadQueue();
    await openCase(row.id, true);
  } catch (err) {
    notice(err.message, true);
  } finally {
    button.disabled = false;
  }
});
get('editCase').addEventListener('submit', event => {
  event.preventDefault();
  submit(event.currentTarget, async () => {
    const row = state.active;
    const data = {revision: row.revision, status: get('status').value, assignee_id: get('assignee').value || null};
    if (data.status === 'closed') {
      data.disposition = get('disposition').value || null;
      data.close_reason = get('closeReason').value.trim() || null;
    }
    if (row.status === 'closed' && data.status !== 'closed') {
      data.reopen_reason = get('reopenReason').value.trim() || null;
    }
    const reopening = row.status === 'closed' && data.status !== 'closed';
    try {
      await request(`/api/cases/${row.id}`, json('PATCH', data));
    } catch (err) {
      // Same rule the server applies, so the sentence lands under the field that broke it.
      if (reopening) throw withField(err, get('reopenReason'));
      if (data.status === 'closed') throw withField(err, get('disposition').value ? get('closeReason') : get('disposition'));
      if (/member/i.test(err.message)) throw withField(err, get('assignee'));
      throw err;
    }
    notice('Case changes saved.');
    if (row.workspace_id === state.wid) {
      await loadQueue();
      if (state.active?.id === row.id) await openCase(row.id);
    }
  });
});
get('status').addEventListener('change', () => {
  const next = get('status').value;
  const wasClosed = state.active?.status === 'closed';
  get('closeFields').hidden = next !== 'closed';
  get('reopenFields').hidden = !(wasClosed && next !== 'closed');
  if (!get('reopenFields').hidden) get('reopenReason').focus();
});
const STEP_KIND = {check: 'Check', decision: 'Decision', action: 'Action'};
async function loadPlaybook(id) {
  const epoch = state.caseEpoch;
  const data = await request(`/api/cases/${id}/playbook`);
  if (epoch !== state.caseEpoch || state.active?.id !== id) return;
  renderPlaybook(data);
}
function showEvidence(dl, evidence) {
  for (const [label, value] of Object.entries(evidence || {})) {
    let text;
    if (value === null || value === undefined) text = 'not reported by this analyzer';
    else if (Array.isArray(value)) text = value.length ? value.join(' · ') : 'none';
    else text = String(value);
    dl.append(element('dt', label), element('dd', text));
  }
}
function stepForm(step, recorded) {
  const form = document.createElement('form');
  form.className = 'stepForm';
  let select = null;
  if ((step.options || []).length) {
    const label = element('label', step.kind === 'decision' ? 'Your decision' : 'The response you would take');
    label.htmlFor = `choice-${step.id}`;
    select = document.createElement('select');
    select.id = `choice-${step.id}`;
    if (step.kind !== 'decision') select.append(element('option', 'No response recorded'));
    for (const option of step.options) {
      const node = element('option', option);
      node.value = option;
      select.append(node);
    }
    if (recorded && recorded.choice) select.value = recorded.choice;
    form.append(label, select);
  }
  const noteLabel = element('label', 'What you found, and why');
  noteLabel.htmlFor = `note-${step.id}`;
  const note = document.createElement('textarea');
  note.id = `note-${step.id}`;
  note.rows = 2;
  note.maxLength = 2000;
  note.required = true;
  note.placeholder = 'At least 15 characters. This is what a reviewer reads.';
  note.value = recorded ? recorded.note : '';
  const button = element('button', 'Record step', 'primary');
  button.type = 'submit';
  form.append(noteLabel, note, button);
  form.addEventListener('submit', event => {
    event.preventDefault();
    submit(form, async () => {
      const body = {step_id: step.id, outcome: 'done', note: note.value.trim()};
      if (select && select.value) body.choice = select.value;
      let data;
      try {
        data = await request(`/api/cases/${state.active.id}/playbook/steps`, json('POST', body));
      } catch (err) {
        throw withField(err, note);
      }
      renderPlaybook(data);
      notice('Step recorded.');
    });
  });
  return form;
}
function stepNode(step) {
  const wrap = document.createElement('div');
  wrap.className = 'step';
  const position = (state.steps || []).indexOf(step) + 1;
  if (position) wrap.dataset.step = String(position);
  const head = document.createElement('p');
  head.className = 'stepHead';
  head.append(element('strong', step.title), element('span', STEP_KIND[step.kind] || step.kind, 'kind'));
  wrap.append(head, element('p', step.prompt, 'help'));
  const recorded = step.recorded;
  if (!recorded) {
    wrap.append(stepForm(step, null));
    return wrap;
  }
  const verb = recorded.outcome === 'done' ? 'Recorded' : 'Skipped';
  const line = element('p', '', 'stepDone');
  line.append(element('strong', recorded.actor || 'A former member'),
              document.createTextNode(` ${verb.toLowerCase()} this step · ${date(recorded.happened_at)}`));
  if (recorded.choice) line.append(element('span', recorded.choice, 'chip answer'));
  wrap.append(line);
  const detail = document.createElement('details');
  detail.className = 'stepDetail';
  detail.append(element('summary', 'Note and evidence'));
  detail.append(element('p', recorded.note, 'stepNote'));
  const evidence = document.createElement('dl');
  evidence.className = 'evidence';
  showEvidence(evidence, recorded.evidence);
  if (evidence.children.length) detail.append(evidence);
  wrap.append(detail);
  const change = element('button', 'Change this step', 'link');
  change.type = 'button';
  change.addEventListener('click', () => {
    wrap.replaceChildren(head, element('p', step.prompt, 'help'), stepForm(step, recorded));
  });
  wrap.append(change);
  return wrap;
}
function cancelRun(run) {
  const form = document.createElement('form');
  form.className = 'stepForm';
  const label = element('label', 'Why are you dropping this run?');
  label.htmlFor = 'cancelNote';
  const note = document.createElement('textarea');
  note.id = 'cancelNote';
  note.rows = 2;
  note.maxLength = 2000;
  note.required = true;
  note.placeholder = 'At least 15 characters. It stays on the record with your name and the step it stopped at.';
  const button = element('button', 'Cancel this run');
  button.type = 'submit';
  form.append(label, note, button);
  form.addEventListener('submit', event => {
    event.preventDefault();
    submit(form, async () => {
      let data;
      try {
        data = await request(`/api/cases/${state.active.id}/playbook/cancel`, json('POST', {note: note.value}));
      } catch (err) {
        throw withField(err, note);
      }
      const fresh = await request(`/api/cases/${state.active.id}/playbook`);
      renderPlaybook(fresh);
      notice(`Run cancelled${data.stopped_at ? ` at ${data.stopped_at}` : ''}. The case can be closed with a reason.`);
    });
  });
  return form;
}
function renderPlaybook(data) {
  const box = get('playbookBody');
  box.replaceChildren();
  showAnalystResponse(data);
  get('playbook').hidden = false;
  const run = data.run;
  if (!run) {
    if (!data.available.length) {
      box.append(element('p', 'No playbook is defined for this analyzer yet.', 'help'));
      return;
    }
    const form = document.createElement('form');
    form.id = 'startPlaybook';
    form.className = 'stepForm';
    const label = element('label', 'Choose a playbook');
    label.htmlFor = 'playbookChoice';
    const select = document.createElement('select');
    select.id = 'playbookChoice';
    for (const book of data.available) {
      const option = element('option', `${book.name} · ${book.step_count} steps`);
      option.value = book.id;
      select.append(option);
    }
    const purpose = element('p', data.available[0].purpose, 'help');
    select.addEventListener('change', () => {
      const picked = data.available.find(book => book.id === select.value);
      purpose.textContent = picked ? picked.purpose : '';
    });
    const button = element('button', 'Start playbook', 'primary');
    button.type = 'submit';
    const confirm = element('p', '', 'help');
    const yes = element('button', 'Start the run', 'primary');
    yes.type = 'button';
    const no = element('button', 'Not now');
    no.type = 'button';
    const ask = element('p', '', 'actionRow');
    ask.hidden = true;
    ask.append(yes, no);
    form.append(label, select, purpose, button, ask, confirm);
    form.addEventListener('submit', event => {
      event.preventDefault();
      const book = data.available.find(entry => entry.id === select.value) || data.available[0];
      confirm.textContent = `Starting ${book.name} commits this case to ${book.step_count} steps. `
        + 'You can cancel the run later with a note, and the case can still be closed with a reason.';
      ask.hidden = false;
      button.disabled = true;
    });
    no.addEventListener('click', () => {
      ask.hidden = true;
      confirm.textContent = '';
      button.disabled = false;
    });
    yes.addEventListener('click', () => submit(form, async () => {
      const state_ = await request(`/api/cases/${state.active.id}/playbook`, json('POST', {playbook_id: select.value}));
      renderPlaybook(state_);
      notice('Playbook started. Each step keeps the evidence you were shown.');
    }));
    box.append(form);
    return;
  }
  const progress = data.progress;
  state.steps = data.steps;
  box.append(element('p', `${run.playbook_id} · ${progress.required_done} of ${progress.required_total} required steps done · started by ${run.started_by_name || 'a former member'} ${date(run.started_at)}`, 'progress'));
  for (const step of data.steps) box.append(stepNode(step));
  if (run.canceled_at) {
    box.append(element('p', `Run cancelled by ${run.canceled_by_name || 'a former member'} ${date(run.canceled_at)}`
      + (run.canceled_at_step ? `, stopped at ${run.canceled_at_step}` : '')
      + `. ${run.cancel_note || ''}`, 'help'));
    box.append(element('p', 'This case can be closed with a disposition and a reason; the steps left open are recorded with the close.', 'help'));
    return;
  }
  const open = progress.required_total - progress.required_done;
  if (open === 0) {
    box.append(element('p', 'Every required step is recorded. Closing this case needs a disposition and a reason.', 'help'));
  } else {
    box.append(element('p', `${open} required step(s) still open. You can close the case anyway with a reason, and the open steps are recorded with the close, or cancel this run with a note saying why.`, 'help'));
    box.append(cancelRun(run));
  }
}
function resetQuery() {
  state.searchEpoch++;
  get('queryText').value = '';
  get('queryCount').textContent = '';
  get('queryResult').replaceChildren();
  get('queryResult').hidden = true;
}
function showView(view) {
  const search = view === 'search';
  const entities = view === 'entities';
  const workflow = view === 'workflow';
  get('workspace').dataset.view = view;
  get('caseQueue').hidden = search || entities || workflow;
  get('queryView').hidden = !search;
  get('entityView').hidden = !entities;
  get('workflowView').hidden = !workflow;
  get('upload').hidden = search || entities || workflow;
  get('uploadHelp').hidden = search || entities || workflow;
  if (view !== 'queue') get('firstRun').hidden = true;
  get('queueViewButton').setAttribute('aria-pressed', String(view === 'queue'));
  get('searchViewButton').setAttribute('aria-pressed', String(search));
  get('entityViewButton').setAttribute('aria-pressed', String(entities));
  get('workflowViewButton').setAttribute('aria-pressed', String(workflow));
  if (view === 'queue') renderQueue();
  if (entities) loadEntities().catch(err => notice(err.message, true));
  if (workflow) loadMetrics().catch(err => notice(err.message, true));
}
const KIND_LABEL = {ip: 'IP address', domain: 'Domain', host: 'Host', user: 'User', mailbox: 'Mailbox', hash: 'Hash'};
function entityRow(item) {
  const button = element('button', '', 'entityRow');
  button.type = 'button';
  button.append(element('strong', item.value));
  button.append(element('span', `${KIND_LABEL[item.kind] || item.kind} · ${count(item.rows, 'finding')} in ${count(item.cases, 'case')}`, 'caseMeta'));
  button.append(element('span', `${(item.tools || []).join(' · ')}${item.last_ts ? ` · last seen ${date(item.last_ts)}` : ''}`, 'caseMeta'));
  button.addEventListener('click', async () => {
    try {
      await loadTimeline(item.kind, item.value);
    } catch (err) {
      notice(err.message, true);
      return;
    }
    for (const other of document.querySelectorAll('#entityList .entityRow')) {
      other.setAttribute('aria-pressed', String(other === button));
    }
    // Focus without letting the browser scroll the list, then bring the chosen
    // row fully into view: a selected row must never clip the one above it.
    button.focus({preventScroll: true});
    button.scrollIntoView({block: 'nearest'});
  });
  return button;
}
async function loadEntities() {
  if (!state.wid) return;
  const q = get('entityQuery').value.trim();
  const kind = get('entityKind').value;
  const params = new URLSearchParams();
  if (kind) params.set('kind', kind);
  if (q) params.set('q', q);
  const data = await request(`/api/workspaces/${state.wid}/entities${params.toString() ? '?' + params : ''}`);
  const list = get('entityList');
  list.replaceChildren();
  if (!data.entities.length) {
    list.append(element('li', 'No entity matches. Cases index their findings when they are saved.', 'help'));
    return;
  }
  for (const item of data.entities) list.append(entityRow(item));
  get('entityNote').hidden = false;
  get('entityNote').textContent = `${count(data.entities.length, 'entity', 'entities')} shown, most recently seen first.`;
  balanceEntityColumns();
}
const SOURCE_LABEL = {loghawk: 'LogHawk', beaconhunter: 'BeaconHunter', phishscope: 'PhishScope', workflow: 'Workflow'};
function timelineQuery() {
  const params = new URLSearchParams();
  const source = get('timelineSource').value;
  const from = get('timelineFrom').value;
  const to = get('timelineTo').value;
  if (source) params.set('source', source);
  if (from) params.set('start', `${from}T00:00:00`);
  if (to) params.set('end', `${to}T23:59:59`);
  return params.toString();
}
async function loadTimeline(kind, value) {
  if (!state.wid) return;
  const query = timelineQuery();
  const data = await request(`/api/workspaces/${state.wid}/entities/${encodeURIComponent(kind)}/${encodeURIComponent(value)}${query ? `?${query}` : ''}`);
  const meta = data.meta;
  get('timelineFilters').hidden = false;
  get('timelineHeading').textContent = value;
  const range = meta.first_ts && meta.last_ts
    ? `, between ${date(meta.first_ts)} and ${date(meta.last_ts)}` : '';
  get('timelineScope').textContent =
    `${count(meta.evidence, 'finding')} from the engines and ${count(meta.workflow, 'case or playbook event')}` +
    ` across ${count(meta.cases, 'case')}, in a workspace that holds ${count(meta.workspace_cases, 'case')}${range}. ` +
    'Only what those cases contain: this is not a picture of the estate, and a gap here means nothing was uploaded, not that nothing happened.' +
    (meta.unplaced
      ? ` ${count(meta.unplaced, 'row')} carr${meta.unplaced === 1 ? 'ies' : 'y'} no readable time; ` +
        (meta.filtered ? 'the window leaves them out because they cannot be placed in it.'
                       : 'they are listed last rather than given a time.')
      : '');
  const list = get('timeline');
  list.replaceChildren();
  for (const row of data.rows) {
    const item = document.createElement('li');
    item.className = row.entry === 'workflow' ? 'timelineRow workflowRow' : 'timelineRow';
    const head = document.createElement('p');
    head.className = 'timelineHead';
    head.append(element('span', row.at ? date(row.at) : 'no readable time', 'timelineTime'),
                element('span', SOURCE_LABEL[row.source] || row.source, `chip tool ${row.source}`),
                element('span', row.entry === 'workflow' ? row.detail : row.time_basis, 'chip'));
    item.append(head, element('p', row.summary, 'timelineSummary'));
    if (row.entry === 'workflow') {
      item.append(element('p', `${row.actor || 'engine'} · ${row.case_title} (${labels[row.case_status] || row.case_status})`, 'timelineRaw'));
      const open = element('button', 'open the case', 'link');
      open.type = 'button';
      open.addEventListener('click', () => openCase(row.case_id, true).catch(err => notice(err.message, true)));
      item.append(open);
    } else {
      item.append(element('p', row.raw_time ? `engine time: ${row.raw_time}` : 'engine time: not reported', 'timelineRaw'));
      const open = element('button', `open ${row.detail} in the case`, 'link');
      open.type = 'button';
      open.addEventListener('click', () => openFinding({...row, tool: row.source, finding_ref: row.detail}));
      item.append(open);
    }
    list.append(item);
  }
  // The entity's own cases, so the column carries the next question a reader has.
  const byCase = new Map();
  for (const row of data.rows) {
    const entry = byCase.get(row.case_id) || {case_id: row.case_id, title: row.case_title,
                                              status: row.case_status, count: 0};
    entry.count += 1;
    byCase.set(row.case_id, entry);
  }
  state.entity = {kind, value};
  const intelBox = get('entityIntel');
  const intelKinds = ['ip', 'domain'];
  intelBox.hidden = !intelKinds.includes(kind);
  get('intelResults').replaceChildren();
  get('intelSummary').hidden = true;
  get('intelSummary').textContent = '';
  get('intelScope').textContent = intelKinds.includes(kind)
    ? 'RDAP and DNS answer with no key. VirusTotal, AbuseIPDB and URLhaus answer with the key this deployment holds; a source without one says so instead of guessing.'
    : '';
  const relatedBox = get('entityRelated');
  const relatedList = get('entityRelatedList');
  relatedList.replaceChildren();
  for (const item of data.related || []) {
    const node = document.createElement('li');
    const button = element('button', `${item.value}`, 'entityRelatedButton');
    button.type = 'button';
    button.append(element('span', ` ${KIND_LABEL[item.kind] || item.kind} · shares ${count(item.shared, 'finding')}`, 'caseMeta'));
    button.addEventListener('click', () => loadTimeline(item.kind, item.value).catch(err => notice(err.message, true)));
    node.append(button);
    relatedList.append(node);
  }
  relatedBox.hidden = !(data.related || []).length;
  balanceEntityColumns();
}
function balanceEntityColumns() {
  // The entity list fills the height the timeline column needs, so both columns
  // end together and the list scrolls only when it has more rows than fit.
  const list = get('entityList');
  const index = document.querySelector('.entityGrid > div:first-child');
  const right = document.querySelector('.entityGrid > div:last-child');
  if (!list || !index || !right) return;
  list.style.maxHeight = 'none';
  const listTop = list.getBoundingClientRect().top;
  const offset = listTop - index.getBoundingClientRect().top;
  const target = Math.max(240, right.getBoundingClientRect().height - offset);
  // Snap to whole rows so the list ends on a clean edge instead of cutting a
  // row in half behind the footer.
  let fits = 0;
  for (const row of list.querySelectorAll('.entityRow')) {
    const box = row.getBoundingClientRect();
    if (box.bottom - listTop <= target) fits = box.bottom - listTop;
    else break;
  }
  list.style.maxHeight = `${Math.round(Math.max(120, fits || target))}px`;
}
if (typeof ResizeObserver !== 'undefined') {
  const rightColumn = document.querySelector('.entityGrid > div:last-child');
  if (rightColumn) new ResizeObserver(() => balanceEntityColumns()).observe(rightColumn);
}
function findingIndex(row) {
  // The findings list is drawn in a fixed order per analyzer, so the engine's own
  // reference tells us exactly which line to point at.
  const findings = state.active && state.active.findings;
  const [list, position] = (row.finding_ref || '').split(':');
  const n = Number(position);
  if (!findings || Number.isNaN(n)) return -1;
  const length = name => (Array.isArray(findings[name]) ? findings[name].length : 0);
  if (row.tool === 'loghawk' && list === 'alerts') return length('incidents') + n;
  if (row.tool === 'beaconhunter') {
    if (list === 'dns_tunnels') return length('capture_warnings') + n;
    if (list === 'beacons') return length('capture_warnings') + length('dns_tunnels') + n;
  }
  return -1;
}
async function openFinding(row) {
  showView('queue');
  await openCase(row.case_id, true);
  const items = [...document.querySelectorAll('#findings li')];
  const index = findingIndex(row);
  const hit = (index >= 0 && items[index]) ? items[index]
    : items.find(node => row.summary && node.textContent.includes(row.summary.slice(0, 40)));
  for (const node of items) node.classList.remove('hit');
  if (hit) {
    hit.classList.add('hit');
    hit.scrollIntoView({block: 'center', behavior: 'smooth'});
  } else {
    get('findings').scrollIntoView({block: 'center'});
    notice('That finding is past the first 25 shown; the full engine report below has it.');
  }
}
function renderSearch(result) {
  const groups = result.mode === 'groups';
  const rows = groups ? result.groups : result.rows;
  const total = groups ? result.group_count : result.matched_rows;
  let summary = `${count(result.matched_rows, 'matching row')} in ${count(result.matched_cases, 'case')}.`;
  if (groups) summary += ` ${count(result.group_count, 'group')}.`;
  if (rows.length < total) summary += ` Showing the first ${rows.length}.`;
  if (result.partial_cases) summary += ` Index limit omitted ${count(result.omitted_rows, 'finding')} across ${count(result.partial_cases, 'case')}.`;
  get('queryCount').textContent = summary;
  const output = get('queryResult');
  output.replaceChildren();
  output.hidden = !rows.length;
  if (!rows.length) return;
  if (groups) {
    const table = element('table', '', 'queryTable');
    table.setAttribute('aria-label', 'Grouped results');
    const thead = document.createElement('thead');
    const header = document.createElement('tr');
    for (const heading of [result.field, 'Count']) {
      const th = element('th', heading); th.scope = 'col'; header.append(th);
    }
    thead.append(header); table.append(thead);
    const tbody = document.createElement('tbody');
    for (const row of rows) {
      const tr = document.createElement('tr');
      tr.append(element('td', row.value), element('td', String(row.count), 'numeric'));
      tbody.append(tr);
    }
    table.append(tbody); output.append(table);
    return;
  }
  // One card per record: no wide table, so nothing wraps mid-word on a phone.
  const list = element('ul', '', 'resultCards');
  list.setAttribute('aria-label', 'Matching records');
  for (const row of rows) {
    const item = document.createElement('li');
    item.className = 'resultCard';
    const link = element('button', row.title, 'openCase'); link.type = 'button';
    link.addEventListener('click', () => {
      showView('queue');
      openCase(row.case_id, true).catch(err => notice(err.message,true));
    });
    item.append(link);
    const fields = document.createElement('dl');
    fields.className = 'resultFields';
    const kind = row.kind.replaceAll('_',' ');
    for (const [label, raw] of [['Analyzer', `${row.tool} / ${kind}`], ['Status', labels[row.status]],
      ['Rule', row.rule], ['Hosts', row.hosts.join(', ')], ['ATT&CK', row.techniques.join(', ')], ['Finding', row.preview]]) {
      fields.append(element('dt', label), element('dd', raw || 'Not reported'));
    }
    item.append(fields);
    list.append(item);
  }
  output.append(list);
}
// Workflow metrics. The figures come from soc.workflow_metrics(), which reads this
// workspace's audit chain; the page decides only how to say a figure the database
// withheld, and it never recomputes one. A withheld figure keeps its card, so the
// sample size stays visible instead of the number disappearing without a reason.
function duration(seconds) {
  if (seconds == null) return null;
  const total = Math.max(0, Math.round(seconds));
  if (total < 60) return `${total}s`;
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return total % 60 ? `${minutes}m ${total % 60}s` : `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return minutes % 60 ? `${hours}h ${minutes % 60}m` : `${hours}h`;
  const days = Math.floor(hours / 24);
  return hours % 24 ? `${days}d ${hours % 24}h` : `${days}d`;
}
function metricCard(title, value, withheld, meta, note) {
  const card = element('div', '', 'metricCard');
  const figure = element('p', value, 'metricValue');
  if (withheld) figure.classList.add('withheld');
  card.append(element('p', title, 'metricTitle'), figure, element('p', meta, 'metricMeta'));
  if (note) card.append(element('p', note, 'metricNote'));
  return card;
}
function metricRow(metric, measures, entries, n) {
  const row = document.createElement('tr');
  row.append(element('td', metric), element('td', measures), element('td', entries), element('td', n));
  return row;
}
async function loadMetrics() {
  if (!state.wid) return;
  const workspace = state.wid;
  const data = await request(`/api/workspaces/${workspace}/metrics`);
  if (workspace !== state.wid) return;
  const rule = data.sample_rule;
  const m = data.mtta, t = data.time_to_close, q = data.queue_age, r = data.reopened;
  const medianRule = `a median needs ${rule.median_min_n} cases`;
  const rateRule = `a rate needs ${rule.rate_min_n} closed cases`;
  const cards = [];

  // MTTA: only cases that arrived by ingest have a wait to measure.
  if (m.state === 'none') {
    cards.push(metricCard('Time to first action', 'No alerts yet', true,
      data.cases.total === 0 ? 'No cases in this workspace yet.' : 'No case has arrived by ingest.',
      'MTTA measures an alert that waited for an analyst. An upload is opened by the analyst already working it.'));
  } else if (m.state === 'waiting') {
    cards.push(metricCard('Time to first action', 'Waiting', true,
      `${count(m.n, 'case')} arrived by ingest, none touched yet.`,
      `The oldest has waited ${duration(m.oldest_waiting_seconds)}.`));
  } else if (m.state === 'small_sample') {
    cards.push(metricCard('Time to first action', 'Withheld', true,
      `${m.answered} of ${count(m.n, 'ingested case')} have a first action.`,
      `Withheld: ${medianRule}, this rests on ${m.answered}.`));
  } else {
    cards.push(metricCard('Time to first action', duration(m.median_seconds), false,
      `Median over ${m.answered} of ${count(m.n, 'ingested case')}.`,
      m.waiting ? `${m.waiting} still waiting, oldest ${duration(m.oldest_waiting_seconds)}.` : 'Every ingested alert has been picked up.'));
  }

  if (t.state === 'none') {
    cards.push(metricCard('Time to close', 'No closed cases', true,
      'Nothing has been closed in this workspace.',
      'The figure starts with the first case that closes.'));
  } else if (t.state === 'small_sample') {
    cards.push(metricCard('Time to close', 'Withheld', true,
      `${count(t.n, 'closed case')}.`,
      `Withheld: ${medianRule}, this rests on ${t.n}.`));
  } else {
    cards.push(metricCard('Time to close', duration(t.median_seconds), false,
      `Median over ${count(t.n, 'closed case')}.`,
      'Case open to its first close. A reopen and a second close do not replace the first.'));
  }

  if (q.state === 'none') {
    cards.push(metricCard('Open case age', 'No open cases', true,
      'Every case in this workspace is closed.',
      'The figure counts cases whose latest status is not closed.'));
  } else if (q.state === 'small_sample') {
    cards.push(metricCard('Open case age', 'Withheld', true,
      `${count(q.n, 'open case')}.`,
      `Withheld: ${medianRule}, this rests on ${q.n}. The oldest has been open ${duration(q.oldest_seconds)}.`));
  } else {
    cards.push(metricCard('Open case age', duration(q.median_seconds), false,
      `Median over ${count(q.n, 'open case')}.`,
      `The oldest has been open ${duration(q.oldest_seconds)}.`));
  }

  if (r.state === 'none') {
    cards.push(metricCard('Reopened after closing', 'No closed cases', true,
      'Nothing has been closed yet.',
      'The figure counts closes that were undone.'));
  } else if (r.state === 'small_sample') {
    cards.push(metricCard('Reopened after closing', 'Withheld', true,
      `${r.reopened} of ${count(r.closed, 'closed case')} were reopened.`,
      `Withheld: ${rateRule}, this rests on ${r.closed}.`));
  } else {
    cards.push(metricCard('Reopened after closing', `${Math.round(r.rate * 100)}%`, false,
      `${r.reopened} of ${count(r.closed, 'closed case')} were reopened.`,
      'A reopened case counts once, however many times it was reopened.'));
  }

  get('metricGrid').replaceChildren(...cards);
  get('metricTable').replaceChildren(
    metricRow('Time to first action', 'Case open to the first thing an analyst did on it',
      'case.created, then the first entry after it', `${m.answered} of ${m.n}`),
    metricRow('Time to close', 'Case open to its first close',
      'case.created, then the first case.closed', String(t.n)),
    metricRow('Open case age', 'How long the cases still open have been open',
      'case.created to now, for cases whose last status is not closed', String(q.n)),
    metricRow('Reopened after closing', 'Closed cases that were reopened afterwards',
      'case.updated with status from closed to anything else', `${r.reopened} of ${r.closed}`),
  );
  const note = get('workflowNote');
  note.hidden = data.cases.total !== 0;
  note.textContent = data.cases.total === 0
    ? 'This workspace has no cases yet, so all four are empty. They fill in from the audit chain as cases are worked.'
    : '';
}

get('queueViewButton').addEventListener('click', () => showView('queue'));
get('searchViewButton').addEventListener('click', () => showView('search'));
get('entityViewButton').addEventListener('click', () => showView('entities'));
get('workflowViewButton').addEventListener('click', () => showView('workflow'));
get('entityForm').addEventListener('submit', event => {
  event.preventDefault();
  submit(event.currentTarget, async () => { await loadEntities(); });
});
get('entityKind').addEventListener('change', () => loadEntities().catch(err => notice(err.message, true)));
function reloadTimeline() {
  if (!state.entity) return;
  loadTimeline(state.entity.kind, state.entity.value).catch(err => notice(err.message, true));
}
for (const id of ['timelineSource', 'timelineFrom', 'timelineTo']) {
  get(id).addEventListener('change', reloadTimeline);
}
get('timelineClear').addEventListener('click', () => {
  get('timelineSource').value = '';
  get('timelineFrom').value = '';
  get('timelineTo').value = '';
  reloadTimeline();
});
const INTEL_LABEL = {rdap: 'RDAP', dns: 'DNS', virustotal: 'VirusTotal', abuseipdb: 'AbuseIPDB', urlhaus: 'URLhaus'};
const INTEL_CHIP = {ok: 'answered', not_found: 'not found', no_key: 'no key',
                    not_applicable: 'not applicable', rate_limited: 'rate limited', error: 'error'};
// What each state means for the reader, in the one line above the answers: whether that
// source answered now, or is waiting on a key this deployment does not hold.
const INTEL_TALLY = {ok: 'answered', not_found: 'with no record of it', no_key: 'waiting on a key',
                     not_applicable: 'not applicable to this kind of value',
                     rate_limited: 'refused for rate', error: 'failed'};
function intelLine(item) {
  const body = item.body || {};
  if (item.state === 'no_key') return `needs a key: set ${body.variable} and this source answers on the next lookup`;
  if (item.state === 'not_applicable') return body.reason || 'this source does not answer for this kind of value';
  if (item.state === 'rate_limited') return body.reason || 'the source refused this request for rate; try again in a moment';
  if (item.state === 'error') return body.reason || 'the source did not answer';
  if (item.state === 'not_found') {
    if (item.source === 'dns') return item.kind === 'ip' ? 'no reverse record for this address' : 'the name does not resolve';
    if (item.source === 'rdap') return 'the registry has no record of this value';
    return body.reason || 'the source has no record of this value';
  }
  if (item.source === 'rdap') {
    const who = [body.name, body.handle && body.handle !== body.name ? body.handle : null].filter(Boolean).join(' · ');
    const when = body.registered ? `registered ${date(body.registered)}` : 'no registration date in the record';
    const age = body.age_days === null || body.age_days === undefined ? '' : ` · ${body.age_days} days old`;
    const parent = body.asked && body.from && body.asked !== body.from ? ` · registration of ${body.asked}` : '';
    return `${who || 'no name in the record'} · ${when}${age}${parent}`;
  }
  if (item.source === 'dns') {
    const answers = item.kind === 'ip' ? body.names : body.addresses;
    return (answers || []).join(' · ') || 'the source returned nothing';
  }
  if (item.source === 'virustotal') {
    const v = body.verdict || {};
    // Every count here is out of the engines that answered, so the count of engines leads:
    // "0 malicious" alone reads clean even when most engines said nothing at all.
    const counts = body.engines
      ? `${body.flagged || 0} of ${count(body.engines, 'engine')} flagged it`
        + ` · ${v.malicious || 0} malicious, ${v.suspicious || 0} suspicious,`
        + ` ${v.harmless || 0} harmless, ${v.undetected || 0} undetected`
      : '';
    const categories = Object.values(body.categories || {});
    const extra = [body.reputation !== undefined && body.reputation !== null ? `reputation ${body.reputation}` : '',
                   categories.length ? `categories: ${[...new Set(categories)].join(', ')}` : '',
                   body.as_owner ? `owner ${body.as_owner}` : '',
                   body.country ? `country ${body.country}` : '',
                   body.last_analysis ? `analysed ${date(body.last_analysis)}` : '']
      .filter(Boolean).join(' · ');
    return [counts || body.reason || 'no analysis counts yet', extra].filter(Boolean).join(' · ');
  }
  if (item.source === 'abuseipdb') {
    const window = body.reports_window_days ? ` in the last ${body.reports_window_days} days` : '';
    const parts = [body.abuse_confidence !== undefined && body.abuse_confidence !== null
                     ? `abuse confidence ${body.abuse_confidence}%` : '',
                   body.reports
                     ? `${count(body.reports, 'report')} from ${count(body.reporters || 0, 'reporter')}${window}`
                     : (body.reason || `no abuse reports${window}`),
                   body.abuse_confidence === undefined || body.abuse_confidence === null
                     ? (body.reports ? (body.reason || '') : '') : '',
                   body.country ? `country ${body.country}` : '',
                   body.usage || '', body.isp || '',
                   body.resolved_from ? `checked ${body.checked}, the address ${body.resolved_from} resolves to` : '']
      .filter(Boolean);
    return parts.join(' · ') || 'answered with no scores in it';
  }
  if (item.source === 'urlhaus') {
    const parts = [body.url_count !== undefined && body.url_count !== null
                     ? `${body.url_count} URLs recorded${body.online_count ? `, ${body.online_count} online` : ''}`
                     : 'listed',
                   body.threat ? `threat ${body.threat}` : '',
                   (body.tags || []).length ? `tags ${(body.tags || []).join(', ')}` : '',
                   body.date_added ? `added ${body.date_added}` : '']
      .filter(Boolean);
    return parts.join(' · ') || 'listed';
  }
  return `answered, HTTP ${body.status || '?'}`;
}
function intelWhen(item) {
  if (item.state === 'no_key') return 'not asked: no key';
  if (item.state === 'not_applicable') return 'not asked';
  if (item.state === 'rate_limited') return 'refused just now';
  if (item.cached) return `cached, ${Math.round((item.age_seconds || 0) / 60)} min old`;
  return 'asked just now';
}
async function runIntel(refresh = false) {
  if (!state.wid || !state.entity) return;
  const button = get('intelRun');
  button.disabled = true;
  notice(refresh ? 'Asking the outside sources again, not the cache…' : 'Asking the outside sources…');
  try {
    const data = await request(`/api/workspaces/${state.wid}/intel`,
      json('POST', {kind: state.entity.kind, value: state.entity.value, refresh}));
    const list = get('intelResults');
    list.replaceChildren();
    for (const item of data.results) {
      const row = document.createElement('li');
      row.className = `intelRow ${item.state}`;
      const head = document.createElement('p');
      head.className = 'intelHead';
      head.append(element('strong', INTEL_LABEL[item.source] || item.source),
                  element('span', INTEL_CHIP[item.state] || item.state, `chip ${item.state}`),
                  element('span', intelWhen(item), 'caseMeta'));
      const line = element('p', intelLine(item), 'intelBody');
      row.append(head, line);
      if (item.body && item.body.link && item.state === 'ok') {
        const link = document.createElement('a');
        link.href = item.body.link;
        link.textContent = 'open at the source';
        link.className = 'intelLink';
        link.target = '_blank';
        link.rel = 'noreferrer noopener';
        row.append(link);
      }
      list.append(row);
    }
    const tally = {};
    for (const item of data.results) tally[item.state] = (tally[item.state] || 0) + 1;
    const said = Object.entries(tally).map(([state, n]) => `${n} ${INTEL_TALLY[state] || state}`);
    const summary = get('intelSummary');
    summary.hidden = false;
    summary.textContent = `${count(data.results.length, 'source')} for this entity: ${said.join(', ')}.`;
    notice('Outside sources answered.');
  } catch (err) {
    notice(err.message, true);
  } finally {
    button.disabled = false;
  }
}
async function loadIngestTokens() {
  const list = get('ingestTokens');
  if (!state.wid) { list.replaceChildren(); return; }
  const data = await request(`/api/workspaces/${state.wid}/ingest-tokens`);
  list.replaceChildren();
  if (!data.tokens.length) {
    list.append(element('li', 'No token yet. An engine cannot post an alert until one exists.', 'help'));
    return;
  }
  for (const token of data.tokens) {
    const row = document.createElement('li');
    row.className = 'ingestRow';
    const when = token.revoked_at ? `revoked ${date(token.revoked_at)}`
      : token.last_used_at ? `last used ${date(token.last_used_at)}` : 'never used';
    row.append(element('strong', token.label), element('span', `${count(token.alerts, 'alert')} ${DOT} ${when}`, 'caseMeta'));
    if (!token.revoked_at) {
      const button = element('button', 'Revoke', 'link');
      button.type = 'button';
      button.addEventListener('click', () => {
        button.disabled = true;
        request(`/api/workspaces/${state.wid}/ingest-tokens/${token.id}/revoke`, {method: 'POST'})
          .then(() => { notice(`Revoked the token "${token.label}". An engine holding it is refused from now on.`); return loadIngestTokens(); })
          .catch(err => { button.disabled = false; notice(err.message, true); });
      });
      row.append(button);
    }
    list.append(row);
  }
}
function showIngestSecret(data) {
  // The only place a token is ever shown. It is in this response and nowhere else: the
  // service stores a hash, and no page, case, audit entry or log carries the token.
  const box = get('ingestSecret');
  const code = element('code', data.token);
  const copy = element('button', 'Copy', 'link');
  copy.type = 'button';
  copy.addEventListener('click', () => {
    if (!navigator.clipboard) { notice('Copy is not available here. Select the token and copy it.', true); return; }
    navigator.clipboard.writeText(data.token).then(() => notice('Token copied.'), () => notice('Copy failed. Select the token and copy it.', true));
  });
  box.replaceChildren(code, copy);
  box.hidden = false;
  get('ingestSecretNote').hidden = false;
}
get('ingestForm').addEventListener('submit', event => {
  event.preventDefault();
  submit(event.currentTarget, async () => {
    if (!state.wid) return;
    const label = get('ingestLabel').value.trim();
    const data = await request(`/api/workspaces/${state.wid}/ingest-tokens`, json('POST', {label}));
    get('ingestLabel').value = '';
    showIngestSecret(data);
    await loadIngestTokens();
  });
});
get('ingestPanel').addEventListener('toggle', event => {
  if (!event.target.open) {
    get('ingestSecret').replaceChildren();
    get('ingestSecret').hidden = true;
    get('ingestSecretNote').hidden = true;
    return;
  }
  get('ingestEndpoint').textContent = `${location.origin}/api/ingest`;
  loadIngestTokens().catch(err => notice(err.message, true));
});
get('intelRun').addEventListener('click', () => runIntel().catch(err => notice(err.message, true)));
get('intelAgain').addEventListener('click', () => runIntel(true).catch(err => notice(err.message, true)));
for (const button of document.querySelectorAll('[data-query]')) {
  button.addEventListener('click', () => { get('queryText').value = button.dataset.query; get('queryText').focus(); });
}
get('queryForm').addEventListener('submit', event => {
  event.preventDefault();
  submit(event.currentTarget, async () => {
    if (!state.wid) return;
    const epoch = ++state.searchEpoch;
    const workspace = state.wid;
    get('queryCount').textContent = '';
    get('queryResult').replaceChildren();
    get('queryResult').hidden = true;
    const data = await request(`/api/workspaces/${workspace}/search`, json('POST', {query:get('queryText').value}));
    if (epoch === state.searchEpoch && workspace === state.wid) renderSearch(data);
  });
});
loadWorkspaces().catch(err => { if (!get('signIn').hidden) return; notice(err.message, true); });
