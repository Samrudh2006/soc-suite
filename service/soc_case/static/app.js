'use strict';
const get = id => document.getElementById(id);
const state = { wid: null, members: [], cursor: null, active: null, queueEpoch: 0, caseEpoch: 0 };
const labels = { open: 'Open', in_review: 'In review', closed: 'Closed' };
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
  for (const id of ['cases', 'caseSummary', 'findings', 'history', 'report', 'workspaceId', 'assignee']) get(id).replaceChildren();
  get('workspace').hidden = get('caseDetail').hidden = get('logout').hidden = true;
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
function options(select, entries) {
  select.replaceChildren(...entries.map(([id, title]) => {
    const option = element('option', title); option.value = id; return option;
  }));
}
function caseList(rows, append) {
  const node = get('cases');
  if (!append) node.replaceChildren();
  if (!rows.length && !append) node.append(element('p', 'No cases yet. Upload an .eml to open the first one.', 'help'));
  for (const row of rows) {
    const button = element('button', '', 'caseRow');
    button.type = 'button';
    const title = element('strong', row.title);
    const status = element('span', `${labels[row.status]} · ${row.verdict} · ${row.score}/100`, 'badge');
    const detail = element('span', `${name(row.assignee_id)} · ${date(row.created_at)}`, 'caseMeta');
    button.append(title, status, detail);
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
  caseList(data.cases, append);
  const last = data.cases.at(-1);
  state.cursor = data.has_more && last ? {before: last.created_at, after_id: last.id} : null;
  get('older').hidden = !state.cursor;
}
async function loadWorkspaces() {
  const list = await request('/api/workspaces');
  if (!list.length) { signedOut(); notice('This account is not a member of a case workspace.', true); return; }
  get('signIn').hidden = true;
  get('workspace').hidden = get('logout').hidden = false;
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
  get('caseSummary').replaceChildren(element('p', `${row.title} · ${row.findings.verdict} (${row.findings.score}/100)`, 'summary'),
    element('p', row.findings.action, 'help'));
  get('status').value = row.status;
  options(get('assignee'), [['', 'Unassigned'], ...state.members.map(person => [person.user_id, person.name])]);
  get('assignee').value = row.assignee_id || '';
  get('ticket').href = `/api/cases/${id}/ticket`;
  const items = row.findings.findings;
  get('findings').replaceChildren(...(items.length ? items.map(item => element('li', `${item.code}: ${item.note} (${item.points} points)`)) : [element('li', 'No findings returned.') ]));
  get('report').textContent = JSON.stringify(row.findings, null, 2);
  get('history').replaceChildren(...data.history.map(event => element('li', `${date(event.happened_at)} · ${changeText(event)}`)));
  get('moreHistory').hidden = !data.more_history;
  if (focus) get('caseHeading').focus();
}
async function submit(form, work) {
  const button = form.querySelector('button[type=submit]');
  button.disabled = true;
  notice('');
  try { await work(); }
  catch (err) { notice(err.message, true); }
  finally { button.disabled = false; }
}
get('login').addEventListener('submit', event => {
  event.preventDefault();
  submit(event.currentTarget, async () => {
    try { await request('/api/sign-in', json('POST', {email: get('email').value, password: get('password').value})); }
    finally { get('password').value = ''; }
    await loadWorkspaces();
  });
});
get('logout').addEventListener('click', async () => {
  try { await request('/api/sign-out', {method: 'POST'}); signedOut(); notice('Signed out.'); }
  catch (err) { notice(err.message, true); }
});
get('workspaceId').addEventListener('change', event => {
  state.wid = event.target.value; state.active = null; state.caseEpoch++;
  get('cases').replaceChildren(); get('older').hidden = true;
  get('caseDetail').hidden = true; get('emptyDetail').hidden = false;
  notice('');
  loadQueue().catch(err => notice(err.message, true));
});
get('older').addEventListener('click', async () => {
  get('older').disabled = true;
  try { await loadQueue(true); } catch (err) { notice(err.message, true); }
  finally { get('older').disabled = false; }
});
get('upload').addEventListener('submit', event => {
  event.preventDefault();
  submit(event.currentTarget, async () => {
    const wid = state.wid;
    const file = get('emailFile').files[0];
    if (!file?.name.toLowerCase().endsWith('.eml')) throw new Error('Choose an .eml file.');
    if (file.size > 1048576) throw new Error('Choose an .eml under 1 MiB.');
    notice('Analyzing email…');
    const row = await request(`/api/workspaces/${wid}/cases/phishscope`, {method: 'POST', headers: {'Content-Type': 'message/rfc822'}, body: file});
    get('emailFile').value = '';
    notice('Case saved.');
    if (wid === state.wid) { await loadQueue(); await openCase(row.id, true); }
  });
});
get('editCase').addEventListener('submit', event => {
  event.preventDefault();
  submit(event.currentTarget, async () => {
    const row = state.active;
    const data = {revision: row.revision, status: get('status').value, assignee_id: get('assignee').value || null};
    await request(`/api/cases/${row.id}`, json('PATCH', data));
    notice('Case changes saved.');
    if (row.workspace_id === state.wid) {
      await loadQueue();
      if (state.active?.id === row.id) await openCase(row.id);
    }
  });
});
loadWorkspaces().catch(err => { if (!get('signIn').hidden) return; notice(err.message, true); });
