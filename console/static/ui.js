// Small helpers shared by every view: elements, API calls, forms, tables, live regions.
export const me = {name: '', roles: []};
const KEY = 'console-session';
let onSignedOut = () => {};
export const whenSignedOut = f => { onSignedOut = f; };
export const saveSession = key => key ? sessionStorage.setItem(KEY, key) : sessionStorage.removeItem(KEY);
export const hasSession = () => !!sessionStorage.getItem(KEY);

export function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'class') e.className = v;
    else if (k === 'value') e.value = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...kids.flat(9).filter(k => k != null && k !== false));
  return e;
}

export async function api(path, {method, body, role, text} = {}) {
  const headers = {'X-Console-Session': sessionStorage.getItem(KEY) || ''};
  if (role) headers['X-Role'] = role;
  if (body && !(body instanceof FormData)) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(body); }
  let r;
  try { r = await fetch('/api/' + path, {method: method || (body ? 'POST' : 'GET'), headers, body}); }
  catch { throw new Error('The console server is not running. Start it again with: python -m console'); }
  if (r.ok) return text ? r.text() : r.json();
  const problem = await r.json().catch(() => ({}));
  if (r.status === 401) { saveSession(null); onSignedOut(); }
  throw new Error(explain(problem.detail) || `The request failed (${r.status})`);
}
function explain(d) {
  if (!d || typeof d === 'string') return d;
  if (Array.isArray(d)) return d.map(x => `${(x.loc || []).slice(1).join('.')}: ${x.msg}`).join('; ');
  return d.message ? `${d.message}: ${(d.flags || []).join('; ')}` : JSON.stringify(d);
}

export function toast(message, bad) {
  const t = h('div', null, message);
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), bad ? 9000 : 4500);
}

// ---- text
export const ACTION = {block_ip: 'Block address', disable_account: 'Disable account', isolate_host: 'Isolate machine'};
export const count = (n, one, many) => `${n} ${n === 1 ? one : many || one + 's'}`;
export const words = s => String(s ?? '').replaceAll('_', ' ');
export const sentence = s => { s = words(s); return s.charAt(0).toUpperCase() + s.slice(1); };
export const short = id => String(id).slice(0, 8);
// GRC's SQLite answers in UTC without saying so; a browser would read that as local time.
const date = t => new Date(/T.*(Z|[+-]\d\d:\d\d)$/.test(t) ? t : t + 'Z');
export const when = t => t ? date(t).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) : 'not set';
export const clock = t => date(t).toLocaleTimeString();
export function span(s) {
  if (s == null) return 'not measured';
  if (s < 120) return `${Math.round(s)} s`;
  return s < 7200 ? `${Math.round(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.round(s % 3600 / 60)} min`;
}
const TONE = {
  confirmed: 'bad', critical: 'bad', overdue: 'bad', sent_late: 'bad', error: 'bad', failed: 'bad', rejected: 'bad', potential_gap: 'bad', open: 'bad', still_vulnerable: 'bad', conflict: 'bad',
  high: 'warn', medium: 'warn', pending: 'warn', proposed: 'warn', due_soon: 'warn', awaiting_approval: 'warn', pending_review: 'warn', under_review: 'warn', retest_pending: 'warn', suspected: 'warn', inconclusive: 'warn', stopped: 'warn', budget_exhausted: 'warn', refused: 'warn', gap: 'warn',
  approved: 'good', closed: 'good', done: 'good', completed: 'good', contained: 'good', recovered: 'good', mitigated: 'good', disproved: 'good', sent: 'good', no_open_findings: 'good', fixed: 'good', accepted: 'good',
};
export const tag = (value, label) => h('span', {class: 'tag ' + (TONE[String(value).toLowerCase()] || 'soft')}, label || sentence(value));
export const key = team => h('span', {class: 'key ' + team, 'aria-hidden': 'true'});
export const mono = s => h('span', {class: 'mono'}, s);
export const empty = s => h('p', {class: 'soft'}, s);

export function table(cols, rows, none = 'Nothing here yet.') {
  if (!rows.length) return empty(none);
  return h('div', {class: 'wrap'}, h('table', null,
    h('thead', null, h('tr', null, cols.map(c => h('th', {class: c.num && 'num', scope: 'col'}, c.label)))),
    h('tbody', null, rows.map(r => h('tr', null, cols.map(c => {
      const v = c.get(r);
      return h('td', {class: c.num && 'num'}, v == null || v === '' ? '-' : v);
    }))))));
}
export const facts = pairs => h('dl', null, Object.entries(pairs).filter(([, v]) => v != null && v !== '')
  .map(([k, v]) => [h('dt', null, k), h('dd', null, v)]));
export const sheet = (title, ...kids) => h('section', {class: 'sheet'}, title && h('h2', null, title), ...kids);
export const head = (title, text, ...actions) => h('div', {class: 'head'},
  h('div', null, h('h1', null, title), text && h('p', null, text)), h('div', {class: 'row'}, actions));

// ---- dialogs
export function dialog(title, ...kids) {
  const close = h('button', {type: 'button', onclick: () => d.close()}, 'Close');
  const d = h('dialog', {'aria-label': title}, h('div', {class: 'stack'},
    h('div', {class: 'row spread'}, h('h2', null, title), close), ...kids));
  d.addEventListener('close', () => d.remove());
  document.body.append(d);
  d.showModal();
  return d;
}

function control(f) {
  const base = {name: f.name, id: 'f-' + f.name, required: !f.optional && f.type !== 'checkbox', placeholder: f.placeholder};
  if (f.type === 'select') return h('select', base, f.options.map(o => {
    const [v, l] = Array.isArray(o) ? o : [o, sentence(o)];
    return h('option', {value: v, selected: v === f.value}, l);
  }));
  if (f.type === 'textarea') return h('textarea', {...base, value: f.value ?? ''});
  return h('input', {...base, type: f.type || 'text', value: f.value ?? '', step: f.type === 'number' ? 'any' : null,
    min: f.min, max: f.max, accept: f.accept, autocomplete: 'off'});
}
export function fieldset(fields) {
  return h('div', {class: 'fields'}, fields.map(f => f.type === 'checkbox'
    ? h('label', {class: 'tick'}, h('input', {type: 'checkbox', name: f.name, checked: f.value}), f.label)
    : h('label', {class: 'field'}, f.label, control(f), f.help && h('small', null, f.help))));
}
export function read(form, fields) {
  const out = {};
  for (const f of fields) {
    const e = form.elements[f.name];
    out[f.name] = f.type === 'checkbox' ? e.checked : f.type === 'number' ? (e.value === '' ? null : Number(e.value))
      : f.type === 'file' ? e.files[0] : e.value.trim();
    if (f.optional && out[f.name] === '') out[f.name] = f.blank === undefined ? null : f.blank;
  }
  return out;
}
/** A form whose button waits for the work and shows its error beside the button. */
export function form(fields, label, work, extra) {
  const problem = h('p', {class: 'bad', role: 'alert'});
  const button = h('button', {class: 'main'}, label);
  const f = h('form', {onsubmit: async e => {
    e.preventDefault();
    button.disabled = true; problem.textContent = '';
    try { await work(read(f, fields), f); } catch (error) { problem.textContent = error.message; }
    button.disabled = false;
  }}, fieldset(fields), extra, h('div', {class: 'row'}, button), problem);
  return f;
}
export function ask(title, intro, fields, label, work) {
  const d = dialog(title, intro && (typeof intro === 'string' ? h('p', {class: 'soft'}, intro) : intro),
    form(fields, label, async values => { await work(values); d.close(); refresh(); }));
  d.querySelector('form input, form textarea, form select')?.focus();
}

// ---- roles: a locked action asks for the token it needs, then carries on
export const ROLE = {red: 'Red', blue: 'Blue', grc: 'GRC', ciso: 'CISO'};
let onRoles = () => {};
export const whenRolesChange = f => { onRoles = f; };
export function unlock(role, then) {
  ask(`Unlock ${ROLE[role]} actions`, `Paste the ${ROLE[role]} token (GRC_TOKEN_${role.toUpperCase()} in .env), or CONSOLE_PASSWORD to unlock everything. It stays unlocked until you sign out.`,
    [{name: 'token', label: `${ROLE[role]} token or console password`, type: 'password'}], 'Unlock', async v => {
      const r = await api('login', {body: {name: me.name, token: v.token}});
      me.roles = r.roles; onRoles();
      if (!r.roles.includes(role)) throw new Error(`That is the ${ROLE[r.role]} token, not the ${ROLE[role]} one.`);
      if (then) setTimeout(then);
    });
}
export function act(label, role, work, props = {}) {
  const b = h('button', {type: 'button', ...props, title: me.roles.includes(role) ? null : `Needs the ${ROLE[role]} token`,
    onclick: async () => {
      const go = async () => {
        b.disabled = true;
        try { await work(); } catch (e) { toast(e.message, true); }
        b.disabled = false;
      };
      me.roles.includes(role) ? go() : unlock(role, go);
    }}, label);
  return b;
}

// ---- live regions: reload quietly, and never while someone is typing or has a dialog open
let regions = [];
export const stopAll = () => { regions.forEach(r => clearInterval(r.timer)); regions = []; };
export const refresh = () => regions.forEach(r => r.run(true));
export function live(load, draw, seconds = 8) {
  const box = h('div', {class: 'stack live'}, empty('Loading…'));
  box.style.gap = '1.5rem';
  let last = null, busy = false;
  const region = {run: async force => {
    if (busy || (!force && (document.hidden || document.querySelector('dialog[open]') || box.matches(':focus-within') && document.activeElement.matches('input,textarea,select')))) return;
    busy = true;
    let data, error;
    try { data = await load(); } catch (e) { error = e; }
    busy = false;
    const now = error ? 'error:' + error.message : JSON.stringify(data) + me.roles;
    if (now === last) return;
    last = now;
    const open = new Set([...box.querySelectorAll('details[open][data-key]')].map(d => d.dataset.key));
    const known = new Set([...box.querySelectorAll('details[data-key]')].map(d => d.dataset.key));
    box.replaceChildren(...[error ? h('p', {class: 'note bad', role: 'alert'}, error.message) : draw(data)].flat(9).filter(Boolean));
    box.querySelectorAll('details[data-key]').forEach(d => { if (known.has(d.dataset.key)) d.open = open.has(d.dataset.key); });
  }};
  region.timer = setInterval(() => region.run(), seconds * 1000);
  regions.push(region);
  region.run(true);
  return box;
}
export function tabs(name, items) {
  const body = h('div', {class: 'stack', role: 'tabpanel'});
  body.style.gap = '1.5rem';
  const bar = h('div', {class: 'tabs', role: 'tablist', 'aria-label': name});
  const show = i => {
    stopAll();
    [...bar.children].forEach((b, n) => b.setAttribute('aria-selected', n === i));
    body.replaceChildren(...[items[i][1]()].flat());
  };
  items.forEach(([label], i) => bar.append(h('button', {type: 'button', role: 'tab', onclick: () => show(i)}, label)));
  show(0);
  return [bar, body];
}
export async function download(path, name) {
  const url = URL.createObjectURL(new Blob([await api(path, {text: true})]));
  h('a', {href: url, download: name}).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const textDialog = async (title, path) => { const text = await api(path, {text: true}); dialog(title, h('pre', null, text)); };
