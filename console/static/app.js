import {ROLE, api, form, h, hasSession, key, me, saveSession, stopAll, toast, unlock, whenRolesChange, whenSignedOut} from './ui.js';
import {exercises, overview} from './views-shared.js';
import {blue, red} from './views-teams.js';
import {assets, audit, breaches, compliance, models, planning, risks} from './views-grc.js';

const PAGES = [
  ['', null, [['overview', 'Overview', overview], ['exercises', 'Exercises', exercises]]],
  ['Red team', 'red', [['red', 'Attack runs', red]]],
  ['Blue team', 'blue', [['blue', 'Detection and response', blue]]],
  ['GRC', 'grc', [['risks', 'Risks and treatments', risks], ['breaches', 'Breach notices', breaches],
    ['compliance', 'Compliance', compliance], ['assets', 'Assets', assets], ['models', 'AI models', models],
    ['planning', 'Planning tools', planning], ['audit', 'Audit trail', audit]]],
];
const pages = new Map(PAGES.flatMap(g => g[2]).map(p => [p[0], p]));
const shell = document.getElementById('shell');

function gate() {
  stopAll();
  document.querySelectorAll('dialog').forEach(d => d.close());
  document.title = 'Sign in | Purple-team console';
  const fields = [{name: 'name', label: 'Your name', help: 'Recorded with every approval you give.', value: me.name},
    {name: 'token', label: 'Password', type: 'password', help: 'CONSOLE_PASSWORD in .env opens everything. A single team token opens only that team’s actions.'}];
  shell.replaceChildren(h('div', {class: 'gate'}, h('main', {class: 'sheet', id: 'main'}, h('img', {src: '/static/logo.svg', alt: ''}),
    h('div', null, h('h1', null, 'Purple-team console'), h('p', {class: 'soft'}, 'Red, Blue and GRC in one place.')),
    form(fields, 'Sign in', async v => {
      const r = await api('login', {body: v});
      saveSession(r.session); Object.assign(me, {name: r.name, roles: r.roles});
      start();
    }))));
  shell.querySelector('input').focus();
}

function start() {
  const roles = h('div', {class: 'roles', role: 'group', 'aria-label': 'Roles you hold'});
  const drawRoles = () => roles.replaceChildren(...Object.keys(ROLE).every(r => me.roles.includes(r)) ? [h('span', {class: 'small soft'}, 'Full access')] : Object.keys(ROLE).map(r => me.roles.includes(r)
    ? h('button', {class: 'role held tiny', disabled: true}, `${ROLE[r]} ✓`)
    : h('button', {class: 'role tiny', title: `Paste the ${ROLE[r]} token`, onclick: () => unlock(r)}, `Unlock ${ROLE[r]}`)));
  whenRolesChange(drawRoles);
  drawRoles();
  shell.replaceChildren(h('div', {class: 'frame'},
    h('aside', {class: 'side'}, h('div', {class: 'brand'}, h('img', {src: '/static/logo.svg', alt: ''}), 'Purple-team console'),
      h('nav', {'aria-label': 'Pages'}, PAGES.map(([group, team, items]) => [
        group && h('div', {class: 'group'}, key(team), group),
        items.map(([id, label]) => h('a', {href: '#' + id}, label))]))),
    h('div', {class: 'work'},
      h('header', {class: 'top'}, h('span', null, me.name), roles,
        h('button', {class: 'tiny', onclick: async () => { await api('logout', {method: 'POST'}).catch(() => {}); saveSession(null); me.roles = []; gate(); }}, 'Sign out')),
      h('main', {id: 'main', tabindex: '-1'}))));
  route();
}

function route() {
  const main = document.getElementById('main');
  if (!shell.querySelector('.frame')) return;
  const [id, arg] = decodeURIComponent(location.hash.slice(1)).split('/');
  const page = pages.get(id) || pages.get('overview');
  stopAll();
  document.title = `${page[1]} | Purple-team console`;
  shell.querySelectorAll('nav a').forEach(a => a.getAttribute('href') === '#' + page[0] ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  main.replaceChildren(...page[2](arg).flat(9).filter(Boolean));
  scrollTo(0, 0);
}

addEventListener('hashchange', route);
addEventListener('unhandledrejection', e => toast(e.reason?.message || 'Something went wrong', true));
whenSignedOut(() => { if (shell.querySelector('.frame')) gate(); });
if (hasSession()) api('me').then(r => { Object.assign(me, r); start(); }).catch(gate); else gate();
