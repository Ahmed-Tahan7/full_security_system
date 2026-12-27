// Overview, and the exercise page where Red's findings meet Blue's incidents.
import {ACTION, act, api, count, dialog, empty, facts, h, head, key, live, mono, refresh, sentence, sheet, short, span, table, tag, textDialog, toast, when} from './ui.js';
import {gauge, heatBars, stacked} from './charts.js';

const soft = p => p.catch(e => ({failed: e.message}));
const list = x => Array.isArray(x) ? x : [];
const ACTIVE = new Set(['planning', 'awaiting_approval', 'running', 'stopping']);
const RED_STATE = {planning: 'Planning the attack', awaiting_approval: 'Waiting for approval', running: 'Attacking', stopping: 'Stopping'};

// Start an attack the agent runs on its own: it plans, runs and reports with no approval step.
async function launchAttack(url, useLlm) {
  const o = await api('red/options');
  const targets = url.includes('=') ? url : `AST-002=${url}`;
  await api('red/runs', {body: {run_id: o.suggested_run_id, targets, checks: [], use_llm: useLlm,
    post: true, auto: true, max_steps: 32, max_seconds: 600}});
  toast(`Autonomous run ${o.suggested_run_id} started`);
  refresh();
}

// The hostname the operator typed, from a URL or a bare host. '' if it is not a URL.
function hostOf(value) {
  try { const t = (value || '').trim(); return new URL(t.includes('//') ? t : 'http://' + t).hostname.toLowerCase(); }
  catch { return ''; }
}
// The lab is always in scope; so is any host the operator has already authorized here.
function inScope(host, scope) {
  if (!host) return false;
  if (host === 'localhost' || /^127\./.test(host) || /^172\.17\./.test(host)) return true;
  return (scope.authorized || []).includes(host);
}

function launcher(d, defaultUrl) {
  const job = d.job;
  if (job && ACTIVE.has(job.status)) {
    const m = job.metrics || {};
    return sheet('Attack in progress', h('div', {class: 'row spread'},
        h('h2', null, job.run_id), tag(job.status, RED_STATE[job.status])),
      job.status === 'awaiting_approval'
        ? h('p', null, `A plan of ${job.plan} actions needs approval. `, h('a', {href: '#red'}, 'Review it on the Attack runs page.'))
        : h('p', {class: 'soft'}, 'The agent is driving this on its own. '),
      m.actions_executed != null && facts({'Actions run': m.actions_executed, Confirmed: m.confirmed_findings, 'Not confirmed': m.inconclusive}),
      job.status === 'running' && h('div', {class: 'row'},
        act('Stop after this action', 'red', async () => { await api('red/job/stop', {method: 'POST'}); refresh(); }),
        h('a', {class: 'button', href: '#red'}, 'Watch the live log')));
  }
  const scope = d.scope || {lab: [], authorized: []};
  const url = h('input', {type: 'url', value: defaultUrl, placeholder: 'http://127.0.0.1:3000', 'aria-label': 'Target website'});
  const llm = h('input', {type: 'checkbox'});

  // Shown only when the typed host is not yet in scope: confirm authorization, then add and launch.
  const hostName = h('b', {class: 'mono'}, '');
  const owns = h('input', {type: 'checkbox'});
  const confirm = h('div', {class: 'confirm'},
    h('p', null, hostName, ' is not in scope. Launching sends real attacks at it, so confirm you may test it.'),
    h('label', {class: 'tick'}, owns, 'I own this host or have written permission to test it'),
    h('div', {class: 'row'},
      act('Add to scope & launch', 'red', async () => {
        if (!owns.checked) throw new Error('Tick the box to confirm you are authorized');
        await api('red/scope', {body: {host: hostName.textContent}});
        await launchAttack(url.value.trim(), llm.checked);
      }, {class: 'main'}),
      h('button', {class: 'link', type: 'button', onclick: () => { confirm.style.display = 'none'; }}, 'Cancel')));
  confirm.style.display = 'none';

  const launch = act('Launch autonomous attack', 'red', async () => {
    const v = url.value.trim();
    if (!v) throw new Error('Enter the website address');
    const host = hostOf(v);
    if (!host) throw new Error('That is not a valid web address');
    if (inScope(host, scope)) { await launchAttack(v, llm.checked); return; }
    hostName.textContent = host; owns.checked = false; confirm.style.display = '';  // ask to authorize first
  }, {class: 'main'});

  const authorized = scope.authorized || [];
  return sheet('Launch an attack',
    h('p', {class: 'soft'}, 'Point the Red agent at a website. It plans and runs the attack on its own — no approval step — then Blue detects it and GRC turns it into risk.'),
    h('div', {class: 'launch'},
      h('label', {class: 'field'}, 'Target website', url,
        h('small', null, 'Attacked as asset AST-002. The lab is always in scope; a new host asks you to confirm authorization once, then is remembered.')),
      h('label', {class: 'tick'}, llm, 'Let the AI model plan the attacks (slower; unticked uses the fixed rules, which cover more)'),
      h('div', {class: 'row'}, launch, h('a', {class: 'button', href: '#red'}, 'Plan a run with approval instead')),
      confirm),
    h('div', {class: 'scope'},
      h('h3', null, 'Authorized targets'),
      h('p', {class: 'small soft'}, 'Always in scope: ', ...scope.lab.map(x => [mono(x), ' '])),
      authorized.length
        ? h('ul', {class: 'chips'}, authorized.map(host => h('li', null, mono(host),
            act('remove', 'red', async () => { await api('red/scope/remove', {body: {host}}); refresh(); }, {class: 'link'}))))
        : h('p', {class: 'small soft'}, 'No other hosts yet. Type one above and confirm you are authorized to add it.')));
}

function analytics(d) {
  const F = list(d.findings).filter(x => x.exploit_status === 'confirmed');
  const seenIds = new Set(list(d.incidents).flatMap(i => i.related_finding_ids || []));
  const byAsset = {};
  F.forEach(f => { const a = (byAsset[f.target_asset] ??= {seen: 0, missed: 0}); seenIds.has(f.finding_id) ? a.seen++ : a.missed++; });
  const coverage = Object.entries(byAsset).sort().map(([asset, v]) => ({label: asset,
    segs: [{name: 'Seen by Blue', value: v.seen, color: 'var(--blue)'}, {name: 'Missed', value: v.missed, color: 'var(--soft)'}]}));
  const risks = list(d.risks).map(r => ({label: `${r.asset_id} · ${r.stride_category}`, value: r.residual_score}))
    .sort((a, b) => b.value - a.value).slice(0, 7);
  if (d.grcDown) return sheet('Analytics', empty('GRC is off, so there is nothing to chart yet.'));
  if (!F.length && !risks.length) return sheet('Analytics', empty('No findings or risks yet. Launch an attack above to fill this in.'));
  return sheet('Analytics', h('div', {class: 'charts'},
    gauge(F.filter(f => seenIds.has(f.finding_id)).length, F.length, 'confirmed findings detected by Blue'),
    stacked('Detection coverage by asset', coverage,
      [{name: 'Seen by Blue', color: 'var(--blue)'}, {name: 'Missed', color: 'var(--soft)'}]),
    heatBars('Residual risk by asset', risks, 25, 'Residual (0–25)')));
}

export function overview() {
  return [head('Overview', 'Start an attack, then watch all three teams in one place.'), live(async () => {
    const [status, findings, incidents, risks, treatments, breaches, maps, models, quarantine, blue, job, scope] = await Promise.all(
      ['status', 'grc/findings', 'grc/incidents', 'grc/risks', 'grc/treatments', 'grc/breaches', 'grc/mappings?status=pending_review',
        'grc/ai-models', 'grc/quarantine', 'blue/state', 'red/job', 'red/scope'].map(p => soft(api(p))));
    // seconds_remaining changes on every call; keep only what this page shows
    const late = list(breaches).map(({id, regime, asset_id, status, signed_by, due_at}) => ({id, regime, asset_id, status, signed_by, due_at}));
    const actions = list(blue.incidents).flatMap(i => i.actions.filter(a => a.can_decide).map(a => ({kind: a.kind, target: a.target, case: i.case_id})));
    return {status, findings, incidents, risks, treatments, late, maps: list(maps).length, models, quarantine: list(quarantine).length,
      actions, job: job.job && {status: job.job.status, run_id: job.job.run_id, plan: job.job.plan.length, metrics: job.job.metrics},
      scope: scope.failed ? {lab: [], authorized: []} : scope, grcDown: findings.failed};
  }, d => {
    const todo = [];
    const add = (team, text, href, label) => todo.push(h('li', null, key(team), h('span', null, text), h('a', {href}, label)));
    if (d.job?.status === 'awaiting_approval') add('red', `${d.job.run_id}: a plan of ${d.job.plan} actions needs approval`, '#red', 'Review plan');
    [...new Map(d.actions.map(a => [a.case + a.kind + a.target, a])).values()]
      .forEach(a => add('blue', [ACTION[a.kind], ' on ', mono(a.target), ' needs a decision'], '#blue', 'Decide'));
    d.late.filter(b => !b.status.startsWith('sent')).sort((a, b) => a.due_at.localeCompare(b.due_at)).forEach(b => add('grc',
      [`${b.regime} notice for ${b.asset_id}: ${b.signed_by ? 'signed, not marked as sent' : 'needs CISO sign-off'}, due ${when(b.due_at)} `, b.status !== 'running' && tag(b.status)], '#breaches', 'Open notice'));
    list(d.treatments).filter(t => t.status !== 'closed').forEach(t => add('grc',
      t.status === 'proposed' ? `Treatment ${t.id} (${t.strategy}) needs CISO sign-off` : `Treatment ${t.id} (${t.strategy}) needs retest evidence to close`, '#risks', 'Open'));
    list(d.models).filter(m => m.status === 'pending_review').forEach(m => add('grc', `AI model ${m.name} needs a review`, '#models', 'Review'));
    if (d.maps) add('grc', `${count(d.maps, 'clause mapping')} waiting for review`, '#compliance', 'Review');
    if (d.quarantine) add('grc', `${count(d.quarantine, 'record')} in quarantine: unknown asset`, '#audit', 'Look');
    const f = list(d.findings), figure = (n, label) => h('div', null, h('b', null, d.grcDown ? '-' : n), h('span', {class: 'soft'}, label));
    const target = list(d.status.parts).find(p => p.team === 'red' && p.name.startsWith('Target'));
    return [
      sheet(null, h('div', {class: 'parts'}, list(d.status.parts).map(p => h('div', null, key(p.team), h('span', null, p.name),
        h('strong', {class: p.ok ? 'good' : p.optional ? 'soft' : 'bad'}, p.ok ? 'running' : 'off')))),
      list(d.status.parts).filter(p => !p.ok && !p.optional).map(p => h('p', {class: 'small soft'}, `${p.name}: `, mono(p.hint)))),
      launcher(d, target ? target.where : 'http://127.0.0.1:3000'),
      h('div', {class: 'figures'}, figure(f.filter(x => x.exploit_status === 'confirmed').length, 'confirmed findings'),
        figure(list(d.incidents).length, 'incidents'), figure(list(d.risks).filter(r => r.residual_score >= 15).length, 'risks scored 15 or more'),
        figure(d.late.filter(b => b.status === 'overdue').length, 'overdue breach notices')),
      analytics(d),
      sheet('Waiting for a person', todo.length ? h('ul', {class: 'todo'}, todo) : empty('Nothing is waiting.')),
    ];
  })];
}

// ---- exercises
// Blue names the findings its incident matches: same run, same asset, same weakness.
const seenBy = (f, incidents) => incidents.filter(i => (i.related_finding_ids || []).includes(f.finding_id));
const matched = (i, findings) => findings.filter(f => (i.related_finding_ids || []).includes(f.finding_id));
const cwes = findings => [...new Set(findings.map(f => f.cwe_id))].join(', ');
function seenText(f, incidents) {
  const seen = seenBy(f, incidents), times = seen.map(i => i.mttd_sec).filter(t => t != null);
  if (!seen.length) return h('span', {class: 'small ' + (f.exploit_status === 'confirmed' ? 'bad' : 'soft')}, 'No matching incident from Blue');
  return h('span', {class: 'small good'}, `Seen by Blue as ${[...new Set(seen.map(i => i.mitre_technique_id))].join(', ')}${times.length ? ` after ${span(Math.min(...times))}` : ''}`);
}

export async function showFinding(f, incidents) {
  const t = await api('grc/trace/' + f.finding_id);
  dialog(`${f.cwe_id} on ${f.target_asset}`,
    facts({Status: tag(f.exploit_status), Run: f.exercise_run_id, 'MITRE ATT&CK': f.mitre_technique_id, STRIDE: f.stride_category,
      CVSS: mono(f.cvss_vector), Reported: when(f.timestamp), 'Finding ID': mono(f.finding_id), Version: f.version, 'Blue team': seenText(f, incidents)}),
    h('h3', null, 'What it leads to'),
    facts({'ISO 27001 controls': t.controls.join(', '), Risks: t.risks.map(r => `Risk ${r.risk_id}: inherent ${r.inherent}, residual ${r.residual}`).join('; '),
      Policies: t.policies.map(p => p[0]).join(', '), 'Blue incidents': t.blue_evidence.map(i => short(i.incident_id)).join(', ')}),
    t.missing_links.length > 0 && h('p', {class: 'note'}, 'Missing links: ' + t.missing_links.map(sentence).join(', ')),
    f.chain_steps?.length > 0 && [h('h3', null, 'Attack chain'), h('ol', null, f.chain_steps.map(s => h('li', null, `${s.action} (${sentence(s.domain)}${s.verified ? ', verified' : ''})`)))],
    h('details', null, h('summary', null, 'Proof of concept'), h('pre', null, JSON.stringify(f.verified_poc, null, 2))));
}
export function showIncident(i, findings) {
  dialog(`${i.mitre_technique_id} on ${i.target_asset}`,
    facts({State: i.incident_status && tag(i.incident_status), Residual: tag(i.residual_status), Run: i.exercise_run_id,
      'Time to detect': span(i.mttd_sec), 'Time to contain': span(i.mttc_sec), 'Time to recover': span(i.mttr_sec),
      Containment: i.containment_action, Reported: when(i.timestamp), 'Incident ID': mono(i.incident_id),
      'Matches Red findings': cwes(matched(i, findings)) || 'none'}),
    h('div', {class: 'row'}, act('Draft after-action review', 'grc', () => textDialog('After-action review', 'grc/aar/' + i.incident_id))));
}

export function exercises(run) {
  return [head('Exercises', "One run at a time: what Red proved, and what Blue saw on the same asset."),
    live(async () => {
      const [findings, incidents, assets] = await Promise.all(['grc/findings', 'grc/incidents', 'grc/assets/profile'].map(p => api(p)));
      return {findings, incidents, assets};
    }, ({findings, incidents, assets}) => {
      const runs = [...new Set([...findings, ...incidents].map(x => x.exercise_run_id))].sort().reverse();
      if (!runs.length) return sheet(null, empty('No exercise has reached GRC yet. Start a run on the Attack runs page, or send incidents from the Blue page.'));
      const now = runs.includes(run) ? run : runs[0];
      const F = findings.filter(f => f.exercise_run_id === now), I = incidents.filter(i => i.exercise_run_id === now);
      const ids = [...new Set([...F, ...I].map(x => x.target_asset))].sort();
      const verdict = (f, i) => {
        if (!f.length) return ['soft', 'No Red finding'];
        const seen = f.filter(x => seenBy(x, i).length).length;
        return [seen === f.length ? 'good' : seen ? 'warn' : 'bad', `Blue saw ${seen} of ${count(f.length, 'finding')}`];
      };
      const counts = n => [findings, incidents].map(x => x.filter(y => y.exercise_run_id === n).length);
      return [
        h('label', {class: 'row'}, 'Run', (() => {
          const s = h('select', {onchange: e => { location.hash = 'exercises/' + e.target.value; }}, runs.map(r => {
            const [a, b] = counts(r);
            return h('option', {value: r, selected: r === now}, `${r}  (${count(a, 'finding')}, ${count(b, 'incident')})`);
          }));
          s.style.width = 'auto';
          return s;
        })()),
        !ids.some(id => F.some(f => f.target_asset === id) && I.some(i => i.target_asset === id)) && F.length > 0 && I.length > 0
          && h('p', {class: 'note'}, 'In this run the two teams worked on different assets, so nothing can be compared yet.'),
        h('section', {class: 'sheet flush'}, h('div', {class: 'meet'},
          h('div', {class: 'lr cap'}, key('red'), 'Red found'), h('div', {class: 'mid cap'}, 'Asset'), h('div', {class: 'lb cap'}, key('blue'), 'Blue reported'),
          ids.map((id, n) => {
            const f = F.filter(x => x.target_asset === id), i = I.filter(x => x.target_asset === id), a = assets.find(x => x.asset_id === id);
            const [tone, text] = verdict(f, i);
            const cells = [
              h('div', {class: 'lr'}, f.length ? f.map(x => h('div', {class: 'rec'}, h('div', {class: 'row'}, h('button', {class: 'link', onclick: () => showFinding(x, I)}, x.cwe_id), tag(x.exploit_status)),
                h('span', {class: 'small soft'}, `${x.stride_category}, ${x.mitre_technique_id}`), seenText(x, I))) : empty('Nothing')),
              h('div', {class: 'mid'}, h('strong', null, id), h('span', {class: 'small'}, a?.asset_type), h('span', {class: 'small ' + tone}, text)),
              h('div', {class: 'lb'}, i.length ? i.map(x => h('div', {class: 'rec'}, h('div', {class: 'row'}, h('button', {class: 'link', onclick: () => showIncident(x, F)}, x.mitre_technique_id), tag(x.residual_status)),
                h('span', {class: 'small soft'}, x.mttd_sec == null && x.mttc_sec == null ? 'Response times not measured' : `Detected: ${span(x.mttd_sec)}, contained: ${span(x.mttc_sec)}`),
                h('span', {class: 'small soft'}, matched(x, F).length ? `Matches ${cwes(matched(x, F))}` : 'No matching finding from Red'))) : empty('Nothing'))];
            return cells;
          }))),
      ];
    }, 10)];
}
