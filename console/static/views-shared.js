// Overview, and the exercise page where Red's findings meet Blue's incidents.
import {ACTION, act, api, count, dialog, empty, facts, h, head, key, live, mono, sentence, sheet, short, span, table, tag, textDialog, when} from './ui.js';

const soft = p => p.catch(e => ({failed: e.message}));
const list = x => Array.isArray(x) ? x : [];

export function overview() {
  return [head('Overview', 'What is running, and what is waiting for a person.'), live(async () => {
    const [status, findings, incidents, risks, treatments, breaches, maps, models, quarantine, blue, job] = await Promise.all(
      ['status', 'grc/findings', 'grc/incidents', 'grc/risks', 'grc/treatments', 'grc/breaches', 'grc/mappings?status=pending_review',
        'grc/ai-models', 'grc/quarantine', 'blue/state', 'red/job'].map(p => soft(api(p))));
    // seconds_remaining changes on every call; keep only what this page shows
    const late = list(breaches).map(({id, regime, asset_id, status, signed_by, due_at}) => ({id, regime, asset_id, status, signed_by, due_at}));
    const actions = list(blue.incidents).flatMap(i => i.actions.filter(a => a.can_decide).map(a => ({kind: a.kind, target: a.target, case: i.case_id})));
    return {status, findings, incidents, risks, treatments, late, maps: list(maps).length, models, quarantine: list(quarantine).length,
      actions, job: job.job && {status: job.job.status, run_id: job.job.run_id, plan: job.job.plan.length}, grcDown: findings.failed};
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
    return [
      sheet(null, h('div', {class: 'parts'}, list(d.status.parts).map(p => h('div', null, key(p.team), h('span', null, p.name),
        h('strong', {class: p.ok ? 'good' : p.optional ? 'soft' : 'bad'}, p.ok ? 'running' : 'off')))),
      list(d.status.parts).filter(p => !p.ok && !p.optional).map(p => h('p', {class: 'small soft'}, `${p.name}: `, mono(p.hint)))),
      h('div', {class: 'figures'}, figure(f.filter(x => x.exploit_status === 'confirmed').length, 'confirmed findings'),
        figure(list(d.incidents).length, 'incidents'), figure(list(d.risks).filter(r => r.residual_score >= 15).length, 'risks scored 15 or more'),
        figure(d.late.filter(b => b.status === 'overdue').length, 'overdue breach notices')),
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
