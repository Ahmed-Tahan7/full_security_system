// Red: plan, approve, watch, retest. Blue: incidents, approvals, evaluation, history.
import {ACTION, act, api, ask, clock, count, dialog, download, empty, facts, form, h, head, live, me, mono, refresh, sentence, sheet, span, table, tabs, tag, textDialog, toast, unlock, when} from './ui.js';

const DOMAIN = {web: 'Web', business_logic: 'Business logic', mobile_api: 'Mobile and API', llm_ml: 'AI model'};
const PLANNER = {model: ' by the AI model', deterministic_fallback: ' by fixed rules'};
const RED = {planning: 'Planning', awaiting_approval: 'Waiting for approval', running: 'Running', stopping: 'Stopping after this action', budget_exhausted: 'Budget used up'};

// ------------------------------------------------------------------ Red
function eventText(e) {
  if (e.type === 'recon') return `Read ${e.assets} assets, ${e.queued.length} in scope`;
  if (e.type === 'plan_item_rejected') return `${e.check || e.item} on ${e.asset_id || '-'}: ${e.reason}`;
  if (e.type === 'plan') return `${e.actions.length} actions planned ${PLANNER[e.planner]}`;
  if (e.type === 'approval') return `${e.decision === 'approve' ? 'Approved' : 'Rejected'} by ${e.approver}`;
  if (e.type === 'observation') return `${e.action}: ${e.check} on ${e.asset_id}, ${e.duration_seconds} s${e.error ? ', ' + e.error : ''}`;
  if (e.type === 'interpretation') return `${e.action}: ${sentence(e.verdict)}. ${e.note}`;
  if (e.type === 'grc_post') return `Sent to GRC: ${sentence(e.status)}`;
  if (e.type === 'finish') return `${sentence(e.status)}${e.halt_reason ? ', ' + e.halt_reason : ''}`;
  return e.reason || e.error || '';
}
const events = list => h('ol', {class: 'events small'}, list.map(e =>
  h('li', null, h('span', {class: 'mono soft'}, clock(e.at)), h('span', {class: 'soft'}, sentence(e.type)), h('span', null, eventText(e)))));

function jobPanel(job) {
  if (!job) return null;
  const parts = [h('div', {class: 'row spread'}, h('h2', null, `${job.kind === 'retest' ? 'Retest of ' : ''}${job.run_id}`), tag(job.status, RED[job.status]))];
  if (job.status === 'awaiting_approval') {
    const boxes = job.plan.map(a => h('input', {type: 'checkbox', checked: true, value: a.id, 'aria-label': `${a.id} ${a.check}`}));
    parts.push(h('p', null, 'Nothing runs until you approve. Untick what you do not want.'),
      table([{label: 'Run', get: a => boxes[job.plan.indexOf(a)]}, {label: 'Check', get: a => a.check}, {label: 'Area', get: a => DOMAIN[a.domain]},
        {label: 'Asset', get: a => a.asset_id}, {label: 'Target', get: a => mono(a.base_url || 'the model')}, {label: 'Why', get: a => a.rationale}], job.plan),
      h('div', {class: 'row'}, act('Approve and run', 'red', async () => {
        await api('red/job/approve', {body: {action_ids: boxes.filter(b => b.checked).map(b => b.value)}}); refresh();
      }, {class: 'main'}), act('Reject plan', 'red', async () => { await api('red/job/reject', {method: 'POST'}); refresh(); })));
  }
  if (job.status === 'running' && job.kind === 'run') parts.push(h('div', {class: 'row'}, act('Stop after this action', 'red', async () => { await api('red/job/stop', {method: 'POST'}); refresh(); })));
  if (job.metrics.actions_executed != null) parts.push(facts({'Actions run': job.metrics.actions_executed, Confirmed: job.metrics.confirmed_findings, 'Not confirmed': job.metrics.inconclusive, Took: span(job.metrics.total_seconds)}));
  if (job.message) parts.push(job.kind === 'retest' && job.status !== 'error' ? h('pre', null, job.message) : h('p', {class: 'note'}, job.message));
  if (job.events.length) parts.push(h('details', {open: job.status !== 'awaiting_approval', 'data-key': 'job-' + job.status}, h('summary', null, `Log, ${count(job.events.length, 'event')}`), events(job.events)));
  return h('section', {class: 'sheet'}, parts);
}

async function newRun() {
  if (!me.roles.includes('red')) return unlock('red', newRun);
  const o = await api('red/options');
  const boxes = o.checks.map(c => h('input', {type: 'checkbox', value: c.name, disabled: c.needs_creds && !o.has_credentials}));
  const groups = Object.entries(DOMAIN).map(([d, label]) => h('div', {class: 'stack'}, h('h3', null, label), h('div', {class: 'checks small'},
    o.checks.map((c, i) => c.domain === d && h('label', {class: 'tick', title: c.cwe}, boxes[i], c.name)))));
  const fields = [
    {name: 'run_id', label: 'Run ID', value: o.suggested_run_id, help: o.shared_run_id ? `Blue uses ${o.shared_run_id} (EXERCISE_RUN_ID).` : 'Use the same ID as Blue.'},
    {name: 'targets', label: 'Targets', value: o.targets, help: 'Asset=address. Only lab addresses are allowed.', optional: true, blank: ''},
    {name: 'max_steps', label: 'At most this many actions', type: 'number', min: 1, max: 50, value: 10},
    {name: 'max_seconds', label: 'Time limit in seconds', type: 'number', min: 10, max: 3600, value: 600},
    {name: 'post', label: 'Send confirmed findings to GRC', type: 'checkbox', value: true},
    {name: 'use_llm', label: 'Let the local AI model plan', type: 'checkbox', value: false}];
  const d = dialog('Plan a new run', h('p', {class: 'soft'}, 'The agent makes a plan first. You approve it before anything is sent to the target.'),
    form(fields, 'Make the plan', async v => {
      await api('red/runs', {body: {...v, checks: boxes.filter(b => b.checked).map(b => b.value)}});
      d.close(); refresh();
    }, h('details', null, h('summary', null, 'Choose checks (none ticked means all that fit)'), !o.has_credentials && h('p', {class: 'small soft'}, 'Greyed-out checks need LAB_EMAIL and LAB_PASSWORD in red-team/.env.'), groups)));
}

async function openRun(id) {
  const r = await api('red/runs/' + id), s = r.summary, m = s.metrics || {};
  const boxes = {};
  dialog(id, facts({Status: tag(s.status), 'Approved by': s.approver, 'Planned by': s.planner === 'model' ? 'the AI model' : 'fixed rules', 'Actions run': m.actions_executed, Confirmed: m.confirmed_findings, 'Not confirmed': m.inconclusive, Took: span(m.total_seconds)}),
    h('div', {class: 'row'}, r.reports.includes('technical') && h('button', {onclick: () => textDialog('Technical report', `red/runs/${id}/report/technical`)}, 'Technical report'),
      r.reports.includes('executive') && h('button', {onclick: () => textDialog('Executive summary', `red/runs/${id}/report/executive`)}, 'Executive summary'),
      r.reports.includes('sarif') && h('button', {onclick: () => download(`red/runs/${id}/report/sarif`, `${id}.sarif`)}, 'Download SARIF')),
    h('h3', null, 'Findings'),
    table([{label: 'Retest', get: f => f.exploit_status === 'confirmed' && (boxes[f.finding_id] = h('input', {type: 'checkbox', checked: true, 'aria-label': 'Retest ' + f.cwe_id}))},
      {label: 'Weakness', get: f => f.cwe_id}, {label: 'Asset', get: f => f.target_asset}, {label: 'Type', get: f => f.stride_category}, {label: 'Status', get: f => tag(f.exploit_status)}], r.findings, 'This run confirmed nothing.'),
    r.findings.length > 0 && h('div', {class: 'row'}, act('Retest ticked findings', 'red', async () => {
      const ids = Object.keys(boxes).filter(k => boxes[k].checked);
      if (!ids.length) throw new Error('Tick at least one finding');
      await api(`red/runs/${id}/retest`, {body: {finding_ids: ids}});
      document.querySelectorAll('dialog').forEach(d => d.close()); refresh();
    }), h('span', {class: 'small soft'}, 'Repeats the same attack. Fixed findings are updated in GRC.')),
    r.retests.length > 0 && [h('h3', null, 'Retests'), table([{label: 'When', get: t => when(t.at)}, {label: 'Weakness', get: t => t.cwe_id}, {label: 'Result', get: t => tag(t.outcome)}, {label: 'Note', get: t => t.reason}], r.retests)],
    h('details', null, h('summary', null, `Evidence log, ${count(r.events.length, 'event')}`), events(r.events)));
}

export function red() {
  return [head('Attack runs', 'The Red agent tests the lab, and a person approves each plan.', h('button', {class: 'main', onclick: newRun}, 'Plan a new run')),
    live(() => api('red/job'), ({job}) => jobPanel(job) || sheet(null, empty('No run is active.')), 2),
    live(() => api('red/runs'), runs => sheet('Saved runs', table([
      {label: 'Run', get: r => h('button', {class: 'link', onclick: () => openRun(r.run_id)}, r.run_id)}, {label: 'Status', get: r => tag(r.status)},
      {label: 'Actions', num: true, get: r => r.metrics.actions_executed}, {label: 'Confirmed', num: true, get: r => r.metrics.confirmed_findings},
      {label: 'Not confirmed', num: true, get: r => r.metrics.inconclusive}, {label: 'Approved by', get: r => r.approver}], runs, 'No saved runs yet.')), 5)];
}

// ------------------------------------------------------------------ Blue
const STATUS = {pending: 'Waiting for approval', refused: 'Refused by policy'};

function decide(a, d, approve) {
  const verb = approve ? 'Approve' : 'Reject';
  const send = password => api(`blue/actions/${encodeURIComponent(a.action_id)}/decide`, {body: {approve, person: me.name, password}});
  if (!approve || !a.live) return send('').then(() => { toast(`${ACTION[a.kind]} on ${a.target}: ${approve ? 'approved' : 'rejected'}`); refresh(); });
  ask(`${verb}: ${ACTION[a.kind].toLowerCase()}`, h('p', {class: 'note'}, `This is a real action on ${a.target}. It is recorded as approved by ${me.name}.`),
    a.needs_password ? [{name: 'password', label: `Password of ${d.response_account}`, type: 'password', help: 'Used once and not saved.'}] : [], 'Carry it out',
    async v => { const r = await send(v.password || ''); if (r.status === 'failed') throw new Error(r.note); });
}
const undo = (a, d) => ask(`Undo: ${ACTION[a.kind].toLowerCase()}`, `Reverses the action on ${a.target}.`,
  a.needs_password ? [{name: 'password', label: `Password of ${d.response_account}`, type: 'password'}] : [], 'Undo it',
  v => api(`blue/actions/${encodeURIComponent(a.action_id)}/undo`, {body: {person: me.name, password: v.password || ''}}));

function incident(i, steps, d, open) {
  return h('details', {class: 'sheet', open, 'data-key': i.incident_id},
    h('summary', null, `${i.name} on ${i.host} `, tag(i.severity), h('span', {class: 'soft small'}, ` ${when(i.start)}`)),
    h('div', {class: 'stack'},
      steps.length > 1 && h('p', {class: 'note small'}, `Step ${steps.indexOf(i) + 1} of ${steps.length} in one attack: ${[...new Set(steps.map(s => s.name))].join(', then ')}. One decision covers the same action in every step.`),
      h('p', null, i.explanation),
      i.llm_text && h('p', {class: 'note'}, i.llm_text), i.llm_note && h('p', {class: 'small soft'}, i.llm_note),
      facts({'MITRE ATT&CK': i.technique, 'Found by': i.detector === 'rule' ? 'a rule' : 'the ML model', Source: i.src_ip && mono(i.src_ip), Run: i.exercise_run_id, Criticality: i.asset.criticality_tier,
        'Detected after': span(i.seconds_to_detect), 'Contained after': i.seconds_to_contain == null ? 'no real action yet' : span(i.seconds_to_contain), 'Sent to GRC': i.sent_at ? when(i.sent_at) : 'no'}),
      h('h3', null, 'Response'),
      table([{label: 'Action', get: a => ACTION[a.kind]}, {label: 'On', get: a => mono(a.target)}, {label: 'Status', get: a => tag(a.status, STATUS[a.status])},
        {label: 'Kind', get: a => a.live ? h('strong', null, 'real') : 'simulated'}, {label: 'Note', get: a => a.note},
        {label: '', get: a => h('div', {class: 'row'}, a.can_decide && [act('Approve', 'blue', () => decide(a, d, true), {class: 'main tiny'}), act('Reject', 'blue', () => decide(a, d, false), {class: 'tiny'})],
          a.can_undo && act('Undo', 'blue', () => undo(a, d), {class: 'tiny'}))}], i.actions, 'No automatic action. An analyst should review this.'),
      h('details', {'data-key': 'e' + i.incident_id}, h('summary', null, `Evidence, ${count(i.event_ids.length, 'log event')}`), h('pre', null, JSON.stringify(i.facts, null, 2) + '\n\n' + i.event_ids.join('\n'))),
      h('div', {class: 'row'}, act('Write AI summary', 'blue', async () => {
        toast('The local model is writing');
        const r = await api(`blue/incidents/${encodeURIComponent(i.incident_id)}/summary`, {method: 'POST'});
        if (!r.text) toast(r.note, true);
        refresh();
      }, {class: 'tiny'}))));
}

function attacks() {
  return live(async () => { const [s, f] = await Promise.all([api('blue/state'), api('blue/firewall')]); return {...s, firewall: f}; }, d => {
    const cases = {};
    d.incidents.forEach(i => (cases[i.case_id] ??= []).push(i));
    const newest = d.incidents.at(-1);
    const fw = d.firewall, web = d.web_sensor;
    return [
      d.incidents.some(i => i.synthetic) && h('p', {class: 'note'}, 'Some incidents come from synthetic test data. They are not lab results.'),
      sheet(null, facts({Actions: d.live_actions.length ? h('strong', {class: 'warn'}, `Real: ${d.live_actions.map(a => ACTION[a].toLowerCase()).join(', ')}`) : 'All simulated. Nothing is changed.',
        Firewall: fw.state === 'simulated' ? 'Simulated' : fw.state === 'no_answer' ? h('span', {class: 'bad'}, 'No answer') : fw.blocked.length ? 'Blocking ' + fw.blocked.join(', ') : 'Nobody blocked',
        'Web traffic': !web.on ? 'Not recorded' : web.last_request ? `Watching Juice Shop, last request ${when(web.last_request)}` : 'Watching Juice Shop, no request yet',
        'ML model': d.model.ready ? `Trained on ${d.model.windows} normal windows` : 'Off, not enough training data', Cases: Object.keys(cases).length})),
      ...d.incidents.toReversed().map(i => incident(i, cases[i.case_id], d, i === newest)),
      !d.incidents.length && sheet(null, empty('No attacks detected yet.')),
    ];
  }, 5);
}

function evaluation() {
  return live(() => api('blue/state'), ({evaluation: e}) => {
    if (!e) return sheet(null, empty('No evaluation yet.'), h('p', {class: 'small soft'}, 'Run "python -m blueteam evaluate" in blue-team, with an alert file and its truth file.'));
    const pct = v => v == null ? 'n/a' : Math.round(v * 100) + '%';
    return [e.synthetic && h('p', {class: 'note'}, 'Synthetic test data. Do not use these numbers as results.'),
      h('div', {class: 'figures'}, ['precision', 'recall', 'f1', 'accuracy'].map(k => h('div', null, h('b', null, pct(e[k])), h('span', {class: 'soft'}, sentence(k))))),
      h('div', {class: 'two'}, sheet('Runs', facts({Total: e.runs, Caught: e.tp, Missed: e.fn, 'False alarms': e.fp, 'Correctly quiet': e.tn})),
        e.sensitivity?.length > 0 && sheet('Password spraying: effect of the account limit', table(Object.keys(e.sensitivity[0]).map(k => ({label: sentence(k), num: true, get: r => typeof r[k] === 'number' ? +r[k].toFixed(3) : r[k]})), e.sensitivity)))];
  }, 30);
}

export function blue() {
  return [head('Detection and response', 'Attacks found in the logs, and the responses people approve.', act('Send incidents to GRC', 'blue', async () => {
    const r = await api('blue/send', {method: 'POST'});
    dialog('Sent to GRC', h('pre', null, r.lines.join('\n') || 'There was nothing to send.')); refresh();
  })), tabs('Blue team', [['Attacks', attacks], ['Evaluation', evaluation], ['History', () => live(() => api('blue/state'), d => sheet(null, table(
    [{label: 'When', get: r => when(r.time)}, {label: 'Who', get: r => r.actor}, {label: 'What', get: r => r.what}], d.audit)))]])];
}
