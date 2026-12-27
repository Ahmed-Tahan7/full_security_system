// GRC: risks, breach notices, compliance, assets, AI models, planning tools, audit.
import {act, api, ask, count, dialog, empty, facts, form, h, head, live, me, mono, refresh, sentence, sheet, short, table, tabs, tag, textDialog, toast, when} from './ui.js';

const post = (path, body, role = 'grc') => api('grc/' + path, {body, role});
const lines = s => (s || '').split(/[\n,]/).map(x => x.trim()).filter(Boolean);
const yes = v => v == null ? 'not checked' : h('span', {class: v ? 'good' : 'bad'}, v ? 'within limit' : 'over limit');

// ------------------------------------------------------------------ risks
// Standard 5x5 risk zones by score (likelihood x impact): green low -> red critical.
const riskBand = score => score <= 4 ? 'risk-low' : score <= 9 ? 'risk-med' : score <= 14 ? 'risk-high' : 'risk-crit';
function matrix(risks) {
  const cells = [];
  for (let impact = 5; impact >= 1; impact--) {
    cells.push(h('div', {class: 'axis'}, impact));
    for (let l = 1; l <= 5; l++) {
      const here = risks.filter(r => r.likelihood === l && r.impact === impact);
      cells.push(h('div', {class: riskBand(l * impact),
        title: `Likelihood ${l}, impact ${impact} (score ${l * impact}): ` + (here.map(r => `risk ${r.id} (${r.asset_id})`).join(', ') || 'none')},
        here.length || ''));
    }
  }
  const swatch = (band, label) => h('span', {class: 'swatch'}, h('i', {class: band}), label);
  return h('div', {class: 'stack'}, h('div', {class: 'small soft'}, 'Impact, 1 to 5'),
    h('div', {class: 'grid5', role: 'img', 'aria-label': 'Risk zones by likelihood and impact, green low to red critical. The register table below lists the same risks.'},
      cells, h('div', {class: 'axis'}), [1, 2, 3, 4, 5].map(n => h('div', {class: 'axis'}, n))),
    h('div', {class: 'small soft'}, 'Likelihood, 1 to 5. Numbers count inherent risks.'),
    h('div', {class: 'risk-legend small'}, swatch('risk-low', 'Low'), swatch('risk-med', 'Medium'), swatch('risk-high', 'High'), swatch('risk-crit', 'Critical')));
}
const propose = r => ask(`Treat risk ${r.id}`, `${r.stride_category} on ${r.asset_id}, residual score ${r.residual_score}.`, [
  {name: 'strategy', label: 'Strategy', type: 'select', options: ['mitigate', 'transfer', 'avoid', 'accept']}, {name: 'owner', label: 'Owner', value: me.name},
  {name: 'due_date', label: 'Due date', type: 'date', optional: true}, {name: 'cost', label: 'Cost', type: 'number', min: 0, optional: true},
  {name: 'justification', label: 'Justification', type: 'textarea'}], 'Propose treatment', v => post('treatments', {...v, risk_id: r.id}));
const bia = r => ask(`Downtime check for ${r.asset_id}`, 'Compares an outage with the limits of this asset.', [
  {name: 'rto_minutes', label: 'Time to recover, minutes', type: 'number', min: 0}, {name: 'wrt_minutes', label: 'Time to verify work, minutes', type: 'number', min: 0},
  {name: 'data_loss_age_minutes', label: 'Age of last good data, minutes', type: 'number', min: 0}], 'Check', v => post('bia/' + r.asset_id, v));

export function risks() {
  return [head('Risks and treatments', 'Confirmed findings raise a risk. Only a closed treatment lowers it.'), live(async () => {
    const [risks, treatments, work] = await Promise.all(['grc/risks', 'grc/treatments', 'grc/remediation'].map(p => api(p)));
    return {risks: risks.sort((a, b) => b.residual_score - a.residual_score || a.id - b.id), treatments, work};
  }, d => [
    h('div', {class: 'two'}, sheet('Where the risks sit', matrix(d.risks)),
      sheet('Fix first', table([{label: 'Priority', get: w => h('strong', null, w.priority)}, {label: 'Weakness', get: w => w.cwe_id}, {label: 'Asset', get: w => w.target_asset}, {label: 'Treatment', get: w => tag(w.treatment_status)}], d.work, 'No confirmed findings.'))),
    sheet('Risk register', table([{label: 'Risk', get: r => r.id}, {label: 'Asset', get: r => r.asset_id}, {label: 'Type', get: r => r.stride_category},
      {label: 'Inherent', num: true, get: r => r.risk_score}, {label: 'Residual', num: true, get: r => h('strong', null, r.residual_score)}, {label: 'Findings', num: true, get: r => r.source_finding_ids.length},
      {label: 'Downtime', get: r => yes(r.bia_downtime_pass)}, {label: 'Data loss', get: r => yes(r.bia_dataloss_pass)},
      {label: '', get: r => h('div', {class: 'row'}, act('Treat', 'grc', () => propose(r), {class: 'tiny'}), act('Check downtime', 'grc', () => bia(r), {class: 'tiny'}))}], d.risks, 'No risks yet. They appear when Red reports a confirmed finding.')),
    sheet('Treatments', table([{label: 'No.', get: t => t.id}, {label: 'Risk', get: t => t.risk_id}, {label: 'Strategy', get: t => sentence(t.strategy)}, {label: 'Why', get: t => t.justification}, {label: 'Owner', get: t => t.owner},
      {label: 'Due', get: t => t.due_date && new Date(t.due_date).toLocaleDateString()}, {label: 'Status', get: t => tag(t.status)}, {label: 'Signed by', get: t => t.ciso_name},
      {label: '', get: t => h('div', {class: 'row'},
        t.status === 'proposed' && act('Sign off', 'ciso', () => ask(`Sign off treatment ${t.id}`, t.justification, [{name: 'ciso_name', label: 'CISO name', value: me.name}, {name: 'rationale', label: 'Reason', type: 'textarea'}], 'Sign off', v => post(`treatments/${t.id}/signoff`, v, 'ciso')), {class: 'tiny main'}),
        t.status === 'approved' && act('Close', 'grc', () => ask(`Close treatment ${t.id}`, 'Closing lowers the residual risk, so it needs proof from a retest.', [{name: 'reviewer', label: 'Reviewer', value: me.name}, {name: 'evidence_ref', label: 'Retest evidence', placeholder: 'RUN-2026-001, EV-0012'}], 'Close treatment', v => post(`treatments/${t.id}/close`, v)), {class: 'tiny'}),
        h('button', {class: 'tiny', onclick: async () => dialog(`History of treatment ${t.id}`, table([{label: 'When', get: l => when(l.at)}, {label: 'Who', get: l => l.actor}, {label: 'Did', get: l => sentence(l.action)}, {label: 'Detail', get: l => l.detail}], await api(`grc/treatments/${t.id}/log`)))}, 'History'))}], d.treatments, 'No treatments yet. Choose Treat beside a risk.')),
  ])];
}

// ------------------------------------------------------------------ breaches
const TBC = 'TO BE COMPLETED';
const signBreach = c => ask(`Sign off the ${c.regime} notice`, 'Complete every part. The signed text is what gets sent.', [
  {name: 'reviewer', label: 'CISO name', value: me.name},
  ...Object.entries(c.draft).map(([k, v]) => ({name: 'd_' + k, label: sentence(k), value: v === TBC ? '' : v, type: String(v).length > 60 || v === TBC ? 'textarea' : 'text'}))], 'Sign off',
  v => post(`breaches/${c.id}/signoff`, {reviewer: v.reviewer, draft: Object.fromEntries(Object.keys(c.draft).map(k => [k, v['d_' + k]]))}, 'ciso'));

export function breaches() {
  return [head('Breach notices', 'GDPR and PDPL give 72 hours from the moment an incident is confirmed.'), live(async () =>
    (await api('grc/breaches')).map(c => ({...c, seconds_remaining: c.seconds_remaining && Math.floor(c.seconds_remaining / 60) * 60})).sort((a, b) => a.due_at.localeCompare(b.due_at)), rows => rows.length ? rows.map(c => {
    const s = c.seconds_remaining, a = Math.abs(s ?? 0), left = `${Math.floor(a / 3600)} h ${Math.floor(a % 3600 / 60)} min`;
    return sheet(null, h('div', {class: 'row spread'}, h('h2', null, `${c.regime} notice for ${c.asset_id}`), tag(c.status)),
      facts({[s == null ? 'Deadline' : s < 0 ? 'Overdue by' : 'Time left']: s == null ? 'Sent' : h('strong', null, left), Due: when(c.due_at), Incident: mono(short(c.incident_id)), 'Signed by': c.signed_by || 'waiting for the CISO', 'Tell affected people by': c.data_subjects_due_at && new Date(c.data_subjects_due_at).toLocaleDateString()}),
      h('details', {'data-key': 'b' + c.id}, h('summary', null, 'Notice text'), facts(Object.fromEntries(Object.entries(c.draft).map(([k, v]) => [sentence(k), v === TBC ? h('span', {class: 'warn'}, 'To be completed') : v])))),
      h('div', {class: 'row'}, !c.signed_by && act('Complete and sign off', 'ciso', () => signBreach(c), {class: 'main'}),
        c.signed_by && !c.status.startsWith('sent') && act('Mark as sent', 'grc', () => ask('Mark as sent', 'The console does not send the notice. Confirm that you have sent it. This cannot be undone.', [], 'I have sent it', () => api(`grc/breaches/${c.id}/sent`, {method: 'POST', role: 'grc'})), {class: 'main'})));
  }) : sheet(null, empty('No notices. A timer starts when an incident is confirmed on an asset under GDPR or PDPL.')), 30)];
}

// ------------------------------------------------------------------ compliance
const RELATION = ['equivalent', 'overlapping', 'partially_overlapping', 'framework_specific', 'conflict', 'gap', 'insufficient_evidence'];
function controls() {
  return live(async () => { const [iso, gaps] = await Promise.all([api('grc/compliance/iso27001'), api('grc/gaps')]); return {iso, gaps}; }, ({iso, gaps}) => [
    sheet(iso.standard, h('p', {class: 'soft'}, 'A finding is a reason to review a control. It does not prove non-compliance.'),
      table([{label: 'Control', get: c => c.control_id}, {label: 'Title', get: c => c.title}, {label: 'Status', get: c => tag(c.status)}, {label: 'Assets', get: c => c.assets.join(', ')}, {label: 'Open findings', num: true, get: c => c.finding_ids.length}], iso.controls, 'No findings are linked to a control yet.')),
    sheet('Standards affected', table([{label: 'Control', get: g => g.control_id}, {label: 'Standards', get: g => g.affected_standards.join(', ')}], gaps.compliance_drift, 'None.')),
    sheet('Gaps between frameworks', table([{label: 'From', get: g => g.source}, {label: 'To', get: g => g.target}, {label: 'Relationship', get: g => tag(g.relationship)}, {label: 'Reviewed', get: g => g.human_reviewed ? 'yes' : 'no'}], gaps.framework_gaps, 'None found.'))]);
}
function mappings() {
  return [sheet('Compare two texts', form([{name: 'source_framework', label: 'First framework', placeholder: 'GDPR'}, {name: 'target_framework', label: 'Second framework', placeholder: 'PDPL'},
    {name: 'source_text', label: 'Text of the first', type: 'textarea', placeholder: 'Article 33 ...'}, {name: 'target_text', label: 'Text of the second', type: 'textarea', placeholder: 'Article 7 ...'}], 'Suggest mappings',
    async (v, f) => {
      if (!me.roles.includes('grc')) throw new Error('Unlock GRC at the top of the page first.');
      const r = await post('mappings/run', v); f.reset(); toast(`${count(r.length, 'suggestion')} to review`); refresh();
    })), live(() => api('grc/mappings'), rows => sheet('Suggestions', table([{label: 'From', get: m => m.source_clause_id}, {label: 'To', get: m => m.target_clause_id}, {label: 'Relationship', get: m => sentence(m.relationship_final || m.relationship_suggested)}, {label: 'Reason', get: m => m.rationale}, {label: 'Status', get: m => tag(m.status)},
    {label: '', get: m => m.status === 'pending_review' && act('Review', 'grc', () => ask('Review mapping', h('div', {class: 'stack'}, h('pre', null, m.source_text), h('pre', null, m.target_text || 'No matching clause')), [
      {name: 'decision', label: 'Decision', type: 'select', options: ['approved', 'rejected']}, {name: 'relationship', label: 'Relationship', type: 'select', options: RELATION, value: m.relationship_suggested}, {name: 'reviewer', label: 'Reviewer', value: me.name}, {name: 'rationale', label: 'Reason', type: 'textarea'}], 'Save review', v => post(`mappings/${m.id}/review`, v)), {class: 'tiny'})}], rows.toReversed(), 'No mappings yet.')))];
}
function regulations() {
  const hits = h('div', {class: 'stack'});
  const show = rows => hits.replaceChildren(...(rows.length ? rows.map(c => h('details', null, h('summary', null, `${c.framework}, ${c.heading}, page ${c.page}`), h('pre', null, c.text),
    act('Find matching clauses', 'grc', () => ask(`Match ${c.framework} ${c.heading}`, 'Compares this clause with another uploaded regulation. The suggestions go to the Mappings tab.', [{name: 'target', label: 'Other framework', placeholder: 'PDPL'}], 'Find', async v => { const r = await api(`grc/regulations/${encodeURIComponent(c.framework)}/map/${c.number}?target=${encodeURIComponent(v.target)}`, {method: 'POST', role: 'grc'}); toast(`${count(r.length, 'suggestion')} to review`); }), {class: 'tiny'}))) : [empty('Nothing found.')]));
  return h('div', {class: 'two'}, sheet('Upload a regulation', h('p', {class: 'soft'}, 'A PDF with real text, up to 10 MB. Uploading a name again replaces it.'),
    form([{name: 'framework', label: 'Short name', placeholder: 'GDPR'}, {name: 'file', label: 'PDF', type: 'file', accept: 'application/pdf'}], 'Upload', async (v, f) => {
      if (!me.roles.includes('grc')) throw new Error('Unlock GRC at the top of the page first.');
      const body = new FormData(); body.append('framework', v.framework); body.append('file', v.file);
      const r = await api('grc/regulations/upload', {body, role: 'grc'}); f.reset(); toast(`${r.clauses} clauses stored from ${r.pages} pages`);
    })), sheet('Search the regulations', form([{name: 'q', label: 'Words to look for'}], 'Search', async v => show(await api('grc/regulations/search?q=' + encodeURIComponent(v.q)))), hits));
}
function policies() {
  return live(() => api('grc/baselines'), b => {
    const topics = new Map(Object.values(b).flat().map(x => [x.topic, x.title]));
    return [sheet('Policy drafts', h('p', {class: 'soft'}, 'Each draft has a policy, a standard, a procedure and a guideline.'), h('div', {class: 'row'}, [...topics].map(([t, title]) => h('button', {onclick: () => textDialog(title, 'grc/policies/' + t)}, title)))),
      sheet('What the frameworks ask for', table([{label: 'Framework', get: r => r[0]}, ...[...topics].map(([t, title]) => ({label: title, get: r => r[1].filter(x => x.topic === t).map(x => x.reference).join(', ')}))], Object.entries(b)))];
  }, 600);
}
export const compliance = () => [head('Compliance', 'Controls, clause mappings, regulations and policies.'), tabs('Compliance', [['Controls', controls], ['Mappings', mappings], ['Regulations', regulations], ['Policies', policies]])];

// ------------------------------------------------------------------ assets
const ASSET = a => [{name: 'asset_type', label: 'Type', value: a.asset_type}, {name: 'owner', label: 'Owner', value: a.owner}, {name: 'hostname', label: 'Host name', value: a.hostname, optional: true}, {name: 'ip_or_url', label: 'Address', value: a.ip_or_url, optional: true, help: 'Red uses this as the target.'},
  {name: 'criticality_tier', label: 'Criticality', type: 'select', options: ['Critical', 'High', 'Medium', 'Low'], value: a.criticality_tier}, {name: 'mtd_minutes', label: 'Longest downtime, minutes', type: 'number', min: 0, value: a.mtd_minutes}, {name: 'rpo_minutes', label: 'Largest data loss, minutes', type: 'number', min: 0, value: a.rpo_minutes},
  {name: 'applicable_standards', label: 'Standards', value: (a.applicable_standards || []).join(', '), optional: true, blank: ''}, {name: 'telemetry_sources', label: 'Log sources', value: (a.telemetry_sources || []).join(', '), optional: true, blank: ''},
  {name: 'authorized_scope', label: 'Allowed tests', type: 'textarea', value: a.authorized_scope, optional: true}, {name: 'description', label: 'Description', type: 'textarea', value: a.description, optional: true}];
const saveAsset = (id, v) => api('grc/assets/profile/' + id, {method: 'PUT', role: 'grc', body: {...v, applicable_standards: lines(v.applicable_standards), telemetry_sources: lines(v.telemetry_sources)}});
export function assets() {
  return [head('Assets', 'The register Red and Blue both read.', act('Add asset', 'grc', () => ask('Add asset', null, [{name: 'id', label: 'Asset ID', placeholder: 'AST-008'}, ...ASSET({})], 'Add asset', async ({id, ...v}) => {
    if (!/^AST-\d{3}$/.test(id)) throw new Error('The ID must look like AST-008.');
    if ((await api('grc/assets/profile')).some(a => a.asset_id === id)) throw new Error(`${id} already exists. Use Edit instead.`);
    await saveAsset(id, v);
  }))), live(() => api('grc/assets/profile'), rows => sheet(null, table([{label: 'Asset', get: a => h('strong', null, a.asset_id)}, {label: 'What', get: a => h('div', null, a.asset_type, h('div', {class: 'small soft'}, a.description))}, {label: 'Criticality', get: a => a.criticality_tier}, {label: 'Address', get: a => a.ip_or_url && mono(a.ip_or_url)}, {label: 'Downtime limit', num: true, get: a => a.mtd_minutes + ' min'}, {label: 'Data loss limit', num: true, get: a => a.rpo_minutes + ' min'}, {label: 'Standards', get: a => a.applicable_standards.join(', ')},
    {label: '', get: a => h('div', {class: 'row'}, act('Edit', 'grc', () => ask('Edit ' + a.asset_id, null, ASSET(a), 'Save asset', v => saveAsset(a.asset_id, v)), {class: 'tiny'}), h('button', {class: 'tiny', onclick: async () => { const r = await api('grc/threats/stride/' + a.asset_id); dialog('Likely threats to ' + a.asset_id, h('p', null, 'Suggested from the asset type, for a person to confirm.'), h('ul', null, r.suggested.map(s => h('li', null, s)))); }}, 'Threats'))}], rows)), 20)];
}

// ------------------------------------------------------------------ AI models
export function models() {
  const team = [{name: 'model_id', label: 'ID', placeholder: 'red-planner', help: 'Lowercase letters, digits and hyphens. An existing ID is updated.'}, {name: 'name', label: 'Name'}, {name: 'team', label: 'Team', type: 'select', options: [['red', 'Red'], ['blue', 'Blue'], ['grc', 'GRC']]}, {name: 'owner', label: 'Owner'}, {name: 'model_version', label: 'Model version', placeholder: 'llama3.1'}, {name: 'prompt_version', label: 'Prompt version', optional: true, blank: ''},
    {name: 'hosting', label: 'Runs', type: 'select', options: [['local', 'Locally'], ['external', 'Externally']]}, {name: 'autonomy', label: 'Freedom', type: 'select', options: ['suggest_only', 'acts_with_approval', 'acts_alone']}, {name: 'purpose', label: 'Purpose', type: 'textarea'}, {name: 'data_minimization', label: 'How data is limited', type: 'textarea', optional: true, blank: ''},
    {name: 'privilege_limits', label: 'What it cannot do', type: 'textarea', optional: true, blank: ''}, {name: 'prompt_injection_controls', label: 'Protection against prompt injection', type: 'textarea', optional: true, blank: ''}, {name: 'legal_basis', label: 'Legal basis', optional: true, blank: ''}, {name: 'processes_personal_data', label: 'Handles personal data', type: 'checkbox'}];
  return [head('AI models', 'Every model the three teams use, reviewed by the CISO.', act('Register model', 'grc', () => ask('Register model', null, team, 'Register model', ({model_id, ...v}) => api('grc/ai-models/' + encodeURIComponent(model_id), {method: 'PUT', role: 'grc', body: v})))),
    live(() => api('grc/ai-models'), rows => rows.length ? rows.map(m => sheet(null, h('div', {class: 'row spread'}, h('h2', null, m.name), tag(m.status)), h('p', null, m.purpose),
      facts({ID: mono(m.model_id), Team: sentence(m.team), Owner: m.owner, Version: m.model_version, Runs: m.hosting === 'local' ? 'locally' : 'externally', Freedom: sentence(m.autonomy), 'Reviewed by': m.reviewer, Reason: m.rationale}),
      m.flags.length > 0 && h('div', {class: 'note'}, h('strong', null, 'Fix before approval'), h('ul', null, m.flags.map(f => h('li', null, f)))),
      m.status === 'pending_review' && h('div', {class: 'row'}, act('Review', 'ciso', () => ask('Review ' + m.name, null, [{name: 'decision', label: 'Decision', type: 'select', options: ['approved', 'rejected']}, {name: 'reviewer', label: 'Reviewer', value: me.name}, {name: 'rationale', label: 'Reason', type: 'textarea'}], 'Save review', v => post(`ai-models/${m.model_id}/review`, v, 'ciso')))))) : sheet(null, empty('No models registered yet.')), 20)];
}

// ------------------------------------------------------------------ planning
/** A form with its answer below it. These only calculate; nothing is stored. */
function tool(title, intro, fields, label, work) {
  const out = h('div', {class: 'stack', 'aria-live': 'polite'});
  return sheet(title, h('p', {class: 'soft'}, intro), form(fields, label, async v => {
    if (!me.roles.includes('grc')) throw new Error('Unlock GRC at the top of the page first.');
    out.replaceChildren(...[await work(v)].flat().filter(Boolean));
  }), out);
}
const rowsOf = (text, names, what) => text.split('\n').filter(l => l.trim()).map((l, n) => {
  const parts = l.split(',').map(x => x.trim());
  if (parts.length !== names.length) throw new Error(`${what}, line ${n + 1}: expected ${names.length} values separated by commas (${names.join(', ')}).`);
  return Object.fromEntries(names.map((k, i) => {
    if (['name', 'risk'].includes(k)) return [k, parts[i]];
    if (parts[i] === '' || Number.isNaN(Number(parts[i]))) throw new Error(`${what}, line ${n + 1}: ${k} must be a number.`);
    return [k, Number(parts[i])];
  }));
});
const level = (name, label, value) => ({name, label, type: 'number', min: 1, max: 5, value});
export function planning() {
  return [head('Planning tools', 'Calculators for decisions. Nothing here changes the risk register.'), tabs('Planning tools', [
    ['Safeguard budget', () => tool('Best safeguards for a budget', 'Picks the set that prevents the most yearly loss. The figures are examples to replace.', [{name: 'budget', label: 'Yearly budget', type: 'number', min: 0, value: 20000},
      {name: 'risks', label: 'Risks', type: 'textarea', help: 'One per line: name, loss per event, events per year', value: 'SQL injection on web app, 80000, 0.5\nRansomware on database, 150000, 0.2'},
      {name: 'safeguards', label: 'Safeguards', type: 'textarea', help: 'One per line: name, yearly cost, risk name, share prevented (0 to 1)', value: 'WAF, 8000, SQL injection on web app, 0.6\nParameterized queries, 6000, SQL injection on web app, 0.9\nOffline backups, 12000, Ransomware on database, 0.7\nEDR, 9000, Ransomware on database, 0.5'}], 'Calculate', async v => {
      const r = await post('optimizer', {budget: v.budget, risks: rowsOf(v.risks, ['name', 'sle', 'aro'], 'Risks'), safeguards: rowsOf(v.safeguards, ['name', 'cost', 'risk', 'effectiveness'], 'Safeguards')});
      const n = x => x.toLocaleString();
      return [facts({Choose: h('strong', null, r.selected.join(', ') || 'none'), Cost: n(r.total_cost), 'Yearly loss before': n(r.ale_before), 'Yearly loss after': n(r.ale_after), Prevented: n(r.ale_reduction)}), h('p', {class: 'small soft'}, r.note)];
    })],
    ['Recovery site', () => tool('Recovery site for an asset', 'The cheapest site that recovers in time and fits the budget.', [{name: 'asset', label: 'Asset ID', value: 'AST-003'}, {name: 'budget', label: 'Yearly budget', type: 'number', min: 0, value: 100000}], 'Recommend', async v => {
      const r = await post('continuity/site/' + encodeURIComponent(v.asset), {budget: v.budget});
      return [h('p', null, 'Recommended: ', h('strong', null, r.recommended || 'none fits'), `. The downtime limit is ${r.mtd_minutes} minutes.`), table([{label: 'Site', get: s => s.name}, {label: 'Recovers in', num: true, get: s => s.recovery_minutes + ' min'}, {label: 'Yearly cost', num: true, get: s => s.yearly_cost.toLocaleString()}, {label: 'Fast enough', get: s => s.meets_mtd ? 'yes' : 'no'}, {label: 'In budget', get: s => s.within_budget ? 'yes' : 'no'}], r.options), h('p', {class: 'small soft'}, r.note)];
    })],
    ['Service agreement', () => tool('Check a service agreement', 'Looks for vague wording and promises without numbers.', [{name: 'text', label: 'Agreement text', type: 'textarea'}], 'Check wording', async v => {
      const r = await post('continuity/sla', v);
      return [facts({'Clauses read': r.clauses_checked, 'Penalty clause': r.has_penalty_clause ? 'found' : 'missing'}), table([{label: 'Clause', get: i => i.clause}, {label: 'Problem', get: i => i.problem}], r.issues, 'No wording problems found.')];
    })],
    ['Weak points', () => tool('Single points of failure', 'Finds parts whose loss cuts off a critical asset.', [{name: 'entry', label: 'Where traffic enters', value: 'internet'}, {name: 'critical', label: 'Must stay reachable', value: 'AST-001, AST-003'}, {name: 'links', label: 'Connections', type: 'textarea', help: 'One per line: from > to', value: 'internet > AST-007\nAST-007 > AST-002\nAST-007 > AST-001\nAST-002 > AST-003\nAST-001 > AST-003'}], 'Find weak points', async v => {
      const links = v.links.split('\n').filter(l => l.trim()).map((l, n) => { const p = l.split('>').map(x => x.trim()); if (p.length !== 2 || !p[0] || !p[1]) throw new Error(`Connections, line ${n + 1}: write it as "from > to".`); return p; });
      const r = await post('threats/spof', {entry: v.entry, critical: lines(v.critical), links});
      return [table([{label: 'If this fails', get: s => h('strong', null, s.node)}, {label: 'These are cut off', get: s => s.cuts_off.join(', ')}], r.single_points_of_failure, 'No single point of failure.'), r.unreachable_critical.length > 0 && h('p', {class: 'note'}, 'Never reachable: ' + r.unreachable_critical.join(', '))];
    })],
    ['Risk methods', () => tool('Compare risk methods', 'Simplified teaching versions of each method.', [{name: 'method', label: 'Method', type: 'select', options: [['iso27005', 'ISO 27005'], ['nist80030', 'NIST 800-30'], ['cramm', 'CRAMM'], ['mehari', 'MEHARI'], ['ebios', 'EBIOS'], ['octave_allegro', 'OCTAVE Allegro']]}, level('likelihood', 'Likelihood, 1 to 5', 3), level('impact', 'Impact, 1 to 5', 4), level('vulnerability', 'Vulnerability, 1 to 5 (CRAMM)', 3), level('protection', 'Protection, 1 to 5 (MEHARI)', 1),
      {name: 'areas', label: 'Impact areas (OCTAVE)', type: 'textarea', help: 'One per line: area, impact, weight', value: 'Reputation, 4, 2\nFinancial, 3, 1'}], 'Score', async ({areas, ...v}) => {
      const a = v.method === 'octave_allegro' ? rowsOf(areas, ['name', 'impact', 'weight'], 'Impact areas') : [];
      const r = await post('threats/score', {...v, areas: Object.fromEntries(a.map(x => [x.name, x.impact])), weights: Object.fromEntries(a.map(x => [x.name, x.weight]))});
      return facts({Score: h('strong', null, `${r.score} of ${r.max}`), Level: tag(r.level), Formula: r.formula});
    })],
  ])];
}

// ------------------------------------------------------------------ audit
export function audit() {
  return [head('Audit trail', 'What reached GRC, and what it refused to accept.'), live(async () => { const [w, q] = await Promise.all([api('grc/workspace'), api('grc/quarantine')]); return {log: w.audit_log, q}; }, d => [
    sheet('Quarantine', table([{label: 'Kind', get: q => sentence(q.kind)}, {label: 'Record', get: q => mono(short(q.record_id))}, {label: 'From', get: q => sentence(q.service)}, {label: 'Reason', get: q => q.reason}, {label: '', get: q => h('button', {class: 'tiny', onclick: () => dialog('Quarantined record', h('pre', null, JSON.stringify(q.payload, null, 2)))}, 'View')}], d.q, 'Nothing is quarantined.')),
    sheet('Last 20 records', table([{label: 'When', get: e => when(e.at)}, {label: 'Kind', get: e => sentence(e.kind)}, {label: 'Record', get: e => mono(short(e.id))}, {label: 'Result', get: e => tag(e.action)}, {label: 'By', get: e => sentence(e.by)}], d.log))])];
}
