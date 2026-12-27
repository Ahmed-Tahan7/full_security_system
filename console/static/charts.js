// Small, dependency-free charts in the console's own style. Colour follows the job
// (blue = seen by Blue, grey = missed, ink heat = risk); every value is labelled and
// every chart has a "numbers" table, so nothing is read by colour alone.
// Styles are set through the CSSOM (.style), never a style="" attribute, because the
// console's Content-Security-Policy (default-src 'self') blocks inline style attributes.
import {empty, h} from './ui.js';

const pct = (n, d) => d ? Math.round((n / d) * 100) : 0;
const styled = (el, props) => { for (const [k, v] of Object.entries(props)) k.startsWith('--') ? el.style.setProperty(k, v) : (el.style[k] = v); return el; };

/** A donut gauge: one fraction, big number in the middle. */
export function gauge(value, total, label) {
  const p = pct(value, total);
  const ring = styled(h('div', {class: 'gauge', role: 'img', 'aria-label': `${value} of ${total} ${label}, ${p} percent`},
    h('div', {class: 'gauge-hole'}, h('b', null, p + '%'), h('span', {class: 'soft small'}, `${value} of ${total}`))), {'--pct': p});
  return h('div', {class: 'chart'}, ring, styled(h('p', {class: 'small soft'}, label), {textAlign: 'center'}));
}

/** Horizontal stacked bars, one row per label, with a legend and a numbers table.
    The track width shows the row total; the segments split it by colour. */
export function stacked(title, rows, legend) {
  if (!rows.length) return h('div', {class: 'chart'}, h('h3', null, title), empty('Nothing to chart yet.'));
  const total = r => r.segs.reduce((s, x) => s + x.value, 0);
  const max = Math.max(1, ...rows.map(total));
  return h('div', {class: 'chart'},
    h('h3', null, title),
    h('div', {class: 'legend small soft'}, legend.map(l => h('span', null, styled(h('i', {class: 'dot'}), {background: l.color}), l.name))),
    h('div', {class: 'bars'}, rows.map(r => h('div', {class: 'bar-row'},
      h('span', {class: 'small', title: r.label}, r.label),
      styled(h('div', {class: 'track'}, r.segs.filter(s => s.value > 0).map(s =>
        styled(h('div', {class: 'seg', title: `${s.name}: ${s.value}`}), {flex: s.value, background: s.color}))),
        {width: Math.max(6, total(r) / max * 100) + '%'}),
      h('span', {class: 'small soft num'}, total(r))))),
    numbers(['', ...legend.map(l => l.name)], rows.map(r => [r.label, ...r.segs.map(s => s.value)])));
}

/** Single-series bars coloured by an ink heat ramp (used for risk scores).
    The label sits above its bar so it never truncates; width shows value/scaleMax. */
export function heatBars(title, rows, scaleMax, unit) {
  if (!rows.length) return h('div', {class: 'chart'}, h('h3', null, title), empty('Nothing to chart yet.'));
  return h('div', {class: 'chart'},
    h('h3', null, title),
    h('div', {class: 'bars'}, rows.map(r => {
      const a = 0.18 + 0.82 * Math.min(1, r.value / scaleMax);
      return h('div', {class: 'bar2'},
        h('div', {class: 'bar2-lab small'}, h('span', {title: r.label}, r.label), h('b', null, r.value)),
        h('div', {class: 'track'}, styled(h('div', {class: 'seg wide'}),
          {width: Math.max(1, Math.min(100, r.value / scaleMax * 100)) + '%', background: `rgba(var(--heat),${a})`})));
    })),
    numbers(['', unit || 'Value'], rows.map(r => [r.label, r.value])));
}

function numbers(cols, rows) {
  return h('details', {class: 'numbers'}, h('summary', {class: 'small soft'}, 'Show the numbers'),
    h('div', {class: 'wrap'}, h('table', null,
      h('thead', null, h('tr', null, cols.map((c, i) => h('th', {class: i ? 'num' : null}, c)))),
      h('tbody', null, rows.map(r => h('tr', null, r.map((v, i) => h('td', {class: i ? 'num' : null}, v))))))));
}
