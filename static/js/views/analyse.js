import { uploadWithProgress } from '../api.js';
import { h, icon, clear, fmt, labelBadge, callout, stat, button, download, LABEL_COLORS, LABEL_NAMES } from '../ui.js';
import { barList } from '../charts.js';

const MAX = 8 * 1024 * 1024;

export function mount(root) {
  const fileInput = h('input', { type: 'file', accept: '.csv,text/csv', class: 'hidden' });
  const drop = h('label', { class: 'drop' },
    fileInput, icon('upload'),
    h('h3', { style: { margin: '10px 0 4px' } }, 'Drop a flow CSV here or click to choose'),
    h('p', { class: 'muted small' }, 'CICFlowMeter output or CICIDS2017-format CSV · up to 8 MB / 20,000 flows'));
  const stage = h('div', { class: 'mt' });
  const results = h('div', { class: 'mt' });

  root.append(
    h('div', { class: 'page-head' }, h('div', null,
      h('div', { class: 'eyebrow' }, 'Inside · Analyse a capture'),
      h('h1', null, 'Classify your own traffic'),
      h('p', { class: 'lead' }, 'Run CICFlowMeter on a packet capture (or your own machine), export the flows to CSV and upload it. Every flow is classified by the same model that powers the live feed. If the file has a Label column, you also get accuracy against the truth.')),
    h('div', { class: 'actions' }, h('a', { class: 'btn sm', href: '/api/traffic/sample.csv', download: 'bnk_sample_flows.csv' }, icon('download'), 'Sample CSV'))),
    h('div', { class: 'card' }, drop, stage),
    results);

  const handle = (file) => {
    if (!file) return;
    clear(results);
    if (file.size > MAX) { clear(stage).append(callout('bad', 'alert', 'That file is larger than 8 MB.')); return; }
    const bar = h('span');
    const prog = h('div', { class: 'progress' }, bar);
    const label = h('div', { class: 'row small' }, h('span', { class: 'spin-holder' }), h('span', null, `Uploading ${file.name} (${fmt.bytes(file.size)})`));
    clear(stage).append(label, h('div', { class: 'mt' }, prog));
    const t0 = performance.now();
    uploadWithProgress('/api/traffic/analyse', file, (frac, done) => {
      bar.style.width = `${Math.round(frac * 100)}%`;
      if (done) {
        prog.classList.add('indet');
        label.lastChild.textContent = 'Extracting 38 features and running the random forest…';
      }
    }).then((res) => {
      clear(stage).append(callout('ok', 'check', h('b', null, `Classified ${fmt.int(res.rows)} flows `), `in ${res.seconds}s on the server (${((performance.now() - t0) / 1000).toFixed(1)}s round trip).`));
      renderResults(results, res, file.name);
    }).catch((e) => {
      const missing = e.detail?.missing;
      clear(stage).append(callout('bad', 'alert', h('b', null, 'Could not analyse that file. '), e.message,
        missing ? h('div', { class: 'small mono mt' }, 'Missing: ', missing.join(', ')) : null));
    });
  };
  fileInput.addEventListener('change', () => handle(fileInput.files[0]));
  ['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', (e) => handle(e.dataTransfer.files[0]));
}

function renderResults(root, res, name) {
  const attacks = res.rows - (res.by_label.BENIGN || 0);
  root.append(h('div', { class: 'grid g4' },
    stat('Flows', fmt.int(res.rows), { icon: 'pulse' }),
    stat('Predicted attacks', fmt.int(attacks), { icon: 'alert', tone: attacks ? 'bad' : '', sub: `${fmt.int(res.alerts)} above alert confidence` }),
    stat('Mean confidence', fmt.pct(res.mean_confidence), { icon: 'brain', tone: 'accent' }),
    stat('Accuracy vs. labels', res.has_truth && res.accuracy != null ? fmt.pct(res.accuracy, 2) : 'n/a', { icon: 'check', sub: res.has_truth ? 'Label column found' : 'no Label column in file' })));

  const dist = Object.entries(res.by_label).sort((a, b) => b[1] - a[1])
    .map(([k, v]) => ({ name: LABEL_NAMES[k] || k, key: k, value: v, color: LABEL_COLORS[k] }));
  const tbody = h('tbody', null, res.results.map((r) => h('tr', null,
    h('td', { class: 'num faint' }, r.row),
    h('td', null, labelBadge(r.label)),
    h('td', { class: 'num' }, fmt.pct(r.confidence)),
    h('td', { class: 'num' }, fmt.int(r.packets)),
    h('td', { class: 'num' }, fmt.ms(r.duration_ms)),
    res.has_truth ? h('td', null, r.truth ? (r.truth === r.label ? h('span', { class: 'tick' }, '✓') : h('span', { class: 'row' }, h('span', { class: 'cross' }, '✗'), labelBadge(r.truth))) : h('span', { class: 'faint' }, '?')) : null)));

  const exportBtn = button('Export predictions', { icon: 'download', size: 'sm', onclick: () => {
    const lines = ['row,label,confidence,truth', ...res.results.map((r) => `${r.row},${r.label},${r.confidence},${r.truth ?? ''}`)];
    download(`${name.replace(/\.csv$/i, '')}-predictions.csv`, lines.join('\n'), 'text/csv');
  } });

  root.append(h('div', { class: 'grid g-main mt' },
    h('div', { class: 'card flush' },
      h('div', { class: 'card-head', style: { padding: '16px 18px 4px' } }, h('h3', null, icon('file'), `Per-flow results${res.rows > 500 ? ' (first 500)' : ''}`), h('div', { class: 'spacer' }), exportBtn),
      h('div', { class: 'table-wrap', style: { maxHeight: '520px' } }, h('table', null,
        h('thead', null, h('tr', null, h('th', { class: 'num' }, '#'), h('th', null, 'Prediction'), h('th', { class: 'num' }, 'Confidence'), h('th', { class: 'num' }, 'Packets'), h('th', { class: 'num' }, 'Duration'), res.has_truth ? h('th', null, 'Truth') : null)),
        tbody))),
    h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('grid'), 'Predicted classes')),
      barList(dist, { nameEl: (it) => labelBadge(it.key) }))));
}
