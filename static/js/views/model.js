import { api } from '../api.js';
import { h, icon, clear, fmt, labelBadge, skeleton, callout, LABEL_COLORS, LABEL_NAMES } from '../ui.js';
import { barList } from '../charts.js';

export function mount(root) {
  let disposed = false;
  root.append(h('div', { class: 'card' }, skeleton(3)), h('div', { class: 'grid g2 mt' }, h('div', { class: 'card' }, skeleton(1, 'tall')), h('div', { class: 'card' }, skeleton(1, 'tall'))));
  api('/api/model/metrics').then((m) => { if (!disposed) render(clear(root), m); })
    .catch((e) => clear(root).append(h('div', { class: 'card' }, callout('bad', 'alert', h('b', null, 'Model metrics unavailable. '), e.message))));
  return () => { disposed = true; };
}

function render(root, m) {
  const ex = m.experiments;
  const unseen = ex.unseen_attack;
  root.append(
    h('div', { class: 'page-head' }, h('div', null,
      h('div', { class: 'eyebrow' }, 'Inside · Model & evaluation'),
      h('h1', null, '99.5% accurate, and why that number is a trap'),
      h('p', { class: 'lead' }, `A random forest trained on ${fmt.int(m.dataset.rows)} labelled flows from CICIDS2017. The headline accuracy is real, but it answers an easy question. Below, the same model is tested in progressively more honest ways.`))),
  );

  // ---- the three headline numbers ----
  const cmp = h('div', { class: 'compare' });
  const items = [
    ['random_split', ex.random_split, 'var(--faint)'],
    ['dedup', ex.dedup, 'var(--accent-2)'],
    ['deployed', ex.deployed, 'var(--accent)'],
  ];
  items.forEach(([, e, color]) => {
    const span = h('span');
    span.style.background = color;
    requestAnimationFrame(() => requestAnimationFrame(() => { span.style.width = `${e.accuracy * 100}%`; }));
    cmp.append(h('div', { class: 'item' },
      h('div', null, h('b', null, e.title), h('div', { class: 'small muted' }, `${e.features} features · ${fmt.int(e.train_rows)} train / ${fmt.int(e.test_rows)} test · macro F1 ${fmt.pct(e.macro_f1)}`)),
      h('b', null, fmt.pct(e.accuracy, 2)),
      h('div', { class: 'track' }, span)));
  });

  const famBars = Object.entries(unseen.families).map(([k, v]) => ({
    name: LABEL_NAMES[k] || k, key: k, value: v.detected_when_unseen, color: LABEL_COLORS[k],
  }));

  root.append(h('div', { class: 'grid g2' },
    h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', null, icon('check'), 'Question 1: can it recognise attacks it has seen?')),
      cmp,
      h('div', { class: 'mt' }, callout('warn', 'info', h('b', null, 'Leakage check. '), ex.random_split.note,
        ` Removing ${fmt.int(ex.dedup.duplicates_removed)} duplicate flows barely moves the score here, so this model is not just memorising, but the duplication is still worth reporting.`))),
    h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', null, icon('alert'), 'Question 2: can it catch an attack it has never seen?')),
      h('div', { class: 'row', style: { alignItems: 'baseline', gap: '14px' } },
        h('div', { class: 'big-num', style: { color: 'var(--danger)' } }, fmt.pct(unseen.mean_detection)),
        h('div', { class: 'muted small' }, 'average detection when an attack family is left out of training entirely (attack vs. normal)')),
      h('div', { class: 'mt' }, barList(famBars, { max: 1, format: (v) => fmt.pct(v), nameEl: (it) => labelBadge(it.key) })),
      h('div', { class: 'mt' }, callout('bad', 'alert', h('b', null, 'This is the honest result. '),
        'A flow-feature model learns what each known attack looks like, not what "malicious" means. A new attack type sails straight through while normal traffic is still flagged correctly (false-positive rate under 0.5%). That is why intrusion detection in practice pairs ML with signatures, anomaly detection and human analysts.'))),
  ));

  // ---- confusion matrix + per class ----
  const classes = m.classes;
  const cm = m.confusion_matrix;
  const grid = h('div', { class: 'cm' });
  grid.style.gridTemplateColumns = `110px repeat(${classes.length}, 1fr)`;
  grid.append(h('div', { class: 'hdr' }, 'true ↓ / predicted →'));
  classes.forEach((c) => grid.append(h('div', { class: 'hdr' }, LABEL_NAMES[c] || c)));
  cm.forEach((row, i) => {
    const total = row.reduce((a, b) => a + b, 0) || 1;
    grid.append(h('div', { class: 'hdr rowh' }, LABEL_NAMES[classes[i]] || classes[i]));
    row.forEach((n, j) => {
      const frac = n / total;
      const cell = h('div', { class: 'cell', title: `${LABEL_NAMES[classes[i]]} predicted as ${LABEL_NAMES[classes[j]]}: ${n} (${fmt.pct(frac)})` }, n ? fmt.int(n) : '·');
      if (i === j) cell.style.background = `rgba(62,230,196,${0.12 + frac * 0.7})`;
      else if (n) cell.style.background = `rgba(255,77,109,${0.15 + Math.min(frac * 4, 0.7)})`;
      else { cell.style.background = 'var(--bg-2)'; cell.style.color = 'var(--faint)'; }
      grid.append(cell);
    });
  });

  const perClass = h('table', null,
    h('thead', null, h('tr', null, h('th', null, 'Class'), h('th', { class: 'num' }, 'Precision'), h('th', { class: 'num' }, 'Recall'), h('th', { class: 'num' }, 'F1'), h('th', { class: 'num' }, 'Test flows'))),
    h('tbody', null, classes.map((c) => {
      const r = m.per_class[c];
      return h('tr', null, h('td', null, labelBadge(c)), h('td', { class: 'num' }, fmt.pct(r.precision)), h('td', { class: 'num' }, fmt.pct(r.recall)), h('td', { class: 'num' }, fmt.pct(r.f1)), h('td', { class: 'num' }, fmt.int(r.support)));
    })));

  root.append(h('div', { class: 'grid g2 mt' },
    h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('grid'), 'Confusion matrix (deployed model, held-out test set)')), grid,
      h('p', { class: 'small muted mt' }, 'Rows are the true class, columns the prediction. The diagonal is correct; anything red is a mistake. Hover a cell for details.')),
    h('div', { class: 'card flush' }, h('div', { class: 'card-head', style: { padding: '16px 18px 0' } }, h('h3', null, icon('check'), 'Per-class results')), h('div', { class: 'table-wrap' }, perClass),
      h('p', { class: 'small muted', style: { padding: '12px 18px' } }, `Infiltration has only ${m.dataset.class_counts.Infiltration} examples in the whole dataset, so its numbers rest on a handful of test flows. Port scans shrink from ${fmt.int(m.dataset.class_counts.PortScan)} flows to ${fmt.int((m.dataset.class_counts_dedup || {}).PortScan)} after de-duplication: most scan flows are identical.`))));

  // ---- feature importance ----
  const sel = h('div', { class: 'chips' });
  const impBox = h('div');
  const showImp = (key) => {
    const list = key === 'all' ? m.feature_importance.slice(0, 12) : m.class_feature_importance[key];
    const color = key === 'all' ? 'var(--accent)' : LABEL_COLORS[key];
    clear(impBox).append(barList(list.map((f) => ({ name: f.feature, value: f.importance, color })), { format: (v) => v.toFixed(3) }));
    [...sel.children].forEach((c) => c.classList.toggle('on', c.dataset.k === key));
  };
  ['all', ...Object.keys(m.class_feature_importance)].forEach((k) => sel.append(h('button', { class: 'chip', dataset: { k }, onclick: () => showImp(k) }, k === 'all' ? 'Overall' : LABEL_NAMES[k] || k)));

  root.append(h('div', { class: 'grid g-main mt' },
    h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('brain'), 'What the model looks at')), sel, h('div', { class: 'mt' }, impBox),
      h('p', { class: 'small muted mt' }, 'Overall, the strongest signals are the initial TCP window sizes. In CICIDS2017 these effectively fingerprint the attackers\' machines and tools: a known shortcut in this dataset that may not carry over to other networks. Per attack (one-vs-rest forests): port scans stand out by tiny forward payloads, DoS by the size of the server\'s replies, web attacks by the server\'s TCP window.')),
    h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('info'), 'Why only 38 of the 76 features')),
      h('p', { class: 'small muted' }, 'The deployed model only uses features our own packet-capture code reproduces exactly as CICFlowMeter did, so the model sees the same kind of numbers online as in training. Dropped:'),
      h('div', { class: 'stack' }, Object.entries(m.excluded_features).map(([k, v]) => h('div', null, h('b', { class: 'small' }, k), h('div', { class: 'small muted' }, v)))),
      h('p', { class: 'small muted mt' }, `Dropping them cost nothing measurable: ${fmt.pct(ex.dedup.accuracy, 2)} with all features vs ${fmt.pct(ex.deployed.accuracy, 2)} with the 38.`))));
  showImp('all');

  root.append(h('div', { class: 'card mt' },
    h('div', { class: 'card-head' }, h('h3', null, icon('file'), 'Method')),
    h('div', { class: 'grid g3' },
      h('div', { class: 'small muted' }, h('b', null, 'Data. '), `${m.dataset.name}: ${fmt.int(m.dataset.rows)} flows across ${classes.length} classes. inf/NaN values (zero-duration flows) set to 0, exact duplicate flows removed before splitting.`),
      h('div', { class: 'small muted' }, h('b', null, 'Model. '), `Random forest, ${m.model.n_estimators} trees, class weights balanced per bootstrap sample (minority classes like Infiltration would otherwise be ignored). Stratified 80/20 split, seed ${m.model.seed}. Trained in ${m.training_seconds}s.`),
      h('div', { class: 'small muted' }, h('b', null, 'Limits. '), 'The 56k-flow sample has no timestamps, so the stricter "train on Monday–Thursday, test on Friday" split needs the full CICIDS2017 CSVs. The leave-one-family-out test asks the same generalisation question. Generated ', fmt.date(Date.parse(m.generated_at) / 1000), '.'))));
}
