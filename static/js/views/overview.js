import { api, stream } from '../api.js';
import { h, icon, clear, fmt, labelBadge, levelBadge, skeleton } from '../ui.js';
import { sparkline } from '../charts.js';

export function mount(root, _params, state) {
  let stop = null;
  const input = h('input', { class: 'input', placeholder: 'Check a domain for look-alikes, e.g. yourbank.com', spellcheck: 'false' });
  const quick = h('form', { class: 'search-bar mt', onsubmit: async (e) => {
    e.preventDefault();
    if (!input.value.trim()) return;
    try {
      const r = await api('/api/scans', { method: 'POST', body: { domain: input.value } });
      location.hash = `#/domains/${r.id}`;
    } catch (ex) { input.setCustomValidity(ex.message); input.reportValidity(); setTimeout(() => input.setCustomValidity(''), 3000); }
  } }, input, h('button', { class: 'btn primary', type: 'submit' }, icon('radar'), 'Hunt'));

  const radar = h('div', { class: 'radar' });
  [[30, 40], [95, 60], [60, 110]].forEach(([x, y], i) => {
    const b = h('span');
    b.style.left = `${x}px`; b.style.top = `${y}px`; b.style.animationDelay = `${i * 0.9}s`;
    radar.append(b);
  });

  root.append(h('div', { class: 'card hero' }, radar,
    h('div', { class: 'eyebrow' }, 'Beau’s Networking Kit · mini security operations centre'),
    h('h1', { class: 'mt' }, 'Watch the threats ', h('em', null, 'outside'), ' your network and the attacks ', h('em', null, 'inside'), ' it.'),
    h('p', { class: 'lead' }, 'Three detection systems in one console. Domain Watch hunts the look-alike domains attackers register to phish your users. Traffic Analyst uses machine learning to classify every network connection as normal or one of six attack types, live. App Watch finds phishing apps aimed at their phones.'),
    quick));

  // module cards
  const spark = h('canvas', { class: 'chart' });
  const trafficStats = h('div', { class: 'row wrap small muted', style: { gap: '6px' } }, skeleton(1));
  const lastAttack = h('div', { class: 'small muted' }, ' ');
  const alertsBox = h('div', null, skeleton(3));
  root.append(h('div', { class: 'grid g3 mt' },
    h('a', { class: 'card module-card', href: '#/domains', style: { color: 'inherit', textDecoration: 'none' } },
      h('div', { class: 'row' }, h('div', { class: 'icon' }, icon('radar')), h('div', null, h('div', { class: 'eyebrow' }, 'Outside'), h('h2', null, 'Domain Watch'))),
      h('p', { class: 'muted small' }, 'dnstwist permutations → async DNS → safe page inspection → danger score. Watched domains are rescanned daily with Discord alerts on new registrations.'),
      h('h3', { class: 'small', style: { marginTop: '6px' } }, 'Latest alerts'), alertsBox),
    h('a', { class: 'card module-card blue', href: '#/traffic', style: { color: 'inherit', textDecoration: 'none' } },
      h('div', { class: 'row' }, h('div', { class: 'icon' }, icon('pulse')), h('div', null, h('div', { class: 'eyebrow', style: { color: 'var(--accent-2)' } }, 'Inside'), h('h2', null, 'Traffic Analyst'))),
      h('p', { class: 'muted small' }, 'Packet capture → flow features → random forest trained on CICIDS2017, evaluated honestly (including how it fails on attacks it has never seen).'),
      trafficStats, spark, lastAttack),
    h('a', { class: 'card module-card mob', href: '#/apps', style: { color: 'inherit', textDecoration: 'none' } },
      h('div', { class: 'row' }, h('div', { class: 'icon' }, icon('phone')), h('div', null, h('div', { class: 'eyebrow' }, 'Mobile'), h('h2', null, 'App Watch'))),
      h('p', { class: 'muted small' }, 'Google Play look-alike hunter (name, icon hash, publisher checks) and an APK static analyser that flags SMS theft, accessibility abuse, overlays, debug certificates and Telegram-bot exfiltration.'),
      h('div', { class: 'row wrap', style: { marginTop: 'auto' } },
        h('span', { class: 'btn sm', onclick: (e) => { e.preventDefault(); location.hash = '#/apps'; } }, icon('search'), 'Hunt apps'),
        h('span', { class: 'btn sm', onclick: (e) => { e.preventDefault(); location.hash = '#/apk'; } }, icon('package'), 'Analyse an APK')))));

  root.append(h('div', { class: 'grid g3 mt' },
    link('#/model', 'brain', 'Why 99.5% accuracy is a trap', 'The evaluation most portfolio IDS projects skip: leakage, and attacks the model has never seen.'),
    link('#/analyse', 'upload', 'Classify your own capture', 'Upload a CICFlowMeter CSV and get every flow labelled, with accuracy if it has labels.'),
    link('#/about', 'shield', 'How it is built and secured', 'Architecture, SSRF protection, privacy masking and rate limiting.')));

  // alerts
  api('/api/alerts?limit=4').then((r) => {
    clear(alertsBox).append(r.items.length
      ? h('div', { class: 'stack', style: { gap: '8px' } }, r.items.map((a) => h('div', { class: 'row small' }, levelBadge(a.level), h('span', { class: 'mono' }, a.data.display || a.lookalike), h('span', { class: 'faint' }, fmt.ago(a.created_at)))))
      : h('p', { class: 'small faint' }, 'No new look-alikes detected on the watchlist yet.'));
  }).catch(() => clear(alertsBox).append(h('p', { class: 'small faint' }, 'Alerts unavailable.')));

  // traffic mini-stream
  const ch = state.health?.live_capture ? 'live' : 'replay';
  const draw = (st) => {
    const now = Math.floor(Date.now() / 10000) * 10;
    const byT = new Map(st.timeline.map((b) => [b.t, b.normal + b.attack]));
    const vals = Array.from({ length: 30 }, (_, i) => byT.get(now - (29 - i) * 10) || 0);
    sparkline(spark, vals, '#5b8cff');
    clear(trafficStats).append(
      h('span', { class: `dot ${ch === 'live' ? 'live' : 'pulse'}` }), ch === 'live' ? 'Live server traffic' : 'Dataset replay',
      h('span', null, '·'), h('b', null, fmt.int(st.per_min)), ' flows/min', h('span', null, '·'), h('b', null, fmt.int(st.alerts)), ' alerts');
  };
  stop = stream(`/api/traffic/stream?channel=${ch}`, {
    snapshot: (d) => draw(d.stats),
    stats: draw,
    flow: (ev) => {
      if (ev.alert) clear(lastAttack).append('Last detection: ', labelBadge(ev.label), ` from ${ev.src} · ${fmt.time(ev.ts)}`);
    },
  });
  return () => stop && stop();
}

function link(href, ic, title, text) {
  return h('a', { class: 'card module-card', href, style: { color: 'inherit', textDecoration: 'none' } },
    h('div', { class: 'row' }, icon(ic), h('h3', null, title)), h('p', { class: 'small muted', style: { margin: 0 } }, text));
}
