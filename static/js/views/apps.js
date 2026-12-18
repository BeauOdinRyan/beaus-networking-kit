import { api, stream } from '../api.js';
import { h, icon, clear, fmt, toast, levelBadge, scoreBar, callout, button, skeleton, empty, openDrawer, kv, LEVEL_COLORS } from '../ui.js';
import { ring } from '../charts.js';

const EXAMPLES = ['PayPal', 'Monzo', 'Revolut', 'WhatsApp', 'Coinbase', 'Netflix'];
const PHASES = [['search', 'Search Play'], ['icons', 'Compare icons'], ['details', 'Check publishers']];

export function mount(root) {
  let stop = null;
  const input = h('input', { class: 'input', placeholder: 'Brand to protect, e.g. PayPal', maxlength: 40, autocomplete: 'off' });
  const country = h('select', { class: 'input', style: { width: '90px' } },
    ['gb', 'us', 'ie', 'au', 'ca', 'in', 'de', 'fr', 'es', 'nl', 'za', 'ng', 'sg'].map((c) => h('option', { value: c }, c.toUpperCase())));
  const go = button('Hunt look-alike apps', { icon: 'search', kind: 'primary', onclick: () => run() });
  const out = h('div');

  root.append(
    h('div', { class: 'page-head' }, h('div', null,
      h('div', { class: 'eyebrow mob' }, 'Mobile · App Watch'),
      h('h1', null, 'Look-alike apps on Google Play'),
      h('p', { class: 'lead' }, 'Fake apps copy a brand\'s name and icon to harvest logins. Enter a brand: the hunter searches Google Play the way a victim would, identifies the real publisher, then scores every other app by name use, icon similarity (perceptual hash), bait words, install count, publisher contact and age.'))),
    h('div', { class: 'card' },
      h('form', { class: 'row wrap', onsubmit: (e) => { e.preventDefault(); run(); } }, h('div', { style: { flex: 1, minWidth: '220px' } }, input), country, go),
      h('div', { class: 'row wrap mt small muted' }, 'Try:', EXAMPLES.map((b) => h('button', { class: 'chip', type: 'button', onclick: () => { input.value = b; run(); } }, b)))),
    out);

  const run = async () => {
    const q = input.value.trim();
    if (q.length < 2) { input.focus(); return; }
    stop && stop();
    go.busy(true);
    try {
      const r = await api('/api/apps/search', { method: 'POST', body: { query: q, country: country.value } });
      watch(r.job_id, r.query);
    } catch (e) {
      toast('Could not start', e.message, 'bad');
    }
    go.busy(false);
  };

  const watch = (jobId, query) => {
    const rg = ring(118);
    rg.set(0, '0', 'apps found');
    const steps = PHASES.map(([k, label], i) => ({ k, el: h('div', { class: `step${i ? '' : ' active'}` }, h('span', { class: 'n' }, i + 1), label) }));
    const log = h('div', { class: 'term', role: 'log', style: { height: '320px' } });
    const list = h('div', { class: 'app-list' }, Array.from({ length: 4 }, () => skeleton(2, 'line')));
    const official = h('div', { class: 'small muted' }, 'Identifying the official publisher…');
    let first = true;
    clear(out).append(
      h('div', { class: 'card mt' },
        h('div', { class: 'scan-hero' }, rg, h('div', null,
          h('h2', null, `Hunting “${query}” look-alikes`), h('div', { class: 'steps mt' }, steps.map((s) => s.el)), official))),
      h('div', { class: 'grid g-main mt' },
        h('div', { class: 'card flush' }, h('div', { class: 'card-head', style: { padding: '16px 18px 0' } }, h('h3', null, icon('search'), 'Suspicious apps')), list),
        h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('pulse'), 'Hunter log')), log)));

    const line = (msg, level = 'info') => {
      log.append(h('div', { class: 'ln' }, h('span', { class: 't' }, new Date().toLocaleTimeString('en-GB', { hour12: false })),
        h('span', { class: level === 'bad' ? 'hit' : level }, msg)));
      log.scrollTop = log.scrollHeight;
    };
    const phase = (k) => {
      const idx = PHASES.findIndex((p) => p[0] === k);
      steps.forEach((s, i) => { s.el.classList.toggle('done', i < idx); s.el.classList.toggle('active', i === idx); });
    };
    const addCard = (a) => {
      if (first) { clear(list); first = false; }
      const existing = list.querySelector(`[data-id="${CSS.escape(a.appId)}"]`);
      const card = appCard(a);
      if (existing) existing.replaceWith(card); else list.append(card);
      [...list.children].sort((x, y) => Number(y.dataset.score) - Number(x.dataset.score)).forEach((c) => list.append(c));
    };

    stop = stream(`/api/apps/jobs/${jobId}/events`, {
      start: (d) => line(`Queries: ${d.queries.join(' · ')}`),
      log: (d) => {
        line(d.msg, d.level);
        if (/publisher/i.test(d.msg)) official.textContent = d.msg;
      },
      progress: (d) => {
        phase(d.phase);
        const frac = (PHASES.findIndex((p) => p[0] === d.phase) + d.done / Math.max(1, d.total)) / PHASES.length;
        rg.set(frac, String(d.found), 'apps found');
      },
      candidate: addCard,
      done: (r) => {
        steps.forEach((s) => { s.el.classList.remove('active'); s.el.classList.add('done'); });
        rg.done(true);
        const flagged = r.apps.filter((a) => a.level === 'critical' || a.level === 'high').length;
        rg.set(1, String(flagged), 'high-risk');
        official.textContent = r.official_developers.length
          ? `Official publisher: ${r.official_developers.join(', ')} · ${r.searched} apps checked`
          : `No clear official publisher found · ${r.searched} apps checked`;
        clear(list);
        const sorted = r.apps.slice().sort((a, b) => (a.level === 'official') - (b.level === 'official') || b.score - a.score);
        if (!sorted.length) list.append(empty('check', 'Nothing suspicious', 'No app used this brand\'s name without being its publisher.'));
        sorted.forEach((a) => list.append(appCard(a)));
        line(`Done: ${flagged} high-risk app(s) of ${r.searched} checked`, 'ok');
      },
      error: (d) => {
        rg.done(false); rg.set(1, '!', 'failed');
        clear(list).append(h('div', { style: { padding: '18px' } }, callout('bad', 'alert', d.msg)));
        line(d.msg, 'bad');
      },
    });
  };

  return () => stop && stop();
}

function appCard(a) {
  const img = a.icon ? h('img', { src: `${a.icon}=w96`, alt: '', loading: 'lazy', referrerpolicy: 'no-referrer' }) : h('div', { class: 'app-ico ph' });
  const isOfficial = a.level === 'official';
  return h('button', {
    class: `app-card${isOfficial ? ' official' : ''}`, 'data-id': a.appId, 'data-score': isOfficial ? -1 : a.score, type: 'button',
    onclick: () => openDrawer(appDetail(a)),
  },
  h('div', { class: 'app-ico' }, img),
  h('div', { class: 'app-main' },
    h('div', { class: 'row' }, h('b', { class: 'app-title' }, a.title || a.appId), isOfficial ? h('span', { class: 'lvl low' }, 'official') : levelBadge(a.level)),
    h('div', { class: 'small muted app-sub' }, `${a.developer || 'unknown'} · ${a.installs || '?'} installs`),
    h('div', { class: 'small app-reason' }, a.reasons[0])),
  isOfficial ? h('div', { class: 'app-score faint' }, '–') : h('div', { class: 'app-score', style: { color: LEVEL_COLORS[a.level] } }, a.score));
}

function appDetail(a) {
  const playUrl = a.url || `https://play.google.com/store/apps/details?id=${encodeURIComponent(a.appId)}`;
  return h('div', null,
    h('div', { class: 'row' }, a.icon ? h('img', { src: `${a.icon}=w128`, alt: '', class: 'app-big', referrerpolicy: 'no-referrer' }) : null,
      h('div', null, h('h2', null, a.title), h('div', { class: 'small muted mono' }, a.appId))),
    a.level === 'official' ? null : h('div', { class: 'mt' }, scoreBar(a.score, a.level)),
    h('h3', { class: 'mt-l' }, 'Signals'),
    h('ul', { class: 'reasons mt' }, a.reasons.map((r) => h('li', null, r))),
    h('h3', { class: 'mt-l' }, 'Listing'),
    h('div', { class: 'mt' }, kv([
      ['Developer', a.developer || '–'], ['Contact', a.developerEmail || '–'], ['Website', a.developerWebsite || '–'],
      ['Installs', a.installs || '–'], ['Rating', a.rating ? `${a.rating.toFixed(1)} ★${a.ratings ? ` (${fmt.int(a.ratings)})` : ''}` : '–'],
      ['Released', a.released || '–'], ['Category', a.genre || '–'],
      ['Icon similarity', a.icon_similarity != null ? `${a.icon_similarity}% to the official icon` : 'n/a'],
    ])),
    h('div', { class: 'row mt-l' },
      h('a', { class: 'btn', href: playUrl, target: '_blank', rel: 'noopener noreferrer' }, icon('external'), 'Open on Google Play'),
      a.level !== 'official' ? h('a', { class: 'btn', href: 'https://support.google.com/googleplay/android-developer/answer/9888076', target: '_blank', rel: 'noopener noreferrer' }, icon('alert'), 'How to report') : null),
    h('p', { class: 'small muted mt' }, 'A score is a lead, not a verdict: guides, calculators and fan apps also use brand names. Look at the listing before reporting.'));
}
