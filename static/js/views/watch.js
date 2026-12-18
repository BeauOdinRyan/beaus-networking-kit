import { api, owner } from '../api.js';
import { h, icon, clear, fmt, toast, levelBadge, skeleton, empty, callout, button } from '../ui.js';

export function mount(root) {
  let disposed = false;
  let timer = null;
  const listBox = h('div', null, skeleton(4));
  const alertBox = h('div', null, skeleton(5));
  const ownerBox = h('div');

  root.append(
    h('div', { class: 'page-head' }, h('div', null,
      h('div', { class: 'eyebrow' }, 'Outside · Domain Watch'),
      h('h1', null, 'Watchlist & alerts'),
      h('p', { class: 'lead' }, 'Watched domains are rescanned automatically. The first scan records what already exists as a baseline; after that, any newly registered look-alike raises an alert here and in Discord. Catching a domain the day it is registered is often days before its phishing emails go out.'))),
    h('div', { class: 'grid g-main' },
      h('div', { class: 'stack' },
        h('div', { class: 'card flush' }, h('div', { class: 'card-head', style: { padding: '16px 18px 0' } }, h('h3', null, icon('eye'), 'Watched domains')), listBox),
        h('div', { class: 'card flush' }, h('div', { class: 'card-head', style: { padding: '16px 18px 0' } }, h('h3', null, icon('bell'), 'Alerts: new look-alikes')), alertBox)),
      ownerBox));

  let info = null;
  const load = async () => {
    try {
      const [wl, al] = await Promise.all([api('/api/watchlist'), api('/api/alerts?limit=60')]);
      if (disposed) return;
      info = wl;
      renderList(listBox, wl, load);
      renderAlerts(alertBox, al.items);
      renderOwner(ownerBox, wl, load);
    } catch (e) {
      clear(listBox).append(h('div', { style: { padding: '18px' } }, callout('bad', 'alert', e.message)));
    }
  };
  load();
  timer = setInterval(() => { if (!document.hidden) load(); }, 20000);
  return () => { disposed = true; clearInterval(timer); };
}

function renderList(box, wl, reload) {
  clear(box);
  if (!wl.items.length) {
    box.append(empty('eye', 'Nothing watched yet', wl.owner_enabled ? 'The site owner can add domains from the owner panel.' : 'Owner actions are disabled on this server.'));
    return;
  }
  const isOwner = !!owner.get();
  box.append(h('div', { class: 'table-wrap' }, h('table', null,
    h('thead', null, h('tr', null, h('th', null, 'Domain'), h('th', { class: 'num' }, 'Known look-alikes'), h('th', { class: 'num' }, 'Alerts'), h('th', null, 'Last scan'), h('th', null, 'Next scan'), isOwner ? h('th', null, '') : null)),
    h('tbody', null, wl.items.map((w) => {
      const next = w.last_run ? w.last_run + wl.interval_hours * 3600 : null;
      return h('tr', null,
        h('td', { class: 'domain-cell' }, w.domain, h('small', null, w.baseline_done ? 'baseline recorded' : 'building baseline…')),
        h('td', { class: 'num' }, fmt.int(w.known)),
        h('td', { class: 'num' }, w.alerts ? h('span', { class: 'lvl high' }, w.alerts) : '0'),
        h('td', null, w.last_scan_id ? h('a', { href: `#/domains/${w.last_scan_id}` }, fmt.ago(w.last_run)) : h('span', { class: 'faint' }, 'pending')),
        h('td', { class: 'muted small' }, next ? (next * 1000 < Date.now() ? 'due now' : `in ${Math.max(1, Math.round((next - Date.now() / 1000) / 3600))}h`) : 'soon'),
        isOwner ? h('td', null, h('div', { class: 'row' },
          button('Run', { size: 'sm', icon: 'refresh', onclick: async () => {
            try { const r = await api(`/api/watchlist/${w.id}/run`, { method: 'POST', auth: true }); location.hash = `#/domains/${r.scan_id}`; } catch (e) { toast('Could not start', e.message, 'bad'); }
          } }),
          button('', { size: 'sm', icon: 'trash', kind: 'ghost danger', onclick: async () => {
            if (!confirm(`Stop watching ${w.domain}?`)) return;
            try { await api(`/api/watchlist/${w.id}`, { method: 'DELETE', auth: true }); toast('Removed', w.domain); reload(); } catch (e) { toast('Could not remove', e.message, 'bad'); }
          } }))) : null);
    })))));
}

function renderAlerts(box, items) {
  clear(box);
  if (!items.length) {
    box.append(empty('bell', 'No alerts yet', 'When a new look-alike of a watched domain is registered, it shows up here.'));
    return;
  }
  box.append(h('div', { class: 'table-wrap', style: { maxHeight: '520px' } }, h('table', null,
    h('thead', null, h('tr', null, h('th', null, 'When'), h('th', null, 'New look-alike'), h('th', null, 'Of'), h('th', null, 'Risk'), h('th', null, 'Notified'))),
    h('tbody', null, items.map((a) => h('tr', null,
      h('td', { class: 'small muted' }, fmt.date(a.created_at)),
      h('td', { class: 'domain-cell' }, a.data.display || a.lookalike, h('small', null, (a.data.reasons || []).slice(1, 3).join(' · '))),
      h('td', { class: 'mono small' }, a.watched_domain),
      h('td', null, h('div', { class: 'row' }, levelBadge(a.level), h('span', { class: 'small muted' }, a.score))),
      h('td', null, a.notified ? icon('check') : h('span', { class: 'faint' }, '–'))))))));
}

function renderOwner(box, wl, reload) {
  clear(box);
  const card = h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('key'), 'Owner panel')));
  box.append(h('div', { class: 'stack' }, card,
    h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('info'), 'Schedule')),
      h('p', { class: 'small muted' }, `Each watched domain is rescanned every ${wl.interval_hours} hours. Alerts go to Discord: `, h('b', null, wl.discord ? 'connected' : 'not configured'), '.'))));

  if (!wl.owner_enabled) {
    card.append(h('p', { class: 'small muted' }, 'Owner actions are disabled on this server. Set ADMIN_TOKEN in the server environment to enable them.'));
    return;
  }
  if (!owner.get()) {
    const tok = h('input', { class: 'input sm', type: 'password', placeholder: 'Owner token', autocomplete: 'current-password' });
    const signIn = button('Unlock', { kind: 'primary', size: 'sm', icon: 'lock', onclick: async () => {
      owner.set(tok.value.trim());
      signIn.busy(true);
      try { await api('/api/owner/check', { auth: true }); toast('Owner mode on', 'You can now manage the watchlist.', 'ok'); reload(); } catch (e) { owner.set(''); signIn.busy(false); toast('Token rejected', e.message, 'bad'); }
    } });
    card.append(h('p', { class: 'small muted' }, 'Visitors can see the watchlist and alerts. Only the site owner can change them.'), h('div', { class: 'row mt' }, tok, signIn));
    return;
  }
  const dom = h('input', { class: 'input sm', placeholder: 'domain to watch', spellcheck: 'false' });
  const add = button('Watch', { kind: 'primary', size: 'sm', icon: 'eye', onclick: async () => {
    if (!dom.value.trim()) return;
    add.busy(true);
    try {
      const r = await api('/api/watchlist', { method: 'POST', auth: true, body: { domain: dom.value } });
      toast('Watching', `${r.domain}: baseline scan started.`, 'ok');
      location.hash = `#/domains/${r.scan_id}`;
    } catch (e) { add.busy(false); toast('Could not add', e.message, 'bad'); }
  } });
  card.append(
    h('div', { class: 'row' }, dom, add),
    h('div', { class: 'row mt wrap' },
      wl.discord ? button('Send test alert', { size: 'sm', icon: 'bell', onclick: async () => {
        try { await api('/api/owner/test-alert', { method: 'POST', auth: true }); toast('Test alert sent', 'Check your Discord channel.', 'ok'); } catch (e) { toast('Failed', e.message, 'bad'); }
      } }) : null,
      button('Lock', { size: 'sm', kind: 'ghost', icon: 'lock', onclick: () => { owner.set(''); reload(); } })));
}
