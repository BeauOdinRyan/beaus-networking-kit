import { api, stream } from '../api.js';
import {
  h, icon, clear, fmt, toast, levelBadge, scoreBar, skeleton, empty, callout, button,
  openDrawer, kv, download, LEVEL_COLORS,
} from '../ui.js';
import { ring, barList } from '../charts.js';

const HISTORY_KEY = 'bnk.history';
const EXAMPLES = ['paypal.com', 'github.com', 'netflix.com', 'coinbase.com', 'microsoft.com'];
const LEVEL_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

const history = {
  all: () => { try { return JSON.parse(localStorage.getItem(HISTORY_KEY)) || []; } catch { return []; } },
  add(entry) {
    const list = history.all().filter((x) => x.id !== entry.id);
    list.unshift(entry);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 12)));
  },
};

export function mount(root, params) {
  return params[0] ? mountScan(root, params[0]) : mountSearch(root);
}

// ---------------------------------------------------------------------------------
// Search page
// ---------------------------------------------------------------------------------
function mountSearch(root) {
  const input = h('input', {
    class: 'input', placeholder: 'yourcompany.com', autocomplete: 'off', spellcheck: 'false',
    'aria-label': 'Domain to scan', maxlength: 253,
  });
  const err = h('div', { class: 'small hidden' });
  err.style.color = 'var(--danger)';
  err.style.marginTop = '10px';
  const go = button('Hunt look-alikes', { kind: 'primary', icon: 'radar', type: 'submit' });

  const submit = async (e) => {
    e?.preventDefault();
    const domain = input.value.trim();
    if (!domain) { input.focus(); return; }
    err.classList.add('hidden');
    go.busy(true, 'Starting…');
    try {
      const res = await api('/api/scans', { method: 'POST', body: { domain } });
      if (res.cached) toast('Recent result', `${res.domain} was scanned in the last 30 minutes. Showing that scan.`);
      location.hash = `#/domains/${res.id}`;
    } catch (ex) {
      err.textContent = ex.message;
      err.classList.remove('hidden');
      go.busy(false, 'Hunt look-alikes');
    }
  };

  const recent = history.all();
  root.append(
    h('div', { class: 'page-head' }, h('div', null,
      h('div', { class: 'eyebrow' }, 'Outside · Domain Watch'),
      h('h1', null, 'Find the domains pretending to be you'),
      h('p', { class: 'lead' }, 'Attackers register near-copies of real domains (an extra letter, a swapped character, a Cyrillic "а" that looks like a Latin "a") to host phishing pages and send convincing email. Enter a domain to see which look-alikes exist right now and how dangerous each one is.'))),
    h('form', { class: 'card', onsubmit: submit },
      h('div', { class: 'search-bar' }, input, go),
      err,
      h('div', { class: 'chips' }, h('span', { class: 'small faint' }, 'Try:'),
        EXAMPLES.map((d) => h('button', { type: 'button', class: 'chip', onclick: () => { input.value = d; submit(); } }, d)))),
    h('div', { class: 'grid g4 mt' },
      stepCard('1', 'Permute', 'dnstwist generates every typo, homoglyph, bit-flip and TLD swap of the name.'),
      stepCard('2', 'Resolve', 'Thousands of async DNS lookups find which candidates are actually registered, with IPs and mail servers.'),
      stepCard('3', 'Inspect', 'Live look-alike pages are fetched safely (pinned public IPs only) and compared to the real site.'),
      stepCard('4', 'Score', 'Each domain gets a 0-100 danger score with plain-English reasons: near-copy page, password form, mail servers…')),
    h('div', { class: 'card mt' },
      h('div', { class: 'card-head' }, h('h3', null, icon('refresh'), 'Your recent scans')),
      recent.length
        ? h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, h('th', null, 'Domain'), h('th', { class: 'num' }, 'Registered'), h('th', { class: 'num' }, 'High-risk'), h('th', null, 'When'))),
          h('tbody', null, recent.map((r) => h('tr', { class: 'clickable', onclick: () => { location.hash = `#/domains/${r.id}`; } },
            h('td', { class: 'domain-cell' }, r.domain),
            h('td', { class: 'num' }, fmt.int(r.registered)),
            h('td', { class: 'num' }, fmt.int(r.risky)),
            h('td', { class: 'muted' }, fmt.ago(r.ts)))))))
        : h('p', { class: 'muted small' }, 'Scans you run are listed here (stored only in this browser).')),
    h('div', { class: 'mt' }, callout('', 'shield',
      h('b', null, 'Safe by design. '),
      'Only public DNS is queried. Look-alike pages are fetched read-only through IPs we have checked are public (no requests to internal networks, even if a domain\'s DNS points there), with strict size and time limits. Results never link to the suspicious sites.')),
  );
  setTimeout(() => input.focus(), 50);
}

function stepCard(n, title, text) {
  return h('div', { class: 'card' },
    h('div', { class: 'row' }, h('span', { class: 'badge' }, n), h('h3', null, title)),
    h('p', { class: 'muted small mt' }, text));
}

// ---------------------------------------------------------------------------------
// Scan page
// ---------------------------------------------------------------------------------
function mountScan(root, id) {
  let stop = null;
  let disposed = false;
  root.append(h('div', { class: 'card' }, skeleton(2)), h('div', { class: 'grid g-main mt' }, h('div', { class: 'card' }, skeleton(1, 'tall')), h('div', { class: 'card' }, skeleton(1, 'tall'))));

  api(`/api/scans/${encodeURIComponent(id)}`).then((scan) => {
    if (disposed) return;
    clear(root);
    stop = renderScan(root, scan);
  }).catch((e) => {
    if (disposed) return;
    clear(root);
    root.append(h('div', { class: 'card' }, empty('search', 'Scan not found', e.status === 404 ? 'This scan does not exist or has expired.' : e.message,
      h('a', { class: 'btn', href: '#/domains' }, 'Start a new scan'))));
  });
  return () => { disposed = true; stop && stop(); };
}

function renderScan(root, scan) {
  const domain = scan.domain;
  const findings = new Map();
  const rows = new Map();
  let filter = 'all';
  let query = '';
  let total = scan.total || 0;

  // ---- header ----
  const exportBtns = h('div', { class: 'actions' },
    button('CSV', { icon: 'download', size: 'sm', onclick: () => exportCsv(domain, [...findings.values()]) }),
    button('JSON', { icon: 'download', size: 'sm', onclick: () => download(`${domain}-lookalikes.json`, JSON.stringify([...findings.values()], null, 2), 'application/json') }),
    h('a', { class: 'btn sm primary', href: '#/domains' }, icon('radar'), 'New scan'));
  root.append(h('div', { class: 'page-head' },
    h('div', null, h('div', { class: 'eyebrow' }, scan.source === 'watch' ? 'Watchlist scan' : 'Look-alike scan'),
      h('h1', { class: 'mono' }, domain),
      h('p', { class: 'lead' }, `Started ${fmt.date(scan.created_at)}`)),
    exportBtns));

  // ---- hero ----
  const rg = ring();
  const steps = ['Permute', 'Resolve DNS', 'Inspect pages', 'Score'].map((t, i) => h('div', { class: 'step' }, h('span', { class: 'n' }, String(i + 1)), t));
  const setStep = (idx) => steps.forEach((s, i) => { s.classList.toggle('done', i < idx); s.classList.toggle('active', i === idx); });
  const stCand = h('div', { class: 'v' }, '–');
  const stChecked = h('div', { class: 'v' }, '0');
  const stReg = h('div', { class: 'v' }, '0');
  const stRisk = h('div', { class: 'v' }, '0');
  const statBox = (k, v, tone) => h('div', { class: `stat ${tone || ''}` }, h('div', { class: 'k' }, k), v);
  const statusLine = h('div', { class: 'muted small' }, 'Connecting to scanner…');
  root.append(h('div', { class: 'card scan-hero' }, rg,
    h('div', null, h('div', { class: 'steps' }, steps),
      h('div', { class: 'grid g4' }, statBox('Candidates', stCand), statBox('Checked', stChecked), statBox('Registered', stReg, 'warn'), statBox('High risk', stRisk, 'bad')),
      statusLine)));

  // ---- results + side ----
  const tbody = h('tbody');
  const filterChips = ['all', 'critical', 'high', 'medium', 'low'].map((lv) => {
    const c = h('button', { class: `chip ${lv === 'all' ? 'on' : ''}`, onclick: () => { filter = lv; filterChips.forEach((x) => x.classList.toggle('on', x === c)); applyFilter(); } }, lv);
    return c;
  });
  const search = h('input', { class: 'input sm', placeholder: 'Filter…', oninput: (e) => { query = e.target.value.toLowerCase(); applyFilter(); } });
  search.style.width = '160px';
  const emptyRow = h('tr', null, h('td', { colspan: 5 }, h('div', { class: 'empty' }, h('div', { class: 'skel line' }), h('p', { class: 'small' }, 'Registered look-alikes appear here the moment they are found.'))));
  tbody.append(emptyRow);
  const term = h('div', { class: 'term', role: 'log' });
  const cursor = h('span', { class: 'cursor' });
  term.append(cursor);
  const fuzzBox = h('div', null, skeleton(4));

  root.append(
    h('div', { class: 'grid g-main mt' },
      h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('server'), 'Scanner log')), term),
      h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('zap'), 'Permutation types')), fuzzBox)),
    h('div', { class: 'card flush mt' },
      h('div', { class: 'card-head', style: { padding: '16px 18px 0' } },
        h('h3', null, icon('globe'), 'Registered look-alikes'), h('div', { class: 'spacer' }), search),
      h('div', { class: 'chips', style: { padding: '0 18px 12px' } }, filterChips),
      h('div', { class: 'table-wrap', style: { maxHeight: '680px' } }, h('table', null,
        h('thead', null, h('tr', null, h('th', null, 'Domain'), h('th', null, 'Address'), h('th', null, 'Mail'), h('th', null, 'Website'), h('th', null, 'Risk'))),
        tbody))));

  // ---- helpers ----
  const log = (msg, level = 'info') => {
    const t = new Date().toLocaleTimeString('en-GB', { hour12: false });
    term.insertBefore(h('div', { class: `ln ${level}` }, h('span', { class: 't' }, t), msg), cursor);
    while (term.children.length > 400) term.firstChild.remove();
    term.scrollTop = term.scrollHeight;
  };
  const updateCounts = () => {
    stReg.textContent = fmt.int(findings.size);
    stRisk.textContent = fmt.int([...findings.values()].filter((f) => f.level === 'critical' || f.level === 'high').length);
  };
  const applyFilter = () => {
    for (const [d, tr] of rows) {
      const f = findings.get(d);
      const okLevel = filter === 'all' || f.level === filter;
      const okText = !query || d.includes(query) || (f.display || '').toLowerCase().includes(query) || (f.web?.title || '').toLowerCase().includes(query);
      tr.classList.toggle('hidden', !(okLevel && okText));
    }
  };
  const placeRow = (tr, f) => {
    // keep the table sorted by score (desc) as rows arrive
    let before = null;
    for (const [d, other] of rows) {
      if (other === tr) continue;
      const g = findings.get(d);
      if (g.score < f.score && (!before || other.sectionRowIndex < before.sectionRowIndex)) before = other;
    }
    tbody.insertBefore(tr, before);
  };
  const upsert = (f, fresh) => {
    emptyRow.remove();
    findings.set(f.domain, f);
    const tr = findingRow(f, domain);
    const old = rows.get(f.domain);
    if (old) { old.replaceWith(tr); tr.classList.add('flash'); } else if (fresh) tr.classList.add('enter');
    rows.set(f.domain, tr);
    placeRow(tr, f);
    applyFilter();
    updateCounts();
  };
  const renderFuzzers = (fz) => {
    clear(fuzzBox).append(barList(Object.entries(fz).map(([name, value]) => ({ name, value, color: 'var(--accent-2)' }))));
  };
  const finish = (summary) => {
    setStep(4);
    rg.set(1, `${fmt.int(summary.registered)}`, 'registered');
    rg.done(true);
    const risky = (summary.levels?.critical || 0) + (summary.levels?.high || 0);
    statusLine.textContent = `Done in ${summary.duration ?? '–'}s · ${fmt.int(summary.checked)} names checked · ${fmt.int(risky)} high-risk`;
    history.add({ id: scan.id, domain, ts: Date.now() / 1000, registered: summary.registered, risky });
    if (!findings.size) {
      clear(tbody).append(h('tr', null, h('td', { colspan: 5 }, empty('check', 'No registered look-alikes', 'None of the generated look-alikes exist in DNS right now.'))));
    }
  };

  // ---- stored (finished) scan ----
  if (!scan.live) {
    if (scan.status === 'error') {
      rg.set(0, '!', 'failed'); rg.done(false);
      statusLine.textContent = scan.error || 'Scan failed';
      log(scan.error || 'Scan failed', 'warn');
      return null;
    }
    stCand.textContent = fmt.int(scan.total);
    stChecked.textContent = fmt.int(scan.checked);
    scan.findings.forEach((f) => upsert(f, false));
    const counts = {};
    scan.findings.forEach((f) => { counts[f.fuzzer] = (counts[f.fuzzer] || 0) + 1; });
    clear(fuzzBox).append(h('p', { class: 'small muted' }, 'Registered look-alikes by type'), barList(Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([name, value]) => ({ name, value, color: 'var(--accent-2)' }))));
    log(`Loaded saved scan from ${fmt.date(scan.created_at)}`, 'ok');
    const levels = {};
    scan.findings.forEach((f) => { levels[f.level] = (levels[f.level] || 0) + 1; });
    finish({ registered: scan.registered, checked: scan.checked, levels, duration: scan.finished_at ? (scan.finished_at - scan.created_at).toFixed(1) : null });
    return null;
  }

  // ---- live scan ----
  setStep(0);
  rg.set(0, '0%', 'starting');
  return stream(`/api/scans/${encodeURIComponent(scan.id)}/events`, {
    queued: () => { statusLine.textContent = 'In the queue: another scan is using the scanner…'; rg.set(0, '…', 'queued'); },
    start: (d) => {
      total = d.total;
      stCand.textContent = fmt.int(total);
      renderFuzzers(d.fuzzers);
      setStep(1);
      statusLine.textContent = 'Resolving candidates against public DNS…';
    },
    progress: (d) => {
      if (d.phase === 'dns') {
        stChecked.textContent = fmt.int(d.checked);
        const frac = d.total ? d.checked / d.total : 0;
        rg.set(frac, `${Math.floor(frac * 100)}%`, 'resolving');
      } else {
        setStep(2);
        const frac = d.total ? d.checked / d.total : 1;
        rg.set(frac, `${d.checked}/${d.total}`, 'inspecting');
        statusLine.textContent = 'Fetching look-alike websites and comparing them with the real one…';
      }
    },
    hit: (f) => {
      upsert(f, true);
      log(`[HIT] ${f.display}  →  ${(f.a[0] || f.aaaa[0] || 'no A record')}${f.mx.length ? '  (MX)' : ''}`, 'hit');
    },
    finding: (f) => upsert(f, false),
    log: (d) => log(d.msg, d.level === 'ok' ? 'ok' : d.level === 'warn' ? 'warn' : 'info'),
    done: (summary) => {
      finish(summary);
      const risky = (summary.levels?.critical || 0) + (summary.levels?.high || 0);
      toast('Scan complete', `${summary.registered} registered look-alikes, ${risky} high-risk.`, risky ? 'bad' : 'ok');
    },
    error: (d) => {
      rg.done(false); rg.set(1, '!', 'failed');
      statusLine.textContent = d.msg;
      log(d.msg, 'warn');
      toast('Scan failed', d.msg, 'bad');
    },
  }, (st) => {
    if (st === 'reconnecting') statusLine.textContent = 'Connection lost, reconnecting…';
  });
}

function findingRow(f, original) {
  const web = f.web;
  const candidate = (f.a || []).length || (f.aaaa || []).length;
  let webCell;
  if (!web) {
    webCell = candidate ? h('div', { class: 'skel line' }) : h('span', { class: 'faint' }, 'no web address');
    if (candidate) webCell.style.width = '110px';
  } else if (web.ok) {
    webCell = h('div', { class: 'row' },
      web.login_form ? h('span', { title: 'Has a password field' }, icon('lock')) : null,
      h('span', { class: web.redirects_to_original ? 'muted' : '' },
        web.redirects_to_original ? '↪ redirects to the real site' : (web.title || '(untitled page)').slice(0, 48)));
  } else if (web.skipped) {
    webCell = h('span', { class: 'faint' }, 'private IP · not fetched');
  } else {
    webCell = h('span', { class: 'faint' }, web.status ? `HTTP ${web.status}` : 'unreachable');
  }
  const tr = h('tr', { class: 'clickable', onclick: () => openDrawer(findingDetail(f, original)) },
    h('td', { class: 'domain-cell' }, f.display,
      h('small', null, f.fuzzer, f.display !== f.domain ? ` · ${f.domain}` : '')),
    h('td', { class: 'mono small muted' }, f.a[0] || f.aaaa[0] || '–'),
    h('td', null, f.mx.length ? h('span', { title: f.mx.join(', ') }, icon('mail')) : h('span', { class: 'faint' }, '–')),
    h('td', { class: 'small web-cell', title: web?.title || '' }, webCell),
    h('td', null, h('div', { class: 'row' }, scoreBar(f.score, f.level), levelBadge(f.level))));
  return tr;
}

function findingDetail(f, original) {
  const web = f.web || {};
  const simBar = h('div', { class: 'score' }, h('div', { class: 'bar' }, h('span', { style: { width: `${web.similarity || 0}%`, background: 'var(--accent-2)' } })), h('b', null, web.similarity ?? 0));
  return h('div', null,
    h('div', { class: 'eyebrow' }, `Look-alike of ${original}`),
    h('h2', { class: 'mono', style: { margin: '6px 0 10px', fontSize: '22px', wordBreak: 'break-all' } }, f.display),
    h('div', { class: 'row' }, levelBadge(f.level), h('span', { class: 'muted' }, `Danger score ${f.score}/100`)),
    h('div', { class: 'mt' }, scoreBar(f.score, f.level)),
    h('h3', { class: 'mt-l' }, 'Why it scored this way'),
    h('ul', { class: 'reasons mt' }, f.reasons.map((r) => h('li', null, r))),
    h('h3', { class: 'mt-l' }, 'DNS'),
    h('div', { class: 'mt' }, kv([
      ['Registered name', f.domain],
      ['Technique', f.fuzzer],
      ['A (IPv4)', f.a.join(', ') || '–'],
      ['AAAA (IPv6)', f.aaaa.join(', ') || '–'],
      ['MX (mail)', f.mx.join(', ') || '–'],
      ['NS', f.ns.join(', ') || '–'],
    ])),
    h('h3', { class: 'mt-l' }, 'Website'),
    h('div', { class: 'mt' }, f.web ? kv([
      ['Reachable', web.ok ? `yes (${web.scheme}, HTTP ${web.status})` : `no${web.error ? ` (${web.error})` : web.status ? ` (HTTP ${web.status})` : ''}`],
      ['Page title', web.title || '–'],
      ['Similarity to real site', simBar],
      ['Password field', web.login_form ? 'yes' : 'no'],
      ['Mentions brand', web.brand_mention ? 'yes' : 'no'],
      ['Parked / for sale', web.parked ? 'yes' : 'no'],
      ['Redirect chain', (web.redirects || []).join(' → ') || 'none'],
    ]) : h('p', { class: 'muted small' }, 'Not inspected (no public web address).')),
    h('div', { class: 'mt-l' }, callout('warn', 'alert', 'Deliberately not linked. If you need to look at this site, use an isolated browser or a sandbox such as urlscan.io.')),
  );
}

function exportCsv(domain, list) {
  const cols = ['domain', 'display', 'fuzzer', 'score', 'level', 'a', 'mx', 'ns', 'title', 'similarity', 'login_form', 'reasons'];
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [cols.join(',')];
  [...list].sort((a, b) => b.score - a.score).forEach((f) => {
    lines.push([f.domain, f.display, f.fuzzer, f.score, f.level, f.a.join(' '), f.mx.join(' '), f.ns.join(' '),
      f.web?.title, f.web?.similarity, f.web?.login_form, f.reasons.join('; ')].map(esc).join(','));
  });
  download(`${domain}-lookalikes.csv`, lines.join('\n'), 'text/csv');
}

export { LEVEL_ORDER, LEVEL_COLORS };
