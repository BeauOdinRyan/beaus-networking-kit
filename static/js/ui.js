// UI helpers. Every piece of untrusted text (domains, page titles, labels from
// uploads) goes through text nodes, never innerHTML.

const ICONS = {
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12 19 5"/><circle cx="12" cy="12" r="1" fill="currentColor"/>',
  eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>',
  pulse: '<path d="M3 12h4l2.5-6 5 12 2.5-6H21"/>',
  upload: '<path d="M12 16V4m0 0-4 4m4-4 4 4"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/>',
  download: '<path d="M12 4v12m0 0-4-4m4 4 4-4"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/>',
  brain: '<path d="M9 4a3 3 0 0 0-3 3v.2A3 3 0 0 0 4 10a3 3 0 0 0 1 2.2A3 3 0 0 0 6 17a3 3 0 0 0 3 3V4Z"/><path d="M15 4a3 3 0 0 1 3 3v.2a3 3 0 0 1 2 2.8 3 3 0 0 1-1 2.2 3 3 0 0 1-1 4.8 3 3 0 0 1-3 3V4Z"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  shield: '<path d="M12 3 19 6v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6Z"/>',
  alert: '<path d="M12 3 2 20h20Z"/><path d="M12 10v4M12 17v.5"/>',
  check: '<path d="m5 12 5 5 9-10"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  play: '<path d="M7 4v16l13-8Z"/>',
  refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
  trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9m-3 3 3 3"/>',
  zap: '<path d="M13 2 4 14h7l-1 8 9-12h-7Z"/>',
  server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  file: '<path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8Z"/><path d="M14 3v5h5"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
  external: '<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
  wifi: '<path d="M2 8.5a15 15 0 0 1 20 0M5 12a10 10 0 0 1 14 0M8.5 15.5a5 5 0 0 1 7 0"/><circle cx="12" cy="19" r="1" fill="currentColor"/>',
  phone: '<rect x="6" y="2.5" width="12" height="19" rx="2.5"/><path d="M10.5 18.5h3"/>',
  package: '<path d="M12 3 20 7.5v9L12 21l-8-4.5v-9Z"/><path d="M4 7.5 12 12l8-4.5M12 12v9"/>',
  bell: '<path d="M6 16V11a6 6 0 0 1 12 0v5l2 2H4Z"/><path d="M10 21h4"/>',
};

export function iconSvg(name) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || ''}</svg>`;
}

export function icon(name) {
  const i = document.createElement('i');
  i.dataset.icon = name;
  i.innerHTML = iconSvg(name); // trusted constant
  return i;
}

export function hydrateIcons(root = document) {
  root.querySelectorAll('i[data-icon]:empty').forEach((i) => { i.innerHTML = iconSvg(i.dataset.icon); });
}

export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k in el && typeof v !== 'string') el[k] = v;
      else el.setAttribute(k, v === true ? '' : v);
    }
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

const SVGNS = 'http://www.w3.org/2000/svg';
export function s(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) el.setAttribute(k, v);
  append(el, children);
  return el;
}

export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }

// ---- formatting ---------------------------------------------------------------
export const fmt = {
  int: (n) => (n ?? 0).toLocaleString('en-GB'),
  pct: (x, d = 1) => (x == null ? '–' : `${(x * 100).toFixed(d)}%`),
  ms: (ms) => (ms < 1 ? `${(ms * 1000).toFixed(0)} µs` : ms < 1000 ? `${ms.toFixed(1)} ms` : `${(ms / 1000).toFixed(2)} s`),
  bytes: (b) => (b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(1)} MB`),
  ago: (ts) => {
    if (!ts) return 'never';
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 60) return `${Math.floor(s)}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  },
  time: (ts) => new Date(ts * 1000).toLocaleTimeString('en-GB', { hour12: false }),
  date: (ts) => new Date(ts * 1000).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }),
};

export const LEVEL_COLORS = { critical: '#ff3b5c', high: '#ffb547', medium: '#f5d547', low: '#3ee6c4' };
export const LABEL_COLORS = {
  BENIGN: '#35d49a', DoS: '#ff4d6d', PortScan: '#ffb547', BruteForce: '#c77dff',
  WebAttack: '#ff7ab6', Bot: '#5b8cff', Infiltration: '#ff7a3d',
};
export const LABEL_NAMES = {
  BENIGN: 'Normal', DoS: 'DoS', PortScan: 'Port scan', BruteForce: 'Brute force',
  WebAttack: 'Web attack', Bot: 'Botnet', Infiltration: 'Infiltration',
};

export function levelBadge(level) { return h('span', { class: `lvl ${level}` }, level); }
export function labelBadge(label) {
  const safe = Object.hasOwn(LABEL_COLORS, label) ? label : 'BENIGN';
  return h('span', { class: `lbl lbl-${safe}` }, LABEL_NAMES[label] || label);
}

export function scoreBar(score, level) {
  const span = h('span');
  span.style.width = '0%';
  span.style.background = LEVEL_COLORS[level] || '#3ee6c4';
  requestAnimationFrame(() => requestAnimationFrame(() => { span.style.width = `${score}%`; }));
  return h('div', { class: 'score' }, h('div', { class: 'bar' }, span), h('b', null, score));
}

export function skeleton(lines = 3, cls = 'line') {
  return h('div', null, Array.from({ length: lines }, (_, i) => {
    const d = h('div', { class: `skel ${cls}` });
    if (cls === 'line') d.style.width = `${90 - i * 14}%`;
    return d;
  }));
}

export function empty(iconName, title, text, action) {
  return h('div', { class: 'empty' }, icon(iconName), h('h3', null, title), h('p', null, text), action || null);
}

export function callout(kind, iconName, ...content) {
  return h('div', { class: `callout ${kind || ''}` }, icon(iconName), h('div', null, ...content));
}

export function stat(label, value, opts = {}) {
  const v = h('div', { class: 'v' }, value);
  const el = h('div', { class: `card stat ${opts.tone || ''}` },
    h('div', { class: 'k' }, opts.icon ? icon(opts.icon) : null, label), v,
    opts.sub ? h('div', { class: 'd' }, opts.sub) : null);
  el.set = (val, sub) => {
    v.textContent = val;
    if (sub != null && el.querySelector('.d')) el.querySelector('.d').textContent = sub;
  };
  return el;
}

// Animate a number from its current value to a target.
export function countTo(el, target, { dur = 600, format = fmt.int } = {}) {
  const from = Number(el.dataset.val || 0);
  el.dataset.val = target;
  if (from === target) { el.textContent = format(target); return; }
  const start = performance.now();
  const step = (now) => {
    const t = Math.min(1, (now - start) / dur);
    const e = 1 - Math.pow(1 - t, 3);
    el.textContent = format(Math.round(from + (target - from) * e));
    if (t < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

export function button(label, opts = {}) {
  const b = h('button', { class: `btn ${opts.kind || ''} ${opts.size || ''}`, type: opts.type || 'button', onclick: opts.onclick },
    opts.icon ? icon(opts.icon) : null, h('span', null, label));
  b.busy = (on, text) => {
    b.disabled = on;
    const sp = b.querySelector('.spin');
    if (on && !sp) b.prepend(h('span', { class: 'spin' }));
    if (!on && sp) sp.remove();
    if (text) b.querySelector('span:last-child').textContent = text;
  };
  return b;
}

// ---- toasts ---------------------------------------------------------------------
export function toast(title, text = '', kind = '', ms = 4500) {
  const box = document.getElementById('toasts');
  const t = h('div', { class: `toast ${kind}` },
    icon(kind === 'bad' || kind === 'attack' ? 'alert' : kind === 'ok' ? 'check' : 'info'),
    h('div', null, h('b', null, title), text ? h('span', { class: 'muted' }, text) : null));
  box.appendChild(t);
  while (box.children.length > 4) box.firstChild.remove();
  setTimeout(() => { t.classList.add('out'); setTimeout(() => t.remove(), 300); }, ms);
}

// ---- drawer ---------------------------------------------------------------------
const drawer = () => document.getElementById('drawer');
export function openDrawer(content) {
  const body = clear(document.getElementById('drawer-body'));
  body.appendChild(content);
  drawer().classList.add('open');
  drawer().setAttribute('aria-hidden', 'false');
}
export function closeDrawer() {
  drawer().classList.remove('open');
  drawer().setAttribute('aria-hidden', 'true');
}
document.addEventListener('click', (e) => { if (e.target.closest('[data-close]')) closeDrawer(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });

export function kv(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter(Boolean).flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v ?? '–')]));
}

export function download(filename, text, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h('a', { href: url, download: filename });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
