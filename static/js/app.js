import { api } from './api.js';
import { h, clear, hydrateIcons, closeDrawer } from './ui.js';
import * as overview from './views/overview.js';
import * as domains from './views/domains.js';
import * as watch from './views/watch.js';
import * as traffic from './views/traffic.js';
import * as analyse from './views/analyse.js';
import * as model from './views/model.js';
import * as about from './views/about.js';
import * as apps from './views/apps.js';
import * as apk from './views/apk.js';

export const state = { health: null };

const ROUTES = [
  { re: /^\/?$/, view: overview, name: 'overview', crumb: ['Dashboard'] },
  { re: /^\/domains\/([\w-]+)$/, view: domains, name: 'domains', crumb: ['Domain Watch', 'Scan'] },
  { re: /^\/domains\/?$/, view: domains, name: 'domains', crumb: ['Domain Watch', 'Look-alike hunter'] },
  { re: /^\/watch\/?$/, view: watch, name: 'watch', crumb: ['Domain Watch', 'Watchlist & alerts'] },
  { re: /^\/traffic\/?$/, view: traffic, name: 'traffic', crumb: ['Traffic Analyst', 'Live traffic'] },
  { re: /^\/analyse\/?$/, view: analyse, name: 'analyse', crumb: ['Traffic Analyst', 'Analyse a capture'] },
  { re: /^\/model\/?$/, view: model, name: 'model', crumb: ['Traffic Analyst', 'Model & evaluation'] },
  { re: /^\/apps\/?$/, view: apps, name: 'apps', crumb: ['App Watch', 'Look-alike apps'] },
  { re: /^\/apk\/?$/, view: apk, name: 'apk', crumb: ['App Watch', 'APK analyser'] },
  { re: /^\/about\/?$/, view: about, name: 'about', crumb: ['Project', 'How it works'] },
];

let cleanup = null;

function route() {
  const path = location.hash.replace(/^#/, '') || '/';
  const match = ROUTES.map((r) => ({ r, m: path.match(r.re) })).find((x) => x.m);
  const { r, m } = match || { r: ROUTES[0], m: [] };
  if (cleanup) { try { cleanup(); } catch (e) { console.error(e); } }
  cleanup = null;
  closeDrawer();
  document.querySelector('.sidebar').classList.remove('open');
  document.querySelectorAll('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.route === r.name));
  const crumbs = clear(document.getElementById('crumbs'));
  r.crumb.forEach((c, i) => {
    if (i) crumbs.append(' / ');
    crumbs.append(i === r.crumb.length - 1 ? h('b', null, c) : c);
  });
  document.title = `${r.crumb[r.crumb.length - 1]} · Beau’s Networking Kit`;
  const root = clear(document.getElementById('view'));
  root.scrollTop = 0;
  const out = r.view.mount(root, m.slice(1), state);
  cleanup = typeof out === 'function' ? out : null;
  hydrateIcons(root);
}

function pill(dotClass, label, value) {
  return h('span', { class: 'pill' }, h('span', { class: `dot ${dotClass}` }), label, value ? h('b', null, value) : null);
}

function renderStatus(hl) {
  const pills = clear(document.getElementById('top-pills'));
  const foot = clear(document.getElementById('sys-status'));
  if (!hl) {
    pills.append(pill('bad', 'API', 'offline'));
    foot.append(h('div', { class: 'sys-row' }, h('span', { class: 'dot bad' }), 'API unreachable'));
    return;
  }
  const live = hl.live_capture;
  pills.append(
    pill(hl.model.loaded ? 'ok' : 'bad', 'Model', hl.model.loaded ? 'loaded' : 'missing'),
    pill(live ? 'live' : 'warn', 'Capture', live ? 'LIVE' : 'replay'),
    pill(hl.active_scans ? 'pulse' : 'ok', 'Scanner', hl.active_scans ? `${hl.active_scans} running` : 'idle'),
  );
  foot.append(
    h('div', { class: 'sys-row' }, h('span', { class: 'dot ok' }), 'API online'),
    h('div', { class: 'sys-row' }, h('span', { class: `dot ${live ? 'live' : 'warn'}` }), live ? 'Capturing server traffic' : 'Live capture off · replay mode'),
    h('div', { class: 'sys-row' }, h('span', { class: `dot ${hl.discord_alerts ? 'ok' : ''}` }), hl.discord_alerts ? 'Discord alerts on' : 'Discord alerts off'),
  );
}

async function refreshHealth() {
  try {
    state.health = await api('/api/health');
  } catch {
    state.health = null;
  }
  renderStatus(state.health);
  return state.health;
}

async function boot() {
  const lines = document.getElementById('boot-lines');
  const bar = document.getElementById('boot-bar');
  const say = (text, cls = '') => { lines.append(h('div', { class: cls }, text)); };
  const t0 = performance.now();
  say('> initialising console');
  bar.style.width = '25%';
  const hl = await refreshHealth();
  bar.style.width = '55%';
  if (!hl) {
    say('> api ............ unreachable', 'warn');
  } else {
    say('> api ............ online', 'ok');
    await new Promise((r) => setTimeout(r, 120));
    say(`> ids model ...... ${hl.model.loaded ? 'loaded' : 'missing'}`, hl.model.loaded ? 'ok' : 'warn');
    await new Promise((r) => setTimeout(r, 120));
    say(`> packet capture . ${hl.live_capture ? 'live' : 'off (dataset replay)'}`, hl.live_capture ? 'ok' : 'warn');
    await new Promise((r) => setTimeout(r, 120));
    say('> domain scanner . ready', 'ok');
    await new Promise((r) => setTimeout(r, 120));
    say('> app watch ...... ready', 'ok');
  }
  bar.style.width = '100%';
  route(); // render behind the boot screen once we know what the server offers
  const wait = Math.max(0, 1000 - (performance.now() - t0));
  await new Promise((r) => setTimeout(r, wait));
  document.getElementById('boot').classList.add('done');
}

hydrateIcons(document);
document.getElementById('menu-btn').addEventListener('click', () => document.querySelector('.sidebar').classList.toggle('open'));
window.addEventListener('hashchange', route);
boot();
setInterval(refreshHealth, 15000);
