import { api, stream } from '../api.js';
import {
  h, icon, clear, fmt, toast, labelBadge, skeleton, callout, openDrawer, kv, countTo, button,
  LABEL_COLORS, LABEL_NAMES,
} from '../ui.js';
import { Timeline, barList } from '../charts.js';

const MAX_ROWS = 80;
const CH_KEY = 'bnk.channel';
const SESSION_KEY = 'bnk.session';

const loadSession = () => { try { return JSON.parse(localStorage.getItem(SESSION_KEY)) || null; } catch { return null; } };
const saveSession = (s) => (s ? localStorage.setItem(SESSION_KEY, JSON.stringify({ id: s.id, token: s.token })) : localStorage.removeItem(SESSION_KEY));

export function mount(root) {
  let stop = null;
  let timeline = null;
  let disposed = false;
  root.append(h('div', { class: 'card' }, skeleton(2)), h('div', { class: 'grid g4 mt' }, [1, 2, 3, 4].map(() => h('div', { class: 'card' }, skeleton(2)))));

  api('/api/traffic/status').then((status) => {
    if (disposed) return;
    clear(root);
    const liveOn = status.live.enabled || status.channels.live.total > 0 || status.live.agent_ingest;
    let channel = localStorage.getItem(CH_KEY) || (status.live.enabled ? 'live' : 'replay');
    if (channel === 'live' && !liveOn) channel = 'replay';
    const ui = build(root, status, liveOn);
    const start = (ch) => {
      channel = ch;
      localStorage.setItem(CH_KEY, ch);
      stop && stop();
      timeline && timeline.destroy();
      timeline = ui.reset(ch);
      stop = ch === 'mine' ? mine(ui, timeline) : connect(ch, ch, ui, timeline);
    };
    ui.onSwitch = start;
    start(channel);
  }).catch((e) => {
    clear(root).append(h('div', { class: 'card' }, callout('bad', 'alert', h('b', null, 'Traffic API unavailable. '), e.message)));
  });
  return () => { disposed = true; stop && stop(); timeline && timeline.destroy(); };
}

function build(root, status, liveOn) {
  const ui = {};
  const seg = h('div', { class: 'seg', role: 'tablist' });
  const btnLive = h('button', { onclick: () => ui.onSwitch('live'), disabled: !liveOn }, h('span', { class: 'dot live' }), 'Live server traffic');
  const btnReplay = h('button', { onclick: () => ui.onSwitch('replay') }, icon('play'), 'Dataset replay');
  const btnMine = h('button', { onclick: () => ui.onSwitch('mine') }, icon('wifi'), 'My computer');
  seg.append(btnReplay, btnMine, btnLive);
  const connPill = h('span', { class: 'pill' }, h('span', { class: 'dot' }), 'connecting');

  root.append(h('div', { class: 'page-head' },
    h('div', null, h('div', { class: 'eyebrow' }, 'Inside · Traffic Analyst'),
      h('h1', null, 'Every connection, classified as it happens'),
      h('p', { class: 'lead' }, 'Packets are grouped into flows (one conversation between two endpoints), turned into 38 timing and size features, and classified by a random forest trained on CICIDS2017: normal, DoS, port scan, brute force, web attack, botnet or infiltration.')),
    h('div', { class: 'actions' }, connPill)));

  ui.banner = h('div');
  root.append(h('div', { class: 'row wrap' }, seg, h('div', { style: { flex: 1 } }), ui.banner));
  root.append(howTo());
  ui.setup = h('div');
  root.append(ui.setup);

  const tile = (label, ic, tone) => {
    const v = h('div', { class: 'v' }, '0');
    const d = h('div', { class: 'd' }, ' ');
    return { el: h('div', { class: `card stat ${tone || ''}` }, h('div', { class: 'k' }, icon(ic), label), v, d), v, d };
  };
  ui.tTotal = tile('Flows classified', 'pulse');
  ui.tRate = tile('Flows / minute', 'zap', 'accent');
  ui.tAlerts = tile('Attack alerts', 'alert', 'bad');
  ui.tAcc = tile('Accuracy so far', 'check');
  root.append(h('div', { class: 'grid g4 mt' }, ui.tTotal.el, ui.tRate.el, ui.tAlerts.el, ui.tAcc.el));

  ui.episode = h('div', { class: 'mt hidden' });
  root.append(ui.episode);

  ui.canvas = h('canvas', { class: 'chart' });
  ui.dist = h('div', null, skeleton(5));
  root.append(h('div', { class: 'grid g-main mt' },
    h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('pulse'), 'Flows over the last 10 minutes'), h('div', { class: 'spacer' }),
      h('span', { class: 'small muted row' }, h('span', { class: 'dot ok' }), 'normal', h('span', { class: 'dot bad' }), 'attack')), ui.canvas),
    h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('grid'), 'By predicted class')), ui.dist)));

  ui.tbody = h('tbody');
  ui.truthTh = h('th', null, 'Truth');
  ui.feedNote = h('span', { class: 'small muted' });
  root.append(h('div', { class: 'card flush mt' },
    h('div', { class: 'card-head', style: { padding: '16px 18px 4px' } }, h('h3', null, icon('server'), 'Live feed'), h('div', { class: 'spacer' }), ui.feedNote),
    h('div', { class: 'feed' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Time'), h('th', null, 'Source → destination'), h('th', { class: 'num' }, 'Pkts'), h('th', { class: 'num' }, 'Duration'), h('th', null, 'Prediction'), h('th', null, 'Confidence'), ui.truthTh)),
      ui.tbody))));

  ui.conn = (st) => {
    const map = { open: ['ok', 'streaming'], connecting: ['pulse', 'connecting'], reconnecting: ['warn', 'reconnecting…'], closed: ['bad', 'closed'] };
    const [cls, text] = map[st] || ['', st];
    clear(connPill).append(h('span', { class: `dot ${cls}` }), text);
  };

  ui.reset = (ch) => {
    btnLive.classList.toggle('on', ch === 'live');
    btnReplay.classList.toggle('on', ch === 'replay');
    btnMine.classList.toggle('on', ch === 'mine');
    clear(ui.setup);
    clear(ui.tbody);
    ui.correct = 0; ui.judged = 0;
    ui.truthTh.classList.toggle('hidden', ch !== 'replay');
    ui.tAcc.el.classList.toggle('hidden', false);
    [ui.tTotal, ui.tRate, ui.tAlerts, ui.tAcc].forEach((t) => { t.v.dataset.val = 0; t.v.textContent = '0'; });
    clear(ui.banner);
    if (ch === 'mine') {
      ui.feedNote.textContent = 'Flows from your own computer. Private to this browser.';
      ui.tAcc.v.textContent = 'n/a';
      ui.tAcc.d.textContent = 'no ground truth for real traffic';
    } else if (ch === 'live') {
      ui.banner.append(h('span', { class: 'pill' }, h('span', { class: 'dot live' }),
        status.live.enabled ? `Capturing on ${status.live.iface}` : 'Agent flows only'));
      ui.feedNote.textContent = 'Real packets reaching this server. Addresses are truncated for privacy.';
      ui.tAcc.v.textContent = 'n/a';
      ui.tAcc.d.textContent = 'no ground truth for real traffic';
    } else {
      ui.banner.append(h('span', { class: 'pill' }, icon('file'), 'Held-out CICIDS2017 test flows (never seen in training)'));
      ui.feedNote.textContent = 'Replayed lab traffic with attack episodes. Prediction vs. true label is shown.';
    }
    clear(ui.dist).append(skeleton(5));
    return new Timeline(ui.canvas, { height: 190 });
  };
  return ui;
}

function connect(streamName, ch, ui, timeline, extra = {}) {
  let lastEpisodeToast = 0;
  const addRow = (ev, animate) => {
    const tr = h('tr', { class: `clickable ${ev.alert ? 'alert' : ''} ${animate ? 'enter' : ''}`, onclick: () => openDrawer(flowDetail(ev, ch)) },
      h('td', { class: 'mono small muted' }, fmt.time(ev.ts)),
      h('td', { class: 'ep' }, h('span', { class: 'faint' }, `${ev.proto} `), `${ev.src}:${ev.sport}`, h('span', { class: 'faint' }, ' → '), `${ev.dst}:${ev.dport}`),
      h('td', { class: 'num' }, fmt.int(ev.packets)),
      h('td', { class: 'num small' }, fmt.ms(ev.duration_ms)),
      h('td', null, labelBadge(ev.label)),
      h('td', null, confBar(ev.confidence)),
      ch === 'replay' ? h('td', null, ev.correct ? h('span', { class: 'tick', title: `True label: ${ev.truth}` }, '✓') : h('span', { class: 'row' }, h('span', { class: 'cross' }, '✗'), labelBadge(ev.truth))) : null);
    ui.tbody.prepend(tr);
    while (ui.tbody.children.length > MAX_ROWS) ui.tbody.lastChild.remove();
    if (ch === 'replay' && ev.truth) {
      ui.judged += 1;
      if (ev.correct) ui.correct += 1;
      ui.tAcc.v.textContent = fmt.pct(ui.correct / ui.judged);
      ui.tAcc.d.textContent = `${fmt.int(ui.correct)} of ${fmt.int(ui.judged)} flows this session`;
    }
  };
  const renderStats = (st) => {
    countTo(ui.tTotal.v, st.total);
    countTo(ui.tRate.v, st.per_min);
    countTo(ui.tAlerts.v, st.alerts);
    ui.tTotal.d.textContent = `since ${fmt.time(st.since)}`;
    ui.tRate.d.textContent = 'last 60 seconds';
    ui.tAlerts.d.textContent = st.total ? `${fmt.pct(st.alerts / st.total)} of flows` : ' ';
    timeline.update(st.timeline);
    const entries = Object.keys(LABEL_COLORS).map((k) => ({ name: LABEL_NAMES[k], value: st.by_label[k] || 0, color: LABEL_COLORS[k], key: k }));
    clear(ui.dist).append(st.total ? barList(entries.filter((e) => e.value || e.key === 'BENIGN'), { nameEl: (it) => labelBadge(it.key) })
      : h('p', { class: 'muted small' }, ch !== 'replay' ? 'Waiting for the first flow to finish… (a flow is reported when its connection closes or goes idle)' : 'Starting replay…'));
  };

  return stream(`/api/traffic/stream?channel=${encodeURIComponent(streamName)}`, {
    ...extra,
    snapshot: (d) => {
      clear(ui.tbody);
      if (!d.recent.length) {
        ui.tbody.append(h('tr', null, h('td', { colspan: 7 }, h('div', { class: 'empty' }, h('div', { class: 'progress indet' }, h('span')),
          h('p', { class: 'small mt' }, ch === 'replay' ? 'Loading replay flows…' : ch === 'mine' ? 'Waiting for your agent to send flows…' : 'Listening on the network interface…')))));
      }
      d.recent.forEach((ev) => addRow(ev, false));
      renderStats(d.stats);
    },
    flow: (ev) => {
      const placeholder = ui.tbody.querySelector('td[colspan]');
      if (placeholder) placeholder.parentElement.remove();
      addRow(ev, true);
      if (ev.alert && ch !== 'replay' && Date.now() - (ui.lastToast || 0) > 6000 && (ui.lastToast = Date.now())) toast(`${LABEL_NAMES[ev.label] || ev.label} detected`, `${ev.src} → port ${ev.dport} (${fmt.pct(ev.confidence, 0)} confidence)`, 'attack', 5000);
    },
    stats: renderStats,
    episode: (d) => {
      clear(ui.episode).append(h('div', { class: 'episode' }, h('span', { class: 'dot live' }),
        h('b', null, `${LABEL_NAMES[d.label] || d.label} episode`), h('span', { class: 'muted' }, ` from ${d.attacker}: ${d.flows} malicious flows incoming. Watch whether the model catches them.`)));
      ui.episode.classList.remove('hidden');
      clearTimeout(ui.epTimer);
      ui.epTimer = setTimeout(() => ui.episode.classList.add('hidden'), 9000);
      if (Date.now() - lastEpisodeToast > 20000) {
        lastEpisodeToast = Date.now();
        toast('Attack episode started', `${LABEL_NAMES[d.label] || d.label} from ${d.attacker}`, 'attack', 4000);
      }
    },
  }, ui.conn);
}

function confBar(c) {
  const span = h('span');
  span.style.width = `${Math.round(c * 100)}%`;
  span.style.background = c >= 0.9 ? 'var(--accent)' : c >= 0.6 ? 'var(--accent-2)' : 'var(--warn)';
  return h('div', { class: 'conf' }, h('div', { class: 'bar' }, span), h('span', { class: 'small' }, fmt.pct(c, 0)));
}

function flowDetail(ev, ch) {
  const f = ev.features || {};
  return h('div', null,
    h('div', { class: 'eyebrow' }, ch === 'replay' ? 'Replayed flow' : ch === 'mine' ? 'Flow from your computer' : 'Live flow'),
    h('h2', { style: { margin: '6px 0 12px' } }, `${ev.proto} ${ev.src}:${ev.sport} → ${ev.dst}:${ev.dport}`),
    h('div', { class: 'row' }, labelBadge(ev.label), h('span', { class: 'muted' }, `${fmt.pct(ev.confidence)} confidence`)),
    ev.truth ? h('div', { class: 'mt' }, callout(ev.correct ? 'ok' : 'bad', ev.correct ? 'check' : 'alert',
      ev.correct ? 'Correct: ' : 'Wrong: ', 'the true label is ', labelBadge(ev.truth))) : null,
    h('h3', { class: 'mt-l' }, 'Class probabilities'),
    h('div', { class: 'mt' }, barList(ev.top.map(([k, p]) => ({ name: LABEL_NAMES[k] || k, value: p, color: LABEL_COLORS[k], key: k })), { max: 1, format: (v) => fmt.pct(v), nameEl: (it) => labelBadge(it.key) })),
    h('h3', { class: 'mt-l' }, 'Key features'),
    h('div', { class: 'mt' }, kv([
      ['Duration', fmt.ms((f['Flow Duration'] || 0) / 1000)],
      ['Packets fwd / bwd', `${f['Total Fwd Packets'] ?? 0} / ${f['Total Backward Packets'] ?? 0}`],
      ['Payload fwd / bwd', `${fmt.bytes(f['Total Length of Fwd Packets'] || 0)} / ${fmt.bytes(f['Total Length of Bwd Packets'] || 0)}`],
      ['Largest fwd packet', fmt.bytes(f['Fwd Packet Length Max'] || 0)],
      ['Mean gap between packets', fmt.ms((f['Flow IAT Mean'] || 0) / 1000)],
      ['Packets / second', (f['Flow Packets/s'] || 0).toFixed(1)],
      ['Initial TCP window fwd / bwd', `${f['Init_Win_bytes_forward']} / ${f['Init_Win_bytes_backward']}`],
      ['Ended by', ev.end || '–'],
    ])),
    ch !== 'replay' ? h('div', { class: 'mt-l' }, callout('warn', 'info', 'This model learned from a 2017 lab network. Real internet traffic looks different, so treat live labels as hints that need checking, not verdicts. The ', h('a', { href: '#/model' }, 'evaluation page'), ' explains why.')) : null,
  );
}

// ---- instructions --------------------------------------------------------------------
function howTo() {
  const item = (ic, title, text) => h('div', { class: 'howto-item' }, h('div', { class: 'howto-ic' }, icon(ic)), h('div', null, h('b', null, title), h('p', null, text)));
  return h('details', { class: 'card howto mt' },
    h('summary', null, icon('info'), h('b', null, 'How to use this page'), h('span', { class: 'small muted' }, 'three ways to feed the detector')),
    h('div', { class: 'grid g3 mt' },
      item('play', 'Dataset replay', 'Watch held-out CICIDS2017 lab traffic with real attacks mixed in. Every prediction is checked against the true label, so you can see how accurate the model is. Nothing to install.'),
      item('wifi', 'My computer', 'See your own computer\'s connections classified live. Download a small agent, run it with the one-off code this page gives you, and browse as normal. Only you can see your session.'),
      item('server', 'Live server traffic', 'Real traffic reaching the server that hosts this site: visitors, crawlers and internet scanners. Available when the owner has enabled capture on the server.')),
    h('p', { class: 'small muted mt' }, 'Click any row in the feed to see why the model chose that label. A flow is one conversation between two endpoints; it is reported when the connection closes or has been idle for 10 seconds.'));
}

function copyBox(text) {
  const btn = h('button', { class: 'btn sm', type: 'button', onclick: async () => {
    try { await navigator.clipboard.writeText(text); btn.lastChild.textContent = 'Copied'; setTimeout(() => { btn.lastChild.textContent = 'Copy'; }, 1500); }
    catch { toast('Copy failed', 'Select the text and copy it manually.', 'bad'); }
  } }, icon('check'), h('span', null, 'Copy'));
  return h('div', { class: 'cmd' }, h('code', null, text), btn);
}

// ---- "My computer": private visitor session ---------------------------------------------
function mine(ui, timeline) {
  let stop = null;
  let disposed = false;
  const status = h('span', { class: 'pill' }, h('span', { class: 'dot pulse' }), 'checking…');

  const setStatus = (info) => {
    const [cls, text] = info.connected
      ? ['live', `Agent connected${info.agent ? ` · ${info.agent}` : ''} · ${fmt.int(info.flows)} flows`]
      : info.flows ? ['warn', `Agent offline · ${fmt.int(info.flows)} flows received`] : ['warn', 'Waiting for the agent…'];
    clear(status).append(h('span', { class: `dot ${cls}` }), text);
  };

  const create = async (btn) => {
    btn?.busy(true);
    try {
      const old = loadSession();
      if (old) api(`/api/traffic/sessions/${old.id}`, { method: 'DELETE' }).catch(() => {});
      const s = await api('/api/traffic/sessions', { method: 'POST' });
      saveSession(s);
      begin(s);
    } catch (e) {
      toast('Could not create a code', e.message, 'bad');
      btn?.busy(false);
    }
  };

  const end = async () => {
    const s = loadSession();
    stop && stop();
    if (s) await api(`/api/traffic/sessions/${s.id}`, { method: 'DELETE' }).catch(() => {});
    saveSession(null);
    toast('Session ended', 'Your agent will stop sending. Close it with Ctrl+C.', 'ok');
    intro();
  };

  const intro = () => {
    ui.conn('idle');
    const go = button('Create my connection code', { icon: 'key', kind: 'primary', onclick: () => create(go) });
    clear(ui.setup).append(h('div', { class: 'card mt setup' },
      h('div', { class: 'card-head' }, h('h3', null, icon('wifi'), 'Watch your own computer\'s traffic')),
      h('p', { class: 'muted' }, 'A website can\'t see your network by itself, so this uses a small open-source agent that runs on your computer, records connection statistics and sends them here to be classified. You get a private, temporary session: nobody else can see it.'),
      steps(null),
      h('div', { class: 'row wrap mt' }, go, h('span', { class: 'small muted' }, 'Gives you a one-off code for the agent. It expires after 2 hours without activity.')),
      privacy()));
  };

  const begin = (s) => {
    clear(ui.setup).append(h('div', { class: 'card mt setup' },
      h('div', { class: 'card-head' }, h('h3', null, icon('wifi'), 'Connect your computer'), h('div', { class: 'spacer' }), status),
      steps(s),
      h('div', { class: 'row wrap mt' },
        button('New code', { icon: 'refresh', size: 'sm', onclick: () => create() }),
        button('End session', { icon: 'x', size: 'sm', kind: 'ghost', onclick: end })),
      privacy()));
    stop && stop();
    stop = connect(`s-${s.id}`, 'mine', ui, timeline, {
      session: setStatus,
      ended: () => { saveSession(null); toast('Session expired', 'Create a new code to continue.'); intro(); },
    });
    api(`/api/traffic/sessions/${s.id}`).then(setStatus).catch(() => {});
  };

  const s = loadSession();
  if (!s) intro();
  else {
    api(`/api/traffic/sessions/${s.id}`).then(() => { if (!disposed) begin(s); })
      .catch(() => { saveSession(null); if (!disposed) intro(); });
  }
  return () => { disposed = true; stop && stop(); };
}

function steps(s) {
  const origin = location.origin;
  const token = s ? s.token : '<your code>';
  const win = `python agent\\bnk_agent.py --server ${origin} --token ${token}`;
  const nix = `sudo python3 agent/bnk_agent.py --server ${origin} --token ${token}`;
  const li = (n, title, ...body) => h('li', null, h('span', { class: 'n' }, n), h('div', null, h('b', null, title), ...body));
  return h('ol', { class: 'setup-steps' },
    li(1, 'Install Python 3.10 or newer', h('p', null, 'From ', h('a', { href: 'https://www.python.org/downloads/', target: '_blank', rel: 'noopener noreferrer' }, 'python.org'), '. On Windows, tick “Add python.exe to PATH” in the installer.')),
    li(2, 'Windows only: install Npcap', h('p', null, 'The packet-capture driver Wireshark uses: ', h('a', { href: 'https://npcap.com/#download', target: '_blank', rel: 'noopener noreferrer' }, 'npcap.com'), '. Keep the default options. macOS and Linux need nothing extra.')),
    li(3, 'Download the agent and unzip it', h('p', null, h('a', { class: 'btn sm', href: '/api/agent/bnk-agent.zip', download: '' }, icon('download'), 'bnk-agent.zip'), ' ', h('span', { class: 'muted' }, 'Plain Python source you can read before running it.'))),
    li(4, 'Open a terminal in the unzipped bnk-agent folder and install its two libraries',
      h('p', null, 'Windows: right-click Start → “Terminal (Admin)”, then ', h('code', null, 'cd'), ' into the folder. macOS/Linux: any terminal.'),
      copyBox('pip install -r requirements.txt')),
    li(5, 'Start the agent with your code',
      s ? h('div', null, h('div', { class: 'small muted' }, 'Windows (Administrator terminal):'), copyBox(win),
        h('div', { class: 'small muted mt' }, 'macOS / Linux:'), copyBox(nix))
        : h('p', null, 'Press “Create my connection code” below and the exact command appears here.')),
    li(6, 'Browse as normal', h('p', null, 'Flows appear in the feed below within about 10–20 seconds (a flow is reported once its connection ends or goes quiet). Press Ctrl+C in the terminal to stop.')));
}

function privacy() {
  return h('div', { class: 'mt' }, callout('', 'lock', h('b', null, 'What gets sent: '),
    'for each connection, the addresses, ports, packet counts, sizes and timings. Never what is inside the packets (no page contents, passwords or messages). Flows are kept in memory for your session only. Only run the agent on a network you own or are allowed to monitor.'));
}
