import { api, stream, uploadWithProgress } from '../api.js';
import { h, icon, clear, fmt, toast, levelBadge, scoreBar, callout, button, kv, LEVEL_COLORS } from '../ui.js';
import { ring } from '../charts.js';

const MAX = 80 * 1024 * 1024;
const STAGES = [
  ['unpack', 'Unpack & safety checks'],
  ['manifest', 'Read the manifest'],
  ['permissions', 'Permissions & components'],
  ['certificate', 'Signing certificate'],
  ['strings', 'Embedded URLs'],
  ['verdict', 'Verdict'],
];

export function mount(root) {
  let stop = null;
  const fileInput = h('input', { type: 'file', accept: '.apk,application/vnd.android.package-archive', class: 'hidden' });
  const drop = h('label', { class: 'drop' }, fileInput, icon('file'),
    h('h3', { style: { margin: '10px 0 4px' } }, 'Drop an .apk here or click to choose'),
    h('p', { class: 'muted small' }, 'Android app package · up to 80 MB · analysed statically, never run, deleted straight after'));
  const demoBtn = button('Analyse a demo fake banking app', { icon: 'play', onclick: () => runDemo() });
  const work = h('div');
  const results = h('div');

  root.append(
    h('div', { class: 'page-head' }, h('div', null,
      h('div', { class: 'eyebrow mob' }, 'Mobile · App Watch'),
      h('h1', null, 'Is this app a phishing app?'),
      h('p', { class: 'lead' }, 'Phishing apps arrive as APK links in texts ("your parcel is held", "verify your bank"). Upload one to see what it really asks for: whether it pretends to be a known brand, reads your SMS codes, controls the screen through accessibility, draws fake login windows, and where it sends data.'))),
    h('div', { class: 'card' }, drop,
      h('div', { class: 'row wrap mt' }, demoBtn,
        h('span', { class: 'small muted' }, 'The demo builds a harmless, code-free sample that imitates a fake "PayPal" app, so you can see a full report.'))),
    h('div', { class: 'mt' }, callout('warn', 'alert', h('b', null, 'Never install an APK to "test" it. '),
      'This page only reads the file\'s structure. If you have already installed something suspicious, switch the phone to flight mode and contact your bank.')),
    work, results);

  const start = (jobId) => {
    stop && stop();
    clear(results);
    const rg = ring(118);
    rg.set(0, '0/6', 'analysing');
    const items = STAGES.map(([key, label]) => {
      const msg = h('div', { class: 'small muted' }, 'waiting');
      const el = h('div', { class: 'stage' }, h('span', { class: 'n' }), h('div', null, h('b', null, label), msg));
      return { key, el, msg };
    });
    let done = 0;
    items[0].el.classList.add('active');
    clear(work).append(h('div', { class: 'card mt scan-hero' }, rg, h('div', { class: 'stage-list' }, items.map((i) => i.el))));
    stop = stream(`/api/apps/jobs/${jobId}/events`, {
      stage: (d) => {
        const idx = items.findIndex((i) => i.key === d.stage);
        if (idx < 0) return;
        items.forEach((it, i) => {
          it.el.classList.toggle('done', i <= idx);
          it.el.classList.toggle('active', i === idx + 1);
        });
        items[idx].msg.textContent = d.msg;
        done = idx + 1;
        rg.set(done / STAGES.length, `${done}/6`, done === 6 ? 'complete' : 'analysing');
      },
      log: (d) => toast('Analyser', d.msg),
      done: (r) => {
        rg.done(true);
        rg.set(1, String(r.score), r.level);
        renderReport(results, r);
        results.scrollIntoView({ behavior: 'smooth', block: 'start' });
      },
      error: (d) => {
        rg.done(false); rg.set(1, '!', 'rejected');
        items.forEach((it) => it.el.classList.remove('active'));
        clear(results).append(h('div', { class: 'mt' }, callout('bad', 'alert', h('b', null, 'Could not analyse this file. '), d.msg)));
      },
    });
  };

  const upload = (file) => {
    if (!file) return;
    if (file.size > MAX) { toast('Too large', 'APK files up to 80 MB only.', 'bad'); return; }
    clear(results);
    const bar = h('span');
    clear(work).append(h('div', { class: 'card mt' }, h('div', { class: 'small row' }, icon('upload'), `Uploading ${file.name} (${fmt.bytes(file.size)})`),
      h('div', { class: 'progress mt' }, bar)));
    uploadWithProgress('/api/apps/apk', file, (f) => { bar.style.width = `${Math.round(f * 100)}%`; }, 'application/vnd.android.package-archive')
      .then((r) => start(r.job_id))
      .catch((e) => clear(work).append(h('div', { class: 'mt' }, callout('bad', 'alert', e.message))));
  };

  const runDemo = async () => {
    demoBtn.busy(true);
    try { start((await api('/api/apps/apk/demo', { method: 'POST' })).job_id); } catch (e) { toast('Demo failed', e.message, 'bad'); }
    demoBtn.busy(false);
  };

  fileInput.addEventListener('change', () => upload(fileInput.files[0]));
  ['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', (e) => upload(e.dataTransfer.files[0]));
  return () => stop && stop();
}

function renderReport(root, r) {
  const id = r.identity;
  const verdictText = {
    critical: 'Very likely a phishing / banking-trojan app. Do not install.',
    high: 'Strong warning signs. Treat as malicious unless proven otherwise.',
    medium: 'Some risky traits. Check where it came from before trusting it.',
    low: 'No strong phishing traits found by static analysis.',
  }[r.level];
  const verdict = h('div', { class: 'card mt verdict', style: { borderColor: LEVEL_COLORS[r.level] } },
    h('div', { class: 'row wrap', style: { gap: '18px' } },
      h('div', { class: 'big-num', style: { color: LEVEL_COLORS[r.level] } }, r.score, h('small', { class: 'muted', style: { fontSize: '16px' } }, '/100')),
      h('div', { style: { flex: 1, minWidth: '240px' } },
        h('div', { class: 'row' }, levelBadge(r.level), r.brand ? h('span', { class: 'badge' }, `claims to be ${r.brand}`) : null, r.official ? h('span', { class: 'lvl low' }, 'official package') : null),
        h('h2', { style: { marginTop: '8px' } }, verdictText),
        h('div', { class: 'mt' }, scoreBar(r.score, r.level)))),
    h('h3', { class: 'mt-l' }, 'Why'),
    r.reasons.length
      ? h('ul', { class: 'reasons mt' }, r.reasons.map((x) => h('li', { class: x.kind === 'good' ? 'good' : '' },
        h('span', { class: 'pts' }, `${x.points > 0 ? '+' : ''}${x.points}`), x.text)))
      : h('p', { class: 'muted small mt' }, 'Nothing suspicious stood out.'));

  const certs = r.certificates.length ? r.certificates.map((c) => kv([
    ['Subject', c.subject], ['Issuer', c.issuer], ['Self-signed', c.self_signed ? 'yes' : 'no'],
    ['Created', c.not_before ? `${c.not_before.slice(0, 10)} (${c.age_days} days ago)` : '–'],
    ['Key', c.key], ['SHA-256', c.sha256],
  ])) : [h('p', { class: 'muted small' }, 'No certificate found.')];

  const perms = h('div', { class: 'perm-list' },
    r.risky_permissions.sort((a, b) => b.weight - a.weight).map((p) => h('div', { class: 'perm risky' },
      h('div', { class: 'row' }, h('code', null, p.short), h('span', { class: 'badge' }, p.group)), h('div', { class: 'small muted' }, p.why))),
    r.permissions.filter((p) => !r.risky_permissions.some((x) => x.name === p)).map((p) => h('div', { class: 'perm' }, h('code', null, p.replace('android.permission.', '')))));

  const comp = r.components;
  const compRows = [
    ['Accessibility services', comp.accessibility.join(', ') || 'none'],
    ['Notification listeners', comp.notification_listener.join(', ') || 'none'],
    ['Device admin receivers', comp.device_admin.join(', ') || 'none'],
  ];

  const urlTable = r.urls.length
    ? h('div', { class: 'url-list' }, r.urls.map((u) => h('div', { class: `url-item${u.flags.length ? ' flagged' : ''}` },
      h('div', { class: 'domain-cell' }, u.host, h('small', null, u.url)),
      u.flags.length ? h('div', { class: 'row wrap', style: { gap: '6px', marginTop: '6px' } }, u.flags.map((f) => h('span', { class: 'flag-chip' }, f))) : null)))
    : h('p', { class: 'muted small', style: { padding: '0 18px 18px' } }, `No URLs beyond standard library ones (${r.url_total} total).`);

  clear(root).append(verdict,
    h('div', { class: 'grid g2 mt' },
      h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('file'), 'Identity')), kv([
        ['App name', id.label || '–'], ['Package', id.package], ['Version', id.version || '–'],
        ['Android SDK', `min ${id.min_sdk ?? '?'} · target ${id.target_sdk ?? '?'}`],
        ['Components', `${id.activities} activities · ${id.services} services · ${id.receivers} receivers`],
        ['Launcher icon', id.launcher_icon ? 'yes' : 'no (can hide itself)'],
        ['Code', `${id.dex_files.length} dex file(s) · ${id.native_libs} native libraries`],
        ['SHA-256', h('span', null, id.sha256, ' ', h('a', { href: `https://www.virustotal.com/gui/file/${id.sha256}`, target: '_blank', rel: 'noopener noreferrer' }, 'look up on VirusTotal ↗'))],
      ])),
      h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('key'), 'Signing certificate')), ...certs,
        h('p', { class: 'small muted mt' }, 'Real apps from a brand are always signed with that brand\'s long-lived release key. A debug key or a brand-new certificate on a "bank" app is a red flag.'))),
    h('div', { class: 'grid g2 mt' },
      h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('lock'), `Permissions (${r.permissions.length})`)), perms),
      h('div', { class: 'stack' },
        h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('eye'), 'Powerful components')), kv(compRows)),
        h('div', { class: 'card flush' }, h('div', { class: 'card-head', style: { padding: '16px 18px 0' } }, h('h3', null, icon('globe'), 'Where it talks to')), urlTable))));
}
