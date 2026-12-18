// Small dependency-free charts (canvas + DOM).
import { h, s, fmt } from './ui.js';

function setupCanvas(canvas, height) {
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || canvas.parentElement.clientWidth || 300;
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(height * dpr);
  canvas.style.height = `${height}px`;
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, w, h: height };
}

/** Stacked bars over time: [{t, normal, attack}] in fixed buckets. */
export class Timeline {
  constructor(canvas, { height = 170, buckets = 60, bucketS = 10 } = {}) {
    this.canvas = canvas;
    this.height = height;
    this.buckets = buckets;
    this.bucketS = bucketS;
    this.data = [];
    this.shown = new Map(); // t -> {normal, attack} eased
    this.raf = null;
    this.ro = new ResizeObserver(() => this.draw());
    this.ro.observe(canvas);
  }
  update(timeline) { this.data = timeline || []; this.animate(); }
  animate() {
    cancelAnimationFrame(this.raf);
    const tick = () => {
      let moving = false;
      for (const b of this.data) {
        const cur = this.shown.get(b.t) || { normal: 0, attack: 0 };
        for (const k of ['normal', 'attack']) {
          const d = b[k] - cur[k];
          if (Math.abs(d) > 0.05) { cur[k] += d * 0.2; moving = true; } else cur[k] = b[k];
        }
        this.shown.set(b.t, cur);
      }
      this.draw();
      if (moving) this.raf = requestAnimationFrame(tick);
    };
    tick();
  }
  draw() {
    const { ctx, w, h: H } = setupCanvas(this.canvas, this.height);
    const pad = { l: 34, r: 6, t: 10, b: 20 };
    const iw = w - pad.l - pad.r;
    const ih = H - pad.t - pad.b;
    const now = Math.floor(Date.now() / 1000 / this.bucketS) * this.bucketS;
    const start = now - (this.buckets - 1) * this.bucketS;
    const byT = new Map(this.data.map((b) => [b.t, this.shown.get(b.t) || b]));
    let max = 4;
    for (const b of byT.values()) max = Math.max(max, b.normal + b.attack);
    max = Math.ceil(max * 1.15);

    ctx.font = '10px ui-monospace, Consolas, monospace';
    ctx.fillStyle = '#56637a';
    ctx.strokeStyle = 'rgba(38,52,75,.6)';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 3; i++) {
      const y = pad.t + ih - (ih * i) / 3;
      ctx.beginPath(); ctx.moveTo(pad.l, y + 0.5); ctx.lineTo(w - pad.r, y + 0.5); ctx.stroke();
      ctx.fillText(String(Math.round((max * i) / 3)), 4, y + 3);
    }
    const bw = iw / this.buckets;
    for (let i = 0; i < this.buckets; i++) {
      const t = start + i * this.bucketS;
      const b = byT.get(t);
      if (!b) continue;
      const x = pad.l + i * bw + 1;
      const hn = (b.normal / max) * ih;
      const ha = (b.attack / max) * ih;
      ctx.fillStyle = 'rgba(53,212,154,.55)';
      ctx.fillRect(x, pad.t + ih - hn, Math.max(1, bw - 2), hn);
      if (ha > 0) {
        ctx.fillStyle = '#ff4d6d';
        ctx.shadowColor = 'rgba(255,77,109,.6)'; ctx.shadowBlur = 8;
        ctx.fillRect(x, pad.t + ih - hn - ha, Math.max(1, bw - 2), ha);
        ctx.shadowBlur = 0;
      }
    }
    ctx.fillStyle = '#56637a';
    ctx.fillText('-10 min', pad.l, H - 4);
    const nowLbl = 'now';
    ctx.fillText(nowLbl, w - pad.r - ctx.measureText(nowLbl).width, H - 4);
  }
  destroy() { cancelAnimationFrame(this.raf); this.ro.disconnect(); }
}

/** Animated horizontal bar list. items: [{name, value, color, label?}] */
export function barList(items, { max, format = fmt.int, nameEl } = {}) {
  const m = max ?? Math.max(1, ...items.map((i) => i.value));
  return h('div', { class: 'bars' }, items.map((it) => {
    const span = h('span');
    span.style.background = it.color || 'var(--accent)';
    requestAnimationFrame(() => requestAnimationFrame(() => { span.style.width = `${Math.max(0, (it.value / m) * 100)}%`; }));
    return h('div', { class: 'bar-row' },
      h('div', { class: 'name', title: it.name }, nameEl ? nameEl(it) : it.name),
      h('div', { class: 'track' }, span),
      h('div', { class: 'val' }, it.label ?? format(it.value)));
  }));
}

/** Circular progress ring. Returns element with .set(fraction, big, small). */
export function ring(size = 132) {
  const r = 56;
  const c = 2 * Math.PI * r;
  const fill = s('circle', { class: 'fill', cx: 64, cy: 64, r, fill: 'none', 'stroke-width': 8, 'stroke-dasharray': c, 'stroke-dashoffset': c });
  const big = h('b', null, '0%');
  const small = h('small', null, 'starting');
  const el = h('div', { class: 'ring busy' },
    s('svg', { viewBox: '0 0 128 128' }, s('circle', { class: 'track', cx: 64, cy: 64, r, fill: 'none', 'stroke-width': 8 }), fill),
    h('div', { class: 'center' }, h('div', null, big, small)));
  el.style.width = el.style.height = `${size}px`;
  el.set = (frac, bigText, smallText) => {
    fill.setAttribute('stroke-dashoffset', String(c * (1 - Math.max(0, Math.min(1, frac)))));
    if (bigText != null) big.textContent = bigText;
    if (smallText != null) small.textContent = smallText;
  };
  el.done = (ok = true) => { el.classList.remove('busy'); if (!ok) fill.style.stroke = 'var(--danger)'; };
  return el;
}

/** Tiny sparkline canvas from a number array. */
export function sparkline(canvas, values, color = '#3ee6c4', height = 46) {
  const { ctx, w, h: H } = setupCanvas(canvas, height);
  if (!values.length) return;
  const max = Math.max(1, ...values);
  const step = w / Math.max(1, values.length - 1);
  const grad = ctx.createLinearGradient(0, 0, 0, H);
  grad.addColorStop(0, color + '55');
  grad.addColorStop(1, color + '00');
  ctx.beginPath();
  values.forEach((v, i) => {
    const x = i * step;
    const y = H - 3 - (v / max) * (H - 8);
    i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
  });
  ctx.strokeStyle = color; ctx.lineWidth = 1.6; ctx.stroke();
  ctx.lineTo(w, H); ctx.lineTo(0, H); ctx.closePath();
  ctx.fillStyle = grad; ctx.fill();
}
