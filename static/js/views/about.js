import { h, icon } from '../ui.js';

export function mount(root) {
  const box = (title, items, cls = '') => h('div', { class: `box ${cls}` }, h('h4', null, title), h('ul', null, items.map((i) => h('li', null, i))));
  root.append(
    h('div', { class: 'page-head' }, h('div', null,
      h('div', { class: 'eyebrow' }, 'Project'),
      h('h1', null, 'How Beau’s Networking Kit works'),
      h('p', { class: 'lead' }, 'One FastAPI service, no front-end framework, deployable as a single Docker container on any small Linux server. It combines three parts: a phishing look-alike domain hunter (threat intelligence), a machine-learning intrusion detector (network security monitoring) and a phishing-app detector for Android (mobile threat analysis).'))),

    h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', null, icon('server'), 'Architecture')),
      h('div', { class: 'arch' },
        h('div', { class: 'box wide' }, h('h4', null, 'Browser'), h('div', { class: 'small muted' }, 'Vanilla JS single-page app · Server-Sent Events for live progress and flows · canvas charts · no third-party scripts')),
        h('div', { class: 'flowline wide' }, '▼ HTTPS (Caddy, automatic TLS) ▼'),
        box('Domain Watch', [
          'dnstwist generates permutations (homoglyph, typo, bit-flip, TLD swap…)',
          'dnspython async resolver: thousands of lookups in parallel, streamed as they finish',
          'Safe fetcher: pinned public IPs, re-checked redirects, size/time caps',
          'Similarity: fuzzy hash (ppdeep) + text shingles vs. the real site',
          'SQLite history, daily watchlist rescans, Discord webhook alerts',
        ]),
        box('Traffic Analyst', [
          'Scapy sniffer on the server\'s own network interface',
          'Own CICFlowMeter-compatible flow builder (38 features)',
          'scikit-learn random forest trained on CICIDS2017',
          'Hub classifies in batches and streams to every open tab',
          'Dataset replay channel with ground truth; CSV upload; optional laptop agent',
        ], 'blue'),
        box('App Watch', [
          'google-play-scraper searches Play like a victim would (brand + login / app / wallet / support)',
          'Official publisher identified; every other app scored on name use, icon dHash similarity, bait words, installs, contact, age',
          'APK upload: zip-bomb checks, then androguard reads the binary manifest; nothing is ever executed',
          'Permissions, accessibility / device-admin / notification services, signing certificate, embedded URLs',
          'Brand-impersonation check against official package names, with look-alike character folding',
        ], 'mob'))),

    h('div', { class: 'grid g2 mt' },
      h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('pulse'), 'Making the traffic module genuinely live')),
        h('p', { class: 'small muted' }, 'A website cannot sniff its visitors\' networks, so the live feed watches the one network it legitimately owns: the server itself. Every public IP receives a steady stream of real traffic (visitors, search crawlers and a constant background of internet-wide port scanners and SSH brute-force bots), so the feed shows real-world flows classified in real time.'),
        h('p', { class: 'small muted' }, 'The optional agent (agent/bnk_agent.py) runs the same flow builder on your own laptop and pushes flows to the site with a token, for demos on a home network.'),
        h('p', { class: 'small muted' }, 'Honest caveat, shown in the UI: the model learned from a 2017 lab network, so real internet traffic is "out of distribution". Live labels are hints for a human, not verdicts.')),
      h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('shield'), 'Security of the site itself')),
        h('ul', { class: 'reasons' }, [
          'SSRF-safe fetching: attacker-controlled DNS cannot make the server request 127.0.0.1, 10.0.0.0/8 or cloud metadata. IPs are checked and pinned (no DNS-rebinding window); every redirect is re-validated.',
          'Strict Content-Security-Policy (scripts only from this origin), no-sniff, no framing, no referrer.',
          'All untrusted text (domains, page titles, CSV labels) rendered as text nodes, never HTML.',
          'Per-IP rate limits and a global concurrency cap on scans and uploads.',
          'Visitor IPs truncated (/16) before they ever reach a browser; packet payloads are never stored.',
          'Uploaded APKs are streamed to disk with a size cap, parsed statically and deleted as soon as the report is built.',
          'Owner-only actions behind a bearer token (constant-time compare); webhook URL only from server config.',
          'Runs as a non-root user with only CAP_NET_RAW for capture.',
        ].map((t) => h('li', null, t))))),

    h('div', { class: 'grid g2 mt' },
      h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('alert'), 'Ethics & scope')),
        h('p', { class: 'small muted' }, 'Domain Watch only reads public DNS and fetches public web pages once, the same as any browser. It does not probe, attack or submit anything to the sites it finds. The traffic module only observes traffic addressed to this server. App Watch reads public Play Store listings at a gentle rate (results cached for an hour) and never runs uploaded apps. Any testing of the IDS should target infrastructure you own.')),
      h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', null, icon('info'), 'Credits')),
        h('p', { class: 'small muted' }, 'dnstwist by Marcin Ulikowski. androguard and google-play-scraper for App Watch. CICIDS2017 by the Canadian Institute for Cybersecurity (UNB); cleaned 56k-flow sample from the Western-OC2-Lab intrusion-detection repository. Project ideas from Dylan Tombs\' "5 cyber security projects to do now".'))),
  );
}
