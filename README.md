# Beau's Networking Kit

A small security operations console with three parts:

- **Domain Watch**: finds look-alike domains that could be used to phish a brand
- **Traffic Analyst**: a machine-learning intrusion detector that classifies network connections
- **App Watch**: spots phishing Android apps, on Google Play or as an APK file

It started as two projects from Dylan Tombs' [*5 cyber security projects to do now*](https://dylantombs.github.io/guides/cyber/) (#1, the phishing hunter, and #3, the ML intrusion detector). I combined them into one site and added a third part for mobile phishing.

**Live demo: [beaus-networking-kit.onrender.com](https://beaus-networking-kit.onrender.com)** (free hosting, so the first visit after a quiet spell takes about a minute to wake up)

![Dashboard](docs/screenshots/dashboard.jpg)

---

## Domain Watch

Type in a domain (say `yourbank.com`) and it generates every look-alike an attacker might register: typos, swapped letters, Cyrillic characters that look like Latin ones, bit-flips, other TLDs. That's usually 1,000–2,500 names. It checks which of them actually exist, fetches the ones with websites, compares each page with the real site and gives every hit a 0–100 risk score with the reasons behind it.

Results stream in live as they're found. Domains on the watchlist are rescanned every day, and a newly registered look-alike triggers a Discord alert.

![Domain Watch scan](docs/screenshots/domain-watch.jpg)

**How it works:** [dnstwist](https://github.com/elceef/dnstwist) for the permutations → async DNS lookups with dnspython (80 at a time) → a safe page fetcher → fuzzy hashing (ppdeep) plus text similarity against the real site → scoring.

Look-alike domains are controlled by attackers, so they can point their DNS anywhere, including `127.0.0.1` or a cloud metadata address. The fetcher only connects to IP addresses it has checked are public, pins the connection to that IP (so the DNS can't change between check and connect) and re-checks every redirect.

## Traffic Analyst

Network packets are grouped into *flows* (one conversation between two machines), turned into 38 timing and size features, and classified by a random forest trained on the CICIDS2017 dataset as normal traffic or one of six attack types: DoS, port scan, brute force, web attack, botnet or infiltration.

![Traffic Analyst](docs/screenshots/traffic-analyst.jpg)

There are three ways to feed it:

| Mode | What you see |
|---|---|
| **Dataset replay** | Held-out CICIDS2017 traffic the model never trained on, with attack episodes mixed in. Each prediction is checked against the real label. |
| **My computer** | Download a small agent, run it with a one-off code from the page, and watch your own computer's connections get classified. Each visitor gets a private session. |
| **Live server traffic** | The server classifies traffic hitting itself: visitors, crawlers and the constant background of internet scanners. Needs a VPS. |

I wrote my own flow builder (`app/traffic/flows.py`) that calculates features the same way CICFlowMeter does, so live traffic is described in the same terms as the training data. You can also upload a CICFlowMeter CSV and get every row labelled.

### The honest evaluation

The headline number is easy to get and doesn't mean much on its own, so the site tests the model four ways:

| Test | Result |
|---|---|
| Random train/test split, all 76 features | 99.45% accuracy |
| Same, after removing duplicate flows (23.8% of test rows were exact copies of training rows) | 99.36% |
| Deployed model: duplicates removed, only the 38 features a live capture can reproduce | **99.55%** (macro F1 98.2%) |
| Leave one attack type out of training completely, then test on it | **1.0%** detected on average |

That last line is the important one. The model is very good at attacks it has seen and almost blind to ones it hasn't, which is why real intrusion detection combines ML with signatures, anomaly detection and people.

![Model evaluation](docs/screenshots/model-evaluation.jpg)

## App Watch

**Look-alike apps:** searches Google Play the way a victim would ("PayPal", "PayPal login", "PayPal wallet"…), works out who the real publisher is, then scores every other app on brand-name use, icon similarity (perceptual hash), login-bait wording, install count, developer contact and age.

**APK analyser:** upload an Android app and it's inspected without ever being run. It checks for:

- pretending to be a known brand (including tricks like `PayPaI` or `paypa1`)
- permission to read SMS (how one-time bank codes get stolen)
- accessibility services (can read and control the screen)
- drawing over other apps (fake login windows)
- debug or brand-new signing certificates
- hard-coded Telegram bots, raw IP addresses and throwaway domains

There's a demo button that builds a harmless fake banking app with no code in it, so you can see a full report without touching real malware.

![APK analyser](docs/screenshots/apk-analyser.jpg)

---

## Running it

You need Python 3.10+. On Windows there's a step-by-step guide in [SETUP-WINDOWS.md](SETUP-WINDOWS.md).

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python ml/train.py               # trains the model, about 30 seconds
python -m pytest -q              # 68 tests
uvicorn app.main:app --port 8000
```

Then open http://127.0.0.1:8000.

## Deploying

See [DEPLOY.md](DEPLOY.md). Two options:

- **Free on Render:** connect this repo and it builds from `render.yaml`. Everything works except live server capture.
- **A small VPS** with Docker Compose and Caddy for HTTPS: every feature, including live capture of the server's own traffic.

## Project layout

```
app/
  main.py           FastAPI app
  config.py         settings (all from environment variables)
  security.py       security headers, rate limiting, token checks
  jobs.py           background jobs streamed to the browser
  phishing/         Domain Watch: permutations, DNS, safe fetching, scoring, alerts
  traffic/          Traffic Analyst: flow builder, capture, model, live hub
  apps/             App Watch: Play Store search, APK analysis
ml/train.py         training and the four evaluation experiments
agent/              the agent visitors run on their own computer
static/             the front end (plain JavaScript, no build step)
tests/              pytest suite
deploy/             Dockerfile for hosted platforms
```

## Security

The site is built to be safe to run in public:

- strict Content-Security-Policy, and every bit of outside text (domains, page titles, app names) is inserted as plain text, never as HTML
- per-IP rate limits on scans, uploads and searches
- visitor IP addresses are shortened before they're shown
- uploaded APKs are size-capped, checked for zip bombs, never executed and deleted afterwards
- owner-only actions sit behind a token
- the container runs as a non-root user

## Ethics

Domain Watch only does what a browser does: public DNS lookups and one page load per site. The agent only records connection statistics, never packet contents, and should only be run on networks you own or are allowed to monitor. The App Watch scores are leads for a person to check, not verdicts.

## Credits

- Project ideas: Dylan Tombs, [*5 cyber security projects to do now*](https://dylantombs.github.io/guides/cyber/)
- [dnstwist](https://github.com/elceef/dnstwist) by Marcin Ulikowski
- [androguard](https://github.com/androguard/androguard) and [google-play-scraper](https://github.com/JoMingyu/google-play-scraper)
- CICIDS2017 by the Canadian Institute for Cybersecurity, University of New Brunswick. The cleaned sample is from the [Western-OC2-Lab intrusion detection repository](https://github.com/Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning).

## License

[MIT](LICENSE)
