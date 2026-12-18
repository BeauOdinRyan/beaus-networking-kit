# Putting Beau's Networking Kit online

## Free option: Render (no card, no server to manage)

Everything works except the **Live server traffic** tab, which needs raw packet capture on a server you control. Domain Watch, App Watch, dataset replay, CSV upload and **My computer** all work.

1. Push this project to a GitHub repository.
2. Sign up at https://render.com with your GitHub account.
3. Click **New → Blueprint**, pick the repository and press **Apply**. Render reads `render.yaml`, builds `deploy/Dockerfile.paas` (it trains the model and runs the tests, which takes about 10 minutes the first time) and gives you an address like `https://beaus-networking-kit.onrender.com`.
4. The owner token for the Watchlist page is generated for you: Render dashboard → the service → **Environment** → `ADMIN_TOKEN`.

Free-tier limits: 512 MB RAM (the site peaks around 250 MB), it sleeps after 15 minutes without visitors and takes about a minute to wake, and scan history is lost when it restarts. Every push to GitHub redeploys automatically.

## Full option: your own server (VPS)
Live traffic capture needs a server where you control the network interface. That means a **VPS**. Serverless platforms such as Vercel, Netlify, Render and Railway don't give you raw sockets.

## 1. Get a server and a domain

- **VPS:** any provider works, for example Hetzner, DigitalOcean, Linode or Vultr. Pick Ubuntu 24.04 with 2 GB of RAM (≈ €4–6/month). Oracle Cloud's Always Free tier also works, and the image builds on ARM.
- **Domain:** buy one, or use a subdomain of one you own. Create an **A record** (for example `bnk.yourname.dev`) pointing at the server's IP.

## 2. Prepare the server

```bash
ssh root@YOUR_SERVER_IP
apt update && apt install -y docker.io docker-compose-v2 ufw git
# Firewall on the VM itself (not only the provider's panel): only SSH and web are open.
# Packet capture sees traffic *before* ufw drops it, so you still detect scans
# against closed ports while exposing nothing.
ufw allow 22/tcp && ufw allow 80/tcp && ufw allow 443/tcp && ufw --force enable
```

If your provider has its own cloud firewall, keep it permissive (or disabled) and rely on ufw. Otherwise probes to closed ports never reach the VM and the live feed misses them.

Use SSH keys only (`PasswordAuthentication no` in `/etc/ssh/sshd_config`). You'll see the brute-force attempts this blocks in your own live feed.

## 3. Deploy

```bash
git clone https://github.com/BeauOdinRyan/beaus-networking-kit.git && cd beaus-networking-kit
cp .env.example .env
nano .env        # set SITE_DOMAIN, ADMIN_TOKEN, INGEST_TOKEN, CAPTURE_IFACE (check: ip -br addr)
docker compose up -d --build
docker compose logs -f app       # look for "capturing on eth0"
```

The image build trains the model and runs the test suite, so a broken build never ships. Caddy obtains a Let's Encrypt certificate on first request.

## 4. Check it

- `https://YOUR_DOMAIN/api/health` should show `"live_capture": true`.
- Open **Live traffic** and select **Live server traffic**. Flows appear as visitors, crawlers and internet scanners reach the server. A flow is reported when its connection closes or after 10 s idle.
- Open **Watchlist**, unlock it with your `ADMIN_TOKEN` and add your own domain. Create a Discord webhook (Server settings → Integrations → Webhooks), put it in `DISCORD_WEBHOOK_URL`, restart, and use **Send test alert**.

## App Watch on a server

The APK analyser needs nothing extra. Uploads are capped at 80 MB and written to the data volume only while they are being parsed. The Play Store hunter makes outbound HTTPS requests to Google Play. Google sometimes rate-limits or blocks datacenter IP addresses; if that happens, the page shows a clear error instead of results. Results are cached for an hour to keep request volume low.

## 5. Visitors connecting their own computers

Nothing to configure. On **Live traffic → My computer**, any visitor can create a private session, download the agent (`/api/agent/bnk-agent.zip`) and run it with the one-off code the page shows. Their flows go only to their session, which is deleted after 2 hours of inactivity. Limits: 10 codes per IP per hour, 300 sessions at once, 6,000 flows per minute per session.

To feed your **own** laptop into the public **Live** channel instead, run the agent with your server's `INGEST_TOKEN`:

```bash
sudo python agent/bnk_agent.py --server https://YOUR_DOMAIN --token "$INGEST_TOKEN"
```

Only run it on networks you own or are allowed to monitor.
## Updating

```bash
git pull && docker compose up -d --build
```

Scan history and the watchlist are stored in the `bnk-data` volume and survive rebuilds.
