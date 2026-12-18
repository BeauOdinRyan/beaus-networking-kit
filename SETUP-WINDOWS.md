# Setting up Beau's Networking Kit on a Windows PC

This guide runs the whole site on your own PC, then connects your PC's network traffic to it.
It takes about 15 minutes. Use **PowerShell** for every command.

## Part 1: run the site

### 1. Install Python 3.12

Download it from https://www.python.org/downloads/ and run the installer.
On the first screen, tick **"Add python.exe to PATH"**, then click **Install Now**.

Close and reopen PowerShell, then check it worked:

```powershell
python --version
```

### 2. Open the project folder

```powershell
cd "C:\path\to\beaus-networking-kit"
```

(Replace the path with wherever the project folder is. Tip: in File Explorer, Shift + right-click the folder → **Copy as path**.)

### 3. Create a virtual environment and install the libraries

```powershell
python -m venv .venv
```

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell says running scripts is disabled, run this once, then activate again:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

```powershell
pip install -r requirements.txt
```

> If pip fails with an error about a path being too long, either enable long paths
> (Settings → System → For developers → **Enable long paths**) or put the project in a short folder such as `C:\bnk`.

### 4. Train the model (once, about 30 seconds)

```powershell
python ml/train.py
```

This writes `models/ids_model.joblib` and the evaluation results.

### 5. Optional: run the tests

```powershell
python -m pytest -q
```

### 6. Start the site

```powershell
uvicorn app.main:app --port 8000
```

Open **http://127.0.0.1:8000** in your browser. Leave this PowerShell window open while you use the site; press Ctrl+C to stop it.

Everything works at this point except live capture: Domain Watch, App Watch, dataset replay,
CSV analysis and the model page.

## Part 2: watch your PC's own traffic

### 7. Install Npcap

Download it from https://npcap.com/#download and install it with the default options. This is the
capture driver Wireshark uses; Windows has no built-in way for programs to read network packets.

### 8. Get a connection code

On the site, open **Live traffic → My computer** and click **Create my connection code**.
The page shows the exact command for the next step, with your code already filled in.

### 9. Run the agent in an Administrator terminal

Packet capture needs admin rights. Right-click **Start → Terminal (Admin)**, then:

```powershell
cd "C:\path\to\beaus-networking-kit"
```

```powershell
.\.venv\Scripts\Activate.ps1
```

Paste the command from the site. It looks like this:

```powershell
python agent\bnk_agent.py --server http://127.0.0.1:8000 --token bnk_XXXXXXXX
```

You should see `Connected. Capturing on the default interface…`, and the page should say
**Agent connected**. Browse a few websites and the flows appear in the feed within 10 to 20 seconds.

If the agent picks the wrong network adapter (for example a VPN or virtual adapter), list them and pick one:

```powershell
python agent\bnk_agent.py --list
```

```powershell
python agent\bnk_agent.py --server http://127.0.0.1:8000 --token bnk_XXXXXXXX --iface "Wi-Fi"
```

### Optional: let the server capture by itself

Instead of the agent, the site can capture its own interface. Stop the server and start it from an
**Administrator** terminal with:

```powershell
$env:CAPTURE_IFACE = "Wi-Fi"; uvicorn app.main:app --port 8000
```

The **Live server traffic** tab then shows everything on that adapter. On a public server, this is
how it watches the traffic hitting the website.

## What you will (and won't) see

- You see **your own PC's** connections. On Wi-Fi and on normal switched networks, other devices'
  traffic doesn't reach your network card, so they won't appear (apart from broadcast traffic).
- Only flow statistics are recorded: addresses, ports, sizes and timings. Packet contents are not recorded.
- The model learned from a 2017 lab network. Real home traffic is different, so treat labels as
  hints. Some normal traffic (games, video calls, big downloads) can be labelled DoS or PortScan.
- Only capture on networks you own or are allowed to monitor.

## Troubleshooting

| Problem | Fix |
|---|---|
| `python` is not recognised | Reinstall Python with "Add python.exe to PATH" ticked, then reopen PowerShell. |
| `Capture did not start … permission denied` | Use **Terminal (Admin)** and check Npcap is installed. |
| `The site rejected the token` | The code expired (2 hours idle) or was replaced. Create a new one on the site. |
| Agent connected but no flows | Browse a little and wait about 20 s. Try `--list` and choose your Wi-Fi or Ethernet adapter with `--iface`. |
| `Model not loaded` on the site | Run `python ml/train.py`, then restart uvicorn. |
| Port 8000 in use | Use another port: `uvicorn app.main:app --port 8080` and the matching `--server` URL. |
