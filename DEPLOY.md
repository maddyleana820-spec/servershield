# Deploy ServerShield

Two ways:

- **[Host it on Render](#host-it-on-render-about-15-minutes-no-server-needed)**: the fastest. No server to manage, free HTTPS, one click from `render.yaml`.
- **[Your own Ubuntu server (VPS)](#deploy-on-your-own-server-about-30-minutes)**: full control, and the outside check can scan your servers from a real public address.

---

## Host it on Render (about 15 minutes, no server needed)

### What the free plan means

| | Free | Starter + disk (paid) |
|---|---|---|
| HTTPS address like `servershield.onrender.com` | yes | yes |
| Live demo for judges (`/demo`) | yes, always | yes |
| Your own account, servers and reports | **lost when the service restarts** (Render restarts free services after ~15 idle minutes and on every deploy) | **kept** |
| First page after a quiet spell | slow (about a minute while it wakes up) | instant |
| Email alerts | only through a provider's port **2525** (Render free blocks 465 and 587) | ports 465, 587 or 2525 |
| Outside check of port 25 (mail) | not checked (Render blocks it on every plan; the report says so) | same |

For the hackathon, **free is enough**: judges use `/demo`, which rebuilds itself on every start. For real use
(servers reporting around the clock), use Starter with a 1 GB disk (see step 6).

### 1. Put the code on GitHub

The repository must contain `render.yaml` at its root (it's in this folder). Public or private both work.

### 2. Create the service from the Blueprint

1. Sign in at **dashboard.render.com** with GitHub.
2. Click **New → Blueprint**, then **Connect** next to your repository (allow Render to see it if GitHub asks).
   Give the Blueprint a name, keep the branch `main`, review the list of resources, and click **Deploy Blueprint**.
3. Render reads `render.yaml`, creates the web service `servershield`, installs the app and starts it.
   The first build takes 2-3 minutes. Watch **Logs** until you see `Booting worker` and a `GET /health ... 200`.

It sets these for you (service → **Environment**):

| Variable | What it does |
|---|---|
| `TRUST_PROXY=1` | Render's HTTPS proxy is the only way in, so the app trusts it: real visitor IPs, secure cookies, HSTS |
| `PUBLIC_DEMO=1` | the **Explore the live demo** button and `/demo`: read-only sample servers for judges |
| `SETUP_CODE` | generated: needed **once** to create the first (admin) account, so nobody else can claim it |
| `SERVERSHIELD_VAULT_KEY` | generated: encrypts stored secrets (AI key, SMTP password). **Never change or delete it** |
| `SERVERSHIELD_DB` | where the SQLite database lives |
| `PYTHON_VERSION` | 3.12.8 |
| `OUTSIDE_SKIP_PORTS` | `25,465,587`: ports Render won't let the outside check connect to, reported as "not checked" |

### 3. Create your admin account

1. Open your address (Render shows it at the top of the service, e.g. `https://servershield.onrender.com`).
2. In Render: service → **Environment** → `SETUP_CODE` → show its value and copy it. (If you can't see it,
   click **Edit**, replace it with a long phrase of your own, and save: the service restarts with your code.)
3. Open `/signup` on your site, paste the setup code, and create your account. It's the admin.
4. On the free plan, do this again after each restart (the account is gone with the data).

### 4. Check it

- `https://YOUR-SITE/health` shows `{"status":"ok"}`.
- `https://YOUR-SITE/demo` in a **private/incognito window** opens the sample dashboard.
- Sign in, **Add a server**: the install commands show your `https://` address.
- **Check the dashboard sees real IP addresses** (the outside check scans the address a report comes from):
  open `https://YOUR-SITE/account/audit.json` and compare the `ip` of your sign-in with your own public IP
  (search "what is my IP"). If they differ, Render has more than one proxy in front: add the environment variable
  `PROXY_HOPS` = `2`, save, and check again.

### 5. Connect a server

On the server (Ubuntu/Debian, or your VirtualBox VM: it only needs internet access), run the five commands the
**Add a server** page shows. They use your `https://...onrender.com` address, so no firewall or IP setup is needed.
The outside check can't reach a VM behind your home router; the report says so.

### 6. Keep data across restarts (paid)

In Render: service → **Settings** → **Instance type** → **Starter**, then **Disks** → **Add disk**:
name `servershield-data`, mount path `/var/data`, size `1 GB`. Then **Environment** →
`SERVERSHIELD_DB` = `/var/data/servershield.db` → **Save, rebuild and deploy**. (Or uncomment the `disk:` block in
`render.yaml` and push.) Accounts, servers, tokens and reports now survive restarts and deploys.

### 7. Keep the free service awake (optional)

Free services sleep after ~15 idle minutes. A free monitor such as UptimeRobot calling
`https://YOUR-SITE/health` every 5 minutes keeps it awake for judges (one free service fits in Render's free monthly
hours). It does **not** keep data across deploys.

### 8. Your own domain (optional)

Service → **Settings** → **Custom Domains** → add `servershield.yourname.com`, then create the DNS record Render
shows. HTTPS is set up automatically.

### Updating

Push to GitHub: Render rebuilds and redeploys automatically (`autoDeployTrigger: commit`).

### If something goes wrong

| You see | Do this |
|---|---|
| Build fails | Logs → check `pip install` ran from the repository root (`render.yaml` must be at the root) |
| "That setup code isn't right" | copy `SETUP_CODE` again from Environment (no spaces) |
| Agent: `unknown token` | free plan restarted and lost the server: add it again (or use a disk, step 6) |
| Agent: `isn't a web address` / HTTPS errors | use the exact `https://...` address from the Add a server page |
| Slow first load | the free service was asleep; step 7 |
| Email test fails on the free plan | use your mail provider's port 2525 (Brevo, SendGrid and Mailgun offer it) |

---

## Deploy on your own server (about 30 minutes)

You need:

- **Two Ubuntu 24.04 servers (VPS)**, the smallest size is enough:
  1. **dashboard server**: runs the ServerShield website
  2. **demo server**: the server ServerShield checks in your demo
  They must be **different machines**, so the "seen from the internet" check really comes from outside.
- **A free domain name** for the dashboard (DuckDNS, step 3), so it gets HTTPS.
- **The code on GitHub** (step 1). A public repo is also part of the Unstop submission.

---

## 1. Put the code on GitHub

On your laptop, in the `servershield` folder:

```bash
git init
git add .
git commit -m "ServerShield v0.3"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/servershield.git
git push -u origin main
```

Create the empty **public** repository on github.com first (no README). If your team is going for
the *Best Build with OxCode* track, make these commits through the OxCode agent instead.

## 2. Create the two servers

Any provider works: Rack'Em (participant discount), DigitalOcean (GitHub Student Developer Pack
credit), Azure for Students, AWS Lightsail, Hetzner and others. For each server:

- Image: **Ubuntu 24.04 LTS**, smallest plan (1 GB RAM is fine)
- Log in with an **SSH key**
- Write down its **public IP address**

If the provider has its own firewall (AWS security groups, Azure network security groups, Oracle
security lists), allow inbound **22, 80 and 443** for the dashboard server. On the demo server,
don't add an extra provider firewall: you want the internet to see its problems.

**Write down the exact time the demo server goes online.** Its attack chart will show how fast
bots find a new server, and that real number belongs in your pitch.

## 3. Get a free domain (DuckDNS)

1. Go to **duckdns.org** and sign in (GitHub or Google).
2. Add a subdomain, for example `servershield-myteam`.
3. Set **current ip** to the **dashboard server's** IP and click **update ip**.

Your dashboard address is now `servershield-myteam.duckdns.org`. Check it from your laptop:
`ping servershield-myteam.duckdns.org` should show the dashboard server's IP.

## 4. Install the dashboard (on the dashboard server)

```bash
ssh ubuntu@DASHBOARD-IP
```
```bash
git clone https://github.com/YOUR-USERNAME/servershield.git
```
```bash
cd servershield && sudo bash deploy/setup-dashboard.sh servershield-myteam.duckdns.org
```

It takes 2–4 minutes. At the end it prints the **dashboard password**: save it in your team's
password manager. Then open `https://servershield-myteam.duckdns.org` and sign in.

To update the dashboard after you push new code:

```bash
cd ~/servershield && git pull && sudo bash deploy/setup-dashboard.sh servershield-myteam.duckdns.org
```

It keeps your password and data.

## 5. Connect your servers

In the dashboard, add a server, then run the five install steps it shows **on that server**:

1. **dashboard**: the dashboard server itself. It should score well, which shows the judges that
   you use your own tool.
2. **demo-vps**: your demo server.

After each server's first report, the outside check runs by itself within a few seconds.

## 6. Make the demo server show real problems, safely

Follow [deploy/DEMO-SERVER.md](deploy/DEMO-SERVER.md). It uses fake data and long random
passwords, so the problems are real enough to detect but nobody can abuse them.

## 7. Give the judges a link

**Switch on the live demo:** set the environment variable `PUBLIC_DEMO=1` on the dashboard and restart it. The
home page then shows **Explore the live demo**, and `https://YOUR-DASHBOARD/demo` signs anyone straight into a
read-only account with clearly labelled sample servers (grades F, F and A, plus a new server waiting for its
agent). Judges can open every report, page and tool and run attack simulations, but they can't add, change,
delete or scan anything, and they never see your servers or your account. The sample data is rebuilt when the
dashboard starts and every 6 hours, so it works even on a host whose disk is wiped on restart.

Open `/demo` in a private/incognito window to check it. Put **`https://YOUR-DASHBOARD/demo`** in your Unstop
submission as the live link.

You can also share one real server: open **demo-vps → Public link → Create a public link** and add that link too.

---

## No VPS? Plan B: a VM on your laptop

You can demo everything except the outside check with an Ubuntu 24.04 VM in VirtualBox:

1. New VM → Ubuntu 24.04 Server, 2 GB RAM, 20 GB disk, network **Bridged Adapter**. In the installer, tick
   **Install OpenSSH server**.
2. Make it weak with [deploy/DEMO-SERVER.md](deploy/DEMO-SERVER.md) steps 1, 3 and 5 (Docker in step 2 also works
   inside the VM).
3. Add it in the dashboard and run the install steps in the VM.
4. The agent notices the VM has no public address of its own, so the dashboard **does not** port-scan your home
   internet connection. The report says why. (Your home IP can be shared with other customers of your ISP.)
5. Login attacks: bots can't reach a VM behind your router. From your laptop, make a few failed logins against
   **your own VM** (`ssh fakeuser@VM-IP`) and they appear in the next report.

**Where to run the dashboard in Plan B:** it keeps its data in a SQLite file, so it needs a disk that survives
restarts. A host whose disk is wiped on restart (for example Render's free plan, which also sleeps when idle) loses
every server and token, and your agent starts getting "unknown token". Either run it on a host with persistent
storage, or run it on your laptop for the demo and record the video there.

## Another way: Docker or a platform like Railway or Fly.io

The repository has a `Dockerfile`. Any host that runs containers can run the dashboard:

```bash
docker build -t servershield .
```
On your own server, run it **behind an HTTPS reverse proxy** (Caddy or nginx) and publish the port to this
machine only (`127.0.0.1:`), so the proxy is the only way in:

```bash
docker run -d -p 127.0.0.1:8000:8000 -v servershield-data:/data -e TRUST_PROXY=1 servershield
```

> **Only set `TRUST_PROXY=1` when a proxy is the only way to reach the app.** It tells ServerShield to believe
> the `X-Forwarded-For` header the proxy adds. If people can reach gunicorn directly (for example with
> `-p 8000:8000`, which publishes the port to the whole internet), anyone can write that header themselves: they
> can then guess passwords without ever hitting the rate limit, and make the outside check scan any address.
> Without a proxy, leave `TRUST_PROXY` out.

On a platform: point it at your GitHub repo, set `TRUST_PROXY=1`, and attach
a **persistent volume at `/data`**, or your data disappears on every redeploy. Platforms like Railway, Fly.io
and Render put their own proxy in front of the container and don't let anyone reach it directly, so
`TRUST_PROXY=1` is right there. The platform must
also allow outgoing connections to any IP address, or the outside check can't run.

## If something doesn't work

| Problem | Fix |
|---|---|
| The site doesn't load | Check DuckDNS points to the dashboard IP (`nslookup YOUR-DOMAIN`), and that ports 80 and 443 are open in the provider's firewall. Caddy's log: `sudo journalctl -u caddy -n 30` |
| "The app didn't start" | `sudo journalctl -u servershield -n 50` |
| The agent says "Could not reach the dashboard" | On that server: `sudo cat /etc/servershield.env` (the address must be `https://YOUR-DOMAIN`), then `curl https://YOUR-DOMAIN/health` |
| "…is a private address, so it can't be checked from the internet" | The agent must reach the dashboard over the internet, through `https://YOUR-DOMAIN`, not a private IP |
| Forgot the dashboard password | On the dashboard server: `sudo cat /etc/servershield/dashboard.env` |
| Locked out after an SSH change | Use your provider's web console to log in and undo the last change |
