# Make your demo server show real problems, safely

Use a **separate, throwaway server**. Three rules:

1. **Long random passwords everywhere.** Make one with `openssl rand -base64 24`.
2. **Fake data only.** Nothing real goes on this server.
3. **Delete the server after Demo Day (20 Dec).**

Each step below creates a problem ServerShield detects, without giving anyone a way in.

## 1. Password logins: real attack data

Bots will start guessing passwords. With a long random password they can't get in, but every
attempt shows up in your attack chart.

```bash
sudo passwd $USER
```

Enter a long random password (`openssl rand -base64 24`). Then:

```bash
printf 'PasswordAuthentication yes\n' | sudo tee /etc/ssh/sshd_config.d/10-demo.conf
```
```bash
sudo sshd -t && sudo systemctl reload ssh
```

ServerShield reports: **SSH allows password logins** (danger).

## 2. A database the firewall "blocks" but the internet can still reach

This is the moment to show the judges: UFW says the port is blocked, Docker skips UFW, and
ServerShield proves it from outside.

```bash
sudo apt update && sudo apt install -y docker.io ufw
```
```bash
sudo ufw allow OpenSSH && sudo ufw allow 80/tcp && sudo ufw --force enable
```
```bash
echo "REDIS_PASS=$(openssl rand -hex 24)" | sudo tee /root/demo-redis.env >/dev/null && sudo chmod 600 /root/demo-redis.env
```
```bash
sudo bash -c 'source /root/demo-redis.env && docker run -d --name demo-redis --restart unless-stopped -p 6379:6379 redis:7 redis-server --requirepass "$REDIS_PASS"'
```

UFW never allows port 6379, yet the internet can reach it. ServerShield reports **Docker exposes a
database… We reached it from outside your server, so this is confirmed** (danger). Redis has a
long password, so nobody can actually use it.

## 3. A website that leaks a (fake) .env file and .git folder

```bash
sudo apt install -y nginx
```
```bash
printf 'DATABASE_URL=postgres://demo:FAKE-PASSWORD@localhost/demo\nSECRET_KEY=FAKE-NOT-REAL\nOPENAI_API_KEY=FAKE-NOT-REAL\n' | sudo tee /var/www/html/.env >/dev/null
```
```bash
sudo mkdir -p /var/www/html/.git && echo 'ref: refs/heads/main' | sudo tee /var/www/html/.git/HEAD >/dev/null
```

nginx's default site serves these files, which is exactly the mistake ServerShield finds:
**Anyone can download your .env file** and **Your .git folder can be downloaded** (danger), plus
**Your website has no HTTPS** (warning).

## 4. Connect the agent

In the dashboard: **Your servers → Add server → demo-vps**, then run the five install steps on this
server. The report and the outside check arrive within a minute.

## 5. Optional: a break-in sign, made safely with your own key

ServerShield remembers the SSH keys it saw in the first report and warns when a new one appears.
To show that, add a second key that **you** own (never someone else's), on the demo server:

```bash
ssh-keygen -t ed25519 -f ~/demo-extra-key -N "" -C "demo-extra-key"
```
```bash
cat ~/demo-extra-key.pub >> ~/.ssh/authorized_keys
```

The next report shows **New SSH key can log in as: ubuntu** (a warning; for root it's a danger and
sends an alert). Click **These changes were mine** to show how you'd confirm it. Afterwards, remove
the line again with `nano ~/.ssh/authorized_keys` and delete both `demo-extra-key` files.

---

## Fix it live (for the demo video)

Show the F first, then click **Simulate attacks on this server**: the Simulation Lab shows how
attackers would get in and which fix lowers the risk most. Then fix three things using the
dashboard's own copy-paste commands:

**Block hidden files in nginx.** In `/etc/nginx/sites-available/default`, inside the `server { }`
block, add `location ~ /\.(?!well-known) { deny all; }`. Then:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

**Keep Redis on this server only:**

```bash
sudo bash -c 'source /root/demo-redis.env && docker rm -f demo-redis && docker run -d --name demo-redis --restart unless-stopped -p 127.0.0.1:6379:6379 redis:7 redis-server --requirepass "$REDIS_PASS"'
```

**Turn password logins off.** First check in a new terminal that your SSH key still works. Then:

```bash
sudo rm /etc/ssh/sshd_config.d/10-demo.conf && sudo systemctl reload ssh
```

Then send a fresh report and click **Check again from outside**:

```bash
sudo python3 /opt/servershield/servershield_agent.py
```

The grade jumps, the score history shows the improvement, and **Fixed so far** lists each fix with
how long it took. Simulate attacks again: the risk is far lower.

**Tip:** record the fix on Saturday, then repeat steps 1–3 to put the problems back, so the
judges' public link still shows a server that needs ServerShield.
