# Who it's for, how it's paid for, what it costs to run

## Who it's for

| User | Their problem | What ServerShield gives them |
|---|---|---|
| **Students and hackathon teams** with their first VPS | They deploy a Flask or Node app, leave password SSH and debug mode on, and never find out | A grade, every problem in plain English, copy-paste fixes, and a simulation that shows what an attacker would do |
| **College labs and IT teams** running a handful of Linux servers | No security staff; commercial scanners are priced per asset and built for large companies | One dashboard for all their servers, alerts, compliance mapping (CIS, SOC 2, PCI-DSS) and fix scripts with rollback |
| **Small companies and freelancers** hosting client sites | A client's leaked `.env` or open database is their reputation | Outside checks that prove what the internet can see, CI gates that stop a deploy when the grade drops, SARIF for GitHub code scanning |

## How it's paid for

1. **Open source, free forever (now).** MIT licence. Anyone can host the dashboard on their own server or on Render
   with the included `render.yaml`. This is how students, colleges and contributors get it.
2. **Hosted version (planned, not launched).** A hosted dashboard for people who don't want to run one: a free tier
   for a few servers, and a paid tier per server per month for teams (alerts, longer history, CI gates, compliance
   exports). No price has been set or tested with customers yet.
3. **Campus licence (planned).** One hosted instance per college for lab servers and student projects, with
   workshops built on the Learn pages and the Simulation Lab.

Nothing here has been sold yet, and there are no paying users or formal pilots. That is said plainly so the numbers
below can be trusted.

## What it costs to run

Prices from [render.com/pricing](https://render.com/pricing), checked on 18 Dec 2026:

| Setup | Monthly cost | What you get |
|---|---:|---|
| Render **Free** (what the judge demo uses) | $0 | 512 MB RAM; sleeps when idle; data is lost on restart (fine for `/demo`, which rebuilds itself) |
| Render **Starter** + 1 GB persistent disk | $7 + $0.25 = **$7.25** | 512 MB RAM, always on, accounts and reports kept |
| Your own VPS | the VPS you already pay for | Same code; see [DEPLOY.md](../DEPLOY.md) |

There are no other running costs: no paid APIs, no outside scripts or fonts. CVE data comes from free public sources
(OSV.dev, CISA KEV, FIRST EPSS). The AI assistant uses the **user's own** API key, so the host never pays for it.

### How many servers one instance can take (an estimate, not a load test)

- The agent reports every 15 minutes, so each server sends 96 reports a day.
- Accepting and grading one report took **2.4 ms** (median) in [our benchmark](TESTING.md#speed) on a 4-CPU machine.
- 1,000 servers would send about 1.1 reports a second, roughly 3 ms of work per second, well under 1% of one CPU
  on that machine.

Render Starter has 0.5 CPU, less than the benchmark machine, so the real limit there is lower, and it
has not been load-tested. Each server keeps its newest 1,000 reports (about 10 days), so the database stops growing
once a server has been reporting for 10 days.

## Next steps to prove demand

- Run it on our college's lab servers and student project servers, with the lab admins' permission, and record
  before-and-after grades.
- Ask the first users two questions after a week: which finding surprised them, and what they fixed.
- Publish those results here, as real numbers only.
