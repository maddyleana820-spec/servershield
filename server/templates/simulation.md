# Simulated attacks: {{ title }}

{{ source_label }}. Simulated {{ run.created_at|stamp }} by ServerShield.

- Grade today: **{{ inputs.grade }}** ({{ inputs.score }} of 100)
- Simulated: {{ result.campaigns|num }} separate runs of {{ result.horizon_label }}
- Assumes: {{ result.passwords_label }}
{% if result.measured_ssh %}- Uses the SSH attack timing measured on this server
{% endif %}
## Result

{% if result.attacks == 0 -%}
None of the simulated runs found a way in. The server has none of the problems this simulation knows how to attack.
{%- else -%}
- **{{ (result.p_serious * 100)|round|int }}%** of runs ended with a serious break-in (data, passwords or the whole server).
- **{{ (result.p_control * 100)|round|int }}%** ended with attackers in full control of the server.
{% if result.median_hours is not none %}- The first break-in typically came after {{ (result.median_hours * 3600)|duration }}.
{% endif %}
## How they got in first

| Problem | Share of runs |
|---|---|
{% for e in result.entry %}| {{ e.name }} | {{ (e.share * 100)|round|int }}% |
{% endfor %}
## What attackers ended up with

| Outcome | Share of runs |
|---|---|
{% for o in result.outcomes %}| {{ o.label }} | {{ (o.share * 100)|round|int }}% |
{% endfor %}
{%- endif %}

## One simulated run, step by step

| Time | What happened |
|---|---|
{% for e in result.example %}| {% if e.t < 1 %}{{ (e.t * 60)|round|int }} min{% elif e.t < 48 %}{{ e.t|round(1) }} h{% else %}Day {{ (e.t / 24)|round(1) }}{% endif %} | {{ e.text }}{% if e.kind == "breach" %} (break-in){% elif e.kind == "blocked" %} (blocked){% endif %} |
{% endfor %}
{% if result.plan and result.plan.steps -%}
## Fix these, in this order

Chance of a serious break-in as it is today: {{ (result.plan.start.p_serious * 100)|round|int }}%.

{% for step in result.plan.steps %}{{ loop.index }}. Fix: {{ step.name }}{% if step.minutes %} (about {{ step.minutes }} minutes){% endif %}. Risk left: {{ (step.p_serious * 100)|round|int }}%, full control {{ (step.p_control * 100)|round|int }}%{% if step.median_hours is not none %}, first break-in after {{ (step.median_hours * 3600)|duration }}{% endif %}.
{% endfor %}
{% endif -%}
## The problems on this server

{% for f in findings %}### {{ signal[f.severity] }}: {{ f.title }}

{% if f.explain %}{{ f.explain.what }}

What can go wrong:
{% for h in f.explain.harm %}
- {{ h }}{% endfor %}
{% endif %}
{% endfor %}
## How this simulation works

This is a model, not a prediction. For each problem it assumes how soon automated attackers usually find it and how often their attack works, then plays out many separate runs with random timing.

| Problem | Bots usually find it after | Chance the attack works | What they get |
|---|---|---|---|
{% for a in result.assumptions %}| {{ a.name }} | {{ a.find }} | {{ a.chance }} | {{ a.gives }} |
{% endfor %}
Simulation number {{ result.seed }}.
