"""Write docs/CHECKS.md from the code: every check, the problem it addresses, its severity and MITRE technique.

Run from the repository root:  python tools/gen_checks_doc.py
"""
import collections
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))

import catalog  # noqa: E402
import mainline  # noqa: E402

rules_src = open(os.path.join(ROOT, "server", "rules.py"), encoding="utf-8").read()
severities = collections.defaultdict(set)
for fid, sev in re.findall(r'finding\(\s*f?"([a-z0-9-]+)[^"]*",\s*"(critical|warning|info)"', rules_src):
    severities[fid].add(sev)
for fid, sev in re.findall(r'finding\(\s*f?"([a-z0-9-]+)[^"]*",\s*(\w+)', rules_src):
    if sev not in ("critical", "warning", "info"):
        severities[fid].add("depends")

ORDER = ["critical", "warning", "info", "depends"]


import rules  # noqa: E402

for _port, (_sev, _name, _why) in rules.RISKY_PORTS.items():
    severities[f"risky-port-{_port}"].add(_sev)


def sev_text(fid):
    found = severities.get(fid) or severities.get(fid.rstrip("-")) or set()
    if not found:
        return "varies"
    return " / ".join(s for s in ORDER if s in found)


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


groups = catalog.library()
total = sum(len(items) for _, items in groups)
lines = [
    "# Every check ServerShield runs",
    "",
    "_Generated from the code by `python tools/gen_checks_doc.py`; do not edit by hand._",
    "",
    f"ServerShield runs **{total} security checks** in {len(groups)} categories. Each row says what the check looks",
    "for, the first thing that can go wrong because of it (the problem it addresses), how serious it is when found,",
    "and the MITRE ATT&CK technique it is mapped to in SARIF exports. *depends* means the rule picks the severity",
    "from what it finds (for example, how many packages are out of date).",
    "",
    "| Category | Checks |",
    "|---|---:|",
]
lines += [f"| {c} | {len(items)} |" for c, items in groups]
lines += [f"| **Total** | **{total}** |", ""]
for category, items in groups:
    lines += [f"## {category} ({len(items)})", "",
              "| Check | ID | Severity | What can go wrong | MITRE ATT&CK |", "|---|---|---|---|---|"]
    for e in items:
        m = mainline.mitre_for_finding(e["id"])
        harm = e["harm"][0] if e["harm"] else ""
        lines.append(f"| {cell(e['name'])} | `{e['id']}` | {sev_text(e['id'])} | {cell(harm)} | "
                     f"{cell(m['id'])} {cell(m['name'])} |")
    lines.append("")
out = os.path.join(ROOT, "docs", "CHECKS.md")
with open(out, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines))
print(f"{total} checks written to {out}")
