"""Every problem the rules can report has a plain-English explanation."""
import os
import re

import catalog
import rules

RULES_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server", "rules.py")


def finding_ids():
    source = open(RULES_FILE).read()
    return set(re.findall(r'finding\(\s*"([a-z0-9-]+)"', source))


def test_every_finding_is_explained():
    missing = sorted(fid for fid in finding_ids() if catalog.explain(fid) is None)
    assert not missing, f"no explanation for: {missing}"
    for port in rules.RISKY_PORTS:
        assert catalog.explain(f"risky-port-{port}")["id"] == f"risky-port-{port}"
    assert catalog.explain("rule-error-check_ssh")["id"] == "rule-error-"
    assert catalog.explain("not-a-real-id") is None


def test_explanations_are_complete_and_plain():
    for entry in catalog.E.values():
        assert entry["category"] in catalog.CATEGORIES
        assert entry["what"].endswith(".") and entry["harm"] and all(h.endswith(".") for h in entry["harm"])
        assert 0 < entry["minutes"] <= 60
        assert "—" not in entry["what"] + " ".join(entry["harm"])          # no em dashes in the copy


def test_library_groups_everything_except_families():
    listed = [e["id"] for _, items in catalog.library() for e in items]
    assert "ssh-password-login" in listed and "risky-port-" not in listed
    checks = [i for i, e in catalog.E.items() if not i.endswith("-") and e["category"] != "Agent"]
    assert len(listed) == len(set(listed)) == len(checks) == 103
