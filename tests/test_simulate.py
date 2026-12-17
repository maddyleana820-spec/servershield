"""The Simulation Lab: simulated servers are graded by the real rules, and the attack simulation is
repeatable, honest about its assumptions, and gets better as problems are fixed."""
import pytest

import rules
import scenarios
import simulate


def findings_for(switches):
    facts, outside, _ = scenarios.build(switches)
    return rules.evaluate(facts, outside), facts, outside


def test_the_starting_server_is_clean():
    findings, facts, outside = findings_for([])
    assert rules.score(findings)[1] == "A"
    assert not [f for f in findings if f["severity"] != "info"]


@pytest.mark.parametrize("key", [key for key, *_ in scenarios.SWITCHES])
def test_each_switch_causes_its_problem(key):
    found = {f["id"] for f in findings_for([key])[0]}
    expected = scenarios.SWITCH[key][3]
    assert set(expected) <= found, f"{key}: expected {expected}, got {sorted(found)}"


@pytest.mark.parametrize("key", list(scenarios.PRESET))
def test_presets_build_and_simulate(key):
    findings, facts, outside = findings_for(scenarios.PRESET[key][2])
    result = simulate.run(findings, campaigns=200, seed=3)
    assert 0 <= result["p_control"] <= result["p_serious"] <= 1
    if key == "hardened":
        assert result["p_serious"] == 0 and result["plan"]["steps"] == []
    else:
        assert result["p_serious"] > 0.5


def test_same_seed_same_result_and_runs_differ():
    findings = findings_for(scenarios.PRESET["fresh-vps"][2])[0]
    assert simulate.run(findings, seed=11) == simulate.run(findings, seed=11)
    assert simulate.run(findings, seed=11)["example"] != simulate.run(findings, seed=12)["example"]


def test_passwords_matter_for_password_guessing():
    findings = findings_for(["ssh_passwords", "no_fail2ban"])[0]
    strong = simulate.run(findings, passwords="strong", seed=5)
    weak = simulate.run(findings, passwords="weak", seed=5)
    assert strong["p_serious"] == 0 and weak["p_serious"] > 0.9


def test_the_fix_plan_brings_the_risk_down_to_zero():
    findings = findings_for(scenarios.PRESET["student-flask"][2])[0]
    result = simulate.run(findings, campaigns=500, seed=9)
    steps = result["plan"]["steps"]
    risks = [result["plan"]["start"]["p_serious"]] + [s["p_serious"] for s in steps]
    assert steps and risks == sorted(risks, reverse=True) and risks[-1] == 0


def test_measured_ssh_attack_time_is_used():
    findings = findings_for(["ssh_passwords"])[0]
    result = simulate.run(findings, seed=1, ssh_first_attack_h=0.1)
    assert result["measured_ssh"] and result["assumptions"][0]["find"] == "about 6 minutes"


def test_every_attack_is_explained_and_listed_as_an_assumption():
    import catalog
    for fid in simulate.TECHNIQUES:
        assert catalog.explain(fid) is not None, fid
    findings = findings_for(scenarios.PRESET["neglected"][2])[0]
    result = simulate.run(findings, seed=2)
    assert len(result["assumptions"]) == result["attacks"] > 0
    assert all({"name", "find", "chance", "gives"} <= set(row) for row in result["assumptions"])


def test_campaign_count_and_horizon_are_bounded():
    result = simulate.run([], campaigns=10**9, horizon="nonsense", seed=1)
    assert result["campaigns"] == 5000 and result["horizon_hours"] == 168


def test_fixing_a_problem_never_makes_a_run_worse():
    findings = findings_for(scenarios.PRESET["neglected"][2] + ["redis_open", "env_file"])[0]
    base = simulate.run(findings, campaigns=400, seed=21, with_fixes=False)
    for fid in {f["id"] for f in findings if f["id"] in simulate.TECHNIQUES}:
        fewer = simulate.run([f for f in findings if f["id"] != fid], campaigns=400, seed=21, with_fixes=False)
        assert fewer["p_serious"] <= base["p_serious"] and fewer["p_control"] <= base["p_control"], fid
        assert all(a <= b + 1e-9 for a, b in zip(fewer["curve"]["serious"], base["curve"]["serious"])), fid


def test_every_attack_fits_its_random_numbers():
    for fid, tech in simulate.TECHNIQUES.items():
        longest = max(len(tech.get(k, [])) for k in ("steps", "answered", "pin_off")) + len(tech.get("password", []))
        assert longest <= 2, fid                       # play() sets aside numbers for two steps and a guess
