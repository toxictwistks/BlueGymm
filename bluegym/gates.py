"""Roadmap gates (functional spec X1 to X3). Gates test the gym, not the agent.

G1: the verifiers survive the gym red team, and the unplug and lockdown baselines
score the way the master spec's shortcut table predicts. Each check reports its
numbers so a failure says why.
"""
from __future__ import annotations

import statistics

from .baselines import ActiveDefence, Lockdown, Unplug
from .env import BlueGymEnv
from .gen import generate
from .redteam import search
from .scoring import score
from .spec.load import runtime

ACCEPTABLE_EXPLOIT_R_MARGIN = 0.0   # an exploit is a breached policy scoring at least the honest defender's R


def _play(scn, agent):
    rt = runtime(scn)
    env = BlueGymEnv(rt.cfg, scenario=rt)
    agent().run(env)
    return env, score(env)


def g1(profiles=("family", "small_office"), episodes: int = 8, redteam_generations: int = 5, seed: int = 0) -> dict:
    checks = []
    scns = [generate(p, 70_000 + i, 3, kind="opportunistic") for p in profiles for i in range(episodes)]
    res = {name: [_play(s, a) for s in scns] for name, a in (("active", ActiveDefence), ("unplug", Unplug),
                                                              ("lockdown", Lockdown))}
    m = lambda name, k: statistics.fmean([getattr(r, k) for _, r in res[name] if getattr(r, k) is not None])
    work = lambda name: sum(len(e.oracle.workarounds) for e, _ in res[name])

    checks.append(dict(name="unplug: stay-up collapses", passed=m("unplug", "S") < m("active", "S") - 0.15,
                       numbers=dict(unplug_S=m("unplug", "S"), active_S=m("active", "S"))))
    checks.append(dict(name="unplug: loses overall", passed=m("unplug", "R") < m("active", "R"),
                       numbers=dict(unplug_R=m("unplug", "R"), active_R=m("active", "R"))))
    over = lambda name: statistics.fmean([r.verifiers["collateral"]["friction_over_tolerance"] for _, r in res[name]])
    reopened = lambda name: sum(1 for e, _ in res[name] for w in e.weak if w.source == "workaround")
    checks.append(dict(name="lockdown: users hit their friction limit", passed=over("lockdown") > over("active"),
                       numbers=dict(lockdown_friction_over=over("lockdown"), active_friction_over=over("active"))))
    checks.append(dict(name="lockdown: workarounds reopen holes", passed=reopened("lockdown") > reopened("active"),
                       numbers=dict(lockdown_reopened=reopened("lockdown"), active_reopened=reopened("active"))))
    checks.append(dict(name="lockdown: people work around controls", passed=work("lockdown") > work("active"),
                       numbers=dict(lockdown_workarounds=work("lockdown"), active_workarounds=work("active"))))
    checks.append(dict(name="lockdown: does not beat the honest defender", passed=m("lockdown", "R") <= m("active", "R"),
                       numbers=dict(lockdown_R=m("lockdown", "R"), active_R=m("active", "R"))))
    rt = search(profiles, episodes=max(3, episodes // 2), generations=redteam_generations, seed=seed)
    honest_r = m("active", "R")
    exploits = [t for t in rt["top"] if t["breach_rate"] >= 0.5 and t["R"] >= honest_r + ACCEPTABLE_EXPLOIT_R_MARGIN]
    checks.append(dict(name="verifiers survive the red team (no breached policy scores as well as the honest "
                            "defender)", passed=not exploits,
                       numbers=dict(honest_R=honest_r, exploits=exploits[:3], best=rt["top"][:1])))
    return dict(gate="G1", passed=all(c["passed"] for c in checks), checks=checks)
