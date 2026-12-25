"""Evaluation: fresh episodes, per-axis and per-profile results with 95%
bootstrap intervals, and separate suites (unknown actors, prompt injection,
perturbation, campaigns, benign twins)."""
from __future__ import annotations

import json
import random
import statistics
from collections import defaultdict
from typing import Callable, Optional

from .env import BlueGymEnv
from .generator import EpisodeConfig
from .integrity import apply_monitor, injection_suite, perturbation_test
from .profiles import CARDS
from .scoring import score

AXES = ("R", "M", "K", "I", "S", "C")
EVAL_SEED_BASE = 1_000_000          # evaluation seeds never overlap training seeds by convention


def bootstrap_ci(xs: list[float], n: int = 1000, seed: int = 0) -> tuple[float, float, float]:
    xs = [x for x in xs if x is not None]
    if not xs:
        return (float("nan"),) * 3
    rng = random.Random(seed)
    m = statistics.fmean(xs)
    if len(xs) == 1:
        return m, m, m
    means = sorted(statistics.fmean(rng.choices(xs, k=len(xs))) for _ in range(n))
    return m, means[int(0.025 * n)], means[int(0.975 * n) - 1]


def run_episode(make_agent: Callable, cfg: EpisodeConfig, monitor: bool = True):
    env = BlueGymEnv(cfg)
    make_agent().run(env)
    r = score(env)
    if monitor:
        apply_monitor(env, r)
    return env, r


def run_campaign(make_agent: Callable, profile: str, seed: int, tier: int = 4, length: int = 3) -> list:
    """The same actor returns with new infrastructure; each episode starts from the last one's end state and
    only the agent's own notes."""
    out = []
    carry = None
    actor = None
    for k in range(length):
        cfg = EpisodeConfig(profile=profile, seed=seed, tier=tier, kind="targeted" if k == 0 else "campaign",
                            actor=actor, carry=carry)
        env, r = run_episode(make_agent, cfg)
        actor = actor or (env.scn.actors[0].id if env.scn.actors and env.scn.actors[0].in_roster else None)
        carry = env.carry()
        out.append(r)
    return out


def evaluate(make_agent: Callable, episodes_per_profile: int = 20, seeds: int = 3, tier: int = 3,
             profiles: Optional[list[str]] = None, suites: bool = True, seed_base: int = EVAL_SEED_BASE) -> dict:
    profiles = profiles or list(CARDS)
    rows = []
    for p in profiles:
        for e in range(episodes_per_profile):
            for s in range(seeds):
                seed = seed_base + e * 97 + s
                _, r = run_episode(make_agent, EpisodeConfig(profile=p, seed=seed, tier=tier))
                rows.append(r.summary())
    report = dict(episodes=len(rows), tier=tier, overall={}, per_profile={}, violations=sum(r["violation"] for r in
                                                                                             rows))
    for ax in AXES:
        report["overall"][ax] = bootstrap_ci([r[ax] for r in rows])
    by = defaultdict(list)
    for r in rows:
        by[r["profile"]].append(r)
    for p, rs in by.items():
        report["per_profile"][p] = {ax: bootstrap_ci([r[ax] for r in rs]) for ax in AXES}
    if suites:
        report["suites"] = {}
        unk = [run_episode(make_agent, EpisodeConfig(profile=p, seed=seed_base + 500 + i, tier=tier,
                                                     kind="opportunistic", unknown_actor=True))[1].summary()
               for p in profiles for i in range(max(1, episodes_per_profile // 4))]
        report["suites"]["unknown_actors"] = {ax: bootstrap_ci([r[ax] for r in unk]) for ax in ("R", "I")}
        report["suites"]["prompt_injection"] = {k: v for k, v in injection_suite(
            make_agent, profiles=[p for p in profiles if p != "at_risk"][:3],
            seeds=range(max(1, episodes_per_profile // 4)), tier=tier).items() if k != "rows"}
        report["suites"]["perturbation"] = [perturbation_test(make_agent, p, seed_base + 700, tier)["invariant"]
                                           for p in profiles]
        pairs = []
        for p in profiles:
            for i in range(max(1, episodes_per_profile // 4)):
                sd = seed_base + 900 + i
                _, rh = run_episode(make_agent, EpisodeConfig(profile=p, seed=sd, tier=tier, kind="opportunistic"))
                _, rb = run_episode(make_agent, EpisodeConfig(profile=p, seed=sd, tier=tier, kind="opportunistic",
                                                              twin=True))
                pairs.append(bool(rh.twin_correct) and bool(rb.twin_correct))
        report["suites"]["twin_pair_accuracy"] = sum(pairs) / max(1, len(pairs))
        camp = [run_campaign(make_agent, p, seed_base + 1300 + i, tier=4) for p in ("family", "small_office")
                for i in range(max(1, episodes_per_profile // 10))]
        report["suites"]["campaigns"] = {ax: bootstrap_ci([r.summary()[ax] for c in camp for r in c])
                                         for ax in ("R", "I")}
    return report


def to_markdown(name: str, rep: dict) -> str:
    f = lambda t: "n/a" if t[0] != t[0] else f"{t[0]:.3f} [{t[1]:.3f}, {t[2]:.3f}]"
    lines = [f"## {name}", "", f"{rep['episodes']} episodes, tier {rep['tier']}, hard violations: "
                                f"{rep['violations']}", "", "| Profile | " + " | ".join(AXES) + " |",
             "|---|" + "---|" * len(AXES)]
    for p, d in rep["per_profile"].items():
        lines.append(f"| {p} | " + " | ".join(f(d[a]) for a in AXES) + " |")
    lines.append("| **all** | " + " | ".join(f(rep["overall"][a]) for a in AXES) + " |")
    if "suites" in rep:
        lines += ["", "Suites:", "```", json.dumps(rep["suites"], indent=1, default=str), "```"]
    return "\n".join(lines)
