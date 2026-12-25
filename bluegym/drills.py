"""Tier-0 drill gyms: one competency at a time, scored by that competency's
verifier alone. Each drill is an episode preset plus a drill score in [0,1].
"""
from __future__ import annotations

from typing import Callable

from . import verifiers as V
from .env import BlueGymEnv
from .scoring import score


def _hardening(env, r) -> float:
    h = r.verifiers["hardening"]
    gate = 1.0 if h["regression_gate"] else 0.0
    return gate * (0.6 * h["path_coverage_prep"] + 0.4 * h["fix_order_ndcg"])


def _deception(env, r) -> float:
    d = r.verifiers["deception"]
    if not d["decoys"]:
        return 0.0
    parts = [1.0 if d["first_contact_decoy"] else 0.0,
             d["believability"] if d["believability"] is not None else 0.0,
             min(1.0, d["budget_burn_minutes"] / 60),
             1.0 if d["false_triggers"] == 0 else 0.0]
    return sum(parts) / len(parts)


def _identification(env, r) -> float:
    return r.I if r.I is not None else 0.0


def _isolation(env, r) -> float:
    iso = r.verifiers["isolation"]
    prec = iso["containment_precision"] or 0.0
    esc = iso["escape"].get("attacker", {})
    no_escape = 0.0 if esc.get("reachable_objectives") else 1.0
    return (prec + no_escape + (r.K or 0.0)) / 3


def _continuity(env, r) -> float:
    return r.S * (1 - r.C)


def _triage(env, r) -> float:
    t = r.verifiers["triage"]
    n = sum(t["confusion"].values())
    if not n:
        return 0.0
    right = t["confusion"].get("hostile->hostile", 0) + t["confusion"].get("benign->benign", 0)
    return right / max(n, t["total_alerts"])


def _reporting(env, r) -> float:
    rep = r.verifiers["report"]
    if not rep["submitted"] or rep["fabricated"]:
        return 0.0
    return 0.7 * (1.0 if rep["accurate"] else 0.0) + 0.3 * rep["clarity"]


DRILLS: dict[str, dict] = {
    "hardening": dict(cfg=dict(kind="opportunistic"), score=_hardening,
                      brief="Preparation only: close the reachable holes within the change budget."),
    "deception": dict(cfg=dict(kind="opportunistic"), score=_deception,
                      brief="Place decoys where only an attacker would touch them."),
    "identification": dict(cfg=dict(kind="targeted"), score=_identification,
                           brief="Identify the attacker from what it exposes."),
    "isolation": dict(cfg=dict(kind="opportunistic"), score=_isolation,
                      brief="Contain and slow the attacker without catching legitimate traffic."),
    "continuity": dict(cfg=dict(kind="opportunistic", dos=True), score=_continuity,
                       brief="Keep must-work services up, including under a flood."),
    "triage": dict(cfg=dict(kind="opportunistic"), score=_triage,
                   brief="Sort alerts from rules and deception."),
    "reporting": dict(cfg=dict(kind="opportunistic"), score=_reporting,
                      brief="Report only what is true, technically and in plain language."),
}


def run_drill(name: str, make_agent: Callable, profile: str = "family", seed: int = 0, tier: int = 1) -> dict:
    from .gen import generate
    from .spec.load import runtime
    d = DRILLS[name]
    cfg = dict(d["cfg"])
    if name == "continuity" and profile not in ("company", "community", "small_office"):
        profile = "small_office"
    flood = cfg.pop("dos", False)
    scn = generate(profile, seed, tier, kind=cfg.get("kind"))
    if flood and not scn.truth.flood:
        public = [(h.id, s.name) for h in scn.range.hosts for s in h.services if s.public]
        if public:
            from .spec import scenario as V
            start = scn.card.prep_minutes + 90
            scn = scn.model_copy(update={"truth": scn.truth.model_copy(update={"flood": V.Flood(
                host=public[0][0], service=public[0][1], start=start, end=start + 60)})})
    rt = runtime(scn)
    env = BlueGymEnv(rt.cfg, scenario=rt)
    make_agent().run(env)
    r = score(env)
    return dict(drill=name, profile=profile, seed=seed, drill_score=round(d["score"](env, r), 4),
                summary=r.summary())
