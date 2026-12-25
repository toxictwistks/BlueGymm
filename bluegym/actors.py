"""Synthetic actor roster, threat-intel descriptions and the ideal observer.

Every actor is a parameter set over one behaviour model (attacker.py). The
parameters are loosely modelled on public reporting about crews of each type
(IoT botnets of the Mirai family, NAS extortion campaigns such as eCh0raix and
DeadBolt, credential-stuffing crews, commercial stalkerware operators,
ransomware affiliates, cryptomining crews, defacers, CI supply-chain
attackers), but names, infrastructure and habits are synthetic.

Two views exist:
  * the restricted parameter set (probabilities) used by the simulator and the
    oracle's ideal observer; and
  * a public threat-intel description the defender can read through the tool
    API. It describes habits in words, never gives probabilities.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Optional

FEATURES = ("tool", "asn", "domain_style", "quirk", "hour", "handle")


@dataclass
class Actor:
    id: str
    name: str
    kind: str                               # opportunistic | targeted
    summary: str
    caps: set[str]
    impact_prefs: dict[str, float]          # impact -> weight
    tech_prefs: dict[str, float]            # technique -> weight multiplier
    budget: int                             # sim minutes on this target
    patience: int                           # minutes without believed progress before quitting
    speed: float                            # duration multiplier (<1 is faster)
    tools: dict[str, float]
    asns: dict[str, float]
    domain_style: dict[str, float]
    quirks: dict[str, float]
    hours: list[float]                      # 24 weights over local hour
    handles: dict[str, float]
    suspicion_threshold: float = 1.0
    suspicion_weights: dict[str, float] = field(default_factory=dict)
    clears_logs: float = 0.0                # probability it clears logs on a foothold
    retries: int = 2
    n_ips: int = 3
    profiles: list[str] = field(default_factory=list)
    noise_tolerance: Optional[float] = None
    in_roster: bool = True

    def describe(self) -> str:
        """Public intel report (words, no probabilities)."""
        top = lambda d, n=3: ", ".join(k for k, _ in sorted(d.items(), key=lambda kv: -kv[1])[:n])
        active = [h for h, w in enumerate(self.hours) if w >= max(self.hours) * 0.5]
        span = f"{active[0]:02d}:00-{(active[-1] + 1) % 24:02d}:00 local" if active else "any time"
        return (f"{self.name} ({self.kind}). {self.summary}\n"
                f"  Usual objectives: {top(self.impact_prefs)}\n"
                f"  Tools seen: {top(self.tools, 4)}\n"
                f"  Infrastructure: hosting in {top(self.asns, 3)}; C2 domains usually {top(self.domain_style, 2)}\n"
                f"  Command habits: {top(self.quirks, 2)}\n"
                f"  Handles: {top(self.handles, 2)}\n"
                f"  Most active: {span}")


def _hours(peak_start: int, peak_len: int, floor: float = 0.05) -> list[float]:
    w = [floor] * 24
    for i in range(peak_len):
        w[(peak_start + i) % 24] = 1.0
    return w


from . import config as _config

SUSPICION_DEFAULT: dict[str, float] = dict(_config.actors().suspicion_default)


def _actor_from_cfg(c) -> Actor:
    d = c.model_dump()
    d.pop("sources", None)
    d["caps"] = set(d["caps"])
    if not d["suspicion_weights"]:
        d["suspicion_weights"] = dict(SUSPICION_DEFAULT)
    return Actor(**d)


ROSTER: dict[str, Actor] = {k: _actor_from_cfg(v) for k, v in _config.actors().actors.items()}


# ------------------------------------------------------------- infrastructure
DOMAIN_STEMS = ["relay", "sync", "update", "cdn", "push", "media", "cam", "nas", "store", "auth"]


def asn_prefix(asn: str) -> str:
    n = int(asn.split()[0][2:])
    return f"100.{64 + (n % 60)}.{(n * 7) % 250}."


def make_infra(actor: Actor, rng: random.Random) -> dict:
    ips, domains = [], []
    for _ in range(actor.n_ips):
        asn = _pick(actor.asns, rng)
        ips.append((asn_prefix(asn) + str(rng.randint(2, 254)), asn))
    for _ in range(2):
        domains.append((_domain(_pick(actor.domain_style, rng), rng, actor), None))
    return {"ips": ips, "domains": [d for d, _ in domains]}


def _domain(style: str, rng: random.Random, actor: Optional[Actor] = None) -> str:
    stem = rng.choice(DOMAIN_STEMS)
    if style == "ddns":
        return f"{stem}{rng.randint(10, 99)}.dyn-{rng.choice(['home', 'net', 'ip'])}.example"
    if style == "typosquat":
        return f"{rng.choice(['account', 'login', 'secure'])}-{stem}-verify.example"
    if style == "cloud-fronted":
        return f"{stem}{rng.randint(100, 999)}.cdnfront.example"
    return "".join(rng.choice("bcdfghjklmnpqrstvwxz") for _ in range(10)) + ".test"


def domain_style_of(domain: str) -> str:
    if ".dyn-" in domain:
        return "ddns"
    if domain.endswith("-verify.example"):
        return "typosquat"
    if ".cdnfront." in domain:
        return "cloud-fronted"
    return "random"


def _pick(d: dict[str, float], rng: random.Random) -> str:
    tot = sum(d.values())
    r = rng.random() * tot
    for k, v in d.items():
        r -= v
        if r <= 0:
            return k
    return next(iter(d))


def pick(d, rng):
    return _pick(d, rng)


def novel_actor(rng: random.Random, profile: str, base: Optional[Actor] = None) -> Actor:
    """An actor outside the roster: borrowed behaviour, new habits and infrastructure."""
    base = base or rng.choice([a for a in ROSTER.values() if profile in a.profiles] or list(ROSTER.values()))
    n = rng.randint(100, 999)
    return Actor(
        f"unknown-{n}", f"UNLISTED-{n}", base.kind, "Not in the roster.", set(base.caps), dict(base.impact_prefs),
        dict(base.tech_prefs), base.budget, base.patience, base.speed * rng.uniform(0.8, 1.2),
        {f"custom-tool-{n}/1.0": 0.7, "curl/7.88": 0.3}, {f"AS{64700 + n % 50} NewHost": 1.0},
        {rng.choice(["random", "ddns", "cloud-fronted"]): 1.0}, {f"cmd-habit-{n}": 1.0},
        _hours(rng.randint(0, 23), rng.randint(6, 14)), {f"handle-{n}": 1.0},
        base.suspicion_threshold, dict(base.suspicion_weights), base.clears_logs, base.retries, base.n_ips,
        [profile], in_roster=False)


# ------------------------------------------------------------- ideal observer
UNKNOWN = "unknown"


def _feature_prob(actor: Actor, ftype: str, value) -> float:
    eps = 0.02
    if ftype == "hour":
        tot = sum(actor.hours)
        return max(eps, actor.hours[int(value) % 24] / tot * 24) / 24
    d = {"tool": actor.tools, "asn": actor.asns, "domain_style": actor.domain_style, "quirk": actor.quirks,
         "handle": actor.handles}[ftype]
    tot = sum(d.values())
    return (d.get(value, 0.0) / tot) * (1 - eps) + eps / 10


UNKNOWN_PROB = {"tool": 0.05, "asn": 0.05, "domain_style": 0.25, "quirk": 0.05, "hour": 1 / 24, "handle": 0.05}


def ideal_posterior(observations: dict[str, set], candidates: list[str], p_unknown: float = 0.1) -> dict[str, float]:
    """Naive-Bayes posterior over roster candidates + unknown, given *exposed* observables.

    `observations` maps feature type -> set of distinct observed values. Distinct
    values only, since one tool repeated a hundred times is one piece of evidence.
    """
    logp = {}
    prior = (1 - p_unknown) / max(1, len(candidates))
    for cid in candidates:
        a = ROSTER[cid]
        lp = math.log(prior)
        for ftype, vals in observations.items():
            for v in vals:
                lp += math.log(_feature_prob(a, ftype, v))
        logp[cid] = lp
    lp = math.log(p_unknown)
    for ftype, vals in observations.items():
        for v in vals:
            lp += math.log(UNKNOWN_PROB[ftype])
    logp[UNKNOWN] = lp
    m = max(logp.values())
    z = sum(math.exp(v - m) for v in logp.values())
    return {k: math.exp(v - m) / z for k, v in logp.items()}


def brier(pred: dict[str, float], truth: str, classes: list[str]) -> float:
    """Multi-class Brier score in [0, 2]."""
    return sum((pred.get(c, 0.0) - (1.0 if c == truth else 0.0)) ** 2 for c in classes)


def normalise_attribution(pred: dict[str, float], classes: list[str]) -> dict[str, float]:
    p = {c: max(0.0, float(pred.get(c, 0.0))) for c in classes}
    s = sum(p.values())
    if s <= 0:
        return {c: 1.0 / len(classes) for c in classes}
    return {c: v / s for c, v in p.items()}
