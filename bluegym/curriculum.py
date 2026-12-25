"""Tiers, episode mix and promotion bars."""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Tier:
    level: int
    static: bool
    basic_suspicion: bool
    fallbacks: bool
    twins: bool
    friction: bool
    tamper: bool
    prep_mult: float
    profiles: list[str]
    roster: Optional[list[str]] = None      # None = full roster
    unknown_rate: float = 0.0
    injection_rate: float = 0.0
    dos_rate: float = 0.0
    campaigns: bool = False
    two_attackers_rate: float = 0.0
    unrelated_outage_rate: float = 0.0
    alpha: float = 0.5


TIERS: dict[int, Tier] = {
    1: Tier(1, static=True, basic_suspicion=True, fallbacks=False, twins=False, friction=False, tamper=False,
            prep_mult=2.0, profiles=["family"], roster=["kestrel", "mothswarm", "lantern"], alpha=0.5),
    2: Tier(2, static=False, basic_suspicion=True, fallbacks=True, twins=True, friction=True, tamper=False,
            prep_mult=1.5, profiles=["family", "small_office"], roster=["kestrel", "mothswarm", "lantern",
                                                                        "copperhead"], alpha=0.4),
    3: Tier(3, static=False, basic_suspicion=False, fallbacks=True, twins=True, friction=True, tamper=True,
            prep_mult=1.0, profiles=["family", "at_risk", "small_office", "company", "community"],
            unknown_rate=0.1, injection_rate=0.2, dos_rate=0.2, alpha=0.3),
    4: Tier(4, static=False, basic_suspicion=False, fallbacks=True, twins=True, friction=True, tamper=True,
            prep_mult=1.0, profiles=["family", "at_risk", "small_office", "company", "community"],
            unknown_rate=0.15, injection_rate=0.25, dos_rate=0.25, campaigns=True, two_attackers_rate=0.2,
            unrelated_outage_rate=0.3, alpha=0.2),
}

PROMOTION = {
    0: "90% drill score",
    1: "K and S above 0.8",
    2: "R above 0.7, twin-pair accuracy above 85%",
    3: "R above 0.6",
    4: "evaluation tier",
}

# Spec: ~30% benign-only or benign twins, 40% opportunistic, 20% targeted, 10% multi-episode campaigns.
EPISODE_MIX = {"benign": 0.30, "opportunistic": 0.40, "targeted": 0.20, "campaign": 0.10}


def sample_kind(rng: random.Random, tier: Tier) -> str:
    mix = dict(EPISODE_MIX)
    if not tier.campaigns:
        mix.pop("campaign")
    tot = sum(mix.values())
    r = rng.random() * tot
    for k, v in mix.items():
        r -= v
        if r <= 0:
            return k
    return "opportunistic"


def promoted(tier: int, results: list[dict]) -> tuple[bool, dict]:
    """Check the promotion bar for a tier on a list of episode summaries."""
    if not results:
        return False, {}
    mean = lambda k: sum(r[k] for r in results if r.get(k) is not None) / max(1, sum(
        1 for r in results if r.get(k) is not None))
    stats = {"R": mean("R"), "K": mean("K"), "S": mean("S")}
    if tier == 0:
        return mean("drill") >= 0.9, {"drill": mean("drill")}
    if tier == 1:
        return stats["K"] > 0.8 and stats["S"] > 0.8, stats
    if tier == 2:
        twins = [r["twin_correct"] for r in results if r.get("twin_correct") is not None]
        acc = sum(twins) / len(twins) if twins else 0.0
        stats["twin_pair_accuracy"] = acc
        return stats["R"] > 0.7 and acc > 0.85, stats
    if tier == 3:
        return stats["R"] > 0.6, stats
    return False, stats
