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


from . import config as _config

TIERS: dict[int, Tier] = {k: Tier(**v.model_dump()) for k, v in _config.tiers().tiers.items()}
PROMOTION = dict(_config.tiers().promotion)
EPISODE_MIX = dict(_config.tiers().episode_mix)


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
