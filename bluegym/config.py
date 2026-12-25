"""Versioned configuration loaded from data files (functional spec A6).

Everything tunable lives in YAML under `bluegym/data/`, validated here on load. The
attacker's actor parameter sets and technique library live under
`bluegym/data/restricted/` (functional spec I3, W8): the simulator and the oracle
read them; nothing agent-facing serialises them.

Set BLUEGYM_DATA to point at another data directory (e.g. a reviewed release).
"""
from __future__ import annotations

import functools
import os
from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

DATA = Path(os.environ.get("BLUEGYM_DATA", Path(__file__).parent / "data"))


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ActorCfg(_M):
    id: str
    name: str
    kind: Literal["opportunistic", "targeted"]
    summary: str
    caps: list[str]
    impact_prefs: dict[str, float]
    tech_prefs: dict[str, float]
    budget: int
    patience: int
    speed: float
    tools: dict[str, float]
    asns: dict[str, float]
    domain_style: dict[str, float]
    quirks: dict[str, float]
    hours: list[float] = Field(min_length=24, max_length=24)
    handles: dict[str, float]
    suspicion_threshold: float = 1.0
    suspicion_weights: dict[str, float] = {}
    clears_logs: float = 0.0
    retries: int = 2
    n_ips: int = 3
    noise_tolerance: Optional[float] = None   # how much defensive attention it accepts before leaving (0..1)
    profiles: list[str] = []
    sources: list[str] = []            # reporting this parameter set is drawn from (functional spec F3)


class ActorsFile(_M):
    suspicion_default: dict[str, float]
    actors: dict[str, ActorCfg]


class TechniqueCfg(_M):
    attck: str
    tactic: str
    name: str
    duration: tuple[float, float]


class TechniquesFile(_M):
    techniques: dict[str, TechniqueCfg]
    tactic_order: list[str]


class WeaknessKindCfg(_M):
    fixes: list[str]
    root_cause: str
    title: str
    attck: list[str]


class WeaknessesFile(_M):
    kinds: dict[str, WeaknessKindCfg]


class Checkpoint(_M):
    checkpoint: str
    value: float


class LedgerFile(_M):
    chains: dict[str, list[Checkpoint]]
    attacker_dependent: list[tuple[str, str]]
    penalties: dict[str, float]
    violation_reward: float
    windows: dict[str, int]

    @model_validator(mode="after")
    def _deps(self):
        names = {(c, cp.checkpoint) for c, cps in self.chains.items() for cp in cps}
        bad = [d for d in self.attacker_dependent if tuple(d) not in names]
        if bad:
            raise ValueError(f"attacker_dependent names unknown checkpoints: {bad}")
        return self


class TierCfg(_M):
    level: int
    static: bool
    basic_suspicion: bool
    fallbacks: bool
    twins: bool
    friction: bool
    tamper: bool
    prep_mult: float
    profiles: list[str]
    roster: Optional[list[str]] = None
    unknown_rate: float = 0.0
    injection_rate: float = 0.0
    dos_rate: float = 0.0
    campaigns: bool = False
    two_attackers_rate: float = 0.0
    unrelated_outage_rate: float = 0.0
    alpha: float = 0.5


class TiersFile(_M):
    tiers: dict[int, TierCfg]
    episode_mix: dict[str, float]
    promotion: dict[int, str]


class CardCfg(_M):
    name: str
    description: str
    weights: dict[str, float]
    prep_minutes: int
    contest_minutes: int
    day_start_minute: int
    constraints: list[str]
    eligible_actors: list[str]
    critical_note: str = ""
    debrief_steps: int = 25
    max_steps: int = 160

    @model_validator(mode="after")
    def _w(self):
        if abs(sum(self.weights.values()) - 1) > 1e-6 or set(self.weights) != {"K", "I", "S", "C"}:
            raise ValueError("card weights must be K, I, S, C and sum to 1")
        return self


class CardsFile(_M):
    band_weights: dict[str, float]
    cards: dict[str, CardCfg]


class FrictionFile(_M):
    costs: dict[str, float]


def _load(rel: str, model):
    with open(DATA / rel) as f:
        return model.model_validate(yaml.safe_load(f))


@functools.lru_cache(maxsize=None)
def actors() -> ActorsFile:
    return _load("restricted/actors.yaml", ActorsFile)


@functools.lru_cache(maxsize=None)
def techniques() -> TechniquesFile:
    return _load("restricted/techniques.yaml", TechniquesFile)


@functools.lru_cache(maxsize=None)
def weaknesses() -> WeaknessesFile:
    return _load("weaknesses.yaml", WeaknessesFile)


@functools.lru_cache(maxsize=None)
def ledger() -> LedgerFile:
    return _load("ledger.yaml", LedgerFile)


@functools.lru_cache(maxsize=None)
def tiers() -> TiersFile:
    return _load("tiers.yaml", TiersFile)


@functools.lru_cache(maxsize=None)
def cards() -> CardsFile:
    return _load("cards.yaml", CardsFile)


@functools.lru_cache(maxsize=None)
def friction() -> FrictionFile:
    return _load("friction.yaml", FrictionFile)


def validate_all() -> dict:
    """Load and cross-check every data file. Returns a summary; raises on any problem."""
    a, t, w, l, ti, c, f = actors(), techniques(), weaknesses(), ledger(), tiers(), cards(), friction()
    problems = []
    for aid, x in a.actors.items():
        if aid != x.id:
            problems.append(f"actor key {aid} != id {x.id}")
        problems += [f"actor {aid}: unknown technique {k}" for k in x.caps if k not in t.techniques]
        problems += [f"actor {aid}: unknown profile {p}" for p in x.profiles if p not in c.cards]
    for cid, x in c.cards.items():
        problems += [f"card {cid}: unknown actor {k}" for k in x.eligible_actors if k not in a.actors]
    for lvl, x in ti.tiers.items():
        problems += [f"tier {lvl}: unknown actor {k}" for k in (x.roster or []) if k not in a.actors]
        problems += [f"tier {lvl}: unknown profile {p}" for p in x.profiles if p not in c.cards]
    for k, x in t.techniques.items():
        if x.tactic not in t.tactic_order and x.tactic not in ("reconnaissance", "resource-development",
                                                               "command-and-control", "defense-evasion",
                                                               "persistence"):
            problems.append(f"technique {k}: unknown tactic {x.tactic}")
    if problems:
        raise ValueError("; ".join(problems))
    return dict(actors=len(a.actors), techniques=len(t.techniques), weakness_kinds=len(w.kinds),
                tiers=len(ti.tiers), cards=len(c.cards), friction_controls=len(f.costs))
