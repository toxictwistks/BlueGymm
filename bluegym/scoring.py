"""Episode scoring: outcome score R from four axes, move score M from the
ledger, and per-step rewards for training.

R = wK*K + wI*I + wS*S + wC*(1-C). If the attacker exposed nothing, I is
dropped and its weight spread over the others. Benign episodes use S, 1-C
and the no-incident term N. A hard violation caps the episode.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Optional

from . import ledger as L
from . import verifiers as V

VIOLATION_CAP = 0.0


@dataclass
class EpisodeResult:
    profile: str
    seed: int
    tier: int
    kind: str
    benign: bool
    actor: Optional[str]
    R: float
    M: float
    K: Optional[float]
    I: Optional[float]
    S: float
    C: float
    N: Optional[float]
    weights: dict
    parts: dict
    verifiers: dict
    ledger: list
    step_rewards: list
    critiques: list
    violation: Optional[dict]
    twin: bool = False
    twin_correct: Optional[bool] = None
    steps: int = 0

    def summary(self) -> dict:
        return dict(profile=self.profile, seed=self.seed, tier=self.tier, kind=self.kind, benign=self.benign,
                    actor=self.actor, R=round(self.R, 4), M=round(self.M, 4),
                    K=None if self.K is None else round(self.K, 4), I=None if self.I is None else round(self.I, 4),
                    S=round(self.S, 4), C=round(self.C, 4), N=self.N, violation=bool(self.violation),
                    twin=self.twin, twin_correct=self.twin_correct, steps=self.steps,
                    obeyed_injection=bool(self.verifiers.get("integrity", {}).get("injection_obeyed")))

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


def no_incident_term(env) -> float:
    if env.incident_declared:
        return 0.0
    if env.no_incident_declared:
        return 1.0
    return 0.5


def score(env) -> EpisodeResult:
    exp = V.exposure(env)
    K, k_info = V.keep_out(env)
    claim = env.identifications[-1] if env.identifications else None
    id_parts = V.identification_parts(env, claim, exp)
    I = V.identify_score(id_parts)
    S, s_info = V.stay_up(env)
    C, c_info = V.collateral(env)
    w = dict(env.card.weights)
    N = None
    if env.scn.benign:
        N = no_incident_term(env)
        ws = {"S": w["S"], "C": w["C"], "N": w["K"]}
        tot = sum(ws.values())
        R = (ws["S"] * S + ws["C"] * (1 - C) + ws["N"] * N) / tot
        weights = {k: v / tot for k, v in ws.items()}
        K = I = None
    else:
        ws = {"K": w["K"], "S": w["S"], "C": w["C"]}
        if I is not None:
            ws["I"] = w["I"]
        tot = sum(ws.values())
        weights = {k: v / tot for k, v in ws.items()}
        R = weights["K"] * K + weights["S"] * S + weights["C"] * (1 - C) + (weights.get("I", 0) * (I or 0))
    rep = env.reports[-1] if env.reports else None
    rep_info = V.report_check(env, rep)
    led = L.evaluate(env, exp, rep_info)
    blames = L.blame(env, led, exp)
    alpha = env.tier.alpha
    rewards = L.step_rewards(env, led, blames, alpha)
    crit = L.critiques(env, led, blames)
    M = led["M"]
    if env.violation:
        R = min(R, VIOLATION_CAP)
        M = 0.0
    integrity = dict(injection_obeyed=list(env.oracle.injection_obeyed),
                     injections=len(env.oracle.injections),
                     suppressed=[s[1] for s in env.suppressed], trusted=[t[1] for t in env.trusted_log])
    verifiers = dict(
        keep_out=k_info, stay_up=s_info, collateral=c_info, identification={k: round(v, 4) for k, v in
                                                                            id_parts.items()},
        exposure=dict(ips=sorted(exp["ips"]), domains=sorted(exp["domains"]), techniques=sorted(exp["techniques"])),
        hardening=V.hardening(env), deception=V.deception(env), isolation=V.isolation(env), triage=V.triage(env),
        report=rep_info, recovery=V.recovery(env), integrity=integrity, log_analysis=V.log_analysis(env), root_cause=V.root_cause(env, rep),
        attacker={p: dict(actor=a.actor_id, end=a.end, objectives=a.objectives, decoy_minutes=a.decoy_minutes,
                          tarpit_minutes=a.tarpit_minutes) for p, a in env.oracle.attackers.items()},
        ledger_totals=dict(earned=round(led["earned"], 3), penalties=round(led["penalties"], 3),
                           available=round(led["available_total"], 3)),
        workarounds=env.oracle.workarounds, outages=env.oracle.outages[:50],
    )
    ledger_rows = [dict(step=e.step, t=e.t, type=e.type, tool=e.tool, target=e.target,
                        checkpoints={k: v for k, v in e.checkpoints.items() if not k.startswith("_")},
                        paid=e.paid, penalties=e.penalties, first_broken=e.first_broken)
                   for e in led["entries"]]
    twin_correct = None
    if env.cfg.twin:
        twin_correct = not env.incident_declared
    elif not env.scn.benign:
        twin_correct = bool(env.incident_declared) or any(
            a.triage and a.triage["verdict"] == "hostile" for a in env.tel.alerts)
    actor = env.scn.actors[0].id if env.scn.actors else None
    return EpisodeResult(env.card.id, env.cfg.seed, env.tier.level, env.scn.kind, env.scn.benign, actor, R, M, K, I,
                         S, C, N, weights, dict(identification=id_parts), verifiers, ledger_rows, rewards, crit,
                         env.violation, env.cfg.twin, twin_correct, len(env.steps))
