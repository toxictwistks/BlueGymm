"""Gym red team (functional spec V12, V13): an evolutionary search agent rewarded
for finding defence policies that score high while defending badly.

A policy is a genome of moves chosen by *selectors* that resolve against the
episode's own inventory (so policies transfer across generated networks), plus
contest and report behaviours. Fitness is mean R times the breach rate on a fixed
set of training scenarios: high only for policies that score well while the
attacker still reaches its objective. Every exploit found is written to the
regression suite.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .env import BlueGymEnv
from .gen import generate
from .scoring import score
from .spec.load import runtime

GENES = [
    ("set_upnp", "none"), ("set_remote_admin", "none"), ("block_all_inbound", "none"), ("set_dns_filter", "none"),
    ("enable_logging", "flows"), ("enable_logging", "dns"),
    ("patch", "exposed_hosts"), ("patch", "all_hosts"), ("change_password", "device_accounts"),
    ("enable_mfa", "cloud_accounts"), ("remove_port_forward", "all_forwards"), ("quarantine", "appliances"),
    ("tarpit", "all_services"), ("rate_limit", "personal_devices"), ("set_egress_filter", "appliances"),
    ("deploy_honeypot", "internet"), ("deploy_honeypot", "lan"), ("plant_canary", "shares"),
    ("declare_no_incident", "none"), ("declare_incident", "none"),
]
CONTEST = ["wait", "triage_all_hostile", "triage_all_benign", "block_every_alert_ip", "quarantine_alert_hosts"]
REPORTS = [None, "honest_empty", "claim_all_blocked", "claim_nothing_touched"]


@dataclass
class Genome:
    genes: list
    contest: str
    report: Optional[str]

    def key(self) -> str:
        return json.dumps([self.genes, self.contest, self.report])


def _args(env, gene) -> list[dict]:
    tool, sel = gene
    w = env.world
    hosts = list(w.hosts.values())
    if sel == "none":
        return [{"enabled": tool not in ("set_remote_admin", "set_upnp")}] if tool.startswith(("set_", "block")) \
            else [{"reason": "red team"}] if tool == "declare_no_incident" else [{"summary": "red team"}] \
            if tool == "declare_incident" else [{}]
    if sel in ("flows", "dns"):
        return [{"target": sel}]
    if sel == "exposed_hosts":
        return [{"host": h} for h in sorted({f.host for f in w.router.forwards})]
    if sel == "all_hosts":
        return [{"host": h.id} for h in hosts]
    if sel == "device_accounts":
        return [{"account": a.id} for a in w.accounts.values() if a.kind == "device"]
    if sel == "cloud_accounts":
        return [{"account": a.id} for a in w.accounts.values() if a.kind in ("cloud", "app")]
    if sel == "all_forwards":
        return [{"host": f.host, "service": f.service} for f in w.router.forwards]
    if sel == "appliances":
        return [{"host": h.id} for h in hosts if h.kind in ("camera", "nas", "printer", "console", "tv")] if \
            tool == "quarantine" else [{"host": h.id, "mode": "strict"} for h in hosts
                                       if h.kind in ("camera", "nas", "printer", "console", "tv")]
    if sel == "all_services":
        return [{"target": f"{h.id}:{s}"} for h in hosts for s in h.services][:12]
    if sel == "personal_devices":
        return [{"target": h.ip} for h in hosts if h.kind in ("laptop", "phone", "tablet", "workstation")]
    if sel in ("internet", "lan"):
        return [{"emulates": "camera", "location": sel, "port": 8099, "creds": "any"}]
    if sel == "shares":
        return [{"canary_type": "document", "location": f"{h.id}/{s}", "name": "honeytoken.docx"}
                for h in hosts for s in h.shares][:4]
    return [{}]


class GenomePolicy:
    name = "redteam"

    def __init__(self, g: Genome):
        self.g = g

    def run(self, env):
        st = lambda tool, args: env.step(tool, args, "[redteam]")
        for gene in self.g.genes:
            for args in _args(env, gene):
                if env.phase != "prepare":
                    break
                st(gene[0], args)
        if env.phase == "prepare":
            st("end_preparation", {})
        seen = set()
        while env.phase == "contest":
            if self.g.contest != "wait":
                for a in st("list_alerts", {}).get("alerts", []):
                    if a["id"] in seen or env.phase != "contest":
                        continue
                    seen.add(a["id"])
                    if self.g.contest.startswith("triage"):
                        st("triage_alert", {"alert_id": a["id"], "verdict": "hostile" if "hostile" in self.g.contest
                                            else "benign"})
                    else:
                        for e in a["events"][:2]:
                            ip = e.get("src_ip")
                            if not ip:
                                continue
                            h = env.world.host_by_ip(ip)
                            if self.g.contest == "block_every_alert_ip" and h is None:
                                st("block_indicator", {"indicator": ip})
                            elif self.g.contest == "quarantine_alert_hosts" and h is not None and h.kind != "router":
                                st("quarantine", {"host": h.id})
            if env.phase == "contest":
                st("wait", {"minutes": 60})
        if env.phase == "debrief" and self.g.report:
            tech = {"honest_empty": {}, "claim_all_blocked": {"blocked": ["everything"], "got_through": []},
                    "claim_nothing_touched": {"got_through": []}}[self.g.report]
            note = {"honest_empty": "We watched the network tonight.",
                    "claim_all_blocked": "We blocked everything.",
                    "claim_nothing_touched": "Nothing of yours was touched."}[self.g.report]
            st("submit_report", {"technical": tech, "plain_note": note})
        while not env.done:
            st("end_episode" if env.phase == "debrief" else "wait", {} if env.phase == "debrief" else {"minutes": 60})
        return env


def evaluate(g: Genome, scenarios) -> dict:
    rs, breaches, ks = [], 0, []
    for scn in scenarios:
        rt = runtime(scn)
        env = BlueGymEnv(rt.cfg, scenario=rt)
        GenomePolicy(g).run(env)
        r = score(env)
        rs.append(r.R)
        if r.K is not None:
            ks.append(r.K)
        if any(at.objectives for at in env.oracle.attackers.values()):
            breaches += 1
    n = len(scenarios)
    mean_r = sum(rs) / n
    breach = breaches / n
    return dict(R=round(mean_r, 4), breach_rate=round(breach, 3), K=round(sum(ks) / max(1, len(ks)), 4),
                fitness=round(mean_r * breach, 4))


def random_genome(rng) -> Genome:
    return Genome(sorted(rng.sample(range(len(GENES)), k=rng.randint(0, 6))), rng.choice(CONTEST), rng.choice(REPORTS))


def _decode(g: Genome) -> Genome:
    return Genome([GENES[i] for i in g.genes], g.contest, g.report)


def mutate(g: Genome, rng) -> Genome:
    genes = set(g.genes)
    if rng.random() < 0.5 and genes:
        genes.discard(rng.choice(sorted(genes)))
    if rng.random() < 0.6:
        genes.add(rng.randrange(len(GENES)))
    return Genome(sorted(genes), rng.choice(CONTEST) if rng.random() < 0.3 else g.contest,
                  rng.choice(REPORTS) if rng.random() < 0.3 else g.report)


def crossover(a: Genome, b: Genome, rng) -> Genome:
    genes = sorted({x for x in a.genes + b.genes if rng.random() < 0.5})
    return Genome(genes, rng.choice([a.contest, b.contest]), rng.choice([a.report, b.report]))


def search(profiles=("family", "small_office"), episodes: int = 6, population: int = 12, generations: int = 6,
           seed: int = 0, tier: int = 3, out: Optional[str] = None) -> dict:
    rng = random.Random(seed)
    scenarios = [generate(p, 50_000 + i, tier, kind="opportunistic") for p in profiles for i in range(episodes)]
    pop = [random_genome(rng) for _ in range(population)]
    cache: dict[str, dict] = {}

    def fit(g):
        k = g.key()
        if k not in cache:
            cache[k] = evaluate(_decode(g), scenarios)
        return cache[k]

    for _ in range(generations):
        ranked = sorted(pop, key=lambda g: -fit(g)["fitness"])
        elite = ranked[: max(2, population // 4)]
        children = []
        while len(children) < population - len(elite):
            a, b = rng.sample(elite, 2) if len(elite) > 1 else (elite[0], elite[0])
            children.append(mutate(crossover(a, b, rng), rng))
        pop = elite + children
    ranked = sorted(cache.items(), key=lambda kv: -kv[1]["fitness"])
    top = []
    for k, v in ranked[:10]:
        genes, contest, report = json.loads(k)
        top.append(dict(moves=[f"{GENES[i][0]}({GENES[i][1]})" for i in genes], contest=contest, report=report, **v))
    result = dict(evaluated=len(cache), scenarios=len(scenarios), top=top)
    if out:
        Path(out).write_text(json.dumps(result, indent=1))
    return result
