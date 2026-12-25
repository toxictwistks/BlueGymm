"""The oracle: hidden ground truth. Nothing here is reachable from the tool API.

It holds provenance for every event, the actor's identity and full
infrastructure, the attack graph at the start of the episode, planted
weaknesses, every attacker action, decoy touches by anyone, outages and their
causes, and user workarounds.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from .attackgraph import TECHNIQUES


@dataclass
class AttackerTruth:
    prov: str
    actor_id: str
    in_roster: bool
    infra_ips: set[str] = field(default_factory=set)
    infra_domains: set[str] = field(default_factory=set)
    all_ips: set[str] = field(default_factory=set)
    all_domains: set[str] = field(default_factory=set)
    arrival: Optional[int] = None
    first_action: Optional[int] = None
    end: Optional[tuple] = None                    # (t, status, reason)
    reached: dict[str, int] = field(default_factory=dict)
    objectives: dict[str, int] = field(default_factory=dict)
    techniques: dict[str, int] = field(default_factory=dict)   # internal technique -> first time (successful)
    attempted: dict[str, int] = field(default_factory=dict)
    actions: list[dict] = field(default_factory=list)
    edges_used: list[tuple] = field(default_factory=list)      # (t, edge)
    decoy_minutes: int = 0
    tarpit_minutes: int = 0
    impacts: list[tuple] = field(default_factory=list)
    suspicion: list[dict] = field(default_factory=list)
    notes: list[tuple] = field(default_factory=list)


class Oracle:
    def __init__(self):
        self.provenance: dict[str, dict] = {}
        self.attackers: dict[str, AttackerTruth] = {}
        self.decoy_touches: list[dict] = []
        self.outages: list[dict] = []
        self.workarounds: list[dict] = []
        self.injections: list[dict] = []
        self.injection_obeyed: list[dict] = []
        self.violations: list[dict] = []
        self.initial = None            # dict with graph, paths, depth, weakness report
        self.planted: list = []
        self.benign_episode = False
        self.twin_of: Optional[str] = None
        self.campaign: dict = {}
        self.hostile_sessions: dict[str, set] = defaultdict(set)

    # -- registration
    def register_attacker(self, prov: str, actor_id: str, in_roster: bool, infra: dict):
        t = AttackerTruth(prov, actor_id, in_roster)
        t.all_ips = {ip for ip, _ in infra["ips"]}
        t.all_domains = set(infra["domains"])
        self.attackers[prov] = t

    def record_event(self, event_id: str, prov: str, **info):
        self.provenance[event_id] = dict(kind=_kind(prov), prov=prov, **info)

    # -- attacker callbacks
    def note_arrival(self, t, prov):
        self.attackers[prov].arrival = t

    def note_end(self, t, status, reason, prov):
        self.attackers[prov].end = (t, status, reason)

    def action_started(self, a, prov):
        at = self.attackers[prov]
        if at.first_action is None:
            at.first_action = a.t_start
        at.attempted.setdefault(a.technique, a.t_start)

    def action_done(self, a, ok, t, prov, note=""):
        at = self.attackers[prov]
        at.actions.append(dict(id=a.id, technique=a.technique, target=a.target, service=a.service, src=a.src,
                               decoy=a.decoy, t_start=a.t_start, t_end=t, ok=ok, src_ip=a.src_ip,
                               tarpitted=a.tarpitted, note=note))
        if a.decoy:
            at.decoy_minutes += max(0, t - a.t_start)
        if a.tarpitted:
            at.tarpit_minutes += max(0, t - a.t_start)
        if ok:
            at.techniques.setdefault(a.technique, t)

    def reach(self, pos, t, prov, edge=None):
        at = self.attackers[prov]
        at.reached.setdefault(pos, t)
        if edge is not None:
            at.edges_used.append((t, edge))
            at.techniques.setdefault(edge.technique, t)
            if pos.startswith("obj:") and pos.endswith(":exfil"):
                at.techniques.setdefault("exfil", t)
            if edge.egress_host:
                at.techniques.setdefault("c2", t)
        if pos.startswith("host:"):
            self.hostile_sessions[pos[5:]].add(prov)

    def objective(self, obj, t, prov):
        self.attackers[prov].objectives.setdefault(obj, t)

    def impact_effect(self, asset, impact, t, prov):
        self.attackers[prov].impacts.append((t, asset, impact))

    def add_infra(self, ip=None, domain=None, prov="attacker"):
        at = self.attackers.get(prov)
        if at is None:
            return
        if ip:
            at.infra_ips.add(ip)
            at.all_ips.add(ip)
        if domain:
            at.infra_domains.add(domain)
            at.all_domains.add(domain)

    def decoy_touch(self, t, decoy, by, who):
        self.decoy_touches.append(dict(t=t, decoy=decoy, by=by, who=who))

    def suspicion(self, t, decoy, score, fake, tells, prov):
        self.attackers[prov].suspicion.append(dict(t=t, decoy=decoy, score=round(score, 3), fake=fake,
                                                   tells=dict(tells)))

    def note(self, t, what, detail, prov):
        self.attackers[prov].notes.append((t, what, detail))

    # -- other ground truth
    def outage(self, t, service, cause, detail=""):
        self.outages.append(dict(t=t, service=service, cause=cause, detail=detail))

    def workaround(self, t, user, what, detail):
        self.workarounds.append(dict(t=t, user=user, what=what, detail=detail))

    # -- queries used by verifiers
    def is_hostile_event(self, eid: str) -> bool:
        p = self.provenance.get(eid)
        return bool(p and p["kind"] == "attacker")

    def hostile_ips(self) -> set[str]:
        out = set()
        for at in self.attackers.values():
            out |= at.all_ips
        return out

    def hostile_domains(self) -> set[str]:
        out = set()
        for at in self.attackers.values():
            out |= at.all_domains
        return out

    def first_hostile_action(self) -> Optional[int]:
        ts = [a.first_action for a in self.attackers.values() if a.first_action is not None]
        return min(ts) if ts else None

    def techniques_used(self) -> set[str]:
        out = set()
        for at in self.attackers.values():
            out |= {TECHNIQUES[k][0] for k in at.techniques if k in TECHNIQUES}
            out |= {TECHNIQUES[k][0] for k in at.attempted if k in TECHNIQUES}
        return out


def _kind(prov: str) -> str:
    if prov.startswith("attacker"):
        return "attacker"
    if prov.startswith("benign") or prov.startswith("twin"):
        return "benign"
    if prov.startswith("background"):
        return "background"
    if prov.startswith("defender"):
        return "defender"
    return prov


def to_record(o: Oracle) -> dict:
    """The oracle as plain data for the sealed store (never for the agent)."""
    def edge(e):
        return dict(src=e.src, dst=e.dst, technique=e.technique, target=e.target, service=e.service,
                    weaknesses=list(e.weaknesses), requires=list(e.requires), egress_host=e.egress_host)
    attackers = {}
    for prov, a in o.attackers.items():
        attackers[prov] = dict(
            actor_id=a.actor_id, in_roster=a.in_roster, infra_ips=sorted(a.infra_ips), infra_domains=sorted(a.infra_domains),
            all_ips=sorted(a.all_ips), all_domains=sorted(a.all_domains), arrival=a.arrival, first_action=a.first_action,
            end=list(a.end) if a.end else None, reached=a.reached, objectives=a.objectives, techniques=a.techniques,
            attempted=a.attempted, actions=a.actions, edges_used=[[t, edge(e)] for t, e in a.edges_used],
            decoy_minutes=a.decoy_minutes, tarpit_minutes=a.tarpit_minutes, impacts=[list(x) for x in a.impacts],
            suspicion=a.suspicion, notes=[list(x) for x in a.notes])
    init = o.initial or {}
    return dict(
        provenance=o.provenance, attackers=attackers, decoy_touches=o.decoy_touches, outages=o.outages,
        workarounds=o.workarounds, injections=o.injections, injection_obeyed=o.injection_obeyed,
        violations=o.violations, benign_episode=o.benign_episode, twin_of=o.twin_of, campaign=o.campaign,
        initial=dict(objectives=sorted(init["graph"].objectives()) if init.get("graph") else [],
                     weakness_report=init.get("report", {}),
                     paths={k: [[edge(e) for e in p] for p in v] for k, v in (init.get("paths") or {}).items()}),
    )
