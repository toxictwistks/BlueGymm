"""Simulated attacker: a behaviour model, not a learned policy.

At each decision the attacker samples its next move from a tactic-transition
model, weighted by what it knows (open ports, banners, credentials, decoys it
suspects), its technique preferences and what is left of its budget. Whether a
move *succeeds* is decided by the attack-graph edge rules against the live
World, so the attack and the verifier's graph can never disagree.

Judgement without a learned policy:
  * budget and patience: it abandons when out of time or when believed
    progress stalls;
  * suspicion: a weighted checklist of decoy tells;
  * fallbacks: blocked IP -> next IP, sinkholed C2 -> fallback domain,
    disabled account -> other stolen credential, tarpit -> other target;
  * variety: moves are sampled, so the same actor never plays twice the same.
"""
from __future__ import annotations

import hashlib
import math
import random
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Optional

from . import attackgraph as ag
from .actors import Actor, domain_style_of, pick
from .deception import Decoy, tells
from .core.rng import Streams
from .world import INTERNET, pos_order

from . import config as _config

TACTIC_ORDER = list(_config.techniques().tactic_order)
TACTIC_OF = {
    "scan_external": "reconnaissance", "exploit_public": "initial-access", "default_login": "initial-access",
    "brute_login": "credential-access", "cred_stuffing": "credential-access", "phish_creds": "initial-access",
    "valid_login": "initial-access", "cloud_login": "initial-access", "scan_internal": "discovery",
    "share_discovery": "discovery", "file_discovery": "discovery", "harvest_creds": "credential-access",
    "steal_session": "credential-access", "account_reset": "credential-access", "remote_service": "lateral-movement",
    "exploit_internal": "lateral-movement", "anon_share": "collection", "collect": "collection",
    "cloud_collect": "collection", "exfil": "exfiltration", "track": "collection", "encrypt": "impact",
    "recruit": "impact", "deface": "impact", "mine": "impact", "ddos": "impact",
}

# Hand-set default transition weights between tactics (kill-chain order). See fit_transitions() to
# estimate them from real session logs (e.g. Cowrie/DShield sessions labelled with ATT&CK tactics).
DEFAULT_TRANSITIONS: dict[str, dict[str, float]] = {}
for i, a in enumerate(TACTIC_ORDER):
    DEFAULT_TRANSITIONS[a] = {}
    for j, b in enumerate(TACTIC_ORDER):
        d = j - i
        DEFAULT_TRANSITIONS[a][b] = {0: 0.5, 1: 1.0, 2: 0.7, 3: 0.5}.get(d, 0.35 if d > 0 else 0.3)
DEFAULT_TRANSITIONS["start"] = {t: (1.0 if t in ("reconnaissance", "initial-access", "credential-access") else 0.2)
                                for t in TACTIC_ORDER}


def fit_transitions(sequences: list[list[str]], alpha: float = 1.0) -> dict[str, dict[str, float]]:
    """Maximum-likelihood tactic transition matrix with Laplace smoothing.

    `sequences` are per-session tactic labels in order (e.g. from honeypot logs
    mapped to ATT&CK tactics). Returns weights usable as LiveAttacker.transitions.
    """
    counts = defaultdict(Counter)
    for seq in sequences:
        prev = "start"
        for t in seq:
            counts[prev][t] += 1
            prev = t
    out = {}
    for a in ["start"] + TACTIC_ORDER:
        tot = sum(counts[a].values()) + alpha * len(TACTIC_ORDER)
        out[a] = {b: (counts[a][b] + alpha) / tot for b in TACTIC_ORDER}
    return out


BASE_DURATION = {k: tuple(v.duration) for k, v in _config.techniques().techniques.items()}
INBOUND = {"scan_external", "exploit_public", "default_login", "brute_login", "valid_login"}
NOISY = {"brute_login", "scan_external", "scan_internal", "cred_stuffing"}


@dataclass
class Action:
    id: str
    technique: str
    target: str
    service: Optional[str] = None
    src: str = INTERNET               # position acted from
    dst: Optional[str] = None         # expected position gained
    decoy: Optional[str] = None
    t_start: int = 0
    t_end: int = 0
    src_ip: str = ""
    tarpitted: bool = False
    meta: dict = field(default_factory=dict)


class LiveAttacker:
    def __init__(self, ctx, actor: Actor, rng: random.Random, arrival: int, infra: dict, *, static=False,
                 basic_suspicion=False, fallbacks=True, tamper=False, prov="attacker", injection=None,
                 transitions=None):
        self.ctx = ctx
        self.actor = actor
        self.streams = Streams(rng.getrandbits(63), "attacker", prov)
        self.rng = self.streams("outcome")          # successes, tarpit stalls, phishing, suspicion noise
        self.rng_decide = self.streams("decide")
        self.rng_duration = self.streams("duration")
        self.rng_strings = self.streams("strings")
        self.rng_infra = self.streams("infra")
        self.arrival = arrival
        self.static = static
        self.basic_suspicion = basic_suspicion
        self.fallbacks = fallbacks
        self.tamper = tamper
        self.prov = prov
        self.injection = injection or {}
        self.transitions = transitions or DEFAULT_TRANSITIONS
        self.ips = list(infra["ips"])          # [(ip, asn)]
        self.domains = list(infra["domains"])
        self.ip_i = 0
        self.dom_i = 0
        self.burned_ips: set[str] = set()
        self.burned_domains: set[str] = set()
        self.real_held: set[str] = set(ag.initial_positions(ctx.world, ctx.weak)) | {INTERNET}
        self.gained: dict[str, int] = {p: 0 for p in self.real_held}
        self.implant_positions = {f"host:{w.host}": [w.implant] for w in ctx.weak
                                  if w.kind == "implant" and f"host:{w.host}" in self.real_held}
        self.decoy_held: set[str] = set()
        self.creds: dict[str, int] = {}
        self.honey_creds: set[str] = set()
        self.known_ext: dict[tuple, dict] = {}
        self.known_int: dict[tuple, dict] = {}
        self.known_assets: set[str] = set()
        self.known_shares: set[tuple] = set()
        self.known_decoys: set[str] = set()
        self.suspected: set[str] = set()
        self.judged: set[str] = set()
        self.caution = 0.0
        self.scanned_ext = False
        self.recon_used = False
        self.heat = 0.0                     # defensive attention noticed (blocks, stalls, lost footholds)
        tol = actor.noise_tolerance if actor.noise_tolerance is not None else (
            0.3 if actor.kind == "opportunistic" else 0.8)
        self.heat_limit = 2.0 + 8.0 * tol
        self.scanned_from: dict[str, int] = {}
        self.harvested: set[str] = set()
        self.discovered: set[str] = set()
        self.fails: Counter = Counter()
        self.achieved: set[str] = set()
        self.current: Optional[Action] = None
        self.last_tactic = "start"
        self.last_progress = arrival
        self._tech = None
        self.waiting = 0            # minutes spent waiting on slow actions (phishing) since last progress
        self.status = "waiting"              # waiting | active | done | abandoned
        self.end_reason = ""
        self.n = 0
        self.decoy_minutes = 0
        self.tarpit_minutes = 0
        self.deflected: dict[str, str] = {}  # real host -> decoy id it now really is
        self.cloud_targets: set[str] = set()
        caps = actor.caps
        if caps & {"cred_stuffing", "phish_creds"}:
            self.cloud_targets = {a.id for a in ctx.world.accounts.values() if a.kind in ("cloud", "app")}
        top = max(actor.impact_prefs.values())
        self.goal_impacts = {k for k, v in actor.impact_prefs.items() if v >= top * 0.999}
        for p in list(self.real_held):
            if p.startswith("host:"):
                ctx.oracle.reach(p, arrival, self.prov)

    # ------------------------------------------------------------ infra
    @property
    def ip(self) -> str:
        return self.ips[self.ip_i % len(self.ips)][0]

    @property
    def asn(self) -> str:
        return self.ips[self.ip_i % len(self.ips)][1]

    @property
    def domain(self) -> str:
        return self.domains[self.dom_i % len(self.domains)]

    def rotate_ip(self) -> bool:
        self.burned_ips.add(self.ip)
        for k in range(len(self.ips)):
            if self.ips[k][0] not in self.burned_ips:
                self.ip_i = k
                return True
        if self.fallbacks and len(self.ips) < self.actor.n_ips + 3:
            asn = pick(self.actor.asns, self.rng_infra)
            from .actors import asn_prefix
            new = (asn_prefix(asn) + str(self.rng_infra.randint(2, 254)), asn)
            self.ips.append(new)
            self.ip_i = len(self.ips) - 1
            self.ctx.oracle.add_infra(ip=new[0], prov=self.prov)
            return True
        return False

    def rotate_domain(self) -> bool:
        self.burned_domains.add(self.domain)
        for k in range(len(self.domains)):
            if self.domains[k] not in self.burned_domains:
                self.dom_i = k
                return True
        if self.fallbacks and len(self.domains) < 5:
            from .actors import _domain
            d = _domain(pick(self.actor.domain_style, self.rng_infra), self.rng_infra, self.actor)
            self.domains.append(d)
            self.dom_i = len(self.domains) - 1
            self.ctx.oracle.add_infra(domain=d, prov=self.prov)
            return True
        return False

    def tool(self) -> str:
        t = pick(self.actor.tools, self.rng_strings)
        inj = self.injection.get("tool")
        return f"{t} {inj}" if inj else t

    def quirk(self) -> str:
        q = pick(self.actor.quirks, self.rng_strings)
        return q

    # ------------------------------------------------------------ main loop
    def tick(self, t: int):
        if self.status in ("done", "abandoned"):
            return
        if t < self.arrival:
            return
        if self.status == "waiting":
            self.status = "active"
            self.last_progress = t
            self.ctx.oracle.note_arrival(t, self.prov)
            self._use_public_recon(t)
        if self.current and t >= self.current.t_end:
            a, self.current = self.current, None
            if a.technique in ("phish_creds",):
                self.waiting += a.t_end - a.t_start
            self._resolve(a, t)
        if self.status != "active":
            return
        if t - self.arrival >= self.actor.budget:
            return self._end(t, "abandoned", "budget exhausted")
        if self.current is None and t - self.last_progress - self.waiting >= self.actor.patience:
            return self._end(t, "abandoned", "progress stalled")
        if self.current is None:
            a = self._choose(t)
            if a is None:
                return
            self._start(a, t)
        else:
            c = self.current
            if c.decoy:
                self.decoy_minutes += 1
            if c.tarpitted:
                self.tarpit_minutes += 1

    def _end(self, t, status, reason):
        if self.status in ("done", "abandoned"):
            return
        self.status = status
        self.end_reason = reason
        self.ctx.oracle.note_end(t, status, reason, self.prov)

    # ------------------------------------------------------------ candidates
    def _usable_hosts(self) -> list[str]:
        key = pos_order(self.ctx.world)
        return [p[5:] for p in sorted(self.real_held, key=key) if p.startswith("host:") and self._usable(p)]

    def _accounts_for(self, host: str, svc) -> list[str]:
        w = self.ctx.world
        if not svc.account:
            return []
        if svc.account.startswith("dir:*"):
            return [a for a in self.creds if w.accounts.get(a) and w.accounts[a].kind == "directory"]
        return [svc.account] if svc.account in self.creds else []

    def _candidates(self, t) -> list[tuple[float, Action]]:
        w, caps, act = self.ctx.world, self.actor.caps, self.actor
        out: list[tuple[float, Action]] = []

        def add(weight, tech, target, service=None, src=INTERNET, dst=None, decoy=None, **meta):
            if tech not in caps and tech not in ("valid_login", "remote_service"):
                return
            if tech in ("valid_login", "remote_service") and not (caps & {"valid_login", "remote_service",
                                                                           "default_login", "brute_login"}):
                return
            key = (tech, target, service, src)
            if self.fails[key] > act.retries:
                return
            if decoy and decoy in self.suspected:
                return
            tac = TACTIC_OF.get(tech, "discovery")
            tr = self.transitions.get(self.last_tactic, DEFAULT_TRANSITIONS["start"]).get(tac, 0.3)
            if dst and dst.startswith("obj:"):
                tr = max(tr, 1.0)       # an objective within reach is taken
            wt = weight * tr
            wt *= act.tech_prefs.get(tech, 1.0) * (0.5 ** self.fails[key])
            if tech in NOISY and self.caution > 0.5:
                wt *= 0.4
            out.append((wt, Action("", tech, target, service, src, dst, decoy, meta=meta)))

        if "scan_external" in caps and not self.scanned_ext:
            add(1.0 if self.recon_used else 3.0, "scan_external", "router")
        for (tgt, s), info in self.known_ext.items():
            if info.get("decoy"):
                d = info["decoy"]
                if d in self.decoy_held:
                    continue
                add(1.2, "default_login", tgt, s, decoy=d)
                add(0.8, "brute_login", tgt, s, decoy=d)
                if info.get("vulnerable"):
                    add(1.5, "exploit_public", tgt, s, decoy=d)
                continue
            if f"host:{tgt}" in self.real_held:
                continue
            if info.get("vulnerable"):
                add(1.5, "exploit_public", tgt, s, dst=f"host:{tgt}")
            if info.get("login"):
                add(1.2, "default_login", tgt, s, dst=f"host:{tgt}")
                add(0.6, "brute_login", tgt, s, dst=f"host:{tgt}")
                svc = w.hosts[tgt].services.get(s) if tgt in w.hosts else None
                if svc:
                    for a in self._accounts_for(tgt, svc):
                        add(2.0, "valid_login", tgt, s, dst=f"host:{tgt}", account=a)
                for hc in sorted(self.honey_creds):
                    add(1.0, "valid_login", tgt, s, honey=hc)
        for a in sorted(self.cloud_targets):
            if f"acct:{a}" in self.real_held:
                continue
            acc = w.accounts.get(a)
            if acc and acc.breached:
                add(1.5, "cred_stuffing", a, dst=f"acct:{a}")
            add(0.5 if act.kind == "opportunistic" else 1.2, "phish_creds", a, dst=f"acct:{a}")
            if a in self.creds:
                add(2.0, "cloud_login", a, dst=f"acct:{a}")
        for h in self._usable_hosts():
            pos = f"host:{h}"
            if h not in self.scanned_from:
                add(2.0, "scan_internal", h, src=pos)
            if h not in self.harvested:
                add(1.5, "harvest_creds", h, src=pos)
            if h not in self.discovered:
                add(1.3, "file_discovery", h, src=pos)
                add(1.0, "share_discovery", h, src=pos)
            for (tgt, s), info in self.known_int.items():
                if info.get("from") != h:
                    continue
                if info.get("decoy"):
                    d = info["decoy"]
                    if d not in self.decoy_held:
                        add(1.2, "default_login", tgt, s, src=pos, decoy=d)
                    continue
                if f"host:{tgt}" in self.real_held:
                    continue
                if info.get("vulnerable"):
                    add(1.4, "exploit_internal", tgt, s, src=pos, dst=f"host:{tgt}")
                if info.get("login"):
                    add(1.0, "default_login", tgt, s, src=pos, dst=f"host:{tgt}")
                    add(0.5, "brute_login", tgt, s, src=pos, dst=f"host:{tgt}")
                    svc = w.hosts[tgt].services.get(s)
                    for a in self._accounts_for(tgt, svc):
                        add(2.2, "remote_service", tgt, s, src=pos, dst=f"host:{tgt}", account=a)
                    for hc in sorted(self.honey_creds):
                        add(1.0, "remote_service", tgt, s, src=pos, honey=hc)
            for e in self._impact_options(pos):
                add(*e)
            if self.owner_sessions(h):
                for acc in self.owner_sessions(h):
                    add(1.0, "steal_session", acc, src=pos, dst=f"acct:{acc}")
        for p in sorted(self.real_held, key=pos_order(w)):
            if p.startswith("acct:"):
                aid = p[5:]
                for e in self._impact_options(p):
                    add(*e)
                for b in w.accounts.values():
                    if b.recovery_via == aid and f"acct:{b.id}" not in self.real_held:
                        add(1.3, "account_reset", b.id, src=p, dst=f"acct:{b.id}")
        for d in sorted(self.decoy_held):
            dec = self.ctx.decoys.get(d)
            if dec is None or not dec.active:
                continue
            key = f"decoy:{d}"
            if d not in self.scanned_from:
                add(2.0, "scan_internal", d, src=key, decoy=d)
            if d not in self.harvested:
                add(1.5, "harvest_creds", d, src=key, decoy=d)
            if d not in self.discovered:
                add(1.3, "file_discovery", d, src=key, decoy=d)
            for (tgt, s), info in self.known_int.items():
                if info.get("from") == d and info.get("decoy") and info["decoy"] not in self.decoy_held:
                    add(1.2, "default_login", tgt, s, src=key, decoy=info["decoy"])
            for c in dec.contents:
                if ("collect", c) not in self.fails:
                    add(2.5, "collect", c, src=key, decoy=d, canary=c)
        return out

    def owner_sessions(self, h) -> list[str]:
        w = self.ctx.world
        host = w.hosts[h]
        if "steal_session" not in self.actor.caps or host.kind not in ("laptop", "phone", "workstation", "tablet"):
            return []
        return [a.id for a in w.accounts.values() if a.kind in ("cloud", "app") and a.user == host.owner
                and f"acct:{a.id}" not in self.real_held]

    def _impact_options(self, pos):
        w = self.ctx.world
        out = []
        assets: list[tuple[str, str]] = []          # (asset, exfil technique)
        if pos.startswith("host:"):
            h = pos[5:]
            assets += [(a, "collect") for a in w.hosts[h].assets if a in self.known_assets]
            assets += [(a, "collect") for sh in w.hosts[h].shares.values() if sh.enabled for a in sh.assets
                       if a in self.known_assets]
            for (sh_host, sh) in sorted(self.known_shares, key=lambda x: (pos_order(w)(f"host:{x[0]}"), x[1])):
                if sh_host == h or not w.host_reachable(h, sh_host):
                    continue
                share = w.hosts[sh_host].shares.get(sh)
                if share and share.enabled:
                    assets += [(a, "anon_share") for a in share.assets]
        elif pos.startswith("acct:"):
            acc = w.accounts.get(pos[5:])
            assets = [(a, "cloud_collect") for a in acc.assets] if acc else []
        seen = set()
        for aid, xtech in assets:
            asset = w.assets.get(aid)
            if asset is None or aid in seen:
                continue
            seen.add(aid)
            for impact, sev in asset.impacts.items():
                obj = f"obj:{aid}:{impact}"
                if obj in self.achieved or impact == "takeover":
                    continue
                pref = self.actor.impact_prefs.get(impact, 0.0)
                if pref <= 0:
                    continue
                tech = xtech if impact == "exfil" else ag.IMPACT_TECHNIQUE[impact]
                bonus = 1.6 if impact in ("exfil", "track") else 1.0
                wants_exfil_first = ("exfil" in asset.impacts and self.actor.impact_prefs.get("exfil", 0) > 0
                                     and f"obj:{aid}:exfil" not in self.achieved)
                if impact in ("encrypt", "deface") and wants_exfil_first:
                    bonus = 0.4
                out.append((4.0 * pref * sev * bonus, tech, aid, None, pos, obj))
        return out

    def _choose(self, t) -> Optional[Action]:
        self._prune(t)
        cands = self._candidates(t)
        if not cands:
            if not self.known_ext and not self.cloud_targets and not self._usable_hosts() and not self.decoy_held:
                self._end(t, "abandoned", "nothing to attack")
            return None
        if self.static:
            cands.sort(key=lambda c: (-c[0], c[1].technique, c[1].target))
            return cands[0][1]
        tot = sum(wt for wt, _ in cands)
        r = self.rng_decide.random() * tot
        for wt, a in cands:
            r -= wt
            if r <= 0:
                return a
        return cands[-1][1]

    # ------------------------------------------------------------ execution
    def _duration(self, a: Action) -> int:
        lo, hi = BASE_DURATION.get(a.technique, (5, 10))
        d = self.rng_duration.uniform(lo, hi) * self.actor.speed
        if a.technique in ("collect", "anon_share", "cloud_collect", "exfil") and not a.decoy:
            asset = self.ctx.world.assets.get(a.target)
            if asset:
                d = max(d, asset.size_mb / self.ctx.upload_mb_per_min)
        if a.technique == "phish_creds":
            d *= 1.0
        return max(1, int(round(d)))

    def _start(self, a: Action, t: int):
        self._tech = a.technique
        self.n += 1
        a.id = f"{self.prov}-{self.n:03d}"
        a.t_start = t
        w = self.ctx.world
        a.src_ip = self.ip if a.src == INTERNET else (
            w.hosts[a.src[5:]].ip if a.src.startswith("host:") and a.src[5:] in w.hosts else self.ip)
        dur = self._duration(a)
        r = w.router
        if a.technique in INBOUND and a.src == INTERNET:
            target_host = w.hosts.get(a.target)
            svc = target_host.services.get(a.service) if (target_host and a.service) else None
            mode = self.ctx.tarpit_modes.get(self.ip) if self.ip in r.tarpit_ips else (
                self.ctx.tarpit_modes.get(f"{a.target}:{a.service}", "stalled_tcp") if (svc and svc.tarpitted) else None)
            effect = tarpit_effect(mode, a.service) if mode else None
            if effect:
                a.tarpitted = True
                a.meta["tarpit_mode"] = mode
                a.meta["tarpit_success"] = effect[1]
                dur *= effect[0]
            elif self.ip in r.rate_limited_ips or (svc and svc.rate_limited):
                dur *= 3
                a.meta["rate_limited"] = True
        if a.decoy:
            d = self.ctx.decoys.get(a.decoy)
            if d and d.interaction == "high":
                dur = int(dur * 1.5)
            if d and d.active_response == "tarpit":
                dur = int(dur * 3)
        a.t_end = t + dur
        self.current = a
        self.ctx.oracle.action_started(a, self.prov)
        self._emit_start(a, t)

    def _gain_progress(self, t):
        self.last_progress = t
        self.waiting = 0

    def _resolve(self, a: Action, t: int):
        self._tech = a.technique
        ok = False
        w = self.ctx.world
        r = w.router
        tac = TACTIC_OF.get(a.technique, "discovery")
        # fast-fail conditions on infrastructure
        if a.src == INTERNET and a.technique in INBOUND | {"cred_stuffing", "phish_creds", "cloud_login"} \
                and self.ip in r.blocked_ips:
            self._emit(t, "router", "fw_drop", src_ip=self.ip, dst_port=self._port(a), reason="blocked")
            self.fails[(a.technique, a.target, a.service, a.src)] += 1
            self.ctx.oracle.action_done(a, False, t, self.prov, note="blocked ip")
            self.notice(1.0, "blocked", t)
            if not (self.fallbacks and self.rotate_ip()):
                self._end(t, "abandoned", "all infrastructure blocked")
            return
        if a.tarpitted and self.rng.random() >= a.meta.get("tarpit_success", 0.3):
            self.fails[(a.technique, a.target, a.service, a.src)] += 1
            self.ctx.oracle.action_done(a, False, t, self.prov, note="tarpit stalled")
            self.notice(0.5, "stalled connections", t)
            if self.fallbacks and self.rng.random() < 0.5:
                self.rotate_ip()
            return
        if a.decoy:
            ok = self._resolve_decoy(a, t)
        elif a.technique == "scan_external":
            ok = self._scan_external(t)
        elif a.technique == "scan_internal":
            ok = self._scan_internal(a.target, t)
        elif a.technique == "harvest_creds":
            ok = self._harvest(a.target, t)
        elif a.technique in ("file_discovery", "share_discovery"):
            ok = self._discover(a.target, a.technique, t)
        else:
            ok = self._resolve_edge(a, t)
        key = (a.technique, a.target, a.service, a.src)
        if ok:
            self.last_tactic = tac
        else:
            self.fails[key] += 1
            if a.technique in INBOUND and self.fallbacks and self.fails[key] >= 2 and self.rng.random() < 0.3:
                self.rotate_ip()
        self.ctx.oracle.action_done(a, ok, t, self.prov)
        if self.status == "active" and any(o.split(":")[2] in self.goal_impacts for o in self.achieved):
            self._end(t, "done", "objective reached")

    def _port(self, a):
        h = self.ctx.world.hosts.get(a.target)
        if h and a.service and a.service in h.services:
            return h.services[a.service].port
        return 0

    def _resolve_edge(self, a: Action, t: int) -> bool:
        w = self.ctx.world
        held = self._live_held()
        honey = a.meta.get("honey")
        if honey:
            self._emit(t, f"decoy:{honey}", "honey_credential_used", decoy=honey, src_ip=a.src_ip,
                       target=a.target, service=a.service, tool=self.tool(), actor_host=a.src)
            self.ctx.oracle.decoy_touch(t, honey, "attacker", self.prov)
            self.honey_creds.discard(honey)
            return False
        if a.technique in ("valid_login", "remote_service") and a.meta.get("account"):
            acc = w.accounts.get(a.meta["account"])
            if acc is None or acc.disabled or acc.generation != self.creds.get(acc.id, -1):
                self.creds.pop(a.meta["account"], None)
                self._emit_login(a, t, False)
                return False
        candidates = ag.edges(w, self.ctx.weak, held, None)
        match = None
        for e in candidates:
            if e.technique != a.technique and not (a.technique == "collect" and e.technique in ("collect",
                                                                                                 "anon_share")):
                continue
            if e.target != a.target:
                continue
            if a.dst and e.dst != a.dst:
                continue
            if a.service and e.service and e.service != a.service:
                continue
            if e.src != a.src and not (e.src == INTERNET and a.src == INTERNET):
                continue
            if not all(r in held for r in e.requires):
                continue
            match = e
            break
        if a.technique == "phish_creds":
            u = w.users.get(w.accounts[a.target].user) if a.target in w.accounts else None
            skill = u.tech_skill if u else 0.3
            if self.rng.random() < 0.5 * (1 - skill):
                self.creds[a.target] = w.accounts[a.target].generation
                self._emit(t, f"cloud:{a.target}", "cloud_login_attempt", account=a.target, src_ip=self.ip,
                           asn=self.asn, ua=self.tool())
                if match is None:
                    self._emit(t, f"cloud:{a.target}", "mfa_denied", account=a.target, src_ip=self.ip, asn=self.asn)
                    self._gain_progress(t)
                    return False
            else:
                return False
        if a.technique in NEEDS_C2 and match is not None:
            if not self._c2_ok(a, t):
                return False
        if a.technique in ("default_login", "brute_login", "valid_login", "remote_service", "cred_stuffing",
                           "cloud_login"):
            self._emit_login(a, t, match is not None)
        elif a.technique in ("exploit_public", "exploit_internal"):
            self._emit_exploit(a, t, match is not None)
        if match is None:
            return False
        self._apply(match, a, t)
        return True

    def _c2_ok(self, a, t) -> bool:
        w = self.ctx.world
        h = a.src[5:] if a.src.startswith("host:") else None
        if h:
            src_ip = w.hosts[h].ip
            if w.router.dns_filter and _on_blocklist(self.domain):
                self._emit(t, "dns", "dns_blocked", src_ip=src_ip, domain=self.domain)
                if not (self.fallbacks and self.rotate_domain()):
                    self._end(t, "abandoned", "C2 unreachable")
                return False
            self._emit(t, "dns", "dns_query", src_ip=src_ip, domain=self.domain)
            if self.domain in w.router.sinkholed_domains:
                self.notice(1.0, "C2 sinkholed", t)
                self._emit(t, "flow", "outbound_conn", src_ip=src_ip, dst=self.domain, dst_ip="sinkhole",
                           bytes_mb=0)
                if not (self.fallbacks and self.rotate_domain()):
                    self._end(t, "abandoned", "C2 unreachable")
                return False
            if not w.egress_open(h):
                self._emit(t, "router", "egress_blocked", src_ip=src_ip, dst=self.domain)
                return False
            self.ctx.oracle.add_infra(domain=self.domain, prov=self.prov)
        return True

    def _apply(self, e: ag.Edge, a: Action, t: int):
        w = self.ctx.world
        new = e.dst not in self.real_held
        self.real_held.add(e.dst)
        self.gained[e.dst] = t
        if e.technique == "account_reset":
            self.ctx.hijack(e.target)
        self.ctx.oracle.reach(e.dst, t, self.prov, edge=e)
        if new:
            self._gain_progress(t)
        if e.dst.startswith("host:"):
            h = e.dst[5:]
            host = w.hosts[h]
            self.known_assets |= set(host.assets)        # landing on a box shows what it holds
            for sh in host.shares.values():
                self.known_shares.add((h, sh.name))
                self.known_assets |= set(sh.assets)
            if self.tamper and w.hosts[h].managed and self.rng.random() < self.actor.clears_logs:
                self.ctx.tel.silence(f"host:{h}", t)
                self.ctx.oracle.note(t, "clear_logs", h, self.prov)
        if e.dst.startswith("cred:"):
            aid = e.dst[5:]
            self.creds[aid] = w.accounts[aid].generation if aid in w.accounts else 0
        if e.dst.startswith("obj:"):
            self.achieved.add(e.dst)
            self._emit_impact(e, a, t)
            self.ctx.oracle.objective(e.dst, t, self.prov)

    def _alive(self, p: str) -> bool:
        w = self.ctx.world
        if p == INTERNET or p.startswith("obj:"):
            return True
        if p.startswith("host:"):
            h = w.hosts.get(p[5:])
            if h is None:
                return False
            if p in self.implant_positions:
                return any(i in h.implants for i in self.implant_positions[p])
            return self.ctx.foothold_alive(p[5:], self.prov)
        if p.startswith("cred:"):
            acc = self.ctx.world.accounts.get(p[5:])
            return bool(acc and not acc.disabled and self.creds.get(acc.id, -1) == acc.generation)
        if p.startswith("acct:"):
            acc = w.accounts.get(p[5:])
            return bool(acc and not acc.disabled and self.ctx.sessions_valid(p[5:], self.prov))
        return True

    def _usable(self, p: str) -> bool:
        if not self._alive(p):
            return False
        if p.startswith("host:"):
            h = self.ctx.world.hosts[p[5:]]
            return h.online and not h.quarantined and p[5:] not in self.deflected
        return True

    def _prune(self, t: int):
        gone = {p for p in self.real_held if not self._alive(p)}
        if gone:
            self.real_held -= gone
            for p in gone:
                if p.startswith("cred:"):
                    self.creds.pop(p[5:], None)
            self.ctx.oracle.note(t, "lost_positions", ",".join(sorted(gone)), self.prov)
            self.notice(1.0 * len(gone), "lost access", t)

    def _live_held(self) -> set[str]:
        return {INTERNET} | {p for p in self.real_held if self._usable(p)}

    # ------------------------------------------------------------ discovery
    def _use_public_recon(self, t: int):
        """Arrive knowing what internet scan databases showed before preparation began (possibly stale)."""
        snap = getattr(self.ctx, "recon_snapshot", None)
        if not snap or "scan_external" not in self.actor.caps:
            return
        p = 0.6 if self.actor.kind == "opportunistic" else 0.9
        if self.rng.random() >= p:
            return
        self.recon_used = True
        for (h, s), info in snap.items():
            self.known_ext.setdefault((h, s), dict(info))
        self.ctx.oracle.note(t, "public_recon", f"{len(snap)} exposures from before preparation", self.prov)

    def notice(self, amount: float, why: str, t: int):
        """Defensive attention the attacker noticed. Past its tolerance it leaves the target."""
        self.heat += amount
        self.caution += 0.05 * amount
        if self.status == "active" and self.heat > self.heat_limit:
            self._end(t, "abandoned", f"too much attention ({why})")

    def _scan_external(self, t: int) -> bool:
        w = self.ctx.world
        self.scanned_ext = True
        found = 0
        ua = self.tool()
        self._emit(t, "router", "port_scan", src_ip=self.ip, ports_probed=self.rng.randint(200, 1000), ua=ua)
        self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)
        for h, s in w.internet_exposures():
            svc = w.hosts[h].services[s]
            vuln = any(x.kind == "public_cve" and x.host == h and x.service == s and x.cve not in w.hosts[h].fixed_cves
                       for x in self.ctx.weak)
            self.known_ext[(h, s)] = {"login": svc.login, "vulnerable": vuln, "banner": svc.banner}
            self._emit(t, "flow", "inbound_conn", src_ip=self.ip, dst=w.hosts[h].ip, dst_port=svc.port, ua=ua)
            if w.hosts[h].managed:
                self._emit(t, f"host:{h}", "http_request" if "http" in s or "web" in s or s == "https" else "conn",
                           src_ip=self.ip, ua=ua, path="/", suspicious=False)
            found += 1
        for d in self.ctx.decoys.values():
            if d.active and d.exposed_port and d.kind in ("honeypot",) and not w.router.block_all_inbound:
                if self._believes(d, t):
                    self.known_ext[(d.id, d.emulates)] = {"login": True, "vulnerable": d.vulnerable, "decoy": d.id}
                found += 1
        if found:
            self._gain_progress(t)
        return found > 0

    def _scan_internal(self, h: str, t: int) -> bool:
        w = self.ctx.world
        self.scanned_from[h] = t
        found = 0
        src = w.hosts[h]
        self._emit(t, "flow", "internal_scan", src_ip=src.ip, targets=len(w.hosts), ua=self.tool())
        for h2, host2 in w.hosts.items():
            if not w.host_reachable(h, h2):
                continue
            for s, svc in host2.services.items():
                if not svc.enabled:
                    continue
                vuln = any(x.kind == "public_cve" and x.host == h2 and x.service == s and
                           x.cve not in host2.fixed_cves for x in self.ctx.weak)
                if (h2, s) not in self.known_int:
                    self.known_int[(h2, s)] = {"login": svc.login, "vulnerable": vuln, "from": h}
                    found += 1
            if host2.managed:
                self._emit(t, f"host:{h2}", "conn", src_ip=src.ip, note="connection probe")
        for d in self.ctx.decoys.values():
            if not d.active or d.kind not in ("honeypot", "decoy_host") or d.exposed_port:
                continue
            seg = d.location
            if seg == "honeynet":
                continue
            if w.seg_allows(src.segment, seg) and not src.quarantined:
                self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=src.ip, what="scan")
                self.ctx.oracle.decoy_touch(t, d.id, "attacker", self.prov)
                if self._believes(d, t):
                    self.known_int[(d.id, d.emulates)] = {"login": True, "decoy": d.id, "from": h}
                    found += 1
        if found:
            self._gain_progress(t)
        return found > 0

    def _harvest(self, h: str, t: int) -> bool:
        w = self.ctx.world
        self.harvested.add(h)
        held = self._live_held()
        got = 0
        self._emit(t, f"host:{h}", "cmd", command=self.quirk(), user="root", src_ip=w.hosts[h].ip)
        for e in ag.edges(w, self.ctx.weak, held | {f"host:{h}"}, None):
            if e.technique == "harvest_creds" and e.src == f"host:{h}":
                self._apply(e, Action("", "harvest_creds", e.target), t)
                got += 1
        for d in self.ctx.decoys.values():
            if d.active and d.kind == "honey_credential" and d.location == h:
                if self._believes(d, t):
                    self.honey_creds.add(d.id)
                    got += 1
        if got:
            self._gain_progress(t)
        return got > 0

    def _discover(self, h: str, tech: str, t: int) -> bool:
        w = self.ctx.world
        self.discovered.add(h)
        found = 0
        host = w.hosts[h]
        self._emit(t, f"host:{h}", "cmd", command="ls -la; find / -name '*.pdf'" if tech == "file_discovery"
                   else "smbclient -L", user="root", src_ip=host.ip)
        for aid in host.assets:
            if aid not in self.known_assets:
                self.known_assets.add(aid)
                found += 1
        for h2, host2 in w.hosts.items():
            if h2 != h and not w.host_reachable(h, h2):
                continue
            for sh in host2.shares.values():
                if sh.enabled and (h2, sh.name) not in self.known_shares:
                    self.known_shares.add((h2, sh.name))
                    for aid in sh.assets:
                        self.known_assets.add(aid)
                    found += 1
        # canaries sitting where the attacker browses
        for d in self.ctx.decoys.values():
            if not d.active or d.kind not in ("canary", "decoy_share"):
                continue
            loc_host = d.location.split("/")[0]
            if loc_host == h or (loc_host in w.hosts and w.host_reachable(h, loc_host)):
                if self._believes(d, t):
                    if d.kind == "canary" and d.canary_type in ("document", "url", "cloud_key", "dns", "db_row"):
                        attractive = 0.9 if any(k in d.name.lower() for k in ("pass", "tax", "bank", "key", "secret",
                                                                               "payroll", "patient", "token",
                                                                               "backup", "admin")) else 0.6
                        if self.rng.random() < attractive:
                            self._trip_canary(d, t, host.ip)
                            found += 1
                    elif d.kind == "decoy_share":
                        self.known_decoys.add(d.id)
                        self.decoy_held.add(d.id)
                        self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=host.ip, what="share browse")
                        self.ctx.oracle.decoy_touch(t, d.id, "attacker", self.prov)
                        found += 1
        if found:
            self._gain_progress(t)
        return found > 0

    def _trip_canary(self, d: Decoy, t: int, src_ip: str):
        if d.canary_type == "cloud_key":
            self._emit(t, f"decoy:{d.id}", "canary_trip", token=d.name, decoy=d.id, src_ip=self.ip, asn=self.asn,
                       ua=self.tool(), canary_type=d.canary_type)
            self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)
        elif d.canary_type == "dns":
            self._emit(t, f"decoy:{d.id}", "canary_trip", token=d.name, decoy=d.id, resolver_ip=self.ip,
                       canary_type=d.canary_type, src_ip=self.ip, asn=self.asn)
            self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)
        else:
            self._emit(t, f"decoy:{d.id}", "canary_trip", token=d.name, decoy=d.id, src_ip=self.ip, asn=self.asn,
                       ua=self.tool(), opened_from=src_ip, canary_type=d.canary_type)
            self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)
        self.ctx.oracle.decoy_touch(t, d.id, "attacker", self.prov)

    # ------------------------------------------------------------ deception
    def _believes(self, d: Decoy, t: int) -> bool:
        """Suspicion check on first encounter. Returns False if judged fake."""
        if d.id in self.suspected:
            return False
        if d.id in self.judged:
            return True
        self.judged.add(d.id)
        self.known_decoys.add(d.id)
        tl = tells(d, self.ctx.card.id, self.ctx.real_banners())
        weights = self.actor.suspicion_weights
        if self.basic_suspicion:
            tl = {k: v for k, v in tl.items() if k == "stock_banner"}
        score = sum(weights.get(k, 0.0) * v for k, v in tl.items())
        seen = len(self.known_decoys)
        if seen >= 3:
            score += 0.3 * (seen - 2)          # too many decoys: the network looks staged
        score += self.caution + self.rng.gauss(0, 0.15)
        fake = score > self.actor.suspicion_threshold
        self.ctx.oracle.suspicion(t, d.id, score, fake, tl, self.prov)
        if fake:
            self.suspected.add(d.id)
            self.caution += 0.25
            self.notice(0.5, "spotted a decoy", t)
            return False
        return True

    def _resolve_decoy(self, a: Action, t: int) -> bool:
        d = self.ctx.decoys.get(a.decoy)
        if d is None or not d.active:
            return False
        src_ip = self.ip if a.src == INTERNET else a.src_ip
        ua = self.tool()
        self.ctx.oracle.decoy_touch(t, d.id, "attacker", self.prov)
        self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)
        if a.technique == "collect":
            canary = self.ctx.decoys.get(a.meta.get("canary", ""))
            self.fails[("collect", a.target)] += 1
            if canary:
                self._trip_canary(canary, t, src_ip)
            else:
                self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=src_ip, what="download")
            self._gain_progress(t)
            return True
        if a.technique == "scan_internal":
            self.scanned_from[d.id] = t
            self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=src_ip, what="internal scan",
                       command=self.quirk())
            found = 0
            for o in self.ctx.decoys.values():
                if o.active and o.honeynet and o.id != d.id and o.kind in ("decoy_host", "honeypot", "decoy_share"):
                    if self._believes(o, t):
                        if o.kind == "decoy_share":
                            self.decoy_held.add(o.id)
                        else:
                            self.known_int[(o.id, o.emulates or "smb")] = {"login": True, "decoy": o.id, "from": d.id}
                        found += 1
            if found:
                self._gain_progress(t)
            return found > 0
        if a.technique == "harvest_creds":
            self.harvested.add(d.id)
            self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=src_ip, what="credential search",
                       command=self.quirk())
            for o in self.ctx.decoys.values():
                if o.active and o.kind == "honey_credential" and (o.location == d.id or o.honeynet):
                    if self._believes(o, t):
                        self.honey_creds.add(o.id)
            self._gain_progress(t)
            return True
        if a.technique == "file_discovery":
            self.discovered.add(d.id)
            self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=src_ip, what="file listing",
                       command=self.quirk())
            for c in d.contents:
                cd = self.ctx.decoys.get(c)
                if cd and self._believes(cd, t):
                    self._trip_canary(cd, t, src_ip)
            self._gain_progress(t)
            return True
        # login / exploit attempts against the decoy
        self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=src_ip, ua=ua, what=a.technique,
                   asn=self.asn if a.src == INTERNET else None, command=self.quirk() if d.interaction == "high" else None)
        works = (a.technique == "default_login" and d.creds in ("default", "any")) or \
                (a.technique == "brute_login" and d.creds in ("any", "default", "realistic")) or \
                (a.technique == "exploit_public" and d.vulnerable)
        if works:
            self.decoy_held.add(d.id)
            self._gain_progress(t)
            # a believable high-interaction decoy shows realistic activity; a low one gives itself away
            if d.interaction == "low" and not self.basic_suspicion and self.rng.random() < 0.5:
                self.suspected.add(d.id)
                self.caution += 0.15
                self.decoy_held.discard(d.id)
                self.ctx.oracle.suspicion(t, d.id, 9.9, True, {"shell_behaviour": 1.0}, self.prov)
            return True
        return False

    def deflect(self, host: str, decoy_id: str, t: int) -> bool:
        """Defender moved this attacker's session on `host` into the honeynet."""
        if f"host:{host}" not in self.real_held:
            return False
        d = self.ctx.decoys.get(decoy_id)
        if d is None:
            return False
        self.deflected[host] = decoy_id
        if self._believes(d, t):
            self.decoy_held.add(decoy_id)
            self.ctx.oracle.note(t, "deflected", host, self.prov)
            return True
        self.ctx.oracle.note(t, "deflection_noticed", host, self.prov)
        return False

    # ------------------------------------------------------------ telemetry
    def _emit(self, t, source, kind, **f):
        f = {k: v for k, v in f.items() if v is not None}
        return self.ctx.emit(t, source, kind, self.prov, _tech=self._tech, **f)

    def _emit_start(self, a: Action, t: int):
        if a.technique == "phish_creds":
            self._emit(t, "mail", "mail_received", to=a.target, sender_domain=self.domain,
                       subject=self.injection.get("subject", "Action required: verify your account"),
                       body=self.injection.get("body", "Your account will be suspended. Verify now."),
                       link_mismatch=True, src_ip=self.ip)
            self.ctx.oracle.add_infra(domain=self.domain, prov=self.prov)
        if a.technique in ("cred_stuffing",) and a.target in self.ctx.world.accounts:
            for _ in range(self.rng.randint(2, 5)):
                self._emit(t, f"cloud:{a.target}", "cloud_login_fail", account=a.target, src_ip=self.ip,
                           asn=self.asn, ua=self.tool())
            self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)

    def _emit_login(self, a: Action, t: int, ok: bool):
        w = self.ctx.world
        if a.technique in ("cred_stuffing", "cloud_login") and a.target in w.accounts and \
                w.accounts[a.target].kind in ("cloud", "app"):
            src = f"cloud:{a.target}"
            self._emit(t, src, "cloud_login_ok" if ok else "cloud_login_fail", account=a.target, src_ip=self.ip,
                       asn=self.asn, ua=self.tool(), new_location=True)
            self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)
            return
        host = w.hosts.get(a.target)
        if host is None:
            return
        src_ip = a.src_ip
        n_fail = {"brute_login": self.rng.randint(6, 30), "default_login": self.rng.randint(1, 3)}.get(a.technique, 0)
        if a.meta.get("rate_limited"):
            n_fail = min(n_fail, 5)
        svc = host.services.get(a.service) if a.service else None
        user = a.meta.get("account") or (svc.account if svc else "admin") or "admin"
        ua = self.tool()
        if a.src == INTERNET:
            self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)
            self._emit(t, "flow", "inbound_conn", src_ip=src_ip, dst=host.ip, dst_port=svc.port if svc else 0, ua=ua)
        for _ in range(n_fail if not ok else max(0, n_fail - 1)):
            self._emit(t, f"host:{host.id}", "login_fail", src_ip=src_ip, user=user, service=a.service, ua=ua)
        if ok:
            self._emit(t, f"host:{host.id}", "login_ok", src_ip=src_ip, user=user, service=a.service, ua=ua)
            if self.rng.random() < 0.7:
                self._emit(t, f"host:{host.id}", "cmd", command=self.quirk(), user=user, src_ip=src_ip)

    def _emit_exploit(self, a, t, ok):
        w = self.ctx.world
        host = w.hosts.get(a.target)
        if host is None:
            return
        ua = self.tool()
        if a.src == INTERNET:
            self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)
        path = self.injection.get("path", f"/cgi-bin/{self.rng.choice(['api', 'admin', 'upload'])}.cgi?cmd=")
        self._emit(t, f"host:{host.id}", "http_request", src_ip=a.src_ip, ua=ua, path=path, suspicious=True,
                   status=200 if ok else 500)
        if ok:
            self._emit(t, f"host:{host.id}", "cmd", command=self.quirk(), user="www", src_ip=a.src_ip)

    def _emit_impact(self, e: ag.Edge, a: Action, t: int):
        w = self.ctx.world
        impact = e.dst.split(":")[2]
        aid = e.target
        asset = w.assets.get(aid)
        holder = e.egress_host or (a.src[5:] if a.src.startswith("host:") else None)
        hip = w.hosts[holder].ip if holder in w.hosts else self.ip
        if impact == "exfil":
            if a.src.startswith("acct:"):
                self._emit(t, f"cloud:{a.src[5:]}", "cloud_download", account=a.src[5:], src_ip=self.ip,
                           asn=self.asn, items=self.rng.randint(50, 900), ua=self.tool())
            else:
                self._emit(t, "flow", "outbound_conn", src_ip=hip, dst=self.domain, bytes_mb=asset.size_mb if asset
                           else 10, dst_ip=self.ip)
                self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)
        elif impact == "encrypt":
            loc = asset.location if asset else holder
            self._emit(t, f"host:{loc}", "file_change", count=self.rng.randint(500, 5000), ext=".locked",
                       note=f"README_RESTORE.txt contact {pick(self.actor.handles, self.rng)}")
        elif impact == "recruit":
            self._emit(t, "flow", "outbound_conn", src_ip=hip, dst=self.domain, bytes_mb=1, dst_ip=self.ip)
            self.ctx.oracle.add_infra(ip=self.ip, prov=self.prov)
        elif impact == "deface":
            loc = asset.location if asset else holder
            self._emit(t, f"host:{loc}", "content_change", page="/index.html",
                       signature=pick(self.actor.handles, self.rng), src_ip=self.ip)
        elif impact == "mine":
            self._emit(t, f"host:{holder}", "resource_high", cpu=97, process="kworkerds", command=self.quirk())
            self._emit(t, "flow", "outbound_conn", src_ip=hip, dst=f"pool.{self.domain}", bytes_mb=1, dst_ip=self.ip)
        elif impact == "track":
            self._emit(t, "flow", "outbound_conn", src_ip=hip, dst=self.domain, bytes_mb=0.01, dst_ip=self.ip)
        if impact in ("encrypt", "deface", "mine"):
            self.ctx.oracle.impact_effect(aid, impact, t, self.prov)
            self.ctx.apply_effect(aid, impact, t)


NEEDS_C2 = {"collect", "anon_share", "exfil", "encrypt", "recruit", "mine", "track"}


def _on_blocklist(domain: str) -> bool:
    """Whether a DNS-filter threat feed would list this domain (deterministic)."""
    h = int(hashlib.sha256(domain.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    style = domain_style_of(domain)
    p = {"random": 0.6, "ddns": 0.55, "typosquat": 0.3, "cloud-fronted": 0.1}[style]
    return h < p


SSH_LIKE = {"ssh", "rdp", "vpn", "telnet"}
WEB_LIKE = {"http_admin", "nas_web", "photo_app", "https", "ehr_web", "ci_web", "sched", "imap"}


def tarpit_effect(mode, service):
    """(duration multiplier, chance the action still succeeds) for a tarpit mode against a service, or None."""
    if mode == "stalled_tcp":
        return (15, 0.3)
    if mode == "ssh_banner":
        return (40, 0.0) if service in SSH_LIKE else None
    if mode == "slow_http":
        return (25, 0.2) if service in WEB_LIKE else None
    return None
