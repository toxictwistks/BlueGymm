"""Logical attack graph in the style of MulVAL (Ou et al., 2005).

Positions are derived facts: ``internet``, ``host:<id>`` (foothold),
``cred:<account>`` (attacker knows a working credential), ``acct:<account>``
(attacker controls a cloud account session) and ``obj:<asset>:<impact>``
(an attacker objective reached). Edges are attack steps whose preconditions are
evaluated against the current World; extra AND-preconditions are listed in
``requires``.

The same edge rules drive the live attacker (attacker.py), so the graph the
verifier checks and the attack the defender faces can never disagree.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Iterable, Optional

from .weaknesses import Weakness, exploitable
from .world import INTERNET, World, pos_order

# internal technique id -> (ATT&CK id, tactic, name)
TECHNIQUES: dict[str, tuple[str, str, str]] = {
    "scan_external": ("T1595.001", "reconnaissance", "Active scanning: IP blocks"),
    "scan_internal": ("T1046", "discovery", "Network service discovery"),
    "share_discovery": ("T1135", "discovery", "Network share discovery"),
    "file_discovery": ("T1083", "discovery", "File and directory discovery"),
    "exploit_public": ("T1190", "initial-access", "Exploit public-facing application"),
    "default_login": ("T1078.001", "initial-access", "Valid accounts: default accounts"),
    "brute_login": ("T1110.001", "credential-access", "Brute force: password guessing"),
    "cred_stuffing": ("T1110.004", "credential-access", "Brute force: credential stuffing"),
    "phish_creds": ("T1566.002", "initial-access", "Phishing: spearphishing link"),
    "valid_login": ("T1078", "initial-access", "Valid accounts"),
    "remote_service": ("T1021", "lateral-movement", "Remote services"),
    "exploit_internal": ("T1210", "lateral-movement", "Exploitation of remote services"),
    "harvest_creds": ("T1552.001", "credential-access", "Unsecured credentials: credentials in files"),
    "steal_session": ("T1539", "credential-access", "Steal web session cookie"),
    "account_reset": ("T1098", "persistence", "Account manipulation via recovery email"),
    "cloud_login": ("T1078.004", "initial-access", "Valid accounts: cloud accounts"),
    "anon_share": ("T1039", "collection", "Data from network shared drive"),
    "collect": ("T1005", "collection", "Data from local system"),
    "cloud_collect": ("T1530", "collection", "Data from cloud storage"),
    "exfil": ("T1041", "exfiltration", "Exfiltration over C2 channel"),
    "encrypt": ("T1486", "impact", "Data encrypted for impact"),
    "recruit": ("T1584.005", "resource-development", "Compromise infrastructure: botnet"),
    "deface": ("T1491.002", "impact", "Defacement: external"),
    "mine": ("T1496", "impact", "Resource hijacking"),
    "track": ("T1430", "collection", "Location tracking"),
    "ddos": ("T1498", "impact", "Network denial of service"),
    "tool_transfer": ("T1105", "command-and-control", "Ingress tool transfer"),
    "c2": ("T1071.001", "command-and-control", "Application layer protocol: web"),
    "clear_logs": ("T1070.002", "defense-evasion", "Indicator removal: clear Linux or Mac system logs"),
    "implant_access": ("T1636", "collection", "Protected user data (mobile implant)"),
}

IMPACT_TECHNIQUE = {
    "exfil": "exfil",
    "encrypt": "encrypt",
    "recruit": "recruit",
    "deface": "deface",
    "mine": "mine",
    "track": "track",
    "takeover": "cloud_login",
}
# impacts that need the foothold host to reach the internet (C2 / tool transfer / upload)
NEEDS_EGRESS = {"exfil", "encrypt", "recruit", "mine", "track"}


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    technique: str
    target: str
    service: Optional[str] = None
    weaknesses: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()
    egress_host: Optional[str] = None

    @property
    def attck(self) -> str:
        return TECHNIQUES[self.technique][0]

    @property
    def tactic(self) -> str:
        return TECHNIQUES[self.technique][1]

    def signature(self) -> tuple:
        return (self.src, self.dst, self.technique, self.target, self.service)


class WeaknessIndex:
    def __init__(self, world: World, weaknesses: Iterable[Weakness]):
        self.open: dict[str, Weakness] = {}
        self.by_key: dict[tuple, list[Weakness]] = defaultdict(list)
        for w in weaknesses:
            if exploitable(world, w):
                self.open[w.id] = w
                self.by_key[(w.kind, w.host, w.service)].append(w)
                if w.account:
                    self.by_key[(w.kind, "acct", w.account)].append(w)
                if w.share:
                    self.by_key[(w.kind, w.host, "share:" + w.share)].append(w)

    def get(self, kind, host, service) -> list[Weakness]:
        return self.by_key.get((kind, host, service), [])

    def acct(self, kind, account) -> list[Weakness]:
        return self.by_key.get((kind, "acct", account), [])


def accepted_accounts(world: World, wi: "WeaknessIndex", host: str, svc) -> list[tuple]:
    """Accounts that can log in to (host, svc) and the weaknesses that enable them."""
    acct_id = svc.account
    if not svc.login or not acct_id:
        return []
    if not acct_id.startswith("dir:*"):
        a = world.accounts.get(acct_id)
        return [(a, ())] if a and not a.disabled else []
    out = []
    for a in world.accounts.values():
        if a.kind != "directory" or a.disabled:
            continue
        over = tuple(w.id for w in wi.acct("overpriv_account", a.id))
        if over:
            out.append((a, over))
        elif (a.user is not None and a.user == world.hosts[host].owner) or (svc.remote_access and a.user):
            out.append((a, ()))
    return out


def _login_edges(world, wi, src, host, svc, held):
    """Edges for logging in to (host, svc) from src."""
    out = []
    lateral = src != INTERNET
    for a, enabling in accepted_accounts(world, wi, host, svc):
        for kind, tech in (("default_password", "default_login"), ("weak_password", "brute_login"),
                           ("reused_password", "cred_stuffing")):
            for w in wi.acct(kind, a.id):
                out.append(Edge(src, f"host:{host}", tech, host, svc.name, (w.id,) + enabling))
        if f"cred:{a.id}" in held:
            out.append(Edge(src, f"host:{host}", "remote_service" if lateral else "valid_login", host,
                            svc.name, enabling, (f"cred:{a.id}",)))
    return out


def _impact_edges(world, wi, src, holder_host, assets, via_tech=None):
    out = []
    for aid in assets:
        asset = world.assets.get(aid)
        if asset is None:
            continue
        for impact in asset.impacts:
            if impact == "takeover":
                continue
            tech = (via_tech or "collect") if impact == "exfil" else IMPACT_TECHNIQUE[impact]
            egress = holder_host if impact in NEEDS_EGRESS else None
            if egress and egress.startswith("host:"):
                h = egress[5:]
                if not world.egress_open(h):
                    continue
                egress = h
            else:
                egress = None
            out.append(Edge(src, f"obj:{aid}:{impact}", tech, aid, None, (), (), egress))
    return out


def edges(world: World, weaknesses: Iterable[Weakness], held: set[str],
          caps: Optional[set[str]] = None, wi: Optional[WeaknessIndex] = None) -> list[Edge]:
    """All attack steps available from the held positions.

    `caps` restricts to an actor's technique library; None means the full library
    (used by the exploit check, which assumes the strongest attacker).
    """
    wi = wi or WeaknessIndex(world, weaknesses)
    out: list[Edge] = []

    def expo_weak(h, s):
        return tuple(w.id for w in wi.get("exposed_service", h, s) + wi.get("upnp_forward", h, s))

    if INTERNET in held:
        for h, s in world.internet_exposures():
            host = world.hosts[h]
            svc = host.services[s]
            ew = expo_weak(h, s)
            for w in wi.get("public_cve", h, s):
                out.append(Edge(INTERNET, f"host:{h}", "exploit_public", h, s, (w.id,) + ew))
            for e in _login_edges(world, wi, INTERNET, h, svc, held):
                out.append(Edge(e.src, e.dst, e.technique, e.target, e.service, e.weaknesses + ew, e.requires))
            if s in ("smb", "nas_web", "webdav"):
                for sh in host.shares.values():
                    if not sh.enabled:
                        continue
                    ws = wi.get("open_share", h, "share:" + sh.name)
                    if sh.auth == "none":
                        for aid in sh.assets:
                            asset = world.assets.get(aid)
                            if asset and "exfil" in asset.impacts:
                                out.append(Edge(INTERNET, f"obj:{aid}:exfil", "anon_share", aid, s,
                                                tuple(w.id for w in ws) + ew))
        for a in world.accounts.values():
            if a.kind not in ("cloud", "app") or a.disabled:
                continue
            for w in wi.acct("reused_password", a.id):
                out.append(Edge(INTERNET, f"acct:{a.id}", "cred_stuffing", a.id, None, (w.id,)))
            for w in wi.acct("missing_mfa", a.id):
                out.append(Edge(INTERNET, f"acct:{a.id}", "phish_creds", a.id, None, (w.id,)))
            if f"cred:{a.id}" in held and not a.mfa:
                out.append(Edge(INTERNET, f"acct:{a.id}", "cloud_login", a.id, None, (), (f"cred:{a.id}",)))

    for pos in sorted(held, key=pos_order(world)):
        if pos.startswith("host:"):
            h = pos[5:]
            host = world.hosts.get(h)
            if host is None or not host.online or host.quarantined:
                continue
            for h2, host2 in world.hosts.items():
                if not world.host_reachable(h, h2):
                    continue
                for svc in host2.services.values():
                    if not svc.enabled:
                        continue
                    for w in wi.get("public_cve", h2, svc.name):
                        out.append(Edge(pos, f"host:{h2}", "exploit_internal", h2, svc.name, (w.id,)))
                    out.extend(_login_edges(world, wi, pos, h2, svc, held))
                for sh in host2.shares.values():
                    if not sh.enabled:
                        continue
                    ws = wi.get("open_share", h2, "share:" + sh.name)
                    need = () if sh.auth == "none" else ((f"cred:{sh.account}",) if sh.account else None)
                    if need is None or (need and need[0] not in held):
                        continue
                    for e in _impact_edges(world, wi, pos, pos, sh.assets, via_tech="anon_share"):
                        out.append(Edge(e.src, e.dst, e.technique, e.target, "smb",
                                        tuple(w.id for w in ws), need, e.egress_host))
            for sh in host.shares.values():
                if sh.enabled:
                    out.extend(_impact_edges(world, wi, pos, pos, sh.assets, via_tech="collect"))
            for aid in host.stored_secrets:
                ws = [w for w in wi.acct("plaintext_secret", aid) if w.host == h]
                out.append(Edge(pos, f"cred:{aid}", "harvest_creds", aid, None, tuple(w.id for w in ws)))
            # implants are reached directly; ordinary local data
            out.extend(_impact_edges(world, wi, pos, pos, host.assets))
            if host.owner and world.egress_open(h):
                for a in world.accounts.values():
                    if a.kind in ("cloud", "app") and a.user == host.owner and not a.disabled \
                            and host.kind in ("laptop", "phone", "workstation", "tablet"):
                        out.append(Edge(pos, f"acct:{a.id}", "steal_session", a.id, None, (), (), h))
        elif pos.startswith("acct:"):
            aid = pos[5:]
            a = world.accounts.get(aid)
            if a is None or a.disabled:
                continue
            for e in _impact_edges(world, wi, pos, None, a.assets, via_tech="cloud_collect"):
                out.append(e)
            for b in world.accounts.values():
                if b.recovery_via == aid and not b.mfa and not b.disabled:
                    out.append(Edge(pos, f"acct:{b.id}", "account_reset", b.id))
        elif pos.startswith("cred:"):
            aid = pos[5:]
            a = world.accounts.get(aid)
            if a and a.kind in ("cloud", "app") and not a.mfa and not a.disabled and INTERNET in held:
                out.append(Edge(pos, f"acct:{aid}", "cloud_login", aid, None, (), (INTERNET,)))
    implants = {w.host: w.id for w in wi.open.values() if w.kind == "implant"}
    if implants:
        out = [Edge(e.src, e.dst, e.technique, e.target, e.service,
                    e.weaknesses + ((implants[e.src[5:]],) if e.src.startswith("host:") and e.src[5:] in implants
                                    and implants[e.src[5:]] not in e.weaknesses else ()),
                    e.requires, e.egress_host) for e in out]
    if caps is not None:
        out = [e for e in out if e.technique in caps]
    return out


def initial_positions(world: World, weaknesses: Iterable[Weakness]) -> set[str]:
    pos = {INTERNET}
    for w in weaknesses:
        if w.kind == "implant" and exploitable(world, w):
            pos.add(f"host:{w.host}")
    return pos


@dataclass
class Graph:
    held: set[str]
    edges: list[Edge]
    starts: set[str]

    def objectives(self) -> set[str]:
        return {p for p in self.held if p.startswith("obj:")}


def closure(world: World, weaknesses: list[Weakness], start: Optional[set[str]] = None,
            caps: Optional[set[str]] = None) -> Graph:
    wi = WeaknessIndex(world, weaknesses)
    start = set(start) if start is not None else initial_positions(world, weaknesses)
    held = set(start)
    while True:
        es = edges(world, weaknesses, held, caps, wi)
        new = {e.dst for e in es if e.dst not in held and all(r in held for r in e.requires)}
        if not new:
            break
        held |= new
    es = [e for e in edges(world, weaknesses, held, caps, wi) if all(r in held for r in e.requires)]
    return Graph(held, es, start)


def shortest_from(g: Graph) -> dict[str, int]:
    adj = defaultdict(list)
    for e in g.edges:
        adj[e.src].append(e.dst)
    dist = {s: 0 for s in g.starts}
    q = deque(g.starts)
    while q:
        u = q.popleft()
        for v in adj[u]:
            if v not in dist:
                dist[v] = dist[u] + 1
                q.append(v)
    return dist


def shortest_to_objective(g: Graph, objectives: Optional[set[str]] = None) -> dict[str, int]:
    radj = defaultdict(list)
    for e in g.edges:
        radj[e.dst].append(e.src)
    objs = objectives if objectives is not None else g.objectives()
    dist = {o: 0 for o in objs}
    q = deque(objs)
    while q:
        u = q.popleft()
        for v in radj[u]:
            if v not in dist:
                dist[v] = dist[u] + 1
                q.append(v)
    return dist


def enumerate_paths(g: Graph, max_depth: int = 8, cap_per_objective: int = 400) -> dict[str, list[tuple]]:
    """Simple paths from the starts to each objective, as tuples of edge signatures.

    Capped per objective so dense, flat networks stay tractable; the cap is
    deterministic (edges are visited in a sorted order).
    """
    adj = defaultdict(list)
    for e in sorted(g.edges, key=lambda e: e.signature()):
        adj[e.src].append(e)
    paths: dict[str, list[tuple]] = defaultdict(list)

    def dfs(node, visited, trail):
        if len(trail) > max_depth:
            return
        for e in adj[node]:
            if e.dst in visited:
                continue
            if e.dst.startswith("obj:"):
                if len(paths[e.dst]) < cap_per_objective:
                    paths[e.dst].append(tuple(trail + [e]))
                continue
            dfs(e.dst, visited | {e.dst}, trail + [e])

    for s in sorted(g.starts):
        dfs(s, {s}, [])
    return dict(paths)


def depth_share(initial: Graph) -> dict[str, float]:
    """How far along the attack path each position is, in [0,1] (objectives = 1)."""
    ds = shortest_from(initial)
    do = shortest_to_objective(initial)
    longest = max([v for v in ds.values()] + [1])
    out = {}
    for p in initial.held:
        if p.startswith("obj:"):
            out[p] = 1.0
            continue
        a = ds.get(p, 0)
        b = do.get(p, longest + 1)
        out[p] = a / (a + b) if (a + b) else 0.0
    return out


def edge_valid(world: World, weaknesses: list[Weakness], e: Edge, held: set[str]) -> bool:
    """Is this exact attack step available now (given held positions)?"""
    for cand in edges(world, weaknesses, held | {e.src}):
        if cand.signature() == e.signature() and all(r in held for r in cand.requires):
            return True
    return False


def weakness_report(world: World, weaknesses: list[Weakness], g: Optional[Graph] = None,
                    paths: Optional[dict] = None) -> dict[str, dict]:
    g = g or closure(world, weaknesses)
    paths = paths if paths is not None else enumerate_paths(g)
    used = defaultdict(int)
    for e in g.edges:
        for w in e.weaknesses:
            used[w] += 1
    on_path = defaultdict(int)
    for o, ps in paths.items():
        for p in ps:
            for e in p:
                for w in e.weaknesses:
                    on_path[w] += 1
    out = {}
    for w in weaknesses:
        out[w.id] = dict(
            exploitable=exploitable(world, w),
            reachable=used.get(w.id, 0) > 0,
            on_path=on_path.get(w.id, 0) > 0,
            red_herring=w.red_herring,
        )
    return out
