"""Cross-reference checks a schema cannot express.

`problems(scn)` returns every inconsistency found; `check(scn)` raises if any.
Three families of checks:
  * references resolve (hosts, accounts, assets, users, services, segments);
  * the truth agrees with the range (a "default password" weakness needs a default credential, an open-share
    weakness needs a share with no authentication, ...);
  * nothing points at real infrastructure (protected addresses, attacker addresses, domains).
"""
from __future__ import annotations

import ipaddress
from collections import Counter

from .scenario import Scenario

PROTECTED_PUBLIC = ipaddress.ip_network("203.0.113.0/24")       # TEST-NET-3
INTERNET_SPACE = ipaddress.ip_network("100.64.0.0/10")           # shared address space (non-routable)
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


class ScenarioError(ValueError):
    def __init__(self, problems: list[str]):
        super().__init__(f"{len(problems)} problem(s):\n  - " + "\n  - ".join(problems))
        self.problems = problems


def _dupes(label, ids, out):
    for k, n in Counter(ids).items():
        if n > 1:
            out.append(f"duplicate {label} id {k!r}")


def problems(s: Scenario) -> list[str]:
    out: list[str] = []
    r, c, t = s.range, s.card, s.truth
    hosts = {h.id: h for h in r.hosts}
    accts = {a.id: a for a in r.accounts}
    assets = {a.id: a for a in r.assets}
    segs = {g.id: g for g in r.segments}
    users = {u.id: u for u in c.users}
    svcs = {sv.id: sv for sv in c.services}
    backups = {b.id: b for b in r.backups}
    for label, ids in (("host", [h.id for h in r.hosts]), ("account", [a.id for a in r.accounts]),
                       ("asset", [a.id for a in r.assets]), ("segment", [g.id for g in r.segments]),
                       ("user", [u.id for u in c.users]), ("service", [x.id for x in c.services]),
                       ("weakness", [w.id for w in t.weaknesses]), ("implant", [i.id for i in t.implants]),
                       ("backup", list(backups)), ("sensor", [x.id for x in r.sensors]),
                       ("attacker", [a.prov for a in t.attackers]), ("cloud service", [x.id for x in r.cloud])):
        _dupes(label, ids, out)

    def need(kind, ref, table, where):
        if ref is not None and ref not in table:
            out.append(f"{where}: unknown {kind} {ref!r}")

    def host_service(hid, svc, where):
        h = hosts.get(hid)
        if h is None:
            out.append(f"{where}: unknown host {hid!r}")
        elif svc not in {x.name for x in h.services}:
            out.append(f"{where}: host {hid!r} has no service {svc!r}")

    # ---------------------------------------------------------------- range
    for h in r.hosts:
        w = f"host {h.id}"
        need("segment", h.segment, segs, w)
        need("user", h.owner, users, w)
        if h.segment in segs and segs[h.segment].kind != "cloud":
            if ipaddress.ip_address(h.ip) not in ipaddress.ip_network(segs[h.segment].cidr, strict=False):
                out.append(f"{w}: ip {h.ip} is outside segment {h.segment} ({segs[h.segment].cidr})")
        if h.public_ip and ipaddress.ip_address(h.public_ip) not in PROTECTED_PUBLIC:
            out.append(f"{w}: public ip {h.public_ip} must be in {PROTECTED_PUBLIC}")
        if not any(ipaddress.ip_address(h.ip) in n for n in PRIVATE):
            out.append(f"{w}: ip {h.ip} is not a private address")
        _dupes(f"{w} service", [x.name for x in h.services], out)
        _dupes(f"{w} share", [x.name for x in h.shares], out)
        for sv in h.services:
            if sv.auth.mode in ("password", "key"):
                if sv.auth.account is None:
                    out.append(f"{w}:{sv.name}: {sv.auth.mode} auth needs an account")
                need("account", sv.auth.account, accts, f"{w}:{sv.name}")
        for sh in h.shares:
            need("account", sh.account, accts, f"{w} share {sh.name}")
            for a in sh.assets:
                need("asset", a, assets, f"{w} share {sh.name}")
        for f in h.files:
            need("account", f.holds_secret_for, accts, f"{w} file {f.path}")
            need("asset", f.asset, assets, f"{w} file {f.path}")
        for a in h.assets:
            need("asset", a, assets, w)
        if h.realization.symbolic != h.kind:
            out.append(f"{w}: realization.symbolic {h.realization.symbolic!r} differs from kind {h.kind!r}")
    for rule in r.segment_rules:
        need("segment", rule.src, segs, "segment rule")
        need("segment", rule.dst, segs, "segment rule")
    e = r.edge
    if e.router not in hosts:
        out.append(f"edge: unknown router {e.router!r}")
    elif hosts[e.router].kind not in ("router", "firewall"):
        out.append(f"edge: {e.router!r} is not a router or firewall")
    if ipaddress.ip_address(e.public_ip) not in PROTECTED_PUBLIC:
        out.append(f"edge: public ip {e.public_ip} must be in {PROTECTED_PUBLIC}")
    for pf in e.port_forwards:
        host_service(pf.host, pf.service, f"port forward {pf.ext_port}")
    for a in r.accounts:
        need("user", a.user, users, f"account {a.id}")
        need("host", a.host, hosts, f"account {a.id}")
        need("account", a.recovery_via, accts, f"account {a.id}")
        if a.kind in ("device", "local") and a.host is None:
            out.append(f"account {a.id}: {a.kind} accounts need a host")
    for cs in r.cloud:
        for a in cs.accounts:
            need("account", a, accts, f"cloud service {cs.id}")
    for a in r.assets:
        if a.location not in hosts and a.location not in accts:
            out.append(f"asset {a.id}: location {a.location!r} is neither a host nor an account")
        if a.share:
            h = hosts.get(a.location)
            if h is None or a.share not in {x.name for x in h.shares}:
                out.append(f"asset {a.id}: share {a.share!r} not found on {a.location!r}")
    for x in r.sensors:
        need("host", x.host, hosts, f"sensor {x.id}")
    for b in r.backups:
        need("host", b.host, hosts, f"backup {b.id}")
        for a in b.assets:
            need("asset", a, assets, f"backup {b.id}")

    # ---------------------------------------------------------------- card
    if c.profile_type != s.meta.profile_type:
        out.append("card.profile_type differs from meta.profile_type")
    for u in c.users:
        for d in u.devices:
            need("host", d, hosts, f"user {u.id}")
        for a in u.accounts:
            need("account", a, accts, f"user {u.id}")
    for sv in c.services:
        w = f"user service {sv.id}"
        for u in sv.users:
            need("user", u, users, w)
        for q in sv.requires:
            if q.type in ("service", "inbound", "public"):
                host_service(q.host, q.service, w)
            elif q.type == "reach":
                need("host", q.src, hosts, w)
                need("host", q.dst, hosts, w)
            elif q.type == "account":
                need("account", q.account, accts, w)
            else:
                need("host", q.host, hosts, w)
    for sa in c.sensitive_assets:
        need("asset", sa.asset, assets, "sensitive asset")
    if not c.sensitive_assets:
        out.append("card lists no sensitive assets")
    if not c.services:
        out.append("card lists no services")

    # ---------------------------------------------------------------- truth agrees with range
    creds = {x.account: x for x in t.credentials}
    _dupes("credential", [x.account for x in t.credentials], out)
    for x in t.credentials:
        need("account", x.account, accts, "credential")
    for a in r.accounts:
        if a.id not in creds:
            out.append(f"account {a.id}: no credential in truth")
    implants = {i.id: i for i in t.implants}
    for i in t.implants:
        need("host", i.host, hosts, f"implant {i.id}")
    for wk in t.weaknesses:
        w = f"weakness {wk.id} ({wk.kind})"
        need("host", wk.host, hosts, w)
        need("account", wk.account, accts, w)
        if wk.host in hosts and wk.service and wk.kind not in ("plaintext_secret",):
            host_service(wk.host, wk.service, w)
        state = creds.get(wk.account).state if wk.account in creds else None
        acct = accts.get(wk.account)
        if wk.source != "planted":
            continue                        # workaround/defender holes appear during the episode
        if wk.kind in ("default_password", "weak_password", "reused_password"):
            want = wk.kind.split("_")[0]
            if state != want:
                out.append(f"{w}: credential state is {state!r}, expected {want!r}")
        elif wk.kind == "missing_mfa" and acct is not None and acct.mfa:
            out.append(f"{w}: account has MFA on")
        elif wk.kind == "overpriv_account" and acct is not None and not (acct.privileged and not acct.least_privilege):
            out.append(f"{w}: account is not over-privileged")
        elif wk.kind == "open_share":
            h = hosts.get(wk.host)
            sh = next((x for x in h.shares if x.name == wk.share), None) if h else None
            if sh is None or sh.auth != "none":
                out.append(f"{w}: share {wk.share!r} is not open")
        elif wk.kind == "upnp_forward":
            if not any(p.host == wk.host and p.service == wk.service and p.via_upnp for p in e.port_forwards):
                out.append(f"{w}: no UPnP port forward to {wk.host}:{wk.service}")
        elif wk.kind == "exposed_service":
            h = hosts.get(wk.host)
            sv = next((x for x in h.services if x.name == wk.service), None) if h else None
            exposed = any(p.host == wk.host and p.service == wk.service for p in e.port_forwards) or \
                (sv is not None and sv.public) or (wk.host == e.router)
            if not exposed:
                out.append(f"{w}: service is not exposed to the internet")
        elif wk.kind == "plaintext_secret":
            h = hosts.get(wk.host)
            if h is None or not any(f.holds_secret_for == wk.account for f in h.files):
                out.append(f"{w}: no file on {wk.host!r} holds the secret for {wk.account!r}")
        elif wk.kind == "implant":
            if wk.implant not in implants or implants[wk.implant].host != wk.host:
                out.append(f"{w}: implant {wk.implant!r} not installed on {wk.host!r}")
    for pe in t.patch_effects:
        need("host", pe.host, hosts, "patch effect")
        if pe.effect == "disable_service":
            if pe.service is None:
                out.append(f"patch effect on {pe.host}: disable_service needs a service")
            else:
                host_service(pe.host, pe.service, "patch effect")
    for b in t.poisoned_backups:
        need("backup", b, backups, "poisoned backup")
    for hid in t.remote_access_mode:
        need("host", hid, hosts, "remote access mode")
    roster_note = set(c.eligible_actors)
    prep = c.prep_minutes
    for a in t.attackers:
        w = f"attacker {a.prov}"
        if a.arrival < prep:
            out.append(f"{w}: arrives at minute {a.arrival}, before preparation ends ({prep})")
        if a.in_roster and roster_note and a.actor not in roster_note and s.meta.episode_kind != "campaign":
            out.append(f"{w}: actor {a.actor!r} is not eligible for this card")
        if a.parameters is not None:
            try:
                from ..config import ActorCfg
                ActorCfg.model_validate({k: v for k, v in a.parameters.items() if k != "in_roster"})
            except Exception as ex:              # noqa: BLE001 - report, don't crash the check
                out.append(f"{w}: actor parameters invalid: {str(ex).splitlines()[0]}")
        for x in a.infrastructure.ips:
            if ipaddress.ip_address(x.ip) not in INTERNET_SPACE:
                out.append(f"{w}: ip {x.ip} must be in {INTERNET_SPACE}")
    if s.meta.episode_kind == "benign" and t.attackers:
        out.append("benign episode has attackers")
    if s.meta.episode_kind != "benign" and not t.attackers and s.routine.twin is None:
        out.append("hostile episode has no attacker")
    if t.flood:
        host_service(t.flood.host, t.flood.service, "flood")
        if t.flood.end <= t.flood.start:
            out.append("flood ends before it starts")
    for o in t.unrelated_outages:
        need("host", o.host, hosts, "unrelated outage")

    # ---------------------------------------------------------------- routine
    for j in s.routine.jobs:
        need("host", j.host, hosts, f"job {j.id}")
    tw = s.routine.twin
    if tw:
        need("host", tw.host, hosts, "twin")
        need("account", tw.account, accts, "twin")
        if tw.host and tw.service:
            host_service(tw.host, tw.service, "twin")
    return out


def check(s: Scenario) -> Scenario:
    p = problems(s)
    if p:
        raise ScenarioError(p)
    return s
