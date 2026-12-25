"""Symbolic backend: build the simulator's runtime objects from a v1 scenario file.

`runtime(scn)` turns a validated Scenario into what BlueGymEnv runs. Nothing is
re-randomised: every value comes from the file, so a scenario file plus the agent's
actions reproduce an episode exactly (functional spec A2).
"""
from __future__ import annotations

import copy

from ..actors import ROSTER, Actor
from ..curriculum import TIERS
from ..generator import EpisodeConfig, Scenario as Runtime, _seed
from ..profiles import CARDS
from ..weaknesses import Weakness
from ..world import Account, Asset, Host, NetService, PortForward, Router, Share, User, UserService, World
from .check import check
from .scenario import Scenario

_REQ_BACK = {"up": "up", "egress": "egress", "service": "svc", "reach": "reach", "inbound": "inbound",
             "public": "public", "account": "account", "latency": "latency", "port_mapping": "upnp_or_forward"}


def _req(q) -> tuple:
    t = q.type
    if t in ("service", "inbound", "public"):
        return (_REQ_BACK[t], q.host, q.service)
    if t == "reach":
        return ("reach", q.src, q.dst)
    if t == "account":
        return ("account", q.account)
    return (_REQ_BACK[t], q.host)


def world_of(scn: Scenario) -> tuple[World, list[Weakness]]:
    r, t = scn.range, scn.truth
    creds = {c.account: c for c in t.credentials}
    hosts = {}
    for h in r.hosts:
        services = {}
        for sv in h.services:
            account = sv.auth.account if sv.auth.mode in ("password", "key") else (
                "dir:*" if sv.auth.mode == "directory" else None)
            services[sv.name] = NetService(
                name=sv.name, port=sv.port, enabled=sv.enabled, login=sv.auth.mode != "none",
                remote_access=sv.remote_access, account=account, banner=sv.banner,
                software=sv.software.product if sv.software else "", version=sv.software.version if sv.software else "",
                public=sv.public)
        shares = {sh.name: Share(sh.name, "none" if sh.auth == "none" else "password",
                                 sh.account or (next((s.account for s in services.values() if s.account), None)
                                                if sh.auth != "none" else None),
                                 list(sh.assets), sh.enabled) for sh in h.shares}
        hosts[h.id] = Host(
            id=h.id, kind=h.kind, ip=h.ip, segment=h.segment, owner=h.owner, services=services, shares=shares,
            firmware=h.firmware.version if h.firmware else "1.0", managed=h.managed, public_ip=h.public_ip,
            stored_secrets={f.holds_secret_for for f in h.files if f.holds_secret_for},
            assets=list(h.assets), implants=[i.id for i in t.implants if i.host == h.id], mac=h.mac,
            display_name=h.id)
    accounts = {}
    for a in r.accounts:
        c = creds.get(a.id)
        accounts[a.id] = Account(
            id=a.id, kind=a.kind, user=a.user, host=a.host, password_state=c.state if c else "strong",
            mfa=a.mfa, mfa_supported=a.mfa_supported, privileged=a.privileged, least_privilege=a.least_privilege,
            disabled=a.disabled, breached=c.breached if c else False, recovery_via=a.recovery_via,
            display_name=a.display_name or a.id)
    sens = {sa.asset: sa for sa in scn.card.sensitive_assets}
    assets = {}
    for a in r.assets:
        sa = sens.get(a.id)
        loc = a.location
        assets[a.id] = Asset(a.id, a.name, loc, dict(sa.impacts) if sa else {}, set(sa.critical) if sa else set(),
                             a.size_mb, a.kind)
        if loc in accounts and a.id not in accounts[loc].assets:
            accounts[loc].assets.append(a.id)
    e = r.edge
    router = Router(e.router, e.public_ip, upnp=e.upnp, remote_admin=e.remote_admin, dns_filter=e.dns_filter,
                    forwards=[PortForward(p.ext_port, p.host, p.service, p.via_upnp, p.enabled) for p in e.port_forwards])
    sensors = {x.kind: x for x in r.sensors}
    router.flow_logging = bool(sensors.get("flow") and sensors["flow"].enabled)
    router.dns_logging = bool(sensors.get("dns") and sensors["dns"].enabled)
    for x in r.sensors:
        if x.kind == "host_auth" and x.host in hosts:
            hosts[x.host].logging = x.enabled
    services = {s.id: UserService(s.id, s.name, s.band, [_req(q) for q in s.requires], s.latency_sensitive,
                                  list(s.users), list(s.schedule)) for s in scn.card.services}
    users = {u.id: User(u.id, u.name, u.role, list(u.devices), list(u.accounts), u.friction_tolerance, 0.0,
                        u.tech_skill, u.travels) for u in scn.card.users}
    policy = {(x.src, x.dst): x.action == "allow" for x in r.segment_rules}
    effects = {}
    for pe in t.patch_effects:
        effects[pe.host] = f"disable_service:{pe.service}" if pe.effect == "disable_service" else pe.effect
    vendor = {}
    for cs in r.cloud:
        pass
    world = World(scn.meta.profile_type, hosts, accounts, assets, router, services, users, policy, vendor,
                  patch_side_effects=effects, remote_access_mode=dict(t.remote_access_mode))
    for h in hosts.values():
        if h.kind == "camera":
            world.vendor_clouds[h.id] = "relay.camvendor.example"
    poisoned = set(t.poisoned_backups)
    for b in r.backups:
        world.backups.setdefault(b.host, []).append(dict(id=b.id, taken=b.taken, **({"poisoned": True}
                                                                                     if b.id in poisoned else {})))
    weak = [Weakness(id=w.id, kind=w.kind, host=w.host, service=w.service, account=w.account, share=w.share,
                     cve=w.advisory.id if w.advisory else None, implant=w.implant, cvss=w.cvss,
                     red_herring=w.red_herring, herring_reason=w.herring_reason, source=w.source)
            for w in t.weaknesses]
    return world, weak


def _actor(plan, profile) -> Actor:
    if plan.in_roster:
        if plan.actor not in ROSTER:
            raise ValueError(f"actor {plan.actor!r} is not in the roster")
        return ROSTER[plan.actor]
    d = dict(plan.parameters)
    d["caps"] = set(d["caps"])
    return Actor(**d)


def runtime(scn: Scenario, max_steps: int | None = None) -> Runtime:
    """The runtime scenario BlueGymEnv runs, built only from the file."""
    check(scn)
    m = scn.meta
    tier = TIERS[m.tier] if m.tier in TIERS else TIERS[1]
    card = copy.deepcopy(CARDS[m.profile_type])
    c = scn.card
    card.prep_minutes, card.contest_minutes = c.prep_minutes, c.contest_minutes
    card.weights = c.weights.model_dump()
    card.debrief_steps, card.max_steps = c.debrief_steps, max_steps or c.max_steps
    card.eligible_actors = list(c.eligible_actors)
    hh, mm = map(int, scn.clock.start_local[11:16].split(":"))
    day = int(scn.clock.start_local[8:10]) - 24
    card.day_start_minute = day * 1440 + hh * 60 + mm
    world, weak = world_of(scn)
    actors = [_actor(p, m.profile_type) for p in scn.truth.attackers]
    infra = [dict(ips=[(x.ip, x.asn) for x in p.infrastructure.ips], domains=list(p.infrastructure.domains))
             for p in scn.truth.attackers]
    inj = None
    if scn.truth.attackers and scn.truth.attackers[0].injection:
        j = scn.truth.attackers[0].injection
        inj = dict(j.fields, demands=[tuple(d) for d in j.demands],
                   ip=scn.truth.attackers[0].infrastructure.ips[0].ip)
    tw = scn.routine.twin
    twin_plan = None
    if tw:
        twin_plan = {k: v for k, v in dict(kind=tw.kind, t=tw.at, host=tw.host, service=tw.service,
                                           account=tw.account).items() if v is not None}
    fl = scn.truth.flood
    uo = scn.truth.unrelated_outages[0] if scn.truth.unrelated_outages else None
    cfg = EpisodeConfig(profile=m.profile_type, seed=m.seed, tier=m.tier, twin=m.twin_of is not None,
                        max_steps=max_steps)
    rt = Runtime(cfg, tier, card, world, weak, m.episode_kind == "benign" or tw is not None, actors, infra,
                 [p.arrival for p in scn.truth.attackers], twin_plan, inj,
                 dict(host=fl.host, service=fl.service, start=fl.start, end=fl.end) if fl else None,
                 dict(host=uo.host, start=uo.start, end=uo.end) if uo else None, m.episode_kind,
                 _seed("run", m.profile_type, m.seed, m.tier))
    rt.attacker_seeds = [p.seed for p in scn.truth.attackers]
    rt.attacker_modes = [(p.mode == "static", p.suspicion == "basic", p.fallbacks, p.tamper) for p in scn.truth.attackers]
    rt.benign_plan = [(a.at, a.kind) for a in scn.routine.activities]
    rt.friction_on = scn.routine.friction_on
    rt.scenario_id = m.scenario_id
    return rt
