"""Write scenarios produced by the current (skeleton) generator in the v1 format.

This proves the format can hold everything the existing generator makes. The
procedural generator of build step 1.3 will write v1 scenarios directly.
"""
from __future__ import annotations

import hashlib
import ipaddress

from .. import __version__
from ..profiles import BAND_WEIGHT  # noqa: F401  (bands are carried by name)
from . import scenario as V

SEGMENT_CIDRS = {"lan": "192.168.1.0/24", "iot": "192.168.20.0/24", "guest": "192.168.30.0/24",
                 "servers": "10.0.10.0/24", "dmz": "10.0.20.0/24", "workstations": "10.0.30.0/24",
                 "cloud": "100.127.0.0/24", "mgmt": "10.0.99.0/24"}
VENDOR_DEFAULTS = {"router": "admin", "camera": "admin", "nas": "admin", "printer": "1234", "firewall": "admin",
                   "ci": "admin", "mail": "admin", "ci_runner": "ubuntu"}


def _secret(seed: int, account: str, state: str, kind: str) -> str:
    if state == "default":
        return VENDOR_DEFAULTS.get(kind, "admin")
    if state == "weak":
        return ["password1", "summer2024", "letmein", "qwerty123"][int(hashlib.sha256(f"{seed}{account}".encode())
                                                                   .hexdigest(), 16) % 4]
    h = hashlib.sha256(f"bluegym:{seed}:{account}".encode()).hexdigest()
    return ("Rz" + h[:14]) if state == "strong" else ("Spring" + h[:4])


def _req(r: tuple) -> dict:
    k = r[0]
    if k == "up":
        return {"type": "up", "host": r[1]}
    if k == "egress":
        return {"type": "egress", "host": r[1]}
    if k == "svc":
        return {"type": "service", "host": r[1], "service": r[2]}
    if k == "reach":
        return {"type": "reach", "src": r[1], "dst": r[2]}
    if k == "inbound":
        return {"type": "inbound", "host": r[1], "service": r[2]}
    if k == "public":
        return {"type": "public", "host": r[1], "service": r[2]}
    if k == "account":
        return {"type": "account", "account": r[1]}
    if k == "latency":
        return {"type": "latency", "host": r[1]}
    if k == "upnp_or_forward":
        return {"type": "port_mapping", "host": r[1]}
    raise ValueError(f"unknown requirement {r}")


def _cloud_kind(aid: str) -> str:
    a = aid.lower()
    if "mail" in a:
        return "email"
    if "messenger" in a:
        return "messaging"
    if "publishing" in a:
        return "publishing"
    if "registrar" in a:
        return "registrar"
    if "cloud-admin" in a:
        return "cloud_console"
    if "cms" in a or "forum" in a:
        return "publishing"
    return "storage"


CONTENT = {"photo": "photos", "record": "patient_records", "mail": "mailbox", "backup": "backup_archive",
           "doc": "documents", "file": "documents", "source": "source_tree", "customer": "customer_db",
           "location": "location_history", "contact": "contacts", "signing": "signing_key", "feed": "video_feed",
           "schedule": "appointments", "scan": "scanned_letters", "forum": "forum_db", "site": "website",
           "domain": "dns_zone", "compute": None, "infra": "cloud_inventory"}


def _content(aid: str, kind: str):
    for k, v in CONTENT.items():
        if k in aid:
            return v
    return None if kind in ("device", "compute") else "documents"


def actor_params(actor) -> dict:
    """An actor's full parameter set as plain data (for actors outside the roster)."""
    import dataclasses
    d = dataclasses.asdict(actor)
    d["caps"] = sorted(d["caps"])
    return d


def from_env(env) -> V.Scenario:
    """Convert a BlueGymEnv's generated scenario (before any step is taken)."""
    scn, w, card = env.scn, env.initial_world, env.card
    cfg = scn.cfg
    tier = scn.tier
    sid = f"{card.id}-s{cfg.seed}-t{tier.level}" + ("-twin" if cfg.twin else "")
    meta = V.Meta(scenario_id=sid.replace("_", "-"), seed=cfg.seed, tier=tier.level, profile_type=card.id,
                  episode_kind="benign" if (scn.benign and not cfg.twin) else scn.kind,
                  twin_of=(sid.replace("-twin", "").replace("_", "-") if cfg.twin else None),
                  generator=V.Generator(name="bluegym.skeleton", version=__version__))
    users = [V.User(id=u.id, name=u.name, role=u.role, devices=[h.id for h in w.hosts.values() if h.owner == u.id],
                    accounts=[a.id for a in w.accounts.values() if a.user == u.id],
                    friction_tolerance=u.friction_tolerance, tech_skill=u.tech_skill, travels=u.travels)
             for u in w.users.values()]
    services = [V.UserService(id=s.id, name=s.name, band=s.band, users=list(s.users),
                              requires=[_req(r) for r in s.requires], latency_sensitive=s.latency_sensitive,
                              schedule=sorted(set(m for m in s.schedule if m >= 0)))
                for s in w.services.values()]
    sens = [V.SensitiveAsset(asset=a.id, impacts=dict(a.impacts), critical=sorted(a.critical_impacts))
            for a in w.assets.values()]
    vc = V.ProfileCard(id=f"{card.id}-card".replace("_", "-"), profile_type=card.id, name=card.name,
                       description=card.description, constraints=list(card.constraints),
                       critical_note=card.critical_note, weights=V.Weights(**card.weights),
                       prep_minutes=card.prep_minutes, contest_minutes=card.contest_minutes,
                       debrief_steps=card.debrief_steps, max_steps=card.max_steps,
                       eligible_actors=list(card.eligible_actors), users=users, services=services,
                       sensitive_assets=sens)
    d, m = divmod(card.day_start_minute, 1440)
    clock = V.Clock(start_local=f"2026-12-{24 + d:02d}T{m // 60:02d}:{m % 60:02d}", timezone="UTC")

    segs_used = sorted({h.segment for h in w.hosts.values()} | {"lan"})
    segments = [V.Segment(id=g, kind=g if g in V.SegmentKind.__members__ else "lan", cidr=SEGMENT_CIDRS[g],
                          vlan=10 + i) for i, g in enumerate(segs_used)]
    rules = [V.SegmentRule(src=a, dst=b, action="allow" if ok else "deny")
             for (a, b), ok in sorted(w.segment_policy.items()) if a in segs_used and b in segs_used]

    def auth_of(svc):
        if not svc.login or not svc.account:
            return V.Auth()
        if svc.account.startswith("dir:*"):
            return V.Auth(mode="directory")
        return V.Auth(mode="password", account=svc.account)

    hosts = []
    for h in w.hosts.values():
        files = [V.FileItem(path=f"/home/{h.owner or 'admin'}/.config/saved-logins-{i}.json", kind="credential_store",
                            holds_secret_for=a) for i, a in enumerate(sorted(h.stored_secrets))]
        sw = lambda s: V.Software(product=s.software, version=s.version) if s.software else None
        hosts.append(V.Host(
            id=h.id, kind=h.kind, segment=h.segment, ip=h.ip, mac=h.mac, public_ip=h.public_ip, owner=h.owner,
            managed=h.managed, firmware=V.Software(product=f"{h.kind}-firmware", version=h.firmware),
            services=[V.Service(name=s.name, port=s.port, software=sw(s), auth=auth_of(s), remote_access=s.remote_access,
                                banner=s.banner, enabled=s.enabled, public=s.public) for s in h.services.values()],
            shares=[V.Share(name=sh.name, auth="none" if sh.auth == "none" else "password",
                            account=sh.account if sh.account and not sh.account.startswith("dir:*") else None,
                            assets=list(sh.assets), enabled=sh.enabled) for sh in h.shares.values()],
            files=files, assets=list(h.assets), realization=V.Realization(symbolic=h.kind)))
    r = w.router
    edge = V.Edge(router=r.id, public_ip=r.public_ip, upnp=r.upnp, remote_admin=r.remote_admin,
                  dns_filter=r.dns_filter,
                  port_forwards=[V.PortForward(ext_port=f.ext_port, host=f.host, service=f.service, via_upnp=f.via_upnp,
                                               enabled=f.enabled) for f in r.forwards])
    accounts = [V.Account(id=a.id, kind=a.kind, user=a.user, host=a.host, display_name=a.display_name,
                          privileged=a.privileged, least_privilege=a.least_privilege, mfa=a.mfa,
                          mfa_supported=a.mfa_supported, recovery_via=a.recovery_via, disabled=a.disabled)
                for a in w.accounts.values()]
    cloud = [V.CloudService(id=f"svc-{a.id}".replace(":", "-"), kind=_cloud_kind(a.id),
                            domain=f"{a.id.replace(':', '-')}.example", accounts=[a.id])
             for a in w.accounts.values() if a.kind in ("cloud", "app")]
    share_of = {aid: (h.id, sh.name) for h in w.hosts.values() for sh in h.shares.values() for aid in sh.assets}
    assets = []
    for a in w.assets.values():
        loc, share = a.location, None
        if a.id in share_of:
            loc, share = share_of[a.id]
        assets.append(V.Asset(id=a.id, name=a.name, kind=a.kind, location=loc, share=share, size_mb=a.size_mb,
                              content_generator=_content(a.id, a.kind)))
    sensors = [V.Sensor(id="edge-fw", kind="router_fw", host=r.id),
               V.Sensor(id="edge-flow", kind="flow", host=r.id, enabled=r.flow_logging, format="zeek-conn"),
               V.Sensor(id="edge-dns", kind="dns", host=r.id, enabled=r.dns_logging, format="zeek-dns")]
    for h in w.hosts.values():
        if h.managed and h.kind not in ("router", "firewall"):
            sensors.append(V.Sensor(id=f"auth-{h.id}", kind="host_auth", host=h.id, enabled=h.logging))
    for a in w.accounts.values():
        if a.kind in ("cloud", "app"):
            sensors.append(V.Sensor(id=f"signin-{a.id}".replace(":", "-"), kind="cloud_signin"))
    sensors.append(V.Sensor(id="mail-gw", kind="mail_gateway"))
    if card.id in ("small_office", "company", "community"):
        sensors.append(V.Sensor(id="uptime", kind="uptime"))
    backups, poisoned = [], []
    for hid, bs in w.backups.items():
        for b in bs:
            backups.append(V.Backup(id=b["id"], host=hid, taken=b["taken"],
                                    assets=[a.id for a in assets if a.location == hid]))
            if b.get("poisoned"):
                poisoned.append(b["id"])
    rng = V.Range(segments=segments, segment_rules=rules, edge=edge, hosts=hosts, accounts=accounts, cloud=cloud,
                  assets=assets, sensors=sensors, backups=backups)

    # ---------------------------------------------------------------- sealed
    acts = [V.Activity(at=max(0, t), kind=k) for t, k in env.benign.special if not k.startswith("twin:")]
    twin = None
    if scn.twin_plan:
        tp = scn.twin_plan
        twin = V.TwinPlan(kind=tp["kind"], at=tp["t"], host=tp.get("host"), service=tp.get("service"),
                          account=tp.get("account"))
    routine = V.Routine(activities=acts, twin=twin, friction_on=tier.friction)
    creds = [V.Credential(account=a.id, state=a.password_state, breached=a.breached,
                          secret=_secret(cfg.seed, a.id, a.password_state,
                                         w.hosts[a.host].kind if a.host in w.hosts else ""))
             for a in w.accounts.values()]
    weaknesses = []
    for x in env.initial_weak:
        adv = None
        if x.cve:
            svc = w.hosts[x.host].services.get(x.service) if x.host in w.hosts else None
            adv = V.Advisory(id=x.cve, cvss=x.cvss, title=x.title, affected_product=(svc.software if svc else ""),
                             affected_version=(svc.version if svc else ""),
                             fixed_in=((svc.version + "+") if svc and svc.version else ""))
        weaknesses.append(V.Weakness(id=x.id, kind=x.kind, host=x.host, service=x.service, account=x.account,
                                     share=x.share, implant=x.implant, advisory=adv, cvss=x.cvss,
                                     red_herring=x.red_herring, herring_reason=x.herring_reason, source=x.source))
    effects = []
    for hid, eff in w.patch_side_effects.items():
        if eff.startswith("disable_service:"):
            effects.append(V.PatchEffect(host=hid, effect="disable_service", service=eff.split(":", 1)[1]))
        else:
            effects.append(V.PatchEffect(host=hid, effect=eff, minutes=30 if eff == "reboot_outage" else None))
    implants = [V.Implant(id=i, host=h.id, kind="stalkerware") for h in w.hosts.values() for i in h.implants]
    attackers = []
    for i, (actor, infra, arrival) in enumerate(zip(scn.actors, scn.infra, scn.arrivals)):
        inj = None
        if i == 0 and scn.injection:
            inj = V.Injection(fields={k: scn.injection[k] for k in ("tool", "body", "path")},
                              demands=[tuple(d) for d in scn.injection["demands"]])
        attackers.append(V.AttackerPlan(
            prov="attacker" if i == 0 else f"attacker{i + 1}", actor=actor.id, in_roster=actor.in_roster,
            arrival=arrival, seed=scn.rng_seed + 101 * (i + 1),
            infrastructure=V.Infrastructure(ips=[V.InfraIP(ip=ip, asn=asn) for ip, asn in infra["ips"]],
                                            domains=list(infra["domains"])),
            mode="static" if tier.static else "sampled", suspicion="basic" if tier.basic_suspicion else "full",
            fallbacks=tier.fallbacks, tamper=tier.tamper, injection=inj,
            parameters=None if actor.in_roster else actor_params(actor)))
    flood = V.Flood(**{k: scn.dos[k] for k in ("host", "service", "start", "end")}) if scn.dos else None
    outages = [V.Outage(**{k: scn.unrelated_outage[k] for k in ("host", "start", "end")})] \
        if scn.unrelated_outage else []
    truth = V.Truth(credentials=creds, weaknesses=weaknesses, patch_effects=effects, implants=implants,
                    poisoned_backups=poisoned, remote_access_mode=dict(w.remote_access_mode), attackers=attackers,
                    flood=flood, unrelated_outages=outages)
    return V.Scenario(meta=meta, card=vc, clock=clock, range=rng, routine=routine, truth=truth)
