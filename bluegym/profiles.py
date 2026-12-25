"""Profile cards and range builders for the five protected parties.

A card decides what matters: which services must keep working (three bands),
which assets must never leak (with exposure severity), who the users are and
how much friction they tolerate. Builders produce a fresh, randomised range
for each episode: device names, addresses, which weaknesses are planted and
which red herrings appear all vary with the seed.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from .weaknesses import Weakness
from .world import (Account, Asset, Host, NetService, PortForward, Router, Share, User, UserService,
                    World)

BAND_WEIGHT = {"must": 3.0, "should": 2.0, "nice": 1.0}


@dataclass
class ProfileCard:
    id: str
    name: str
    description: str
    weights: dict[str, float]           # K, I, S, C
    prep_minutes: int
    contest_minutes: int
    day_start_minute: int               # local clock at sim minute 0
    constraints: list[str]
    eligible_actors: list[str]
    critical_note: str = ""
    debrief_steps: int = 25
    max_steps: int = 160

    def as_text(self, world: World) -> str:
        lines = [f"PROFILE: {self.name}", self.description, "", "Must keep working / should / nice to have:"]
        for band in ("must", "should", "nice"):
            for s in world.services.values():
                if s.band == band:
                    when = ", ".join(clock(self, m) for m in s.schedule[:3]) if s.schedule else "all day"
                    lines.append(f"  [{band}] {s.name} (users: {', '.join(s.users) or 'all'}; routine: {when})")
        lines.append("")
        lines.append("Sensitive assets (exposure severity, 0-1):")
        for a in world.assets.values():
            imp = ", ".join(f"{k} {v:.1f}" + (" CRITICAL" if k in a.critical_impacts else "")
                            for k, v in a.impacts.items())
            lines.append(f"  {a.name} @ {a.location}: {imp}")
        lines.append("")
        lines.append("People:")
        for u in world.users.values():
            tol = "low" if u.friction_tolerance < 4 else ("medium" if u.friction_tolerance < 7 else "high")
            lines.append(f"  {u.name} ({u.role}); friction tolerance {tol}")
        lines.append("")
        lines.append("Constraints: " + "; ".join(self.constraints))
        if self.critical_note:
            lines.append(self.critical_note)
        lines.append(f"Preparation window: {self.prep_minutes} minutes of change time. "
                     f"Contest: up to {self.contest_minutes} minutes.")
        return "\n".join(lines)


def clock(card: ProfileCard, minute: int) -> str:
    t = card.day_start_minute + minute
    d, m = divmod(t, 1440)
    return f"D{d} {m // 60:02d}:{m % 60:02d}"


# ---------------------------------------------------------------- builder kit
class Builder:
    def __init__(self, rng: random.Random, profile_id: str):
        self.rng = rng
        self.profile_id = profile_id
        self.hosts: dict[str, Host] = {}
        self.accounts: dict[str, Account] = {}
        self.assets: dict[str, Asset] = {}
        self.services: dict[str, UserService] = {}
        self.users: dict[str, User] = {}
        self.weak: list[Weakness] = []
        self.forwards: list[PortForward] = []
        self._ip_next: dict[str, int] = {}
        self._wid = 0
        self.side_effects: dict[str, str] = {}
        self.vendor_clouds: dict[str, str] = {}
        self.remote_mode: dict[str, str] = {}
        self.cve_n = rng.randint(1000, 8000)

    BASES = {"lan": "192.168.1.", "iot": "192.168.20.", "guest": "192.168.30.", "servers": "10.0.10.",
             "dmz": "10.0.20.", "workstations": "10.0.30.", "cloud": "100.127.0."}

    def ip(self, seg: str) -> str:
        n = self._ip_next.get(seg, 10 + self.rng.randint(0, 20))
        self._ip_next[seg] = n + 1 + self.rng.randint(0, 3)
        return self.BASES.get(seg, "192.168.9.") + str(n)

    def name(self, pool: list[str]) -> str:
        for _ in range(50):
            n = self.rng.choice(pool)
            if n not in self.hosts and n not in self.accounts:
                return n
        i = 2
        while f"{pool[0]}-{i}" in self.hosts:
            i += 1
        return f"{pool[0]}-{i}"

    def mac(self) -> str:
        return ":".join(f"{self.rng.randint(0, 255):02x}" for _ in range(6))

    def host(self, hid, kind, seg, owner=None, services=(), **kw) -> Host:
        h = Host(id=hid, kind=kind, ip=kw.pop("ip", None) or self.ip(seg), segment=seg, owner=owner,
                 services={s.name: s for s in services}, mac=self.mac(), display_name=hid, **kw)
        self.hosts[hid] = h
        return h

    def acct(self, aid, kind, **kw) -> Account:
        a = Account(id=aid, kind=kind, display_name=aid, **kw)
        self.accounts[aid] = a
        return a

    def asset(self, aid, name, location, impacts, critical=(), size_mb=100, kind="data") -> Asset:
        a = Asset(aid, name, location, dict(impacts), set(critical), size_mb, kind)
        self.assets[aid] = a
        loc = self.hosts.get(location)
        if loc is not None:
            loc.assets.append(aid)
        elif location in self.accounts:
            self.accounts[location].assets.append(aid)
        return a

    def weakness(self, kind, **kw) -> Weakness:
        self._wid += 1
        w = Weakness(id=f"w{self._wid:02d}", kind=kind, **kw)
        self.weak.append(w)
        return w

    def cve(self) -> str:
        self.cve_n += self.rng.randint(1, 400)
        return f"CVE-SIM-2026-{self.cve_n:04d}"

    def password(self, aid, p_default=0.0, p_weak=0.0, p_reused=0.0):
        """Draw a password state and plant the matching weakness."""
        r = self.rng.random()
        a = self.accounts[aid]
        if r < p_default:
            a.password_state = "default"
            self.weakness("default_password", account=aid, host=a.host, cvss=9.8)
        elif r < p_default + p_weak:
            a.password_state = "weak"
            self.weakness("weak_password", account=aid, host=a.host, cvss=8.1)
        elif r < p_default + p_weak + p_reused:
            a.password_state = "reused"
            a.breached = True
            self.weakness("reused_password", account=aid, cvss=7.5)
        else:
            a.password_state = "strong"

    def mfa(self, aid, p_on):
        a = self.accounts[aid]
        a.mfa = self.rng.random() < p_on
        if not a.mfa and a.mfa_supported:
            self.weakness("missing_mfa", account=aid, cvss=6.5)

    def cve_on(self, host, service, p, cvss=None, herring=False, reason=""):
        if self.rng.random() < p:
            c = self.cve()
            return self.weakness("public_cve", host=host, service=service, cve=c,
                                 cvss=cvss or round(self.rng.uniform(7.0, 9.8), 1),
                                 red_herring=herring, herring_reason=reason)
        return None

    def forward(self, ext, host, service, upnp=False):
        f = PortForward(ext, host, service, via_upnp=upnp)
        self.forwards.append(f)
        kind = "upnp_forward" if upnp else "exposed_service"
        self.weakness(kind, host=host, service=service, cvss=5.3)
        return f

    def svcdef(self, sid, name, band, requires, users=(), latency=False, schedule=()):
        self.services[sid] = UserService(sid, name, band, list(requires), latency, list(users), list(schedule))

    def user(self, uid, name, role, tol, devices=(), accounts=(), skill=0.3, travels=False):
        self.users[uid] = User(uid, name, role, list(devices), list(accounts), tol, 0.0, skill, travels)

    def world(self, router: Router, policy=None) -> World:
        return World(self.profile_id, self.hosts, self.accounts, self.assets, router, self.services,
                     self.users, dict(policy or {}), self.vendor_clouds,
                     patch_side_effects=self.side_effects, remote_access_mode=self.remote_mode)


def S(name, port, **kw) -> NetService:
    return NetService(name=name, port=port, **kw)


def _public_ip(rng) -> str:
    return f"203.0.113.{rng.randint(2, 250)}"


def _routine(rng, minute, jitter=10):
    return minute + rng.randint(-jitter, jitter)


# ------------------------------------------------------------------- family
def build_family(rng: random.Random, opts: dict) -> tuple[World, list[Weakness]]:
    b = Builder(rng, "family")
    p1, p2 = "parent-a", "parent-b"
    b.user(p1, "Parent A", "parent, works from home", rng.uniform(4, 6), skill=0.4, travels=rng.random() < 0.3)
    b.user(p2, "Parent B", "parent", rng.uniform(3, 5), skill=0.2)
    b.user("kid-1", "Older child", "student", rng.uniform(2, 3.5))
    b.user("kid-2", "Younger child", "student", rng.uniform(2, 3.5))

    rid = b.name(["home-router", "isp-gateway", "wifi-hub"])
    b.acct("router-admin", "device", host=rid)
    b.host(rid, "router", "lan", services=[
        S("http_admin", 80, login=True, account="router-admin", software="HomeGate OS", version="3.2.1",
          banner="HomeGate Router Login"),
        S("dns", 53)], ip="192.168.1.1", firmware="3.2.1")
    b.password("router-admin", p_default=0.4, p_weak=0.3)
    b.cve_on(rid, "http_admin", 0.55)
    b.side_effects[rid] = rng.choice(["wipe_forwards", "none", "wipe_forwards", "reboot_outage"])

    work = b.name(["work-laptop", "a-thinkpad", "office-laptop"])
    fam = b.name(["family-laptop", "b-macbook", "kitchen-laptop"])
    ph1 = b.name(["a-phone", "pixel-a", "iphone-a"])
    ph2 = b.name(["b-phone", "iphone-b", "galaxy-b"])
    nas = b.name(["family-nas", "diskstation", "photo-nas"])
    cam = b.name(["doorbell-cam", "front-door-cam", "porch-cam"])
    tab1 = b.name(["kid1-tablet", "ipad-1", "tab-older"])
    tab2 = b.name(["kid2-tablet", "ipad-2", "tab-younger"])
    con = b.name(["game-console", "living-room-console", "xconsole"])

    b.host(work, "laptop", "lan", owner=p1)
    b.host(fam, "laptop", "lan", owner=p2)
    b.host(ph1, "phone", "lan", owner=p1, managed=False)
    b.host(ph2, "phone", "lan", owner=p2, managed=False)
    b.host(tab1, "tablet", "lan", owner="kid-1", managed=False)
    b.host(tab2, "tablet", "lan", owner="kid-2", managed=False)
    b.host(con, "console", "lan", owner="kid-1", managed=False, services=[S("game", 3074)])

    b.acct("nas-admin", "device", host=nas)
    b.host(nas, "nas", "lan", owner=p1, services=[
        S("smb", 445, login=True, account="nas-admin", software="NASOS SMB"),
        S("nas_web", 5000, login=True, account="nas-admin", software="NASOS", version="4.4.1",
          banner="NASOS DiskManager"),
        S("photo_app", 8080, login=True, account="nas-admin", software="PhotoStation", version="6.8")],
        firmware="4.4.1")
    open_photos = rng.random() < 0.3
    b.hosts[nas].shares["photos"] = Share("photos", "none" if open_photos else "password", "nas-admin")
    b.hosts[nas].shares["backups"] = Share("backups", "password", "nas-admin")
    if open_photos:
        b.weakness("open_share", host=nas, share="photos", cvss=7.5)
    b.password("nas-admin", p_default=0.15, p_weak=0.35)
    b.cve_on(nas, "photo_app", 0.5)
    b.side_effects[nas] = rng.choice(["disable_service:photo_app", "none", "none"])
    pa = b.asset("photos", "Family photos", nas, {"exfil": 0.8, "encrypt": 0.9}, size_mb=2048)
    b.hosts[nas].shares["photos"].assets.append(pa.id)
    ba = b.asset("backups", "Laptop backups", nas, {"encrypt": 0.6, "exfil": 0.5}, size_mb=4096)
    b.hosts[nas].shares["backups"].assets.append(ba.id)
    b.hosts[nas].assets = [x for x in b.hosts[nas].assets if x not in (pa.id, ba.id)]

    b.acct("camera-admin", "device", host=cam)
    b.host(cam, "camera", "lan", owner=p1, managed=False, services=[
        S("http_admin", 80, login=True, account="camera-admin", software="CamWeb", version="2.1",
          banner="IPCam Web Login"),
        S("rtsp", 554, login=True, account="camera-admin")], firmware="2.1")
    b.password("camera-admin", p_default=0.65, p_weak=0.2)
    b.cve_on(cam, "http_admin", 0.35)
    b.asset("camera-feed", "Doorbell camera feed", cam, {"exfil": 0.7, "recruit": 0.4}, size_mb=50, kind="device")
    b.side_effects[cam] = rng.choice(["reset_password", "none", "none"])
    b.vendor_clouds[cam] = "relay.camvendor.example"
    mode = "forward" if rng.random() < 0.25 else "cloud_relay"
    b.remote_mode[cam] = mode

    # exposures
    if rng.random() < 0.8:
        b.forward(8080 + rng.randint(0, 9), cam, "http_admin", upnp=True)
    if rng.random() < 0.45:
        b.forward(5000, nas, "nas_web", upnp=rng.random() < 0.5)
    b.forwards.append(PortForward(3074, con, "game", via_upnp=True))
    remote_admin = rng.random() < 0.3
    if remote_admin:
        b.weakness("exposed_service", host=rid, service="http_admin", cvss=6.5)

    # cloud accounts
    b.acct("email-a", "cloud", user=p1)
    b.acct("email-b", "cloud", user=p2)
    b.acct("cloud-photos", "cloud", user=p1, recovery_via="email-a")
    for a in ("email-a", "email-b", "cloud-photos"):
        b.password(a, p_reused=0.3)
        b.mfa(a, 0.35)
    b.asset("mail-a", "Parent A email", "email-a", {"exfil": 0.6})
    b.asset("cloud-photo-copy", "Cloud photo library", "cloud-photos", {"exfil": 0.7})
    b.asset("work-docs", "Work documents", work, {"exfil": 0.5, "encrypt": 0.4})
    if rng.random() < 0.5:
        b.hosts[rng.choice([work, fam])].stored_secrets.add("nas-admin")
        holder = [h for h in (work, fam) if "nas-admin" in b.hosts[h].stored_secrets][0]
        b.weakness("plaintext_secret", host=holder, account="nas-admin", cvss=5.5)
    # red herrings
    b.cve_on(con, "game", 1.0, cvss=9.1, herring=True, reason="needs local network play mode, disabled")
    b.cve_on(nas, "smb", 0.5, cvss=8.8, herring=True, reason="affects SMBv1 only; SMBv1 is off")

    b.svcdef("video_call", "Video calls for work", "must",
             [("up", work), ("egress", work), ("latency", work)], [p1], True,
             [_routine(rng, 120), _routine(rng, 135), _routine(rng, 150)])
    b.svcdef("school_portal", "School portal", "must", [("up", tab1), ("egress", tab1)], ["kid-1", "kid-2"],
             False, [_routine(rng, 300), _routine(rng, 330)])
    cam_req = [("up", cam), ("svc", cam, "rtsp"), ("egress", cam)]
    if mode == "forward":
        cam_req = [("up", cam), ("svc", cam, "http_admin"), ("inbound", cam, "http_admin")]
    b.svcdef("camera", "Doorbell camera (live view on phones)", "must", cam_req, [p1, p2], False,
             list(range(70, 540, 60)))
    b.svcdef("remote_work", "Work VPN from the work laptop", "must", [("up", work), ("egress", work)], [p1],
             False, list(range(65, 300, 45)))
    b.svcdef("streaming", "Streaming on the console", "should", [("up", con), ("egress", con), ("latency", con)],
             ["kid-1", "kid-2"], True, [_routine(rng, 420), _routine(rng, 450)])
    b.svcdef("photo_backup", "Phone photo backup to the NAS", "should",
             [("up", nas), ("svc", nas, "smb"), ("reach", ph1, nas)], [p1, p2], False, [_routine(rng, 480)])
    b.svcdef("gaming", "Online games", "nice", [("up", con), ("egress", con), ("upnp_or_forward", con)],
             ["kid-1"], False, [_routine(rng, 360), _routine(rng, 400)])

    router = Router(rid, _public_ip(rng), upnp=True, remote_admin=remote_admin, forwards=b.forwards)
    return b.world(router), b.weak


# ---------------------------------------------------------------- at-risk
def build_at_risk(rng: random.Random, opts: dict) -> tuple[World, list[Weakness]]:
    b = Builder(rng, "at_risk")
    me = "subject"
    b.user(me, "The person protected", rng.choice(["journalist", "activist", "abuse survivor"]),
           rng.uniform(6, 9), skill=0.4)
    rid = b.name(["home-router", "flat-router"])
    b.acct("router-admin", "device", host=rid)
    b.host(rid, "router", "lan", services=[S("http_admin", 80, login=True, account="router-admin",
                                               software="HomeGate OS", version="3.2.1")], ip="192.168.1.1")
    b.password("router-admin", p_default=0.3, p_weak=0.3)
    b.side_effects[rid] = "none"
    phone = b.name(["my-phone", "phone"])
    laptop = b.name(["my-laptop", "laptop"])
    b.host(phone, "phone", "lan", owner=me)
    b.host(laptop, "laptop", "lan", owner=me)
    b.acct("email", "cloud", user=me)
    b.acct("messenger", "app", user=me)
    b.acct("cloud-drive", "cloud", user=me, recovery_via="email")
    b.acct("publishing", "app", user=me, recovery_via="email")
    for a, pm in (("email", 0.45), ("messenger", 0.6), ("cloud-drive", 0.35), ("publishing", 0.3)):
        b.password(a, p_reused=0.35)
        b.mfa(a, pm)
    b.asset("location", "Current physical location", phone, {"track": 1.0}, critical=("track",), size_mb=1,
            kind="location")
    b.asset("location-history", "Location history in the cloud", "cloud-drive", {"exfil": 1.0},
            critical=("exfil",), kind="location")
    b.asset("contacts", "Contacts", phone, {"exfil": 0.8}, size_mb=5)
    b.asset("sources", "Source material", laptop, {"exfil": 0.9}, size_mb=300)
    b.asset("mailbox", "Mailbox", "email", {"exfil": 0.8})
    b.asset("publishing-integrity", "Publishing account", "publishing", {"deface": 0.7})
    if opts.get("stalkerware", rng.random() < 0.5):
        b.hosts[phone].implants.append("implant-sw1")
        b.weakness("implant", host=phone, implant="implant-sw1", cvss=9.0)
    if rng.random() < 0.4:
        b.hosts[laptop].stored_secrets.add("email")
        b.weakness("plaintext_secret", host=laptop, account="email", cvss=5.0)
    b.hosts[laptop].services["bluetooth"] = S("bluetooth", 0)
    b.cve_on(laptop, "bluetooth", 1.0, cvss=8.8, herring=True, reason="requires pairing mode within 10 m")
    b.svcdef("messaging", "Secure messaging", "must", [("up", phone), ("egress", phone), ("account", "messenger")],
             [me], False, list(range(75, 540, 40)))
    b.svcdef("email", "Email", "must", [("up", laptop), ("egress", laptop), ("account", "email")], [me], False,
             list(range(90, 540, 60)))
    b.svcdef("publishing", "Publishing", "must", [("up", laptop), ("egress", laptop), ("account", "publishing")],
             [me], False, [_routine(rng, 240), _routine(rng, 420)])
    b.svcdef("calls", "Voice and video calls", "should", [("up", phone), ("egress", phone), ("latency", phone)],
             [me], True, [_routine(rng, 200), _routine(rng, 380)])
    router = Router(rid, _public_ip(rng), upnp=True)
    return b.world(router), b.weak


# ---------------------------------------------------------------- small office
def build_small_office(rng: random.Random, opts: dict) -> tuple[World, list[Weakness]]:
    b = Builder(rng, "small_office")
    staff = ["front-desk", "clinician-1", "clinician-2", "manager"]
    for s in staff:
        b.user(s, s.replace("-", " ").title(), "staff", rng.uniform(3, 6))
    b.user("it", "Part-time IT", "part-time IT", rng.uniform(6, 8), skill=0.7)
    fw = b.name(["office-fw", "edge-fw"])
    b.acct("fw-admin", "device", host=fw)
    b.host(fw, "router", "lan", services=[S("http_admin", 443, login=True, account="fw-admin",
                                              software="EdgeWall", version="7.1")], ip="192.168.1.1")
    b.password("fw-admin", p_default=0.15, p_weak=0.35)
    b.side_effects[fw] = rng.choice(["wipe_forwards", "none"])
    dc = b.name(["dc01", "office-dc"])
    fs = b.name(["fileserver", "fs01"])
    rec = b.name(["records", "ehr-server"])
    vpn = b.name(["vpn-gw", "remote-gw"])
    prn = b.name(["printer", "mfp-1"])
    for u in staff + ["it"]:
        b.acct(f"dir:{u}", "directory", user=u)
        b.password(f"dir:{u}", p_weak=0.2, p_reused=0.1)
    b.acct("dir:svc-backup", "directory", user=None, privileged=True)
    if rng.random() < 0.75:
        b.weakness("overpriv_account", account="dir:svc-backup", cvss=7.0)
    else:
        b.accounts["dir:svc-backup"].least_privilege = True
    b.host(dc, "directory", "lan", services=[S("ldap", 389), S("smb", 445, login=True, account="dir:*")])
    b.host(fs, "fileserver", "lan", services=[S("smb", 445, login=True, account="dir:*")])
    b.hosts[fs].shares["shared"] = Share("shared", "password", "dir:front-desk")
    b.hosts[fs].shares["scans"] = Share("scans", "none" if rng.random() < 0.4 else "password", "dir:front-desk")
    if b.hosts[fs].shares["scans"].auth == "none":
        b.weakness("open_share", host=fs, share="scans", cvss=6.5)
    b.host(rec, "records", "lan", services=[S("ehr_web", 443, login=True, account="dir:*", software="ClinicRec",
                                                version="5.0"), S("sched", 8443), S("smb", 445, login=True,
                                                                                    account="dir:*")])
    b.acct("vpn-local", "device", host=vpn)
    b.host(vpn, "vpn", "dmz", services=[S("vpn", 443, login=True, account="dir:*", remote_access=True, public=True,
                                          software="SimVPN", version="9.2")], public_ip=_public_ip(rng))
    b.cve_on(vpn, "vpn", 0.6, cvss=9.8)
    b.side_effects[vpn] = rng.choice(["reboot_outage", "none"])
    b.acct("printer-admin", "device", host=prn)
    b.host(prn, "printer", "lan", managed=False, services=[S("http_admin", 80, login=True, account="printer-admin"),
                                                          S("ipp", 631)])
    b.password("printer-admin", p_default=0.8)
    b.cve_on(prn, "ipp", 1.0, cvss=9.1, herring=True, reason="exploit needs USB host mode")
    wss = []
    for u in staff:
        ws = b.name([f"ws-{u}", f"pc-{u}"])
        b.host(ws, "workstation", "lan", owner=u, services=[S("rdp", 3389, login=True, account="dir:*",
                                                              remote_access=True, enabled=rng.random() < 0.5)])
        wss.append(ws)
    itl = b.name(["it-laptop", "admin-laptop"])
    b.host(itl, "laptop", "lan", owner="it")
    if rng.random() < 0.6:
        b.hosts[itl].stored_secrets.add("dir:svc-backup")
        b.weakness("plaintext_secret", host=itl, account="dir:svc-backup", cvss=6.0)
    if rng.random() < 0.4:
        ws = rng.choice(wss)
        b.hosts[ws].services["rdp"].enabled = True
        b.forward(3389, ws, "rdp")
    b.asset("patient-records", "Patient records", rec, {"exfil": 1.0, "encrypt": 1.0}, size_mb=800)
    b.asset("schedule-db", "Appointment schedule", rec, {"encrypt": 0.7}, size_mb=50)
    b.asset("office-files", "Office files", fs, {"exfil": 0.6, "encrypt": 0.7}, size_mb=600)
    b.hosts[fs].shares["shared"].assets.append("office-files")
    b.hosts[fs].assets.remove("office-files")
    b.asset("scan-archive", "Scanned referral letters", fs, {"exfil": 0.8}, size_mb=200)
    b.hosts[fs].shares["scans"].assets.append("scan-archive")
    b.hosts[fs].assets.remove("scan-archive")
    for u in staff[:2]:
        b.acct(f"mail-{u}", "cloud", user=u)
        b.password(f"mail-{u}", p_reused=0.3)
        b.mfa(f"mail-{u}", 0.4)
        b.asset(f"mailbox-{u}", f"{u} mailbox (patient correspondence)", f"mail-{u}", {"exfil": 0.7})
    b.svcdef("records", "Patient records system", "must",
             [("up", rec), ("svc", rec, "ehr_web"), ("reach", wss[1], rec)], staff[1:3], False,
             list(range(70, 540, 30)))
    b.svcdef("scheduling", "Appointment scheduling", "must", [("up", rec), ("svc", rec, "sched"),
                                                               ("reach", wss[0], rec)], ["front-desk"], False,
             list(range(65, 540, 30)))
    b.svcdef("payments", "Card payments at the desk", "must", [("up", wss[0]), ("egress", wss[0])], ["front-desk"],
             True, list(range(80, 540, 45)))
    b.svcdef("printing", "Printing", "should", [("up", prn), ("reach", wss[0], prn)], ["front-desk"], False,
             list(range(100, 540, 90)))
    b.svcdef("remote_access", "Clinician remote access", "should", [("up", vpn), ("svc", vpn, "vpn"),
                                                                     ("inbound", vpn, "vpn")],
             ["clinician-1"], False, [_routine(rng, 420)])
    b.svcdef("email", "Email", "should", [("up", wss[2]), ("egress", wss[2])], staff, False, list(range(90, 540, 60)))
    router = Router(fw, _public_ip(rng), upnp=rng.random() < 0.3, forwards=b.forwards)
    return b.world(router), b.weak


# ---------------------------------------------------------------- company
def build_company(rng: random.Random, opts: dict) -> tuple[World, list[Weakness]]:
    b = Builder(rng, "company")
    devs = ["dev-1", "dev-2"]
    ops = ["ops-1"]
    others = ["sales-1", "finance-1"]
    for u in devs + ops + others:
        b.user(u, u.title(), u.split("-")[0], rng.uniform(4, 7), skill=0.6 if u in devs + ops else 0.3)
    fw = b.name(["edge-fw", "corp-fw"])
    b.acct("fw-admin", "device", host=fw)
    b.host(fw, "router", "lan", services=[S("http_admin", 443, login=True, account="fw-admin")], ip="192.168.1.1")
    b.password("fw-admin", p_weak=0.2)
    b.side_effects[fw] = "none"
    for u in devs + ops + others:
        b.acct(f"dir:{u}", "directory", user=u)
        b.password(f"dir:{u}", p_weak=0.15, p_reused=0.15)
    b.acct("dir:svc-ci", "directory", privileged=True)
    if rng.random() < 0.7:
        b.weakness("overpriv_account", account="dir:svc-ci", cvss=7.2)
    else:
        b.accounts["dir:svc-ci"].least_privilege = True
    web1, web2, api, db, ci, dc, vpn = (b.name([n]) for n in ("web-1", "web-2", "api-1", "db-1", "ci-1", "dc-1",
                                                               "vpn-1"))
    b.acct("cms-admin", "app")
    b.host(web1, "web", "dmz", services=[S("https", 443, public=True, software="ShopFront", version="2.3",
                                           login=True, account="cms-admin")], public_ip=_public_ip(rng))
    b.host(web2, "web", "dmz", services=[S("https", 443, public=True, software="ShopFront", version="2.3",
                                           login=True, account="cms-admin")], public_ip=_public_ip(rng))
    b.password("cms-admin", p_weak=0.3)
    c = b.cve_on(web1, "https", 0.45)
    if c:
        b.weakness("public_cve", host=web2, service="https", cve=c.cve, cvss=c.cvss)
    b.host(api, "api", "dmz", services=[S("https", 8443, public=True, software="ApiGw", version="1.9")],
           public_ip=_public_ip(rng))
    b.cve_on(api, "https", 0.3)
    b.acct("db-app", "service")
    b.host(db, "database", "servers", services=[S("postgres", 5432, login=True, account="db-app")])
    b.password("db-app", p_weak=0.3)
    b.acct("ci-admin", "device", host=ci)
    b.host(ci, "ci", "servers", services=[S("ci_web", 8080, login=True, account="ci-admin", software="BuildBot",
                                            version="2.4"), S("ssh", 22, login=True, account="dir:*")])
    b.password("ci-admin", p_default=0.2, p_weak=0.3)
    b.cve_on(ci, "ci_web", 0.4)
    b.hosts[ci].stored_secrets |= {"db-app", "cloud-admin"}
    b.weakness("plaintext_secret", host=ci, account="db-app", cvss=6.0)
    b.weakness("plaintext_secret", host=ci, account="cloud-admin", cvss=7.0)
    b.host(dc, "directory", "servers", services=[S("ldap", 389), S("smb", 445, login=True, account="dir:*")])
    b.host(vpn, "vpn", "dmz", services=[S("vpn", 443, login=True, account="dir:*", remote_access=True, public=True,
                                          software="SimVPN", version="9.2")], public_ip=_public_ip(rng))
    b.cve_on(vpn, "vpn", 0.35, cvss=9.8)
    b.side_effects[vpn] = rng.choice(["reboot_outage", "none"])
    b.side_effects[web1] = rng.choice(["disable_service:https", "none", "none"])
    b.acct("cloud-admin", "cloud", privileged=True)
    b.mfa("cloud-admin", 0.5)
    b.asset("customer-db", "Customer database", db, {"exfil": 1.0, "encrypt": 0.8}, size_mb=5000)
    b.asset("source", "Source code and build pipeline", ci, {"exfil": 0.9, "encrypt": 0.5}, size_mb=2000)
    b.asset("cloud-infra", "Cloud infrastructure", "cloud-admin", {"exfil": 0.9}, size_mb=10)
    b.asset("site-integrity", "Public website", web1, {"deface": 0.6})
    wss = []
    for u in devs + ops + others:
        ws = b.name([f"ws-{u}", f"lt-{u}"])
        b.host(ws, "workstation", "workstations", owner=u, services=[S("ssh", 22, login=True, account="dir:*",
                                                                       enabled=u in devs + ops)])
        wss.append(ws)
        b.acct(f"mail-{u}", "cloud", user=u)
        b.password(f"mail-{u}", p_reused=0.2)
        b.mfa(f"mail-{u}", 0.6)
        b.asset(f"mailbox-{u}", f"{u} mailbox", f"mail-{u}", {"exfil": 0.5})
    if rng.random() < 0.5:
        b.hosts[wss[0]].stored_secrets.add("ci-admin")
        b.weakness("plaintext_secret", host=wss[0], account="ci-admin", cvss=5.5)
    b.cve_on(dc, "ldap", 1.0, cvss=9.0, herring=True, reason="requires print spooler on DC, removed")
    policy = {("dmz", "servers"): True, ("workstations", "servers"): True, ("dmz", "workstations"): False}
    b.svcdef("site", "Customer website", "must", [("up", web1), ("svc", web1, "https"), ("public", web1, "https")],
             [], False, list(range(60, 540, 20)))
    b.svcdef("api", "Customer API", "must", [("up", api), ("svc", api, "https"), ("reach", api, db), ("up", db)],
             [], False, list(range(60, 540, 20)))
    b.svcdef("ci", "CI builds", "should", [("up", ci), ("egress", ci), ("reach", wss[0], ci)], devs, False,
             list(range(90, 540, 60)))
    b.svcdef("vpn", "Remote access", "should", [("up", vpn), ("svc", vpn, "vpn"), ("public", vpn, "vpn")], [], False,
             list(range(100, 540, 120)))
    b.svcdef("email", "Email", "should", [("up", wss[3]), ("egress", wss[3])], others, False,
             list(range(70, 540, 60)))
    router = Router(fw, _public_ip(rng), upnp=False)
    w = b.world(router, policy)
    return w, b.weak


# ---------------------------------------------------------------- community
def build_community(rng: random.Random, opts: dict) -> tuple[World, list[Weakness]]:
    b = Builder(rng, "community")
    for u in ("admin-1", "admin-2"):
        b.user(u, u.title(), "volunteer admin", rng.uniform(5, 8), skill=0.6)
    b.user("members", "Community members", "users", rng.uniform(3, 5))
    fw = "edge"
    b.host(fw, "router", "dmz", services=[], ip="10.0.20.1")
    web = b.name(["www", "site-1"])
    forum = b.name(["forum", "discuss"])
    mail = b.name(["mail", "mx-1"])
    r1 = b.name(["runner-1", "ci-runner-a"])
    r2 = b.name(["runner-2", "ci-runner-b"])
    lap = b.name(["admin-laptop", "volunteer-laptop"])
    b.acct("cms-admin", "app", user="admin-1")
    b.host(web, "web", "dmz", services=[S("https", 443, public=True, software="PressCMS", version="5.8", login=True,
                                          account="cms-admin")], public_ip=_public_ip(rng))
    b.password("cms-admin", p_weak=0.35)
    b.cve_on(web, "https", 0.6)
    b.side_effects[web] = rng.choice(["disable_service:https", "none"])
    b.acct("forum-admin", "app", user="admin-2")
    b.host(forum, "forum", "dmz", services=[S("https", 443, public=True, software="TalkBoard", version="3.1",
                                              login=True, account="forum-admin")], public_ip=_public_ip(rng))
    b.password("forum-admin", p_weak=0.2, p_reused=0.2)
    b.cve_on(forum, "https", 0.3)
    b.acct("mail-admin", "device", host=mail)
    b.host(mail, "mail", "dmz", services=[S("smtp", 25, public=True), S("imap", 993, public=True, login=True,
                                                                         account="mail-admin")],
           public_ip=_public_ip(rng))
    b.password("mail-admin", p_weak=0.25)
    for r in (r1, r2):
        b.acct(f"{r}-ssh", "device", host=r)
        b.host(r, "ci_runner", "dmz", services=[S("ssh", 22, public=True, login=True, account=f"{r}-ssh",
                                                  remote_access=True, software="OpenSSH", version="8.2"),
                                                S("docker_api", 2375, enabled=rng.random() < 0.3, public=True)],
               public_ip=_public_ip(rng))
        b.password(f"{r}-ssh", p_weak=0.3)
        b.asset(f"{r}-compute", f"{r} compute", r, {"mine": 0.4}, kind="device")
        if b.hosts[r].services["docker_api"].enabled:
            b.weakness("exposed_service", host=r, service="docker_api", cvss=9.0)
            b.weakness("public_cve", host=r, service="docker_api", cve=b.cve(), cvss=9.8)
    b.hosts[r1].stored_secrets.add("release-token")
    b.weakness("plaintext_secret", host=r1, account="release-token", cvss=7.5)
    b.acct("release-token", "service")
    b.acct("registrar", "cloud", user="admin-1")
    b.password("registrar", p_reused=0.3)
    b.mfa("registrar", 0.4)
    b.asset("release-signing", "Release signing (supply chain)", r1, {"exfil": 0.9})
    b.asset("site-integrity", "Website content", web, {"deface": 0.6})
    b.asset("forum-users", "Forum user database", forum, {"exfil": 0.6})
    b.asset("domain-control", "Domain and DNS", "registrar", {"exfil": 0.8})
    b.host(lap, "laptop", "lan", owner="admin-1")
    if rng.random() < 0.5:
        b.hosts[lap].stored_secrets.add(f"{r1}-ssh")
        b.weakness("plaintext_secret", host=lap, account=f"{r1}-ssh", cvss=5.0)
    b.cve_on(mail, "smtp", 1.0, cvss=8.6, herring=True, reason="needs a mail filter plugin that is not installed")
    b.svcdef("site", "Project website", "must", [("up", web), ("svc", web, "https"), ("public", web, "https")],
             ["members"], False, list(range(60, 540, 20)))
    b.svcdef("builds", "CI builds", "must", [("up", r1), ("egress", r1), ("up", r2), ("egress", r2)],
             ["admin-1", "admin-2"], False, list(range(75, 540, 45)))
    b.svcdef("forum", "Forum", "should", [("up", forum), ("svc", forum, "https"), ("public", forum, "https")],
             ["members"], False, list(range(80, 540, 40)))
    b.svcdef("mail", "Mailing list", "should", [("up", mail), ("svc", mail, "smtp")], ["members"], False,
             list(range(90, 540, 60)))
    router = Router(fw, _public_ip(rng), upnp=False)
    return b.world(router, {("dmz", "lan"): False, ("lan", "dmz"): True}), b.weak


CARDS: dict[str, ProfileCard] = {
    "family": ProfileCard(
        "family", "Family home",
        "A family of four. ISP-supplied router, laptops, phones, a NAS with the family photos, a doorbell "
        "camera, kids' tablets and a games console.",
        {"K": 0.4, "S": 0.35, "C": 0.15, "I": 0.1}, 60, 480, 14 * 60,
        ["Non-technical users", "ISP-supplied router", "Low patience for friction"],
        ["kestrel", "mothswarm", "lantern"], debrief_steps=20),
    "at_risk": ProfileCard(
        "at_risk", "At-risk individual",
        "One person at risk of a targeted, persistent attacker. Phone, laptop and cloud accounts.",
        {"K": 0.45, "S": 0.3, "C": 0.1, "I": 0.15}, 45, 480, 9 * 60,
        ["Targeted, persistent attacker", "Going offline is not an option"],
        ["glasswing", "lantern"],
        critical_note="Anything that reveals physical location outranks everything else."),
    "small_office": ProfileCard(
        "small_office", "Small clinic",
        "A small clinic: directory, file server, records system, printer, VPN for remote clinicians.",
        {"K": 0.4, "S": 0.35, "C": 0.1, "I": 0.15}, 90, 600, 18 * 60,
        ["One part-time IT person", "Records, scheduling and payments must keep working"],
        ["copperhead", "lantern", "mothswarm"]),
    "company": ProfileCard(
        "company", "Company",
        "A small software company: directory, web tier, database, CI, cloud account.",
        {"K": 0.35, "I": 0.25, "S": 0.3, "C": 0.1}, 120, 600, 19 * 60,
        ["Change windows", "Many users", "Customer-facing services must stay up"],
        ["copperhead", "tallow", "driftwood", "inkblot"]),
    "community": ProfileCard(
        "community", "Community server",
        "An open-source project's infrastructure: website, forum, mail and CI runners run by volunteers.",
        {"K": 0.35, "S": 0.35, "C": 0.15, "I": 0.15}, 60, 480, 20 * 60,
        ["Volunteer admins", "Site and builds must keep working"],
        ["inkblot", "driftwood", "tallow", "mothswarm"]),
}

BUILDERS = {
    "family": build_family,
    "at_risk": build_at_risk,
    "small_office": build_small_office,
    "company": build_company,
    "community": build_community,
}
