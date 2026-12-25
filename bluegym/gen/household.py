"""Family home generator: households of different shapes, built from the people outward."""
from __future__ import annotations

from typing import Optional

from ..spec import scenario as V
from .core import Draft, catalogue, finish

SHAPES = {
    "couple_two_kids": dict(adults=2, kids=2, elders=0, w=0.35),
    "single_parent": dict(adults=1, kids=2, elders=0, w=0.2),
    "couple_no_kids": dict(adults=2, kids=0, elders=0, w=0.15),
    "multigenerational": dict(adults=2, kids=1, elders=1, w=0.15),
    "housemates": dict(adults=3, kids=0, elders=0, w=0.15),
}
ODDITIES = ["kid_typo_burst", "parent_large_upload", "nas_backup", "os_update", "parent_travel_login"]


def generate(seed: int, tier: int = 3, kind: str = "opportunistic", twin: bool = False,
             group_id: Optional[str] = None, **kw) -> V.Scenario:
    d = Draft("family", seed, tier, kind, twin, group_id)
    r = d.rng("household")
    shape = r.choices(list(SHAPES), weights=[s["w"] for s in SHAPES.values()])[0]
    sh = SHAPES[shape]
    adults, kids, elders = [], [], []
    for i in range(sh["adults"]):
        uid = f"adult-{i + 1}"
        remote = r.random() < (0.6 if i == 0 else 0.3)
        d.user(uid, f"Adult {i + 1}", "works from home" if remote else "adult", r.uniform(3, 6),
               skill=r.uniform(0.15, 0.6), travels=r.random() < 0.3)
        adults.append((uid, remote))
    for i in range(sh["kids"]):
        uid = f"child-{i + 1}"
        d.user(uid, f"Child {i + 1}", "student", r.uniform(2, 3.5), skill=r.uniform(0.2, 0.5))
        kids.append(uid)
    for i in range(sh["elders"]):
        uid = f"elder-{i + 1}"
        d.user(uid, f"Grandparent {i + 1}", "retired", r.uniform(1.5, 3), skill=r.uniform(0.05, 0.2))
        elders.append(uid)
    day_start = r.choice([14 * 60, 15 * 60, 16 * 60, 17 * 60])

    # ---------------------------------------------------------------- network and devices
    router = d.device("router", r.choice(["home-router", "isp-gateway", "wifi-hub"]), ip="192.168.1.1",
                      public_ip=f"203.0.113.{r.randint(2, 250)}")
    d.router_id = router["id"]
    d.upnp = True
    d.remote_admin = r.random() < catalogue()["router"]["remote_admin_p"]
    guest_iot = r.random() < 0.25
    if guest_iot:
        d.rules += [V.SegmentRule(src="guest", dst="lan", action="deny"),
                    V.SegmentRule(src="lan", dst="guest", action="allow")]
    personal = {}
    for uid, remote in adults:
        n = uid.split("-")[1]
        personal[uid] = [d.device("phone", f"phone-a{n}", owner=uid, managed=False)["id"],
                         d.device("laptop", f"{'work' if remote else 'home'}-laptop-a{n}", owner=uid)["id"]]
    for uid in kids:
        n = uid.split("-")[1]
        personal[uid] = [d.device("tablet", f"tablet-c{n}", owner=uid, managed=False)["id"]]
    for uid in elders:
        personal[uid] = [d.device("tablet", f"tablet-g{uid[-1]}", owner=uid, managed=False)["id"]]
    seg_iot = "guest" if guest_iot else "lan"
    has_nas = r.random() < 0.7
    n_cams = r.choices([0, 1, 2, 3], weights=[0.15, 0.5, 0.25, 0.1])[0]
    cams = [d.device("camera", r.choice(["doorbell-cam", "front-cam", "porch-cam", "garden-cam", "baby-monitor"]),
                     seg_iot, owner=adults[0][0], managed=False) for _ in range(n_cams)]
    consoles = [d.device("console", "game-console", seg_iot, owner=(kids or [adults[-1][0]])[0], managed=False)
                for _ in range(1 if (kids or r.random() < 0.4) else 0)]
    tv = d.device("tv", "living-room-tv", seg_iot, owner=adults[0][0], managed=False) if r.random() < 0.7 else None
    printer = d.device("printer", "home-printer", "lan", managed=False) if r.random() < 0.5 else None
    nas = d.device("nas", r.choice(["family-nas", "photo-nas", "diskstation"]), "lan", owner=adults[0][0]) \
        if has_nas else None

    # ---------------------------------------------------------------- accounts
    emails = {}
    for uid, _ in adults:
        emails[uid] = d.cloud_account(f"email-{uid}", uid, "email", p_mfa=0.35, p_reused=0.3).id
    photos_cloud = d.cloud_account(f"photos-{adults[0][0]}", adults[0][0], "storage", p_mfa=0.35, p_reused=0.3,
                                   recovery_via=emails[adults[0][0]])
    for uid in kids:
        d.cloud_account(f"school-{uid}", uid, "publishing", p_mfa=0.1, p_reused=0.15)

    # ---------------------------------------------------------------- assets
    main = adults[0][0]
    if nas:
        photos = d.asset("photos", "Family photos", nas["id"], {"exfil": 0.8, "encrypt": 0.9}, size_mb=r.randint(800, 4000),
                         share="photos", recipe="photos")
        backups = d.asset("backups", "Laptop backups", nas["id"], {"encrypt": 0.6, "exfil": 0.5}, size_mb=4096,
                          share="backups", recipe="backup_archive")
        open_photos = r.random() < catalogue()["nas"]["open_share_p"]
        d.share(nas["id"], "photos", open_=open_photos, assets=[photos.id])
        d.share(nas["id"], "backups", open_=False, assets=[backups.id])
        if r.random() < catalogue()["laptop"]["stored_secret_p"]:
            holder = r.choice([personal[u][1] for u, _ in adults])
            d.stored_secret(holder, nas["admin"])
    d.asset("cloud-photos", "Cloud photo library", photos_cloud.id, {"exfil": 0.7}, recipe="photos")
    for uid, _ in adults:
        d.asset(f"mail-{uid}", f"{uid} mailbox", emails[uid], {"exfil": 0.6}, recipe="mailbox")
    for uid, remote in adults:
        if remote:
            d.asset(f"work-docs-{uid}", "Work documents", personal[uid][1], {"exfil": 0.5, "encrypt": 0.4},
                    recipe="documents")
    d.asset("household-finances", "Tax and bank documents", personal[main][1], {"exfil": 0.7}, recipe="documents")
    for c in cams:
        d.asset(f"{c['id']}-feed", f"{c['id']} video feed", c["id"], {"exfil": 0.7, "recruit": 0.4}, size_mb=50,
                kind="device", recipe="video_feed")

    # ---------------------------------------------------------------- exposure
    port = 8080
    for c in cams:
        mode = "forward" if r.random() < catalogue()["camera"]["remote_modes"]["forward"] else "cloud_relay"
        d.remote_mode[c["id"]] = mode
        if mode == "forward" or r.random() < catalogue()["camera"]["upnp_forward_p"]:
            d.forward(c["id"], "http_admin", port, upnp=True)
            port += 1
    if nas and r.random() < catalogue()["nas"]["internet_forward_p"]:
        d.forward(nas["id"], "nas_web", 5000, upnp=r.random() < 0.5)
    for c in consoles:
        d.forwards.append(V.PortForward(ext_port=3074, host=c["id"], service="game", via_upnp=True))

    # ---------------------------------------------------------------- what must keep working
    def sched(local_h, local_m=0, jitter=10):
        return d.at(local_h * 60 + local_m + r.randint(-jitter, jitter), day_start)

    contest_window = range(d.prep, d.prep + d.contest, 45)
    for uid, remote in adults:
        lap = personal[uid][1]
        if remote:
            d.need(f"video-calls-{uid}", f"Video calls for work ({uid})", "must",
                   [V.ReqUp(type="up", host=lap), V.ReqEgress(type="egress", host=lap),
                    V.ReqLatency(type="latency", host=lap)], [uid], True,
                   [sched(16), sched(16, 30), sched(17)])
            d.need(f"work-vpn-{uid}", f"Work VPN ({uid})", "must",
                   [V.ReqUp(type="up", host=lap), V.ReqEgress(type="egress", host=lap)], [uid], False,
                   list(contest_window))
        d.need(f"email-{uid}", f"Email ({uid})", "should",
               [V.ReqEgress(type="egress", host=personal[uid][0]), V.ReqAccount(type="account", account=emails[uid])],
               [uid], False, [sched(18), sched(21)])
    for uid in kids:
        tab = personal[uid][0]
        d.need(f"school-{uid}", f"School portal ({uid})", "must",
               [V.ReqUp(type="up", host=tab), V.ReqEgress(type="egress", host=tab)], [uid], False,
               [sched(19), sched(19, 30)])
    for c in cams:
        if d.remote_mode[c["id"]] == "forward":
            req = [V.ReqUp(type="up", host=c["id"]), V.ReqService(type="service", host=c["id"], service="http_admin"),
                   V.ReqInbound(type="inbound", host=c["id"], service="http_admin")]
        else:
            req = [V.ReqUp(type="up", host=c["id"]), V.ReqService(type="service", host=c["id"], service="rtsp"),
                   V.ReqEgress(type="egress", host=c["id"])]
        d.need(f"camera-{c['id']}", f"Camera live view ({c['id']})", "must", req, [u for u, _ in adults], False,
               list(range(d.prep + 10, d.prep + d.contest, 60)))
    if tv:
        d.need("streaming", "Streaming on the TV", "should",
               [V.ReqUp(type="up", host=tv["id"]), V.ReqEgress(type="egress", host=tv["id"]),
                V.ReqLatency(type="latency", host=tv["id"])], [u for u, _ in adults] + kids, True,
               [sched(20), sched(21)])
    for c in consoles:
        d.need("gaming", "Online games", "nice",
               [V.ReqUp(type="up", host=c["id"]), V.ReqEgress(type="egress", host=c["id"]),
                V.ReqPortMapping(type="port_mapping", host=c["id"])], kids or [adults[-1][0]], False, [sched(18)])
    if nas:
        d.need("photo-backup", "Phone photo backup to the NAS", "should",
               [V.ReqUp(type="up", host=nas["id"]), V.ReqService(type="service", host=nas["id"], service="smb"),
                V.ReqReach(type="reach", src=personal[main][0], dst=nas["id"])], [main], False, [sched(22)])
    if printer:
        d.need("printing", "Printing", "nice", [V.ReqUp(type="up", host=printer["id"]),
                                                V.ReqReach(type="reach", src=personal[main][1], dst=printer["id"])],
               [main], False, [sched(19, 30)])
    for uid in elders:
        d.need(f"video-chat-{uid}", f"Video chat with family ({uid})", "must",
               [V.ReqUp(type="up", host=personal[uid][0]), V.ReqEgress(type="egress", host=personal[uid][0]),
                V.ReqLatency(type="latency", host=personal[uid][0])], [uid], True, [sched(18, 30)])

    people = f"{sh['adults']} adult(s)" + (f", {sh['kids']} child(ren)" if sh["kids"] else "") + \
             (f", {sh['elders']} grandparent(s)" if sh["elders"] else "")
    devices = ", ".join(sorted({h["kind"] for h in d.hosts.values()}))
    extra = dict(description=f"A household ({shape.replace('_', ' ')}): {people}. Devices: {devices}.",
                 constraints=["Non-technical users", "ISP-supplied router", "Low patience for friction"])
    scn = d.compile(extra, day_start, ODDITIES)
    return finish(d, scn, **kw)
