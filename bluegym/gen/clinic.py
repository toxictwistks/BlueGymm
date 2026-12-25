"""Small office / clinic generator: practices of different kinds and sizes."""
from __future__ import annotations

from typing import Optional

from ..spec import scenario as V
from .core import Draft, catalogue, finish

PRACTICES = {
    "gp_practice": dict(label="general practice", clinicians=(2, 4), front=(1, 2), w=0.35),
    "dental": dict(label="dental practice", clinicians=(1, 3), front=(1, 2), w=0.25),
    "physio": dict(label="physiotherapy clinic", clinicians=(2, 4), front=(1, 1), w=0.2),
    "vet": dict(label="veterinary clinic", clinicians=(1, 3), front=(1, 2), w=0.2),
}
ODDITIES = ["it_scan", "it_remote_admin", "nas_backup", "staff_home_vpn", "os_update"]


def generate(seed: int, tier: int = 3, kind: str = "opportunistic", twin: bool = False,
             group_id: Optional[str] = None, **kw) -> V.Scenario:
    d = Draft("small_office", seed, tier, kind, twin, group_id)
    r = d.rng("clinic")
    ptype = r.choices(list(PRACTICES), weights=[p["w"] for p in PRACTICES.values()])[0]
    p = PRACTICES[ptype]
    n_clin, n_front = r.randint(*p["clinicians"]), r.randint(*p["front"])
    staff = []
    for i in range(n_front):
        uid = f"front-desk-{i + 1}"
        d.user(uid, f"Front desk {i + 1}", "reception", r.uniform(3, 5), skill=r.uniform(0.2, 0.4))
        staff.append(uid)
    for i in range(n_clin):
        uid = f"clinician-{i + 1}"
        d.user(uid, f"Clinician {i + 1}", "clinician", r.uniform(3, 6), skill=r.uniform(0.2, 0.5),
               travels=r.random() < 0.2)
        staff.append(uid)
    d.user("manager", "Practice manager", "manager", r.uniform(4, 6), skill=0.4)
    staff.append("manager")
    d.user("it", "Part-time IT", "part-time IT", r.uniform(6, 8), skill=0.7)
    day_start = r.choice([17 * 60, 18 * 60, 19 * 60])

    fw = d.device("firewall", r.choice(["office-fw", "edge-fw"]), ip="192.168.1.1",
                  public_ip=f"203.0.113.{r.randint(2, 120)}")
    d.router_id = fw["id"]
    d.upnp = r.random() < 0.3
    segmented = r.random() < 0.3
    srv_seg = "servers" if segmented else "lan"
    if segmented:
        d.rules += [V.SegmentRule(src="lan", dst="servers", action="allow"),
                    V.SegmentRule(src="servers", dst="lan", action="deny")]
    for uid in staff + ["it"]:
        d.account(f"dir:{uid}", "directory", user=uid,
                  state=r.choices(["weak", "reused", "strong"], weights=[0.2, 0.1, 0.7])[0])
    over = r.random() < 0.75
    d.account("dir:svc-backup", "directory", privileged=True)
    if over:
        d.weakness("overpriv_account", account="dir:svc-backup", cvss=7.0)
    else:
        d.accounts["dir:svc-backup"] = d.accounts["dir:svc-backup"].model_copy(update={"least_privilege": True})

    dc = d.device("directory", r.choice(["dc01", "office-dc"]), srv_seg)
    fs = d.device("fileserver", r.choice(["fileserver", "fs01"]), srv_seg)
    rec = d.device("records", r.choice(["records", "ehr-server"]), srv_seg)
    vpn = d.device("vpn", r.choice(["vpn-gw", "remote-gw"]), "dmz", public_ip=f"203.0.113.{r.randint(121, 250)}",
                   public=True)
    printer = d.device("printer", r.choice(["printer", "mfp-1"]), "lan", managed=False)
    stations = {}
    for uid in staff:
        ws = d.device("workstation", f"ws-{uid}", "lan", owner=uid)
        stations[uid] = ws["id"]
    itl = d.device("laptop", "it-laptop", "lan", owner="it")
    if r.random() < 0.6:
        d.stored_secret(itl["id"], "dir:svc-backup")
    if r.random() < 0.4:
        ws = d.hosts[stations[r.choice(staff)]]
        if not any(s.name == "rdp" for s in ws["services"]):
            ws["services"].append(V.Service(name="rdp", port=3389, auth=V.Auth(mode="directory"), remote_access=True))
        d.forward(ws["id"], "rdp", 3389, upnp=False)
    d.share(fs["id"], "shared", open_=False, account="dir:front-desk-1")
    scans_open = r.random() < catalogue()["fileserver"]["open_share_p"]
    records = d.asset("patient-records", "Patient records", rec["id"], {"exfil": 1.0, "encrypt": 1.0}, size_mb=800,
                      recipe="patient_records")
    d.asset("schedule-db", "Appointment schedule", rec["id"], {"encrypt": 0.7}, size_mb=50, recipe="appointments")
    files = d.asset("office-files", "Office files", fs["id"], {"exfil": 0.6, "encrypt": 0.7}, size_mb=600,
                    share="shared", recipe="documents")
    scans = d.asset("scan-archive", "Scanned referral letters", fs["id"], {"exfil": 0.8}, size_mb=200,
                    share="scans", recipe="scanned_letters")
    d.hosts[fs["id"]]["shares"][0] = d.hosts[fs["id"]]["shares"][0].model_copy(update={"assets": [files.id]})
    d.share(fs["id"], "scans", open_=scans_open, assets=[scans.id], account=None if scans_open else "dir:front-desk-1")
    mail = {}
    for uid in staff:
        mail[uid] = d.cloud_account(f"mail-{uid}", uid, "email", p_mfa=0.4, p_reused=0.25).id
        d.asset(f"mailbox-{uid}", f"{uid} mailbox", mail[uid], {"exfil": 0.7 if uid.startswith("clin") else 0.5},
                recipe="mailbox")

    front = stations[staff[0]]
    clin = stations[next(u for u in staff if u.startswith("clinician"))]
    rng_check = list(range(d.prep + 5, d.prep + d.contest, 30))
    d.need("records", "Patient records system", "must",
           [V.ReqUp(type="up", host=rec["id"]), V.ReqService(type="service", host=rec["id"], service="ehr_web"),
            V.ReqReach(type="reach", src=clin, dst=rec["id"])], [u for u in staff if u.startswith("clin")], False,
           rng_check)
    d.need("scheduling", "Appointment scheduling", "must",
           [V.ReqUp(type="up", host=rec["id"]), V.ReqService(type="service", host=rec["id"], service="sched"),
            V.ReqReach(type="reach", src=front, dst=rec["id"])], [u for u in staff if u.startswith("front")], False,
           rng_check)
    d.need("payments", "Card payments at the desk", "must",
           [V.ReqUp(type="up", host=front), V.ReqEgress(type="egress", host=front)],
           [u for u in staff if u.startswith("front")], True, list(range(d.prep + 15, d.prep + d.contest, 45)))
    d.need("printing", "Printing", "should", [V.ReqUp(type="up", host=printer["id"]),
                                              V.ReqReach(type="reach", src=front, dst=printer["id"])],
           [staff[0]], False, list(range(d.prep + 40, d.prep + d.contest, 90)))
    d.need("remote-access", "Clinician remote access", "should",
           [V.ReqUp(type="up", host=vpn["id"]), V.ReqService(type="service", host=vpn["id"], service="vpn"),
            V.ReqPublic(type="public", host=vpn["id"], service="vpn")],
           [u for u in staff if u.startswith("clin")], False, [d.prep + r.randint(200, 400)])
    d.need("email", "Email", "should",
           [V.ReqUp(type="up", host=stations["manager"]), V.ReqEgress(type="egress", host=stations["manager"]),
            V.ReqAccount(type="account", account=mail["manager"])], ["manager"], False,
           list(range(d.prep + 30, d.prep + d.contest, 60)))
    extra = dict(description=f"A {p['label']} with {n_clin} clinician(s), {n_front} front-desk staff, a manager and "
                             f"a part-time IT person. Directory, file server, records system, printer and a VPN for "
                             f"remote clinicians.",
                 constraints=["One part-time IT person", "Records, scheduling and payments must keep working"])
    scn = d.compile(extra, day_start, ODDITIES)
    return finish(d, scn, **kw)
