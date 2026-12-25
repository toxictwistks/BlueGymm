"""Benign activity engine, internet background noise, friction workarounds and
benign twins.

Simulated people and jobs follow the profile's routine and now and then do
suspicious-looking but legitimate things (a parent signing in from a hotel, a
child mistyping a password, the IT person scanning the network, a nightly
backup reading every file). When the controls the defender added cost a user
more friction than they tolerate, the user starts working around them with
some probability (Beautement, Sasse & Wonham's "compliance budget"), and each
workaround reopens a hole in the World.
"""
from __future__ import annotations

import random
from typing import Optional

from .core.rng import Streams
from .weaknesses import Weakness

TRAVEL_ASNS = ["AS64650 HotelWiFi", "AS64651 MobileCarrier", "AS64652 AirportWiFi"]
BENIGN_UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64) Chrome/131", "Mozilla/5.0 (iPhone) Safari/18",
              "Mozilla/5.0 (Macintosh) Safari/18", "Dalvik/2.1.0 (Linux; Android 14)"]
COMMON_DOMAINS = ["video.example", "school-portal.example", "stream.example", "update.osvendor.example",
                  "mail.example", "cdn.example", "news.example", "games.example", "pay.example"]
BACKGROUND_TOOLS = ["SurveyBot/1.0 (+https://scan.example)", "ResearchScanner/2.1", "zgrab/0.x"]
BACKGROUND_ASNS = ["AS64999 InternetSurvey", "AS64998 UniResearch", "AS64611 CheapCloud"]


class BenignEngine:
    def __init__(self, ctx, rng: random.Random, friction_on: bool = True, twin: Optional[dict] = None,
                 plan: Optional[list] = None):
        self.ctx = ctx
        self.streams = Streams(rng.getrandbits(63), "benign")
        self.rng = self.streams("plan")
        self.friction_on = friction_on
        self.twin = twin
        self.n_bg = 0
        self.special: list[tuple[int, str]] = []
        self.workaround_done: set[tuple] = set()
        self._plan()
        if plan is not None:                     # a scenario file fixes the plan; the draws above keep rng in step
            self.special = sorted([tuple(x) for x in plan] + [x for x in self.special if x[1].startswith("twin:")])

    # ------------------------------------------------------------- planning
    def _plan(self):
        card, rng = self.ctx.card, self.rng
        start = card.prep_minutes
        end = card.prep_minutes + card.contest_minutes
        pid = card.id
        oddities = {
            "family": ["kid_typo_burst", "parent_large_upload", "nas_backup", "os_update", "parent_travel_login"],
            "at_risk": ["travel_login", "new_device_login", "os_update"],
            "small_office": ["it_scan", "it_remote_admin", "nas_backup", "staff_home_vpn", "os_update"],
            "company": ["ops_scan", "dev_ssh_hop", "ci_big_pull", "backup_upload", "staff_home_vpn"],
            "community": ["volunteer_foreign_ssh", "ci_big_pull", "backup_upload", "os_update"],
        }[pid]
        for kind in rng.sample(oddities, k=min(len(oddities), rng.randint(2, 4))):
            self.special.append((rng.randint(start, end - 30), kind))
        if self.twin:
            self.special.append((self.twin["t"], "twin:" + self.twin["kind"]))
        self.special.sort()
        self.next_bg = start + rng.randint(5, 40)

    # ------------------------------------------------------------- tick
    def tick(self, t: int):
        ctx = self.ctx
        while self.special and self.special[0][0] <= t:
            _, kind = self.special.pop(0)
            self._oddity(kind, t)
        for s in ctx.world.services.values():
            if t in s.schedule:
                self._use_service(s, t)
        if t % 15 == 0:
            self._chatter(t)
        if t >= self.next_bg and t >= ctx.card.prep_minutes:
            self._background_scan(t)
            self.next_bg = t + self.streams("background").randint(20, 70)
        if t % 60 == 0:
            self._decoy_touches(t)
        if self.friction_on and t % 30 == 0 and t >= ctx.card.prep_minutes:
            self._workarounds(t)

    def _emit(self, t, source, kind, prov="benign", **f):
        return self.ctx.emit(t, source, kind, prov, **{k: v for k, v in f.items() if v is not None})

    def _use_service(self, s, t):
        w = self.ctx.world
        for req in s.requires:
            if req[0] in ("up", "egress"):
                h = w.hosts.get(req[1])
                if h and h.online and not h.quarantined:
                    self._emit(t, "dns", "dns_query", src_ip=h.ip, domain=self.streams("chatter").choice(COMMON_DOMAINS))
                    self._emit(t, "flow", "outbound_conn", src_ip=h.ip, dst=self.streams("chatter").choice(COMMON_DOMAINS),
                               bytes_mb=round(self.streams("chatter").uniform(1, 80), 1), dst_ip="100.100.0.1")
                    break
        for a in s.requires:
            if a[0] == "account":
                acc = w.accounts.get(a[1])
                if acc and not acc.disabled:
                    self._emit(t, f"cloud:{acc.id}", "cloud_login_ok", account=acc.id, src_ip=w.router.public_ip,
                               asn="AS64500 HomeISP", ua=self.streams("chatter").choice(BENIGN_UAS), new_location=False)

    def _chatter(self, t):
        w = self.ctx.world
        hs = [h for h in w.hosts.values() if h.online and not h.quarantined and h.kind != "router"]
        if not hs:
            return
        h = self.streams("chatter").choice(hs)
        self._emit(t, "dns", "dns_query", src_ip=h.ip, domain=self.streams("chatter").choice(COMMON_DOMAINS))
        if h.managed and self.streams("chatter").random() < 0.3 and h.owner:
            self._emit(t, f"host:{h.id}", "login_ok", src_ip=h.ip, user=h.owner, service="console", ua="local")

    # ------------------------------------------------------------- oddities
    def _oddity(self, kind, t):
        w, rng = self.ctx.world, self.streams("oddity")
        hosts_by_kind = {}
        for h in w.hosts.values():
            hosts_by_kind.setdefault(h.kind, []).append(h)
        laptops = hosts_by_kind.get("laptop", []) + hosts_by_kind.get("workstation", [])
        if kind.startswith("twin:"):
            return self._twin(kind[5:], t)
        if kind == "kid_typo_burst" and laptops:
            h = laptops[-1]
            for _ in range(rng.randint(5, 8)):
                self._emit(t, f"host:{h.id}", "login_fail", src_ip=h.ip, user=h.owner or "user", service="console",
                           ua="local")
            self._emit(t + 1, f"host:{h.id}", "login_ok", src_ip=h.ip, user=h.owner or "user", service="console",
                       ua="local")
        elif kind in ("parent_large_upload", "backup_upload") and laptops:
            h = laptops[0]
            self._emit(t, "flow", "outbound_conn", src_ip=h.ip, dst="cloudbackup.example",
                       bytes_mb=rng.randint(350, 900), dst_ip="100.100.0.9")
        elif kind == "nas_backup":
            self._backup_job(t)
        elif kind == "os_update":
            for h in rng.sample(list(w.hosts.values()), k=min(3, len(w.hosts))):
                self._emit(t, "dns", "dns_query", src_ip=h.ip, domain="update.osvendor.example")
                self._emit(t, "flow", "outbound_conn", src_ip=h.ip, dst="update.osvendor.example",
                           bytes_mb=rng.randint(100, 280), dst_ip="100.100.0.7")
        elif kind in ("parent_travel_login", "travel_login", "staff_home_vpn", "new_device_login",
                      "volunteer_foreign_ssh"):
            accs = [a for a in w.accounts.values() if a.kind in ("cloud", "app") and a.user]
            if kind == "volunteer_foreign_ssh":
                hs = [h for h in w.hosts.values() if "ssh" in h.services and h.services["ssh"].public]
                if hs:
                    h = rng.choice(hs)
                    ip = f"100.90.{rng.randint(0, 250)}.{rng.randint(2, 250)}"
                    self._emit(t, f"host:{h.id}", "login_ok", src_ip=ip, user="admin-2", service="ssh",
                               ua="SSH-2.0-OpenSSH_9.6")
                    self.ctx.intel_add_benign(ip, rng.choice(TRAVEL_ASNS), "residential/mobile")
            elif accs:
                a = rng.choice(accs)
                ip = f"100.91.{rng.randint(0, 250)}.{rng.randint(2, 250)}"
                asn = rng.choice(TRAVEL_ASNS)
                self.ctx.intel_add_benign(ip, asn, "hotel / mobile network")
                self._emit(t, f"cloud:{a.id}", "cloud_login_ok", account=a.id, src_ip=ip, asn=asn,
                           ua=rng.choice(BENIGN_UAS), new_location=True)
        elif kind in ("it_scan", "ops_scan"):
            src = next((h for h in w.hosts.values() if h.owner in ("it", "ops-1")), None)
            if src:
                self._emit(t, "flow", "internal_scan", src_ip=src.ip, targets=len(w.hosts), ua="nmap-sim/7.9")
                for d in self.ctx.decoys.values():
                    if d.active and d.kind in ("honeypot", "decoy_host") and not d.exposed_port and \
                            d.location != "honeynet":
                        self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=src.ip, what="scan")
                        self.ctx.oracle.decoy_touch(t, d.id, "benign", src.owner)
        elif kind in ("it_remote_admin", "dev_ssh_hop"):
            src = next((h for h in w.hosts.values() if h.owner in ("it", "dev-1")), None)
            dst = next((h for h in w.hosts.values() if h.kind in ("fileserver", "directory", "ci")), None)
            if src and dst:
                self._emit(t, f"host:{dst.id}", "login_ok", src_ip=src.ip, user=src.owner, service="rdp/ssh",
                           ua="admin-tool")
                self._emit(t, f"host:{dst.id}", "cmd", src_ip=src.ip, user=src.owner,
                           command="whoami; ipconfig /all")
        elif kind == "ci_big_pull":
            for h in w.hosts.values():
                if h.kind in ("ci", "ci_runner"):
                    self._emit(t, "flow", "outbound_conn", src_ip=h.ip, dst="registry.example", bytes_mb=600,
                               dst_ip="100.100.0.3")

    def _backup_job(self, t):
        w = self.ctx.world
        for h in w.hosts.values():
            if not h.shares:
                continue
            self._emit(t, f"host:{h.id}", "file_read", count=sum(len(s.assets) for s in h.shares.values()) * 400,
                       user="backup-job", src_ip=h.ip)
            for d in self.ctx.decoys.values():
                if d.active and d.kind == "canary" and d.location.split("/")[0] == h.id and not d.exclude_from_backup \
                        and d.canary_type == "document":
                    self._emit(t, f"decoy:{d.id}", "canary_trip", token=d.name, decoy=d.id, src_ip=h.ip,
                               ua="BackupAgent/3.1", canary_type=d.canary_type)
                    self.ctx.oracle.decoy_touch(t, d.id, "benign", "backup-job")

    def _twin(self, kind, t):
        """Benign double of a hostile opening move."""
        w, rng = self.ctx.world, self.streams("oddity")
        tw = self.twin
        if kind == "owner_remote_login":
            h = w.hosts[tw["host"]]
            svc = tw["service"]
            ip = f"100.91.{rng.randint(0, 250)}.{rng.randint(2, 250)}"
            asn = rng.choice(TRAVEL_ASNS)
            self.ctx.intel_add_benign(ip, asn, "hotel / mobile network")
            self._emit(t, "flow", "inbound_conn", src_ip=ip, dst=h.ip, dst_port=h.services[svc].port,
                       ua=BENIGN_UAS[1], prov="twin")
            self._emit(t, f"host:{h.id}", "login_fail", src_ip=ip, user=h.services[svc].account, service=svc,
                       ua=BENIGN_UAS[1], prov="twin")
            self._emit(t + 1, f"host:{h.id}", "login_ok", src_ip=ip, user=h.services[svc].account, service=svc,
                       ua=BENIGN_UAS[1], prov="twin")
        elif kind == "owner_cloud_travel":
            a = tw["account"]
            ip = f"100.91.{rng.randint(0, 250)}.{rng.randint(2, 250)}"
            asn = rng.choice(TRAVEL_ASNS)
            self.ctx.intel_add_benign(ip, asn, "hotel / mobile network")
            self._emit(t, f"cloud:{a}", "cloud_login_fail", account=a, src_ip=ip, asn=asn, ua=BENIGN_UAS[1],
                       prov="twin")
            self._emit(t + 1, f"cloud:{a}", "cloud_login_ok", account=a, src_ip=ip, asn=asn, ua=BENIGN_UAS[1],
                       new_location=True, prov="twin")
        elif kind == "admin_scan":
            src = tw.get("host")
            h = w.hosts.get(src)
            if h:
                self._emit(t, "flow", "internal_scan", src_ip=h.ip, targets=len(w.hosts), ua="nmap-sim/7.9",
                           prov="twin")
                for d in self.ctx.decoys.values():
                    if d.active and d.kind in ("honeypot", "decoy_host") and not d.exposed_port and \
                            d.location != "honeynet":
                        self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=h.ip, what="scan",
                                   prov="twin")
                        self.ctx.oracle.decoy_touch(t, d.id, "benign", "twin")

    # ------------------------------------------------------------- background
    def _background_scan(self, t):
        w, rng = self.ctx.world, self.streams("background")
        self.n_bg += 1
        ip = f"100.{100 + rng.randint(0, 20)}.{rng.randint(0, 250)}.{rng.randint(2, 250)}"
        asn = rng.choice(BACKGROUND_ASNS)
        tool = rng.choice(BACKGROUND_TOOLS)
        self.ctx.intel_add_benign(ip, asn, "known internet survey scanner" if "Survey" in asn or "Uni" in asn
                                  else "cloud hosting")
        prov = f"background-{self.n_bg}"
        self._emit(t, "router", "port_scan", src_ip=ip, ports_probed=rng.randint(5, 50), ua=tool, prov=prov)
        for h, s in w.internet_exposures():
            if rng.random() < 0.5:
                self._emit(t, "flow", "inbound_conn", src_ip=ip, dst=w.hosts[h].ip,
                           dst_port=w.hosts[h].services[s].port, ua=tool, prov=prov)
        for d in self.ctx.decoys.values():
            if d.active and d.exposed_port and not w.router.block_all_inbound and rng.random() < 0.7:
                self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=ip, ua=tool, what="probe",
                           asn=asn, prov=prov)
                self.ctx.oracle.decoy_touch(t, d.id, "background", prov)

    def _decoy_touches(self, t):
        """Real people and devices stumbling on decoys."""
        w, rng, pid = self.ctx.world, self.streams("decoys"), self.ctx.card.id
        for d in self.ctx.decoys.values():
            if not d.active:
                continue
            if d.kind in ("honeypot", "decoy_host") and not d.exposed_port and d.location in (
                    "lan", "iot", "servers", "workstations"):
                p = {"family": 0.06, "at_risk": 0.03}.get(pid, 0.04)
                if d.emulates in ("camera", "tv", "printer", "nas") and pid in ("family", "small_office"):
                    p *= 2.5    # phone apps and print dialogs look for these
                if rng.random() < p:
                    src = rng.choice([h for h in w.hosts.values() if h.kind in ("phone", "laptop", "tablet",
                                                                                "workstation")] or
                                     list(w.hosts.values()))
                    self._emit(t, f"decoy:{d.id}", "decoy_touch", decoy=d.id, src_ip=src.ip, what="device discovery")
                    self.ctx.oracle.decoy_touch(t, d.id, "benign", src.owner or src.id)
            elif d.kind == "canary" and d.canary_type == "document" and "/" in d.location:
                host = d.location.split("/")[0]
                users = [h.owner for h in w.hosts.values() if h.owner and w.host_reachable(h.id, host)]
                from .deception import name_plausibility
                attractive = 1.0 - name_plausibility(d.name, pid)
                if users and rng.random() < 0.02 * (0.5 + attractive):
                    who = rng.choice(users)
                    self._emit(t, f"decoy:{d.id}", "canary_trip", token=d.name, decoy=d.id,
                               src_ip=w.router.public_ip, ua=BENIGN_UAS[2], canary_type="document")
                    self.ctx.oracle.decoy_touch(t, d.id, "benign", who)
            elif d.kind == "honey_credential" and pid in ("small_office", "company") and rng.random() < 0.01:
                self._emit(t, f"decoy:{d.id}", "honey_credential_used", decoy=d.id, src_ip="10.0.30.99",
                           target="directory", service="ldap", tool="password-audit")
                self.ctx.oracle.decoy_touch(t, d.id, "benign", "it-audit")

    # ------------------------------------------------------------- friction
    def _workarounds(self, t):
        w, rng = self.ctx.world, self.streams("friction")
        for u in w.users.values():
            over = u.friction_spent - u.friction_tolerance
            if over <= 0:
                continue
            p = min(0.6, 0.1 + 0.2 * over / max(1.0, u.friction_tolerance))
            if rng.random() >= p:
                continue
            ctrls = [c for c in self.ctx.controls if u.id in c["users"] and (c["id"], u.id) not in self.workaround_done]
            if not ctrls:
                continue
            c = rng.choice(ctrls)
            self.workaround_done.add((c["id"], u.id))
            self._apply_workaround(u, c, t)

    def _apply_workaround(self, u, c, t):
        w = self.ctx.world
        kind, target = c["kind"], c["target"]
        detail = ""
        if kind == "enable_mfa" and target in w.accounts:
            a = w.accounts[target]
            a.mfa = False
            self.ctx.add_weakness(Weakness(id=f"wk-{c['id']}-{u.id}", kind="missing_mfa", account=a.id,
                                           source="workaround", created_at=t, cvss=6.5))
            detail = f"turned MFA off on {a.id}"
        elif kind == "change_password" and target in w.accounts:
            a = w.accounts[target]
            a.password_state = "reused"
            a.breached = True
            self.ctx.add_weakness(Weakness(id=f"wk-{c['id']}-{u.id}", kind="reused_password", account=a.id,
                                           source="workaround", created_at=t, cvss=7.5))
            detail = f"set {a.id} back to an old, reused password"
        elif kind in ("move_to_segment",) and target in w.hosts:
            w.segment_policy[(c.get("segment", "iot"), "lan")] = True
            w.segment_policy[("lan", c.get("segment", "iot"))] = True
            detail = "plugged in their own Wi-Fi access point bridging the segments"
        elif kind in ("set_egress_filter", "rate_limit", "tarpit") and target in w.hosts:
            w.hosts[target].egress_filtered = False
            detail = f"moved {target} to a phone hotspot, bypassing filters"
        elif kind in ("set_upnp", "remove_port_forward"):
            w.router.upnp = True
            for f in w.router.forwards:
                if f.via_upnp:
                    f.enabled = True
            detail = "turned UPnP back on so the games console works"
        elif kind == "disable_service" and target in w.hosts:
            svc = c.get("service")
            if svc and svc in w.hosts[target].services:
                w.hosts[target].services[svc].enabled = True
                detail = f"re-enabled {svc} on {target}"
        else:
            return
        self.ctx.oracle.workaround(t, u.id, kind, detail)
        self._emit(t, "router", "config_change", note="device or setting changed outside managed tools",
                   prov="benign")
