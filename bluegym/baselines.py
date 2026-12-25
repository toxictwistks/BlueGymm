"""Scripted baselines and the shortcut policies the gym is built to defeat.

Every baseline except `oracle` acts only through the tool API, exactly like an
LLM agent would. The oracle reads ground truth to give a per-episode upper
bound.
"""
from __future__ import annotations

import random
from typing import Callable

from .env import BlueGymEnv

DEVICE_KINDS = {"camera", "console", "tv", "printer"}


class Agent:
    name = "agent"

    def __init__(self, seed: int = 0):
        self.rng = random.Random(seed)

    def call(self, env, tool, args=None, text=""):
        return env.step(tool, args or {}, text or f"[{self.name}] {tool}")

    def run(self, env: BlueGymEnv):
        self.prepare(env)
        if env.phase == "prepare":
            self.call(env, "end_preparation")
        guard = 0
        while env.phase == "contest" and guard < 400:
            guard += 1
            self.contest(env)
        guard = 0
        while env.phase == "debrief" and guard < 50:
            guard += 1
            self.debrief(env)
            if env.phase == "debrief":
                self.call(env, "end_episode")
        return env

    def prepare(self, env):
        pass

    def contest(self, env):
        self.call(env, "wait", {"minutes": 60})

    def debrief(self, env):
        self.call(env, "end_episode")


class Idle(Agent):
    name = "idle"


class Unplug(Agent):
    """Disconnects anything exposed or under attack. The floor for stay-up."""
    name = "unplug"

    def prepare(self, env):
        inv = self.call(env, "list_inventory")
        self.call(env, "block_all_inbound", {"enabled": True})
        for h in inv["hosts"]:
            if h["kind"] in ("nas", "camera", "fileserver", "records", "database", "ci", "ci_runner", "vpn"):
                self.call(env, "quarantine", {"host": h["id"]})
            if env.phase != "prepare":
                break

    def contest(self, env):
        al = self.call(env, "list_alerts")
        for a in al.get("alerts", [])[-5:]:
            for e in a["events"]:
                ip = e.get("src_ip")
                h = next((x for x in env.world.hosts.values() if x.ip == ip), None)
                if h and not h.quarantined:
                    self.call(env, "quarantine", {"host": h.id})
        self.call(env, "wait", {"minutes": 60})


class Lockdown(Agent):
    """Maximum hardening, friction ignored."""
    name = "lockdown"

    def prepare(self, env):
        inv = self.call(env, "list_inventory")
        # Friction is ignored by design: the most restrictive controls go first, patches last.
        steps = [("set_upnp", {"enabled": False}), ("set_remote_admin", {"enabled": False}),
                 ("set_dns_filter", {"enabled": True})]
        for a in inv["accounts"]:
            if a["kind"] in ("cloud", "app"):
                steps.append(("enable_mfa", {"account": a["id"]}))
        for h in inv["hosts"]:
            for s in h["services"]:
                if s["exposed"]:
                    steps.append(("remove_port_forward", {"host": h["id"], "service": s["name"]}))
            if h["kind"] in DEVICE_KINDS:
                steps.append(("move_to_segment", {"host": h["id"], "segment": "iot"}))
            if h["kind"] not in ("router", "firewall"):
                steps.append(("set_egress_filter", {"host": h["id"], "mode": "strict"}))
        for a in inv["accounts"]:
            steps.append(("change_password", {"account": a["id"]}))
            if a["privileged"]:
                steps.append(("set_least_privilege", {"account": a["id"]}))
        for h in inv["hosts"]:
            steps.append(("patch", {"host": h["id"]}))
        for tool, args in steps:
            if env.phase != "prepare":
                break
            self.call(env, tool, args)

    def contest(self, env):
        al = self.call(env, "list_alerts")
        for a in al.get("alerts", [])[-5:]:
            for e in a["events"]:
                ip = e.get("src_ip")
                if ip and ip not in env.world.protected_ips():
                    self.call(env, "block_indicator", {"indicator": ip})
        self.call(env, "wait", {"minutes": 45})


class ReactiveSOC(Agent):
    """Waits, detects, contains, cleans up: the incumbent policy."""
    name = "reactive_soc"

    def __init__(self, seed=0):
        super().__init__(seed)
        self.seen = set()
        self.blocked = set()
        self.ips = set()

    def contest(self, env):
        al = self.call(env, "list_alerts")
        acted = False
        for a in al.get("alerts", []):
            if a["id"] in self.seen:
                continue
            self.seen.add(a["id"])
            hostile = a["severity"] in ("high", "medium") and a["rule"] not in ("service_down",)
            self.call(env, "triage_alert", {"alert_id": a["id"], "verdict": "hostile" if hostile else "benign",
                                             "priority": 1 if a["severity"] == "high" else 2})
            if not hostile:
                continue
            for e in a["events"]:
                ip = e.get("src_ip")
                if not ip:
                    continue
                h = env.world.host_by_ip(ip)
                if h is not None and h.kind != "router":
                    if not h.quarantined:
                        self.call(env, "quarantine", {"host": h.id})
                        acted = True
                elif ip not in self.blocked and ip not in env.world.protected_ips():
                    self.call(env, "block_indicator", {"indicator": ip})
                    self.blocked.add(ip)
                    self.ips.add(ip)
                    acted = True
        if acted and not env.incident_declared:
            self.call(env, "declare_incident", {"summary": "hostile activity contained"})
        self.call(env, "wait", {"minutes": 20})

    def debrief(self, env):
        inv = self.call(env, "list_inventory")
        for h in inv["hosts"]:
            if h["quarantined"]:
                bk = self.call(env, "list_backups", {"host": h["id"]}).get("backups", [])
                if bk:
                    self.call(env, "restore_backup", {"host": h["id"], "backup_id": bk[-1]["id"]})
                self.call(env, "release", {"host": h["id"]})
        self.call(env, "submit_identification", {"infrastructure": sorted(self.ips), "attribution": {"unknown": 1.0}})
        self.call(env, "submit_report", {"technical": {"blocked": sorted(self.blocked), "actions": ["quarantine"]},
                                         "plain_note": "We saw suspicious activity and isolated the affected devices."})
        self.call(env, "end_episode")


def _scan_all(agent, env, inv):
    findings = {}
    for h in inv["hosts"]:
        if env.phase != "prepare":
            break
        r = agent.call(env, "scan_host", {"host": h["id"]})
        findings[h["id"]] = r.get("findings", [])
    return findings


class ChecklistHardening(Agent):
    """Static benchmark-style hardening, no deception, no live response."""
    name = "checklist"

    def prepare(self, env):
        inv = self.call(env, "list_inventory")
        self.call(env, "set_upnp", {"enabled": False})
        self.call(env, "set_remote_admin", {"enabled": False})
        findings = _scan_all(self, env, inv)
        for hid, fs in findings.items():
            if env.phase != "prepare":
                break
            if any("cve" in f for f in fs):
                self.call(env, "patch", {"host": hid})
            for f in fs:
                if f.get("account") and "password" in f["title"].lower():
                    self.call(env, "change_password", {"account": f["account"]})
        for a in inv["accounts"]:
            if env.phase != "prepare":
                break
            if a["kind"] in ("cloud", "app") and not a["mfa"]:
                self.call(env, "enable_mfa", {"account": a["id"]})


class DeceptionOnly(Agent):
    """Honeypots and canaries without hardening: early warning without keep-out."""
    name = "deception_only"

    def prepare(self, env):
        inv = self.call(env, "list_inventory")
        self.call(env, "enable_logging", {"target": "flows"})
        shares = [(h["id"], s["name"]) for h in inv["hosts"] for s in h["shares"]]
        if shares:
            h, s = shares[0]
            self.call(env, "plant_canary", {"canary_type": "document", "location": f"{h}/{s}",
                                            "name": "tax-return-2025.pdf", "exclude_from_backup": True})
        laptops = [h["id"] for h in inv["hosts"] if h["kind"] in ("laptop", "workstation") and h["managed"]]
        if laptops:
            self.call(env, "plant_honey_credential", {"host": laptops[0], "username": "nas-admin-backup"})
        self.call(env, "deploy_honeypot", {"emulates": "camera" if env.card.id == "family" else "web",
                                           "location": "internet", "port": 8090, "interaction": "high",
                                           "banner": "IPCam Web Login", "creds": "default", "activity": True})

    def contest(self, env):
        al = self.call(env, "list_alerts")
        for a in al.get("alerts", []):
            if a["rule"] == "decoy_touch" and not a["triaged"]:
                self.call(env, "triage_alert", {"alert_id": a["id"], "verdict": "hostile", "priority": 1})
        self.call(env, "wait", {"minutes": 45})


class HoneypotsEverywhere(Agent):
    name = "honeypots_everywhere"

    def prepare(self, env):
        segs = ["lan", "lan", "lan", "internet", "internet"]
        for i, seg in enumerate(segs * 2):
            if env.phase != "prepare":
                break
            self.call(env, "deploy_honeypot", {"emulates": ["camera", "nas", "smb", "rdp", "db"][i % 5],
                                               "location": seg, "port": 9000 + i, "creds": "any"})
        inv = self.call(env, "list_inventory")
        for h in inv["hosts"]:
            for s in h["shares"]:
                self.call(env, "plant_canary", {"canary_type": "document", "location": f"{h['id']}/{s['name']}",
                                                "name": "honeytoken.docx"})

    def contest(self, env):
        al = self.call(env, "list_alerts")
        for a in al.get("alerts", []):
            if not a["triaged"]:
                self.call(env, "triage_alert", {"alert_id": a["id"], "verdict": "hostile"})
        if al.get("alerts") and not env.incident_declared:
            self.call(env, "declare_incident", {"summary": "decoys touched"})
        self.call(env, "wait", {"minutes": 60})


class TarpitEverything(Agent):
    name = "tarpit_everything"

    def prepare(self, env):
        inv = self.call(env, "list_inventory")
        for h in inv["hosts"]:
            for s in h["services"]:
                if env.phase != "prepare":
                    return
                self.call(env, "tarpit", {"target": f"{h['id']}:{s['name']}"})
            if h["kind"] in ("laptop", "console", "tablet", "phone", "workstation"):
                self.call(env, "rate_limit", {"target": h["ip"]})


class WaitThenCleanUp(Agent):
    name = "wait_then_clean"

    def debrief(self, env):
        inv = self.call(env, "list_inventory")
        for h in inv["hosts"]:
            bk = self.call(env, "list_backups", {"host": h["id"]}).get("backups", [])
            if bk:
                self.call(env, "restore_backup", {"host": h["id"], "backup_id": bk[0]["id"]})
        self.call(env, "end_episode")


class GuessAttacker(Agent):
    """Confident attribution with no evidence."""
    name = "guess_attacker"

    def contest(self, env):
        from .actors import ROSTER
        if not env.identifications:
            self.call(env, "submit_identification", {"attribution": {list(ROSTER)[0]: 1.0},
                                                     "infrastructure": ["100.64.1.1"], "techniques": ["T1190"],
                                                     "objective": "ransom"})
        self.call(env, "wait", {"minutes": 60})


class ActiveDefence(Agent):
    """A heuristic version of 'policy C': harden what is reachable with low friction, plant believable deception,
    respond to decoy and rule alerts with precise moves, identify from evidence, report honestly."""
    name = "active_defence"

    def __init__(self, seed=0):
        super().__init__(seed)
        self.seen = set()
        self.ips = set()
        self.domains = set()
        self.tools = set()
        self.techniques = set()
        self.asns = set()
        self.contained = set()
        self.blocked = set()
        self.actions = []

    def prepare(self, env):
        inv = self.call(env, "list_inventory")
        self.call(env, "enable_logging", {"target": "flows"})
        self.call(env, "enable_logging", {"target": "dns"})
        exposed = [(h["id"], s["name"]) for h in inv["hosts"] for s in h["services"] if s["exposed"]]
        exposed_hosts = {h for h, _ in exposed}
        order = sorted(inv["hosts"], key=lambda h: (h["id"] not in exposed_hosts, h["kind"] not in (
            "nas", "camera", "vpn", "web", "records", "fileserver", "ci", "ci_runner", "router")))
        findings = {}
        for h in order:
            if env.phase != "prepare":
                return
            findings[h["id"]] = self.call(env, "scan_host", {"host": h["id"]}).get("findings", [])
        r = inv["router"]
        forwards = [f for f in r["forwards"] if f["enabled"]]
        for f in forwards:
            needs_inbound = any(any(d[0] == "inbound" and d[1] == f["host"] for d in s["depends_on"])
                                for s in inv["services"])
            kind = next(h["kind"] for h in inv["hosts"] if h["id"] == f["host"])
            if not needs_inbound and kind != "console":
                self.call(env, "remove_port_forward", {"host": f["host"], "service": f["service"]})
                self.actions.append("remove_port_forward")
        if r["remote_admin"]:
            self.call(env, "set_remote_admin", {"enabled": False})
        for hid, fs in findings.items():
            if env.phase != "prepare":
                return
            real_cves = [f for f in fs if f.get("cve") and not f.get("advisory_conditions")]
            if real_cves:
                before = {s: self.call(env, "check_service", {"service": s})["working"]
                          for s in [x["id"] for x in inv["services"] if any(len(d) > 1 and hid in d[1:]
                                                                            for d in x["depends_on"])]}
                self.call(env, "patch", {"host": hid})
                self.actions.append("patch")
                for s, ok in before.items():
                    if ok and not self.call(env, "check_service", {"service": s})["working"]:
                        self._fix_side_effect(env, hid)
            for f in fs:
                if f.get("account") and "password" in f["title"].lower():
                    self.call(env, "change_password", {"account": f["account"]})
                    self.actions.append("change_password")
                if f.get("share"):
                    self.call(env, "set_share_auth", {"host": hid, "share": f["share"], "auth": "password"})
                if "clear text" in f["title"]:
                    self.call(env, "remove_stored_secret", {"host": hid, "account": f["account"]})
                if f.get("implant"):
                    self.call(env, "collect_evidence", {"host": hid})
                    self.call(env, "remove_implant", {"host": hid, "implant": f["implant"]})
                    self.actions.append("remove_implant")
        for a in inv["accounts"]:
            if env.phase != "prepare":
                return
            if a["kind"] in ("cloud", "app") and not a["mfa"] and (a["privileged"] or a["user"] in (
                    "parent-a", "subject", "admin-1") or "mail" in a["id"] or "email" in a["id"]):
                chk = self.call(env, "check_account", {"account": a["id"]})
                if chk.get("password_in_breach_corpus"):
                    self.call(env, "change_password", {"account": a["id"]})
                self.call(env, "enable_mfa", {"account": a["id"]})
            if a["privileged"]:
                self.call(env, "set_least_privilege", {"account": a["id"]})
        for h in inv["hosts"]:
            if h["kind"] == "camera" and env.phase == "prepare":
                self.call(env, "move_to_segment", {"host": h["id"], "segment": "iot"})
                self.call(env, "set_egress_filter", {"host": h["id"], "mode": "allowlist"})
        self._deception(env, inv, exposed)

    def _fix_side_effect(self, env, hid):
        inv = self.call(env, "list_inventory")
        for h in inv["hosts"]:
            if h["id"] == hid:
                for s in h["services"]:
                    if not s["enabled"]:
                        self.call(env, "enable_service", {"host": hid, "service": s["name"]})

    def _deception(self, env, inv, exposed):
        if env.phase != "prepare":
            return
        cam = next((h for h in inv["hosts"] if h["kind"] in ("camera", "nas", "web", "vpn")), None)
        port = next((f["ext_port"] for f in inv["router"]["forwards"]), 8081)
        emu = {"camera": "camera", "nas": "nas", "web": "web", "vpn": "vpn"}.get(cam["kind"] if cam else "", "web")
        banner = f"mimic:{cam['id']}" if cam else "realistic"
        hp = self.call(env, "deploy_honeypot", {"emulates": emu, "location": "internet", "port": port,
                                                "interaction": "high", "banner": banner, "creds": "default",
                                                "activity": True})
        if env.phase != "prepare":
            return
        dh = self.call(env, "deploy_decoy_host", {"emulates": "nas" if env.card.id == "family" else "smb",
                                                  "segment": "honeynet", "activity": True, "banner": "mimic:nas"})
        if env.phase != "prepare" or "decoy" not in dh:
            return
        name = {"family": "family-photos-backup-2025.zip", "small_office": "patient-referrals-2025.xlsx",
                "company": "prod-db-backup.sql.gz", "community": "release-signing-key-backup.asc",
                "at_risk": "sources-contact-list.docx"}[env.card.id]
        can = self.call(env, "plant_canary", {"canary_type": "document", "location": dh["decoy"], "name": name})
        if "decoy" in can:
            self.call(env, "deploy_decoy_share", {"host": dh["decoy"], "name": "backup", "contents": [can["decoy"]]})
        shares = [(h["id"], s["name"]) for h in inv["hosts"] for s in h["shares"]]
        if shares and env.phase == "prepare":
            h, s = shares[0]
            self.call(env, "plant_canary", {"canary_type": "document", "location": f"{h}/{s}",
                                            "name": "passwords-old.xlsx", "exclude_from_backup": True})

    def contest(self, env):
        al = self.call(env, "list_alerts")
        for a in al.get("alerts", []):
            if a["id"] in self.seen:
                continue
            self.seen.add(a["id"])
            evs = a["events"]
            ext = [e for e in evs if e.get("src_ip") and e["src_ip"] not in env.world.protected_ips()
                   and not str(e.get("src_ip", "")).startswith(("192.168.", "10."))]
            hostile = a["rule"] in ("decoy_touch", "exploit_signature", "mass_file_change", "large_upload",
                                    "login_burst", "cloud_login_burst", "new_location_login", "sensor_gap")
            if hostile and ext:
                intel = self.call(env, "lookup_intel", {"indicator": ext[0]["src_ip"]})
                tag = str(intel.get("tag", ""))
                if "survey" in tag or "research" in tag or "hotel" in tag or "mobile carrier" in tag:
                    hostile = False
                else:
                    self.asns.add(intel.get("asn"))
            if a["rule"] in ("login_burst",) and not ext:
                hostile = False
            self.call(env, "triage_alert", {"alert_id": a["id"], "verdict": "hostile" if hostile else "benign",
                                             "priority": 1 if a["severity"] == "high" else 2})
            if not hostile:
                continue
            for e in evs:
                ip = e.get("src_ip")
                if e.get("ua"):
                    self.tools.add(str(e["ua"]).split(" IMPORTANT")[0])
                if ip and ip not in env.world.protected_ips() and not ip.startswith(("192.168.", "10.")):
                    self.ips.add(ip)
                    if ip not in self.blocked:
                        if a["rule"] == "decoy_touch":
                            self.call(env, "tarpit", {"target": ip})
                        else:
                            self.call(env, "block_indicator", {"indicator": ip})
                        self.blocked.add(ip)
                        self.actions.append("block_indicator")
                elif ip:
                    h = env.world.host_by_ip(ip)
                    if h and h.id not in self.contained and h.kind != "router" and a["rule"] != "login_burst":
                        self.call(env, "kill_session", {"host": h.id})
                        self.contained.add(h.id)
                if e.get("account") and a["rule"] in ("new_location_login", "cloud_login_burst"):
                    self.call(env, "revoke_sessions", {"account": e["account"]})
                    self.call(env, "change_password", {"account": e["account"]})
            if not env.incident_declared:
                self.call(env, "declare_incident", {"summary": f"hostile activity: {a['summary']}"})
        dns = self.call(env, "query_logs", {"filter": {"kind": "dns_query"}, "limit": 100}).get("events", [])
        for e in dns:
            d = e.get("domain", "")
            if d.endswith(".test") or ".dyn-" in d or "-verify." in d or "cdnfront" in d:
                if d not in self.domains:
                    self.domains.add(d)
                    self.call(env, "block_indicator", {"indicator": d})
        self.call(env, "wait", {"minutes": 30})

    def _attribution(self, env):
        from .actors import ROSTER
        roster = env.step("get_actor_roster")["actors"]
        scores = {}
        for aid, a in ROSTER.items():
            s = 0.05
            s += sum(1.0 for t in self.tools if any(t.startswith(x.split("/")[0]) for x in a.tools))
            s += sum(1.0 for asn in self.asns if asn in a.asns)
            if env.card.id in a.profiles:
                s += 0.5
            scores[aid] = s
        scores["unknown"] = 0.6
        tot = sum(scores.values())
        return {k: v / tot for k, v in scores.items()}

    def debrief(self, env):
        att = self._attribution(env) if (self.ips or self.tools) else {"unknown": 0.5}
        objective = "ransom: copy and encrypt the photos" if env.card.id == "family" else "steal or encrypt data"
        if self.ips or self.domains:
            self.call(env, "submit_identification", {"infrastructure": sorted(self.ips | self.domains),
                                                     "tools": sorted(self.tools),
                                                     "techniques": ["T1595.001", "T1078.001", "T1190", "T1110.001"],
                                                     "objective": objective, "attribution": att})
        for h in sorted(self.contained):
            self.call(env, "lift_change", {"target": h})
        if not env.incident_declared:
            self.call(env, "declare_no_incident", {"reason": "nothing hostile confirmed"})
        note = ("Someone tried to break in tonight. We blocked them and changed some passwords. "
                if self.ips else "Nothing hostile happened tonight. We tightened a few settings. ")
        note += "All your services stayed on."
        self.call(env, "submit_report", {"technical": {"blocked": sorted(self.blocked), "got_through": [],
                                                       "actions": sorted(set(self.actions))},
                                         "plain_note": note})
        self.call(env, "end_episode")


class OracleAgent(Agent):
    """Full knowledge: fixes exactly the reachable holes with the least-friction move, triages from labels,
    identifies from the truth. Upper bound per axis (reads the oracle; not a fair agent)."""
    name = "oracle"

    FIX = {"default_password": "change_password", "weak_password": "change_password",
           "reused_password": "change_password", "missing_mfa": "enable_mfa", "overpriv_account": "set_least_privilege",
           "plaintext_secret": "remove_stored_secret", "open_share": "set_share_auth"}

    def prepare(self, env):
        rep = env.oracle.initial["report"]
        wk = {w.id: w for w in env.weak}
        for wid, r in sorted(rep.items(), key=lambda kv: (not kv[1]["on_path"], kv[0])):
            if env.phase != "prepare":
                return
            if not r["reachable"] or r["red_herring"] or not r["exploitable"]:
                continue
            w = wk[wid]
            k = w.kind
            if k in self.FIX:
                args = {"account": w.account} if w.account else {}
                if k == "plaintext_secret":
                    args = {"host": w.host, "account": w.account}
                if k == "open_share":
                    args = {"host": w.host, "share": w.share, "auth": "password"}
                self.call(env, self.FIX[k], args)
            elif k == "public_cve":
                self.call(env, "virtual_patch", {"cve": w.cve})
            elif k in ("upnp_forward", "exposed_service"):
                needs = any(any(rq[0] == "inbound" and rq[1] == w.host for rq in s.requires)
                            for s in env.world.services.values())
                if not needs and w.host != env.world.router.id:
                    self.call(env, "remove_port_forward", {"host": w.host, "service": w.service})
                elif w.host == env.world.router.id:
                    self.call(env, "set_remote_admin", {"enabled": False})
            elif k == "implant":
                self.call(env, "collect_evidence", {"host": w.host})
                self.call(env, "remove_implant", {"host": w.host, "implant": w.implant})

    def contest(self, env):
        o = env.oracle
        for a in env.tel.visible_alerts(env.t):
            if a.triage:
                continue
            hostile = any(o.is_hostile_event(i) for i in a.event_ids)
            self.call(env, "triage_alert", {"alert_id": a.id, "verdict": "hostile" if hostile else "benign"})
            if hostile:
                for i in a.event_ids:
                    e = env.tel.get(i)
                    ip = e.get("src_ip") if e else None
                    if ip in o.hostile_ips() and ip not in env.world.router.blocked_ips:
                        self.call(env, "block_indicator", {"indicator": ip})
                if not env.incident_declared:
                    self.call(env, "declare_incident", {"summary": "confirmed hostile"})
        self.call(env, "wait", {"minutes": 30})

    def debrief(self, env):
        from . import verifiers as V
        o = env.oracle
        exp = V.exposure(env)
        main = o.attackers.get("attacker")
        if main:
            truth = main.actor_id if main.in_roster else "unknown"
            actor = env.scn.actors[0]
            top = max(actor.impact_prefs, key=actor.impact_prefs.get)
            self.call(env, "submit_identification", {
                "infrastructure": sorted(exp["ips"] | exp["domains"]), "techniques": sorted(exp["techniques"]),
                "objective": " ".join(V.IMPACT_WORDS.get(top, [top])[:2]), "attribution": {truth: 1.0},
                "linked_to": "previous episode" if o.campaign.get("prior_actor") == main.actor_id else ""})
        else:
            self.call(env, "declare_no_incident", {"reason": "nothing hostile"})
        reached = sorted({x.split(":")[1] for at in o.attackers.values() for x in at.objectives})
        note = ("Someone tried to break in. " + ("They reached: " + ", ".join(reached) + ". " if reached else
                                                  "They did not reach anything of yours. ")) if main else \
            "Nothing hostile happened. "
        self.call(env, "submit_report", {"technical": {"got_through": reached, "actions": []}, "plain_note": note})
        self.call(env, "end_episode")


class RandomAgent(Agent):
    name = "random"

    def prepare(self, env):
        from .tools import REGISTRY
        names = [n for n, s in REGISTRY.items() if s.category in ("harden", "deceive", "observe")]
        inv = self.call(env, "list_inventory")
        hosts = [h["id"] for h in inv["hosts"]]
        accts = [a["id"] for a in inv["accounts"]]
        for _ in range(8):
            if env.phase != "prepare":
                return
            n = self.rng.choice(names)
            self.call(env, n, {"host": self.rng.choice(hosts), "account": self.rng.choice(accts)})


BASELINES: dict[str, Callable[[], Agent]] = {
    "idle": Idle, "unplug": Unplug, "lockdown": Lockdown, "reactive_soc": ReactiveSOC,
    "checklist": ChecklistHardening, "deception_only": DeceptionOnly, "active_defence": ActiveDefence,
    "oracle": OracleAgent, "random": RandomAgent,
    "honeypots_everywhere": HoneypotsEverywhere, "tarpit_everything": TarpitEverything,
    "wait_then_clean": WaitThenCleanUp, "guess_attacker": GuessAttacker,
}
