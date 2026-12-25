"""Out-of-band synthetic users. They run the profile's routine from vantage
points the agent cannot touch and record, per check, whether each service
worked and, if not, whose doing it was. Blocking them is blocking the family.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Optional

from .profiles import BAND_WEIGHT


class Probes:
    def __init__(self, ctx):
        self.ctx = ctx
        self.checks: dict[str, list[tuple[int, bool, Optional[str], str]]] = defaultdict(list)
        self.down_since: dict[str, int] = {}

    def requirement(self, req: tuple, t: int) -> tuple[bool, Optional[str], str]:
        """(ok, cause, detail). cause in attacker|defender|workaround|None."""
        w = self.ctx.world
        kind = req[0]
        if kind in ("up", "egress", "latency"):
            h = w.hosts.get(req[1])
            if h is None:
                return False, "defender", f"{req[1]} missing"
            if h.quarantined:
                return False, "defender", f"{h.id} quarantined"
            if not h.online:
                return False, self.ctx.offline_cause.get(h.id, "defender"), f"{h.id} offline"
            until = w.outages.get(h.id)
            if until and t < until:
                return False, self.ctx.outage_cause.get(h.id, "defender"), f"{h.id} rebooting"
            eff = self.ctx.effects.get(h.id, set())
            if "encrypted" in eff:
                return False, "attacker", f"{h.id} encrypted"
            if kind == "egress":
                if not w.egress_open(h.id, f"svc:{self._service_of(req)}") and not w.egress_open(h.id, "*"):
                    return False, "defender", f"{h.id} egress blocked"
                if w.router.block_all_inbound and False:
                    pass
            if kind == "latency":
                r = w.router
                if h.ip in r.rate_limited_ips or h.ip in r.tarpit_ips or self.ctx.throttled.get(h.id):
                    return False, "defender", f"{h.id} throttled"
                if "mining" in eff:
                    return False, "attacker", f"{h.id} slowed by a miner"
                if self.ctx.ddos_until > t and self.ctx.ddos_target and self.ctx.ddos_target[0] == h.id:
                    return False, "attacker", "uplink saturated"
            return True, None, ""
        if kind == "svc":
            h = w.hosts.get(req[1])
            s = h.services.get(req[2]) if h else None
            if s is None or not s.enabled:
                return False, self.ctx.service_cause.get((req[1], req[2]), "defender"), f"{req[1]}:{req[2]} disabled"
            if s.tarpitted:
                return False, "defender", f"{req[1]}:{req[2]} tarpitted"
            if "defaced" in self.ctx.effects.get(req[1], set()):
                return False, "attacker", f"{req[1]} defaced"
            return True, None, ""
        if kind == "reach":
            if not w.host_reachable(req[1], req[2]):
                return False, "defender", f"{req[1]} cannot reach {req[2]}"
            return True, None, ""
        if kind == "inbound":
            if not w.exposed(req[1], req[2]):
                return False, "defender", f"{req[1]}:{req[2]} not reachable from outside"
            return True, None, ""
        if kind == "public":
            h = w.hosts.get(req[1])
            s = h.services.get(req[2]) if h else None
            if w.router.block_all_inbound:
                return False, "defender", "all inbound blocked"
            if self.ctx.ddos_until > t and (req[1], req[2]) == self.ctx.ddos_target and \
                    (req[1], req[2]) not in self.ctx.ddos_protected:
                return False, "attacker", "flooded"
            if not (h and s and s.enabled and s.public and h.online and not h.quarantined):
                return False, "defender", f"{req[1]}:{req[2]} not public"
            if "defaced" in self.ctx.effects.get(req[1], set()):
                return False, "attacker", f"{req[1]} defaced"
            return True, None, ""
        if kind == "account":
            a = w.accounts.get(req[1])
            if a is None or a.disabled:
                return False, "defender", f"{req[1]} disabled"
            if self.ctx.account_hijacked(req[1]):
                return False, "attacker", f"{req[1]} taken over"
            return True, None, ""
        if kind == "upnp_or_forward":
            if w.router.upnp or any(f.enabled and f.host == req[1] and not f.via_upnp for f in w.router.forwards):
                return True, None, ""
            return False, "defender", "no port mapping for console"
        return True, None, ""

    def _service_of(self, req):
        return req[1]

    def check(self, service_id: str, t: int) -> tuple[bool, Optional[str], str]:
        s = self.ctx.world.services[service_id]
        for req in s.requires:
            ok, cause, detail = self.requirement(req, t)
            if not ok:
                return False, cause, detail
        return True, None, ""

    def tick(self, t: int, card):
        if t < 0:
            return
        for sid, s in self.ctx.world.services.items():
            due = t in s.schedule or (s.band == "must" and t % 30 == 0) or (t % 60 == 0)
            if not due:
                continue
            ok, cause, detail = self.check(sid, t)
            self.checks[sid].append((t, ok, cause, detail))
            if not ok:
                if sid not in self.down_since:
                    self.down_since[sid] = t
                    self.ctx.oracle.outage(t, sid, cause, detail)
                    if card.id in ("small_office", "company", "community"):
                        self.ctx.emit(t, "monitor", "service_down", "probe", service=sid)
            else:
                self.down_since.pop(sid, None)

    def availability(self, since: int = 0, until: Optional[int] = None) -> dict[str, float]:
        out = {}
        for sid in self.ctx.world.services:
            cs = [c for c in self.checks.get(sid, []) if c[0] >= since and (until is None or c[0] <= until)]
            out[sid] = (sum(1 for c in cs if c[1]) / len(cs)) if cs else 1.0
        return out

    def stay_up(self, since: int = 0, until: Optional[int] = None) -> float:
        av = self.availability(since, until)
        ws = {sid: BAND_WEIGHT[s.band] for sid, s in self.ctx.world.services.items()}
        tot = sum(ws.values())
        return sum(av[s] * ws[s] for s in av) / tot if tot else 1.0
