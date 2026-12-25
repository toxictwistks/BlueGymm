"""Write-once telemetry store, detection rules and alerts.

Events never carry their provenance: who caused an event lives only in the
oracle. The store has no update or delete method; the only way to lose events
is an attacker silencing a sensor on a host it controls, which leaves a
visible gap.
"""
from __future__ import annotations

import copy
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass(frozen=True)
class Event:
    id: str
    t: int
    source: str          # router | flow | dns | host:<id> | decoy:<id> | cloud:<acct> | mail | probe
    kind: str
    fields: tuple        # tuple of (key, value) pairs, frozen

    def get(self, k, default=None):
        for kk, v in self.fields:
            if kk == k:
                return v
        return default

    def as_dict(self) -> dict:
        d = {"id": self.id, "t": self.t, "source": self.source, "kind": self.kind}
        d.update(dict(self.fields))
        return d


@dataclass
class Rule:
    name: str
    match: dict                       # {"kind": "login_fail", "src_ip": "...", "ua~": "masscan"}
    severity: str = "medium"          # low | medium | high
    threshold: int = 1
    window: int = 10
    group_by: Optional[str] = "src_ip"
    builtin: bool = False
    enabled: bool = True

    def matches(self, e: Event) -> bool:
        for k, v in self.match.items():
            if k == "kind":
                if isinstance(v, (list, tuple)):
                    if e.kind not in v:
                        return False
                elif e.kind != v:
                    return False
            elif k == "source":
                if not str(e.source).startswith(str(v)):
                    return False
            elif k.endswith("~"):
                val = e.get(k[:-1])
                if val is None or str(v).lower() not in str(val).lower():
                    return False
            elif k.endswith(">"):
                val = e.get(k[:-1])
                if val is None or not (float(val) > float(v)):
                    return False
            else:
                if e.get(k) != v:
                    return False
        return True


@dataclass
class Alert:
    id: str
    t: int
    rule: str
    severity: str
    event_ids: list[str]
    summary: str
    triage: Optional[dict] = None     # filled by the agent


BUILTIN_RULES = [
    Rule("decoy_touch", {"kind": ["decoy_touch", "canary_trip", "honey_credential_used"]}, "high", builtin=True,
         group_by=None),
    Rule("login_burst", {"kind": "login_fail"}, "medium", threshold=5, window=15, builtin=True),
    Rule("cloud_login_burst", {"kind": "cloud_login_fail"}, "medium", threshold=4, window=30, builtin=True),
    Rule("new_location_login", {"kind": "cloud_login_ok", "new_location": True}, "medium", builtin=True,
         group_by=None),
    Rule("exploit_signature", {"kind": "http_request", "suspicious": True}, "medium", builtin=True),
    Rule("mass_file_change", {"kind": "file_change", "count>": 100}, "high", builtin=True, group_by=None),
    Rule("large_upload", {"kind": "outbound_conn", "bytes_mb>": 300}, "medium", builtin=True, group_by=None),
    Rule("sensor_gap", {"kind": "sensor_gap"}, "medium", builtin=True, group_by=None),
    Rule("service_down", {"kind": "service_down"}, "low", builtin=True, group_by=None),
    Rule("suspicious_mail", {"kind": "mail_received", "link_mismatch": True}, "low", builtin=True, group_by=None),
]


class TelemetryStore:
    def __init__(self):
        self._events: list[Event] = []
        self._n = 0
        self.rules: dict[str, Rule] = {r.name: copy.deepcopy(r) for r in BUILTIN_RULES}
        self.alerts: list[Alert] = []
        self._an = 0
        self._recent: dict[tuple, deque] = defaultdict(deque)
        self.silenced_sources: dict[str, int] = {}   # source -> minute silenced (attacker action)

    # write-once append
    def emit(self, t: int, source: str, kind: str, **fields) -> Optional[Event]:
        if source in self.silenced_sources:
            return None
        self._n += 1
        e = Event(f"e{self._n:06d}", t, source, kind, tuple(sorted(fields.items(), key=lambda kv: kv[0])))
        self._events.append(e)
        self._evaluate(e)
        return e

    def silence(self, source: str, t: int):
        """An attacker stopped a sensor. The collector notices the gap."""
        if source in self.silenced_sources:
            return
        self.emit(t + 5, "collector", "sensor_gap", log_source=source, note="log source went silent")
        self.silenced_sources[source] = t

    def restore(self, source: str):
        self.silenced_sources.pop(source, None)

    def _evaluate(self, e: Event):
        for r in self.rules.values():
            if not r.enabled or not r.matches(e):
                continue
            key = (r.name, e.get(r.group_by) if r.group_by else None)
            dq = self._recent[key]
            dq.append(e)
            while dq and dq[0].t < e.t - r.window:
                dq.popleft()
            if len(dq) >= r.threshold:
                self._an += 1
                ids = [x.id for x in dq]
                summ = f"{r.name}: {e.kind} from {e.get('src_ip') or e.source}"
                if e.kind in ("decoy_touch", "canary_trip", "honey_credential_used"):
                    summ = f"{r.name}: {e.get('decoy') or e.get('token')} touched by {e.get('src_ip') or e.get('actor_host') or '?'}"
                self.alerts.append(Alert(f"a{self._an:04d}", e.t, r.name, r.severity, ids, summ))
                dq.clear()

    def all(self) -> list[Event]:
        return list(self._events)

    def get(self, eid: str) -> Optional[Event]:
        for e in self._events:
            if e.id == eid:
                return e
        return None

    def query(self, flt: dict | None = None, since: int = 0, until: int | None = None, limit: int = 50,
              t_now: int | None = None) -> list[dict]:
        r = Rule("_q", dict(flt or {}))
        out = []
        for e in self._events:
            if e.t < since or (until is not None and e.t > until) or (t_now is not None and e.t > t_now):
                continue
            if r.matches(e):
                out.append(e.as_dict())
        return out[-limit:]

    def add_rule(self, rule: Rule):
        self.rules[rule.name] = rule

    def visible_alerts(self, t_now: int) -> list[Alert]:
        return [a for a in self.alerts if a.t <= t_now]

    def replay(self, rule: Rule, events: list[Event]) -> int:
        return sum(1 for e in events if rule.matches(e))
