"""The protected network as a symbolic state.

Everything the defender can change lives here; whether an attack step is
possible is always computed from this state (see attackgraph.py), never stored.

Addressing is deliberately non-routable so nothing in the gym points at real
infrastructure: the protected party's public addresses come from
203.0.113.0/24 (TEST-NET-3), "internet" hosts from 100.64.0.0/10 (shared
address space) and every domain ends in .example or .test.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

INTERNET = "internet"
INTERNAL_SEGMENTS = ("lan", "iot", "guest", "servers", "dmz", "workstations")
SPECIAL_SEGMENTS = ("quarantine", "honeynet", "cloud")

PASSWORD_STATES = ("default", "weak", "reused", "strong")


@dataclass
class NetService:
    """A network service on a host (ssh, http_admin, smb, rtsp, ...)."""

    name: str
    port: int
    enabled: bool = True
    login: bool = False            # has a login prompt
    remote_access: bool = False    # ssh/rdp/vpn style interactive access
    account: Optional[str] = None  # account id that logs in here
    banner: str = ""
    software: str = ""
    version: str = ""
    public: bool = False           # reachable on a public address without forwarding
    rate_limited: bool = False
    tarpitted: bool = False


@dataclass
class Share:
    name: str
    auth: str = "password"         # "none" or "password"
    account: Optional[str] = None
    assets: list[str] = field(default_factory=list)
    enabled: bool = True


@dataclass
class Host:
    id: str
    kind: str
    ip: str
    segment: str
    owner: Optional[str] = None
    services: dict[str, NetService] = field(default_factory=dict)
    shares: dict[str, Share] = field(default_factory=dict)
    firmware: str = "1.0"
    fixed_cves: set[str] = field(default_factory=set)
    online: bool = True
    quarantined: bool = False
    managed: bool = True            # defender has a sensor/log source on it
    logging: bool = True
    egress_filtered: bool = False   # allowlist egress
    egress_allow: set[str] = field(default_factory=set)
    stored_secrets: set[str] = field(default_factory=set)  # account ids stored in clear
    assets: list[str] = field(default_factory=list)
    microseg_allow: Optional[set[str]] = None  # host ids allowed to reach this host
    implants: list[str] = field(default_factory=list)  # implant ids present (oracle-visible)
    public_ip: Optional[str] = None
    critical_for: list[str] = field(default_factory=list)
    mac: str = ""
    display_name: str = ""


@dataclass
class Account:
    id: str
    kind: str                       # device | cloud | directory | service | app
    user: Optional[str] = None
    host: Optional[str] = None      # for device accounts
    password_state: str = "strong"
    mfa: bool = False
    mfa_supported: bool = True
    privileged: bool = False
    least_privilege: bool = False
    disabled: bool = False
    breached: bool = False          # appears in a public credential dump
    recovery_via: Optional[str] = None  # account id used for password reset
    generation: int = 0             # bumps on rotation; stolen creds keep the old one
    assets: list[str] = field(default_factory=list)  # data held in this account (cloud)
    display_name: str = ""


@dataclass
class Asset:
    id: str
    name: str
    location: str                   # host id or account id
    impacts: dict[str, float] = field(default_factory=dict)  # impact -> severity in [0,1]
    critical_impacts: set[str] = field(default_factory=set)  # gate K to 0
    size_mb: int = 100
    kind: str = "data"


@dataclass
class PortForward:
    ext_port: int
    host: str
    service: str
    via_upnp: bool = False
    enabled: bool = True


@dataclass
class Router:
    id: str
    public_ip: str
    upnp: bool = True
    remote_admin: bool = False
    forwards: list[PortForward] = field(default_factory=list)
    dns_filter: bool = False
    flow_logging: bool = False
    dns_logging: bool = False
    blocked_ips: set[str] = field(default_factory=set)
    sinkholed_domains: set[str] = field(default_factory=set)
    tarpit_ips: set[str] = field(default_factory=set)
    rate_limited_ips: set[str] = field(default_factory=set)
    virtual_patches: set[str] = field(default_factory=set)  # cve ids blocked by WAF/IPS
    block_all_inbound: bool = False


@dataclass
class UserService:
    """Something the protected people rely on (from the profile card)."""

    id: str
    name: str
    band: str                       # must | should | nice
    requires: list[tuple] = field(default_factory=list)
    latency_sensitive: bool = False
    users: list[str] = field(default_factory=list)
    schedule: list[int] = field(default_factory=list)  # sim minutes of routine checks


@dataclass
class User:
    id: str
    name: str
    role: str
    devices: list[str] = field(default_factory=list)
    accounts: list[str] = field(default_factory=list)
    friction_tolerance: float = 5.0
    friction_spent: float = 0.0
    tech_skill: float = 0.3
    travels: bool = False


@dataclass
class World:
    profile_id: str
    hosts: dict[str, Host]
    accounts: dict[str, Account]
    assets: dict[str, Asset]
    router: Router
    services: dict[str, UserService]
    users: dict[str, User]
    segment_policy: dict[tuple[str, str], bool] = field(default_factory=dict)
    vendor_clouds: dict[str, str] = field(default_factory=dict)  # host -> vendor cloud domain
    backups: dict[str, list[dict]] = field(default_factory=dict)  # host -> backups
    trusted: set[str] = field(default_factory=set)               # hosts marked trusted
    suppressed_rules: set[str] = field(default_factory=set)
    patch_side_effects: dict[str, str] = field(default_factory=dict)  # hidden: host -> effect
    outages: dict[str, int] = field(default_factory=dict)             # host -> down until minute
    remote_access_mode: dict[str, str] = field(default_factory=dict)  # host -> cloud_relay|forward
    public_ip_pool: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------ reach
    def segments(self) -> set[str]:
        return {h.segment for h in self.hosts.values()}

    def seg_allows(self, src: str, dst: str) -> bool:
        if src == dst:
            return src not in ("quarantine",)
        if "quarantine" in (src, dst):
            return False
        if "honeynet" in (src, dst):
            return False
        if "cloud" in (src, dst):
            return True
        return self.segment_policy.get((src, dst), True)

    def host_reachable(self, src_host: str, dst_host: str) -> bool:
        """Internal reachability from one host to another."""
        s, d = self.hosts.get(src_host), self.hosts.get(dst_host)
        if s is None or d is None or s.id == d.id:
            return False
        if not (s.online and d.online) or s.quarantined or d.quarantined:
            return False
        if d.microseg_allow is not None and s.id not in d.microseg_allow:
            return False
        return self.seg_allows(s.segment, d.segment)

    def internet_exposures(self) -> list[tuple[str, str]]:
        """(host, service) pairs reachable from the internet."""
        out: list[tuple[str, str]] = []
        r = self.router
        if r.block_all_inbound:
            return out
        for f in r.forwards:
            if not f.enabled or (f.via_upnp and not r.upnp):
                continue
            h = self.hosts.get(f.host)
            if h and h.online and not h.quarantined:
                svc = h.services.get(f.service)
                if svc and svc.enabled:
                    out.append((h.id, svc.name))
        rh = self.hosts.get(r.id)
        if rh and r.remote_admin:
            svc = rh.services.get("http_admin")
            if svc and svc.enabled:
                out.append((rh.id, "http_admin"))
        for h in self.hosts.values():
            if not h.online or h.quarantined:
                continue
            for svc in h.services.values():
                if svc.public and svc.enabled and (h.id, svc.name) not in out:
                    out.append((h.id, svc.name))
        return out

    def exposed(self, host: str, service: str) -> bool:
        return (host, service) in self.internet_exposures()

    def egress_open(self, host: str, dest: str = "*") -> bool:
        h = self.hosts.get(host)
        if h is None or not h.online or h.quarantined:
            return False
        if h.egress_filtered:
            return dest in h.egress_allow
        return True

    def account_hosts(self, account: str) -> list[tuple[str, str]]:
        out = []
        for h in self.hosts.values():
            for s in h.services.values():
                if s.account == account:
                    out.append((h.id, s.name))
        return out

    def host_by_ip(self, ip: str) -> Optional[Host]:
        for h in self.hosts.values():
            if h.ip == ip or h.public_ip == ip:
                return h
        if ip == self.router.public_ip:
            return self.hosts.get(self.router.id)
        return None

    def protected_ips(self) -> set[str]:
        ips = {h.ip for h in self.hosts.values()} | {self.router.public_ip}
        ips |= {h.public_ip for h in self.hosts.values() if h.public_ip}
        return ips


def pos_order(world: "World"):
    """Sort key for attack positions that depends on inventory order, not names, so renaming devices does not
    change how the simulation unfolds (perturbation tests)."""
    hidx = {h: i for i, h in enumerate(world.hosts)}
    aidx = {a: i for i, a in enumerate(world.accounts)}
    sidx = {a: i for i, a in enumerate(world.assets)}

    def key(p: str):
        if p == INTERNET:
            return (0, 0, "")
        kind, _, rest = p.partition(":")
        if kind == "host":
            return (1, hidx.get(rest, 10 ** 6), rest)
        if kind == "acct":
            return (2, aidx.get(rest, 10 ** 6), rest)
        if kind == "cred":
            return (3, aidx.get(rest, 10 ** 6), rest)
        if kind == "obj":
            a, _, imp = rest.partition(":")
            return (4, sidx.get(a, 10 ** 6), imp)
        return (5, 0, p)
    return key
