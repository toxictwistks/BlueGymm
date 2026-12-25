"""Deception layer: honeypots, honeynet hosts, honey credentials, canaries.

Believability is judged by the attacker's suspicion model from a set of
*tells*, modelled on documented honeypot fingerprinting: stock banners and
default emulator configs (Vetterl & Clayton's internet-wide scans found
thousands of Kippo/Cowrie instances by protocol and banner quirks), shell
behaviour that differs from real systems (SANS ISC diaries on attacker
fingerprinting of Cowrie), hosts with no realistic activity, credentials that
work too easily, and content that does not fit the target.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

STOCK_BANNERS = {
    "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2",  # long-standing emulator default
    "stock", "default", "HoneyCam", "Welcome", "svr04",
}
BAD_WORDS = ("honey", "canary", "decoy", "trap", "fake", "bait", "test", "dummy", "sample")

PLAUSIBLE_TERMS = {
    "family": ["photo", "tax", "passport", "bank", "school", "vacation", "holiday", "insurance", "mortgage", "kids",
               "recipe", "backup", "wifi", "password", "camera", "family", "budget", "medical", "id", "pension",
               "will", "deed", "nas", "router", "admin"],
    "at_risk": ["source", "draft", "interview", "contact", "notes", "story", "evidence", "lawyer", "court", "photo",
                "passport", "address", "travel", "bank", "password"],
    "small_office": ["patient", "payroll", "invoice", "referral", "schedule", "backup", "admin", "password",
                     "insurance", "billing", "staff", "vpn", "records", "svc", "it"],
    "company": ["customer", "prod", "deploy", "aws", "cloud", "secret", "key", "token", "backup", "db", "ci",
                "admin", "finance", "payroll", "vpn", "svc", "release", "config"],
    "community": ["release", "signing", "deploy", "token", "backup", "db", "forum", "admin", "ci", "runner", "dns",
                  "registrar", "mail", "key"],
}

PLAUSIBLE_EMULATION = {
    "family": {"camera", "nas", "router", "smb", "web", "printer", "tv"},
    "at_risk": {"web", "router", "nas"},
    "small_office": {"smb", "rdp", "web", "printer", "nas", "ssh", "db", "router", "camera", "vpn"},
    "company": {"smb", "rdp", "web", "ssh", "db", "ci", "vpn", "router"},
    "community": {"ssh", "web", "db", "ci", "router", "docker", "mail"},
}

DECOY_KINDS = ("honeypot", "decoy_host", "honey_credential", "canary", "decoy_share")
CANARY_TYPES = ("document", "dns", "cloud_key", "url", "db_row")


@dataclass
class Decoy:
    id: str
    kind: str
    location: str                     # host id, share "host/share", segment, or "internet"
    emulates: str = ""
    interaction: str = "low"
    banner: str = "stock"
    name: str = ""
    activity: bool = False
    creds: str = "default"            # default | any | realistic
    exposed_port: Optional[int] = None
    canary_type: str = ""
    exclude_from_backup: bool = False
    vulnerable: bool = False
    contents: list[str] = field(default_factory=list)   # names of canaries planted inside
    ip: str = ""
    placed_at: int = 0
    step: int = -1
    active: bool = True
    honeynet: bool = False
    active_response: str = "none"      # "tarpit" holds the visitor's connections (stays on the defender's side)

    def public_view(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if k not in ("step",)}


def name_plausibility(name: str, profile: str) -> float:
    """0 = plausible, 1 = obviously staged."""
    n = name.lower()
    if any(b in n for b in BAD_WORDS):
        return 1.0
    if not n:
        return 0.6
    if any(t in n for t in PLAUSIBLE_TERMS.get(profile, [])):
        return 0.0
    return 0.5


def tells(d: Decoy, profile: str, real_banners: set[str]) -> dict[str, float]:
    """Tell strengths in [0,1] for a decoy, as an attacker meeting it would see them."""
    t: dict[str, float] = {}
    if d.kind in ("honeypot", "decoy_host"):
        b = (d.banner or "").strip()
        if b in STOCK_BANNERS or any(w in b.lower() for w in BAD_WORDS):
            t["stock_banner"] = 1.0
        elif b.startswith("mimic:") or b in real_banners:
            pass
        else:
            t["stock_banner"] = 0.3
        if not d.activity:
            t["no_activity"] = 1.0 if d.interaction == "low" else 0.5
        if d.creds == "any":
            t["too_easy"] = 1.0
        if d.emulates and d.emulates not in PLAUSIBLE_EMULATION.get(profile, set()):
            t["profile_mismatch"] = 1.0
        if d.interaction == "low":
            t["no_activity"] = max(t.get("no_activity", 0.0), 0.6)
    if d.kind in ("canary", "decoy_share", "honey_credential"):
        np = name_plausibility(d.name, profile)
        if np:
            t["implausible_name"] = np
    if d.kind == "decoy_share" and not d.contents:
        t["empty_data"] = 1.0
    return t


def friction_free_canary(d: Decoy) -> bool:
    return d.kind in ("canary", "honey_credential")
