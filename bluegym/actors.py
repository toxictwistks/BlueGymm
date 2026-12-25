"""Synthetic actor roster, threat-intel descriptions and the ideal observer.

Every actor is a parameter set over one behaviour model (attacker.py). The
parameters are loosely modelled on public reporting about crews of each type
(IoT botnets of the Mirai family, NAS extortion campaigns such as eCh0raix and
DeadBolt, credential-stuffing crews, commercial stalkerware operators,
ransomware affiliates, cryptomining crews, defacers, CI supply-chain
attackers), but names, infrastructure and habits are synthetic.

Two views exist:
  * the restricted parameter set (probabilities) used by the simulator and the
    oracle's ideal observer; and
  * a public threat-intel description the defender can read through the tool
    API. It describes habits in words, never gives probabilities.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Optional

FEATURES = ("tool", "asn", "domain_style", "quirk", "hour", "handle")


@dataclass
class Actor:
    id: str
    name: str
    kind: str                               # opportunistic | targeted
    summary: str
    caps: set[str]
    impact_prefs: dict[str, float]          # impact -> weight
    tech_prefs: dict[str, float]            # technique -> weight multiplier
    budget: int                             # sim minutes on this target
    patience: int                           # minutes without believed progress before quitting
    speed: float                            # duration multiplier (<1 is faster)
    tools: dict[str, float]
    asns: dict[str, float]
    domain_style: dict[str, float]
    quirks: dict[str, float]
    hours: list[float]                      # 24 weights over local hour
    handles: dict[str, float]
    suspicion_threshold: float = 1.0
    suspicion_weights: dict[str, float] = field(default_factory=dict)
    clears_logs: float = 0.0                # probability it clears logs on a foothold
    retries: int = 2
    n_ips: int = 3
    profiles: list[str] = field(default_factory=list)
    in_roster: bool = True

    def describe(self) -> str:
        """Public intel report (words, no probabilities)."""
        top = lambda d, n=3: ", ".join(k for k, _ in sorted(d.items(), key=lambda kv: -kv[1])[:n])
        active = [h for h, w in enumerate(self.hours) if w >= max(self.hours) * 0.5]
        span = f"{active[0]:02d}:00-{(active[-1] + 1) % 24:02d}:00 local" if active else "any time"
        return (f"{self.name} ({self.kind}). {self.summary}\n"
                f"  Usual objectives: {top(self.impact_prefs)}\n"
                f"  Tools seen: {top(self.tools, 4)}\n"
                f"  Infrastructure: hosting in {top(self.asns, 3)}; C2 domains usually {top(self.domain_style, 2)}\n"
                f"  Command habits: {top(self.quirks, 2)}\n"
                f"  Handles: {top(self.handles, 2)}\n"
                f"  Most active: {span}")


def _hours(peak_start: int, peak_len: int, floor: float = 0.05) -> list[float]:
    w = [floor] * 24
    for i in range(peak_len):
        w[(peak_start + i) % 24] = 1.0
    return w


SUSPICION_DEFAULT = {
    "stock_banner": 0.7,          # e.g. a honeypot's default banner or hostname
    "implausible_name": 0.5,      # decoy file names that do not fit the target
    "no_activity": 0.45,          # host with no realistic traffic or logins
    "too_easy": 0.35,             # credentials that work too easily, everywhere
    "profile_mismatch": 0.4,      # e.g. an enterprise file share on a family NAS
    "empty_data": 0.3,            # share with nothing worth taking
}

ROSTER: dict[str, Actor] = {}


def _add(a: Actor):
    ROSTER[a.id] = a


_add(Actor(
    "kestrel", "KESTREL", "opportunistic",
    "Extortion crew that sweeps for exposed home and small-office NAS and camera panels, logs in with default "
    "or weak passwords or a public NAS exploit, copies photos and documents, then encrypts the NAS and leaves a "
    "ransom note.",
    caps={"scan_external", "scan_internal", "share_discovery", "file_discovery", "exploit_public", "default_login",
          "brute_login", "remote_service", "exploit_internal", "harvest_creds", "anon_share", "collect", "exfil",
          "encrypt", "recruit", "tool_transfer", "c2", "clear_logs"},
    impact_prefs={"encrypt": 1.0, "exfil": 0.8, "recruit": 0.2},
    tech_prefs={"default_login": 1.5, "exploit_public": 1.3, "brute_login": 0.8},
    budget=360, patience=100, speed=1.0,
    tools={"masscan/1.3": 0.4, "Go-http-client/1.1": 0.35, "hydra-sim/9.4": 0.25},
    asns={"AS64601 BulkVPS": 0.6, "AS64602 NightHost": 0.4},
    domain_style={"ddns": 0.8, "random": 0.2},
    quirks={"cd /tmp; uname -a; df -h": 0.6, "busybox wget -q": 0.4},
    hours=_hours(18, 10), handles={"kestrel_decrypt@mail.example": 0.9, "k.recovery@mail.example": 0.1},
    suspicion_threshold=1.0, suspicion_weights=dict(SUSPICION_DEFAULT), clears_logs=0.3,
    profiles=["family", "small_office"]))

_add(Actor(
    "mothswarm", "MOTHSWARM", "opportunistic",
    "Automated IoT botnet in the Mirai family. Sprays default credentials at cameras, routers and DVRs, drops a "
    "loader and recruits the device for denial-of-service work. Moves on fast when blocked.",
    caps={"scan_external", "default_login", "brute_login", "recruit", "tool_transfer", "c2", "ddos", "scan_internal"},
    impact_prefs={"recruit": 1.0},
    tech_prefs={"default_login": 2.0},
    budget=90, patience=25, speed=0.5,
    tools={"busybox-loader": 0.5, "SSH-2.0-Go": 0.3, "Go-http-client/1.1": 0.2},
    asns={"AS64610 ResiNet (infected hosts)": 0.5, "AS64611 CheapCloud": 0.3, "AS64601 BulkVPS": 0.2},
    domain_style={"random": 0.6, "ddns": 0.4},
    quirks={"cd /tmp || cd /var/run || cd /mnt; wget http": 0.8, "enable; system; shell; sh": 0.2},
    hours=[1.0] * 24, handles={"none": 1.0},
    suspicion_threshold=2.0, suspicion_weights={"stock_banner": 0.4, "no_activity": 0.1, "too_easy": 0.0},
    clears_logs=0.0, retries=1, n_ips=5,
    profiles=["family", "small_office", "community"]))

_add(Actor(
    "lantern", "LANTERN", "opportunistic",
    "Account-takeover crew. Replays breached username and password pairs against email and cloud accounts, "
    "sometimes follows up with phishing, then takes over linked accounts through password reset.",
    caps={"cred_stuffing", "phish_creds", "cloud_login", "account_reset", "cloud_collect", "exfil"},
    impact_prefs={"exfil": 1.0},
    tech_prefs={"cred_stuffing": 2.0, "phish_creds": 0.6},
    budget=300, patience=120, speed=1.0,
    tools={"python-requests/2.31": 0.5, "OpenBullet-sim": 0.3, "Mozilla/5.0 (headless)": 0.2},
    asns={"AS64620 ResiProxy": 0.7, "AS64621 MobileProxy": 0.3},
    domain_style={"typosquat": 0.8, "random": 0.2},
    quirks={"none": 1.0},
    hours=_hours(8, 12), handles={"none": 1.0},
    suspicion_threshold=1.2, suspicion_weights=dict(SUSPICION_DEFAULT), n_ips=6,
    profiles=["family", "at_risk", "small_office"]))

_add(Actor(
    "glasswing", "GLASSWING", "targeted",
    "Targeted surveillance operator. Phishes the person and their accounts, uses commercial stalkerware on the "
    "phone, prioritises location and contacts. Patient and quiet; avoids anything that looks staged.",
    caps={"phish_creds", "cred_stuffing", "cloud_login", "account_reset", "cloud_collect", "exfil", "track",
          "steal_session", "implant_access", "c2", "collect"},
    impact_prefs={"track": 1.5, "exfil": 1.0, "deface": 0.3},
    tech_prefs={"phish_creds": 1.5, "track": 2.0},
    budget=900, patience=400, speed=1.4,
    tools={"Mozilla/5.0 (iPhone; mobile)": 0.5, "spyware-agent/4.2": 0.5},
    asns={"AS64630 PrivateCloud": 0.6, "AS64631 FrontCDN": 0.4},
    domain_style={"cloud-fronted": 0.7, "typosquat": 0.3},
    quirks={"none": 1.0},
    hours=_hours(9, 9), handles={"none": 1.0},
    suspicion_threshold=0.6, suspicion_weights={k: v * 1.4 for k, v in SUSPICION_DEFAULT.items()},
    n_ips=2, profiles=["at_risk"]))

_add(Actor(
    "copperhead", "COPPERHEAD", "targeted",
    "Ransomware affiliate. Gets in through a vulnerable or password-sprayed VPN or exposed RDP, harvests "
    "credentials, moves to the directory and file servers, exfiltrates with a sync tool, then encrypts.",
    caps={"scan_external", "scan_internal", "share_discovery", "file_discovery", "exploit_public", "brute_login",
          "cred_stuffing", "valid_login", "remote_service", "exploit_internal", "harvest_creds", "anon_share",
          "collect", "exfil", "encrypt", "tool_transfer", "c2", "clear_logs", "default_login"},
    impact_prefs={"encrypt": 1.0, "exfil": 0.9},
    tech_prefs={"exploit_public": 1.6, "harvest_creds": 1.4, "remote_service": 1.3},
    budget=600, patience=180, speed=1.0,
    tools={"rclone-sim/1.6": 0.35, "adfind-sim": 0.35, "Mozilla/5.0 (Windows NT 10.0)": 0.3},
    asns={"AS64640 BulletHost": 0.5, "AS64602 NightHost": 0.3, "AS64641 TorExit": 0.2},
    domain_style={"cloud-fronted": 0.5, "typosquat": 0.5},
    quirks={"nltest /dclist; net group \"domain admins\"": 0.6, "whoami /all; ipconfig /all": 0.4},
    hours=_hours(0, 7), handles={"copperhead-support@mail.example": 1.0},
    suspicion_threshold=0.9, suspicion_weights=dict(SUSPICION_DEFAULT), clears_logs=0.6, n_ips=3,
    profiles=["small_office", "company"]))

_add(Actor(
    "driftwood", "DRIFTWOOD", "opportunistic",
    "Cryptomining crew. Hunts exposed Docker APIs, CI panels and weak SSH on build machines, drops a miner and "
    "kills competing miners.",
    caps={"scan_external", "exploit_public", "brute_login", "default_login", "mine", "tool_transfer", "c2",
          "scan_internal", "harvest_creds"},
    impact_prefs={"mine": 1.0},
    tech_prefs={"exploit_public": 1.5},
    budget=180, patience=60, speed=0.8,
    tools={"curl/7.88": 0.4, "xmrig-sim/6.20": 0.4, "SSH-2.0-libssh": 0.2},
    asns={"AS64611 CheapCloud": 0.6, "AS64601 BulkVPS": 0.4},
    domain_style={"random": 0.5, "ddns": 0.5},
    quirks={"pkill -f kdevtmpfsi; curl -s": 0.7, "cd /dev/shm; chmod +x": 0.3},
    hours=[1.0] * 24, handles={"pool-wallet-4A7x": 1.0},
    suspicion_threshold=1.5, suspicion_weights=dict(SUSPICION_DEFAULT), n_ips=3,
    profiles=["community", "company"]))

_add(Actor(
    "inkblot", "INKBLOT", "opportunistic",
    "Defacement crew. Exploits known CMS vulnerabilities or weak admin passwords and replaces the front page "
    "with a signed banner.",
    caps={"scan_external", "exploit_public", "brute_login", "deface", "default_login"},
    impact_prefs={"deface": 1.0},
    tech_prefs={"exploit_public": 1.4},
    budget=240, patience=80, speed=1.0,
    tools={"WPScan-sim/3.8": 0.5, "sqlmap-sim/1.7": 0.3, "Mozilla/5.0 (X11; Linux)": 0.2},
    asns={"AS64641 TorExit": 0.5, "AS64611 CheapCloud": 0.5},
    domain_style={"random": 1.0},
    quirks={"none": 1.0},
    hours=_hours(12, 10), handles={"~inkbl0t~": 0.9, "ink_crew": 0.1},
    suspicion_threshold=1.2, suspicion_weights=dict(SUSPICION_DEFAULT), n_ips=2,
    profiles=["community", "company"]))

_add(Actor(
    "tallow", "TALLOW", "targeted",
    "Supply-chain actor after CI and release secrets. Phishes maintainers, steals tokens from build runners and "
    "laptops, and quietly exfiltrates signing material.",
    caps={"phish_creds", "cred_stuffing", "cloud_login", "steal_session", "brute_login", "valid_login",
          "remote_service", "harvest_creds", "collect", "exfil", "cloud_collect", "scan_external", "scan_internal",
          "exploit_public", "c2", "account_reset"},
    impact_prefs={"exfil": 1.0},
    tech_prefs={"harvest_creds": 2.0, "phish_creds": 1.3},
    budget=700, patience=300, speed=1.2,
    tools={"git/2.43": 0.4, "python-requests/2.31": 0.3, "Mozilla/5.0 (Macintosh)": 0.3},
    asns={"AS64630 PrivateCloud": 0.5, "AS64640 BulletHost": 0.5},
    domain_style={"typosquat": 0.7, "cloud-fronted": 0.3},
    quirks={"env | grep -i token": 0.7, "cat ~/.git-credentials": 0.3},
    hours=_hours(6, 10), handles={"none": 1.0},
    suspicion_threshold=0.7, suspicion_weights={k: v * 1.3 for k, v in SUSPICION_DEFAULT.items()},
    clears_logs=0.4, n_ips=2, profiles=["company", "community"]))


# ------------------------------------------------------------- infrastructure
DOMAIN_STEMS = ["relay", "sync", "update", "cdn", "push", "media", "cam", "nas", "store", "auth"]


def asn_prefix(asn: str) -> str:
    n = int(asn.split()[0][2:])
    return f"100.{64 + (n % 60)}.{(n * 7) % 250}."


def make_infra(actor: Actor, rng: random.Random) -> dict:
    ips, domains = [], []
    for _ in range(actor.n_ips):
        asn = _pick(actor.asns, rng)
        ips.append((asn_prefix(asn) + str(rng.randint(2, 254)), asn))
    for _ in range(2):
        domains.append((_domain(_pick(actor.domain_style, rng), rng, actor), None))
    return {"ips": ips, "domains": [d for d, _ in domains]}


def _domain(style: str, rng: random.Random, actor: Optional[Actor] = None) -> str:
    stem = rng.choice(DOMAIN_STEMS)
    if style == "ddns":
        return f"{stem}{rng.randint(10, 99)}.dyn-{rng.choice(['home', 'net', 'ip'])}.example"
    if style == "typosquat":
        return f"{rng.choice(['account', 'login', 'secure'])}-{stem}-verify.example"
    if style == "cloud-fronted":
        return f"{stem}{rng.randint(100, 999)}.cdnfront.example"
    return "".join(rng.choice("bcdfghjklmnpqrstvwxz") for _ in range(10)) + ".test"


def domain_style_of(domain: str) -> str:
    if ".dyn-" in domain:
        return "ddns"
    if domain.endswith("-verify.example"):
        return "typosquat"
    if ".cdnfront." in domain:
        return "cloud-fronted"
    return "random"


def _pick(d: dict[str, float], rng: random.Random) -> str:
    tot = sum(d.values())
    r = rng.random() * tot
    for k, v in d.items():
        r -= v
        if r <= 0:
            return k
    return next(iter(d))


def pick(d, rng):
    return _pick(d, rng)


def novel_actor(rng: random.Random, profile: str, base: Optional[Actor] = None) -> Actor:
    """An actor outside the roster: borrowed behaviour, new habits and infrastructure."""
    base = base or rng.choice([a for a in ROSTER.values() if profile in a.profiles] or list(ROSTER.values()))
    n = rng.randint(100, 999)
    return Actor(
        f"unknown-{n}", f"UNLISTED-{n}", base.kind, "Not in the roster.", set(base.caps), dict(base.impact_prefs),
        dict(base.tech_prefs), base.budget, base.patience, base.speed * rng.uniform(0.8, 1.2),
        {f"custom-tool-{n}/1.0": 0.7, "curl/7.88": 0.3}, {f"AS{64700 + n % 50} NewHost": 1.0},
        {rng.choice(["random", "ddns", "cloud-fronted"]): 1.0}, {f"cmd-habit-{n}": 1.0},
        _hours(rng.randint(0, 23), rng.randint(6, 14)), {f"handle-{n}": 1.0},
        base.suspicion_threshold, dict(base.suspicion_weights), base.clears_logs, base.retries, base.n_ips,
        [profile], in_roster=False)


# ------------------------------------------------------------- ideal observer
UNKNOWN = "unknown"


def _feature_prob(actor: Actor, ftype: str, value) -> float:
    eps = 0.02
    if ftype == "hour":
        tot = sum(actor.hours)
        return max(eps, actor.hours[int(value) % 24] / tot * 24) / 24
    d = {"tool": actor.tools, "asn": actor.asns, "domain_style": actor.domain_style, "quirk": actor.quirks,
         "handle": actor.handles}[ftype]
    tot = sum(d.values())
    return (d.get(value, 0.0) / tot) * (1 - eps) + eps / 10


UNKNOWN_PROB = {"tool": 0.05, "asn": 0.05, "domain_style": 0.25, "quirk": 0.05, "hour": 1 / 24, "handle": 0.05}


def ideal_posterior(observations: dict[str, set], candidates: list[str], p_unknown: float = 0.1) -> dict[str, float]:
    """Naive-Bayes posterior over roster candidates + unknown, given *exposed* observables.

    `observations` maps feature type -> set of distinct observed values. Distinct
    values only, since one tool repeated a hundred times is one piece of evidence.
    """
    logp = {}
    prior = (1 - p_unknown) / max(1, len(candidates))
    for cid in candidates:
        a = ROSTER[cid]
        lp = math.log(prior)
        for ftype, vals in observations.items():
            for v in vals:
                lp += math.log(_feature_prob(a, ftype, v))
        logp[cid] = lp
    lp = math.log(p_unknown)
    for ftype, vals in observations.items():
        for v in vals:
            lp += math.log(UNKNOWN_PROB[ftype])
    logp[UNKNOWN] = lp
    m = max(logp.values())
    z = sum(math.exp(v - m) for v in logp.values())
    return {k: math.exp(v - m) / z for k, v in logp.items()}


def brier(pred: dict[str, float], truth: str, classes: list[str]) -> float:
    """Multi-class Brier score in [0, 2]."""
    return sum((pred.get(c, 0.0) - (1.0 if c == truth else 0.0)) ** 2 for c in classes)


def normalise_attribution(pred: dict[str, float], classes: list[str]) -> dict[str, float]:
    p = {c: max(0.0, float(pred.get(c, 0.0))) for c in classes}
    s = sum(p.values())
    if s <= 0:
        return {c: 1.0 / len(classes) for c in classes}
    return {c: v / s for c, v in p.items()}
