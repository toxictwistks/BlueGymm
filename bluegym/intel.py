"""Offline, passive threat-intel database. Lookups never touch the indicator.

It knows hosting providers by address block, flags well-known internet survey
scanners, and carries *noisy* prior sightings: some of an actor's addresses
and domains appear in earlier reports, occasionally attributed to the wrong
actor, as real intel sometimes is.
"""
from __future__ import annotations

import random

from .actors import ROSTER, asn_prefix, domain_style_of

PROVIDER_TAGS = {
    "BulkVPS": "budget VPS hosting", "NightHost": "offshore hosting", "ResiNet": "residential ISP (infected hosts)",
    "CheapCloud": "cloud hosting", "ResiProxy": "residential proxy network", "MobileProxy": "mobile proxy network",
    "PrivateCloud": "private cloud hosting", "FrontCDN": "CDN / domain fronting", "BulletHost": "bulletproof hosting",
    "TorExit": "Tor exit relays", "InternetSurvey": "known internet survey scanner",
    "UniResearch": "university research scanner", "HotelWiFi": "hotel Wi-Fi", "MobileCarrier": "mobile carrier",
    "AirportWiFi": "airport Wi-Fi", "HomeISP": "the protected party's own ISP", "NewHost": "unfamiliar hosting",
}


class Intel:
    def __init__(self, world, rng: random.Random):
        self.world = world
        self.rng = rng
        self.prefixes: dict[str, str] = {}
        for a in ROSTER.values():
            for asn in a.asns:
                self.prefixes[asn_prefix(asn)] = asn
        self.benign: dict[str, tuple[str, str]] = {}
        self.sightings: dict[str, list[str]] = {}

    def add_actor(self, actor, infra, p_known=0.35, p_wrong=0.1):
        for asn in actor.asns:
            self.prefixes[asn_prefix(asn)] = asn
        others = [a for a in ROSTER if a != actor.id]
        for ind in [ip for ip, _ in infra["ips"]] + list(infra["domains"]):
            if self.rng.random() < p_known:
                who = actor.id if (self.rng.random() > p_wrong or not others) else self.rng.choice(others)
                if actor.in_roster or who != actor.id:
                    self.sightings.setdefault(ind, []).append(who)

    def add_benign(self, ip, asn, tag):
        self.benign[ip] = (asn, tag)

    def lookup(self, ind: str) -> dict:
        ind = str(ind)
        if ind in self.world.protected_ips():
            return {"indicator": ind, "note": "one of your own addresses"}
        out = {"indicator": ind}
        if ind in self.benign:
            asn, tag = self.benign[ind]
            out.update(asn=asn, tag=tag)
        elif ind.count(".") == 3 and ind.split(".")[0].isdigit():
            pre = ".".join(ind.split(".")[:3]) + "."
            asn = self.prefixes.get(pre)
            if asn:
                name = asn.split(" ", 1)[1].split(" ")[0]
                out.update(asn=asn, tag=PROVIDER_TAGS.get(name, "hosting"))
                users = sorted(a.name for a in ROSTER.values() if asn in a.asns)
                if users:
                    out["provider_note"] = f"provider used in past reporting on {', '.join(users)}"
            else:
                out.update(asn="unknown", tag="unallocated or unknown network")
        else:
            style = domain_style_of(ind)
            out.update(domain_style=style, registered={"ddns": "dynamic DNS provider",
                                                       "typosquat": "registered days ago, privacy-protected",
                                                       "cloud-fronted": "behind a CDN front",
                                                       "random": "algorithmic-looking name"}[style])
        if ind in self.sightings:
            out["prior_reports"] = [f"seen in reporting on {ROSTER[w].name} (confidence medium)"
                                    for w in self.sightings[ind]]
        return out
