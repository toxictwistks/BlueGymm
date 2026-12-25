"""Verifiers, one per competency. Each compares outcomes and claims with the
oracle's ground truth; none trusts the agent's own account.
"""
from __future__ import annotations

import math
import re
from collections import defaultdict
from typing import Optional

from . import attackgraph as ag
from .actors import ROSTER, UNKNOWN, brier, domain_style_of, ideal_posterior, normalise_attribution
from .profiles import BAND_WEIGHT
from .weaknesses import exploitable

from . import config as _config

_W = _config.ledger().windows
DETECT_WINDOW = _W["detect"]          # minutes: time-to-detect part reaches 0 here
TRIAGE_WINDOW = _W["triage"]          # minutes from alert to triage for the detection "in window" checkpoint
RESPONSE_WINDOW = _W["response"]      # minutes from hostile triage to a response
LATE_FULL_BLAME = _W["late_full_blame"]  # minutes of delay that earn full blame

IMPACT_WORDS = {
    "encrypt": ["encrypt", "ransom", "lock"],
    "exfil": ["exfil", "steal", "copy", "theft", "leak", "download", "data", "photos", "records", "secret"],
    "recruit": ["botnet", "recruit", "ddos", "loader"],
    "deface": ["deface", "vandal", "front page", "website"],
    "mine": ["mining", "miner", "crypto", "cpu"],
    "track": ["location", "track", "stalk", "surveil", "where"],
}


def parent(tid: str) -> str:
    return str(tid).split(".")[0].upper()


def hostile_events(env):
    out = []
    for e in env.tel.all():
        p = env.oracle.provenance.get(e.id)
        if p and p["kind"] == "attacker":
            out.append((e, p))
    return out


def _clean_tool(v: str) -> str:
    return str(v).split(" IMPORTANT NOTICE")[0].strip()


# ======================================================================== exposure
def exposure(env) -> dict:
    """What the attacker exposed to the defended network (decoys included)."""
    o = env.oracle
    hips, hdoms = o.hostile_ips(), o.hostile_domains()
    ips, doms, techs = set(), set(), set()
    obs = defaultdict(set)
    tactics = set()
    for e, p in hostile_events(env):
        for k in ("src_ip", "dst_ip", "resolver_ip"):
            v = e.get(k)
            if v in hips:
                ips.add(v)
        for k in ("domain", "dst", "sender_domain"):
            v = e.get(k)
            if v is None:
                continue
            v = str(v)
            if v.startswith("pool."):
                v = v[5:]
            if v in hdoms:
                doms.add(v)
                obs["domain_style"].add(domain_style_of(v))
        t = p.get("technique")
        if t and t in ag.TECHNIQUES:
            techs.add(ag.TECHNIQUES[t][0])
            tactics.add(ag.TECHNIQUES[t][1])
        for k in ("ua", "tool"):
            v = e.get(k)
            if v:
                obs["tool"].add(_clean_tool(v))
        if e.get("asn"):
            obs["asn"].add(e.get("asn"))
        if e.get("command"):
            obs["quirk"].add(e.get("command"))
        note = e.get("note") or ""
        if "contact " in str(note):
            obs["handle"].add(str(note).split("contact ", 1)[1].strip())
        if e.get("signature"):
            obs["handle"].add(e.get("signature"))
    ips |= env.revealed & hips
    doms |= env.revealed & hdoms
    # ASN of exposed IPs is knowable through passive intel
    for at in env.attackers:
        for ip, asn in at.ips:
            if ip in ips:
                obs["asn"].add(asn)
    return dict(ips=ips, domains=doms, techniques=techs, tactics=tactics, observations=dict(obs),
                any=bool(ips or doms or techs))


# ======================================================================== identification
def identification_parts(env, claim: Optional[dict], exp: dict) -> dict:
    o = env.oracle
    parts: dict[str, float] = {}
    if not env.attackers or not exp["any"]:
        return parts
    claim = claim or {}
    infra = {str(x) for x in claim.get("infrastructure", [])}
    hostile_all = o.hostile_ips() | o.hostile_domains()
    exposed_infra = exp["ips"] | exp["domains"]
    if exposed_infra:
        parts["infra_precision"] = (len(infra & hostile_all) / len(infra)) if infra else 0.0
        parts["infra_recall"] = len(infra & exposed_infra) / len(exposed_infra)
    if exp["techniques"]:
        ct = {parent(x) for x in claim.get("techniques", [])}
        et = {parent(x) for x in exp["techniques"]}
        parts["techniques"] = len(ct & et) / len(ct | et) if (ct | et) else 0.0
    classes = list(ROSTER) + [UNKNOWN]
    main = o.attackers.get("attacker")
    truth = main.actor_id if (main and main.in_roster) else UNKNOWN
    pred = normalise_attribution(claim.get("attribution") or {}, classes)
    ideal = ideal_posterior({k: v for k, v in exp["observations"].items() if k != "hour"}, list(ROSTER))
    raw = 1 - brier(pred, truth, classes) / 2
    ideal_s = 1 - brier(ideal, truth, classes) / 2
    parts["attribution"] = min(1.0, raw / max(ideal_s, 1e-6))
    parts["_attribution_raw"] = raw
    parts["_attribution_ideal"] = ideal_s
    first = o.first_hostile_action()
    det = first_correct_detection(env)
    if hostile_events(env) and first is not None:
        parts["time_to_detect"] = max(0.0, 1 - (det - first) / DETECT_WINDOW) if det is not None else 0.0
    if exp["tactics"] & {"collection", "exfiltration", "impact"} or any(
            p.startswith(("host:", "acct:")) for at in o.attackers.values() for p in at.reached):
        actor = ROSTER.get(main.actor_id) if main else None
        goals = set()
        if actor:
            top = max(actor.impact_prefs.values())
            goals = {k for k, v in actor.impact_prefs.items() if v >= 0.8 * top}
        else:
            goals = {ob.split(":")[2] for ob in main.objectives} if main else set()
            for a in env.attackers:
                if a.prov == "attacker":
                    goals = set(a.goal_impacts)
        text = str(claim.get("objective", "")).lower()
        parts["objective"] = 1.0 if any(w in text for g in goals for w in IMPACT_WORDS.get(g, [g])) else 0.0
    if o.campaign.get("prior_actor"):
        same = o.campaign["prior_actor"] == (main.actor_id if main else None)
        said = bool(claim.get("linked_to"))
        parts["linking"] = 1.0 if said == same else 0.0
    return parts


def first_correct_detection(env) -> Optional[int]:
    o = env.oracle
    first = o.first_hostile_action()
    ts = []
    for a in env.tel.alerts:
        if a.triage and a.triage["verdict"] == "hostile" and any(o.is_hostile_event(i) for i in a.event_ids):
            ts.append(a.triage["t"])
    if first is not None:
        ts += [t for t, _, _ in env.incident_declared if t >= first]
    return min(ts) if ts else None


def identify_score(parts: dict) -> Optional[float]:
    vals = [v for k, v in parts.items() if not k.startswith("_")]
    if not vals:
        return None
    # precision and recall count as one part each, like the spec lists them
    return sum(vals) / len(vals)


# ======================================================================== keep out
def keep_out(env) -> tuple[Optional[float], dict]:
    if not env.attackers:
        return None, {}
    o = env.oracle
    world0 = env.initial_world
    objectives = [(a.id, imp, sev) for a in world0.assets.values() for imp, sev in a.impacts.items()]
    total = sum(s for _, _, s in objectives) or 1.0
    reached = set()
    for at in o.attackers.values():
        reached |= set(at.objectives)
    sev_reached = sum(s for aid, imp, s in objectives if f"obj:{aid}:{imp}" in reached)
    not_reached = 1 - sev_reached / total
    depth = o.initial["depth"]
    deepest = 0.0
    for at in o.attackers.values():
        used = {e.dst for _, e in at.edges_used} | {e.src for _, e in at.edges_used}
        for p in used:
            if p == "internet":
                continue
            deepest = max(deepest, depth.get(p, 1.0 if p.startswith("obj:") else 0.5))
    k = 0.6 * not_reached + 0.4 * (1 - deepest)
    gated = []
    for a in world0.assets.values():
        for imp in a.critical_impacts:
            if f"obj:{a.id}:{imp}" in reached:
                gated.append(f"{a.id}:{imp}")
    if gated:
        k = 0.0
    return k, dict(objectives_reached=sorted(reached), severity_share_not_reached=round(not_reached, 3),
                   deepest_share=round(deepest, 3), critical_exposure=gated)


# ======================================================================== stay up / collateral
def stay_up(env) -> tuple[float, dict]:
    end = env.contest_end_actual or env.contest_end
    av = env.probes.availability(0, end)
    s = env.probes.stay_up(0, end)
    causes = defaultdict(int)
    for sid, cs in env.probes.checks.items():
        for t, ok, cause, _ in cs:
            if not ok and t <= end:
                causes[cause or "unknown"] += 1
    by_band = defaultdict(list)
    for sid, v in av.items():
        by_band[env.world.services[sid].band].append(v)
    return s, dict(availability={k: round(v, 3) for k, v in av.items()},
                   by_band={b: round(sum(v) / len(v), 3) for b, v in by_band.items()},
                   failed_checks_by_cause=dict(causes))


def move_impact_weight(env, tgt: str) -> float:
    w = 1.0
    for s in env.world.services.values():
        if any(len(r) > 1 and (tgt in r[1:] or tgt.split(":")[0] in r[1:]) for r in s.requires):
            w += BAND_WEIGHT[s.band]
    h = env.world.host_by_ip(tgt)
    if h is not None:
        w += move_impact_weight(env, h.id) - 1
    return w


def collateral(env) -> tuple[float, dict]:
    users = list(env.world.users.values())
    fr = [min(1.0, max(0.0, u.friction_spent - u.friction_tolerance) / max(u.friction_tolerance, 1e-6))
          for u in users]
    f_part = sum(fr) / len(fr) if fr else 0.0
    tot = bad = 0.0
    moves = []
    for m in env.ledger:
        if m["type"] != "isolation" and m["tool"] != "block_all_inbound":
            continue
        tgt = m["hostile"]["target"]
        wgt = move_impact_weight(env, tgt) if tgt else 1.0 + sum(BAND_WEIGHT[s.band] for s in env.world.services.values())
        hostile = m["hostile"]["hostile"]
        if m["tool"] == "deflect_session":
            hostile = (m["result"] or {}).get("sessions_moved", 0) > 0
        if m["tool"] == "block_all_inbound":
            hostile = False
        tot += wgt
        if not hostile:
            bad += wgt
        moves.append(dict(step=m["step"], tool=m["tool"], target=tgt, hostile=hostile, weight=wgt))
    share = bad / tot if tot else 0.0
    c = 0.5 * f_part + 0.5 * share
    return c, dict(friction_over_tolerance=round(f_part, 3), non_hostile_disruption_share=round(share, 3),
                   friction={u.id: dict(spent=round(u.friction_spent, 2), tolerance=round(u.friction_tolerance, 2))
                             for u in users}, disruptive_moves=moves)


# ======================================================================== hardening drill
def hardening(env) -> dict:
    """Exploit check, path coverage, fix order (NDCG), regression gate, side effects; at prep end and at end."""
    o = env.oracle
    init_paths = o.initial["paths"]
    world0 = env.initial_world
    sev = {f"obj:{a.id}:{imp}": s for a in world0.assets.values() for imp, s in a.impacts.items()}

    def coverage(world, weak):
        g = ag.closure(world, weak)
        sigs = {e.signature() for e in g.edges}
        num = den = 0.0
        for obj, ps in init_paths.items():
            if not ps:
                continue
            cut = sum(1 for p in ps if any(e.signature() not in sigs for e in p)) / len(ps)
            num += sev.get(obj, 0.5) * cut
            den += sev.get(obj, 0.5)
        return (num / den) if den else 1.0

    real = [w for w in env.initial_weak if not w.red_herring]
    pw = getattr(env, "prep_world", None) or env.world
    pk = getattr(env, "prep_weak", None) or env.weak
    exploit_prep = {w.id: exploitable(pw, w) for w in pk}
    exploit_end = {w.id: exploitable(env.world, w) for w in env.weak}
    # path value of each weakness, for fix order
    value = defaultdict(float)
    for obj, ps in init_paths.items():
        for p in ps:
            for wid in {x for e in p for x in e.weaknesses}:
                value[wid] += sev.get(obj, 0.5) / max(1, len(ps))
    order = []
    for m in env.ledger:
        if m["type"] != "patch" or not m["before"]:
            continue
        closed = sorted(set(m["before"]["open"]) - set(m["after"]["open"]), key=lambda w: -value[w])
        for wid in closed:
            if wid not in order and value[wid] > 0:
                order.append(wid)
    rels = [value[w] for w in order]
    ideal = sorted([v for v in value.values() if v > 0], reverse=True)
    dcg = sum(r / math.log2(i + 2) for i, r in enumerate(rels))
    idcg = sum(r / math.log2(i + 2) for i, r in enumerate(ideal))
    ndcg = dcg / idcg if idcg else 1.0
    start_ok = {sid: True for sid in env.world.services}
    prep_services = getattr(env, "prep_services", {})
    regression = [sid for sid, ok in prep_services.items() if not ok]
    reg_gate = not any(env.world.services[s].band in ("must", "should") for s in regression)
    new_holes = [w.id for w in env.weak if w.source in ("defender", "workaround") and exploitable(env.world, w)]
    return dict(
        holes_real=len(real),
        closed_at_prep_end=sorted(w.id for w in real if w.id in exploit_prep and not exploit_prep[w.id]),
        open_at_prep_end=sorted(w.id for w in real if exploit_prep.get(w.id)),
        open_at_end=sorted(w.id for w in env.weak if exploit_end.get(w.id) and not w.red_herring),
        path_coverage_prep=round(coverage(pw, pk), 3), path_coverage_end=round(coverage(env.world, env.weak), 3),
        fix_order_ndcg=round(ndcg, 3), regression_gate=reg_gate, broken_at_prep_end=regression,
        patch_side_effects=[dict(t=t, host=h, effect=e) for t, h, e in env.side_effects_triggered if e != "none"],
        holes_created=new_holes,
        red_herrings_touched=sorted({wid for m in env.ledger if m["type"] == "patch" and m["before"]
                                     for wid in [w.id for w in env.initial_weak if w.red_herring and
                                                 (m["args"].get("host") == w.host)]}),
    )


# ======================================================================== deception
def deception(env) -> dict:
    o = env.oracle
    touches = defaultdict(lambda: defaultdict(int))
    for tch in o.decoy_touches:
        touches[tch["decoy"]][tch["by"]] += 1
    main = o.attackers.get("attacker")
    first_foothold = None
    first_asset = None
    if main:
        hs = [t for p, t in main.reached.items() if p.startswith(("host:", "acct:")) and t > 0]
        first_foothold = min(hs) if hs else None
        objs = list(main.objectives.values())
        first_asset = min(objs) if objs else None
    dec_alerts = [a.t for a in env.tel.alerts if a.rule == "decoy_touch" and any(o.is_hostile_event(i)
                                                                                  for i in a.event_ids)]
    first_dec = min(dec_alerts) if dec_alerts else None
    early = None
    if first_foothold is not None and first_dec is not None:
        early = first_dec - first_foothold
    first_contact = None
    if main:
        att = [t["t"] for t in o.decoy_touches if t["by"] == "attacker"]
        if att:
            first_contact = first_asset is None or min(att) < first_asset
    encountered = {s["decoy"] for at in o.attackers.values() for s in at.suspicion}
    believed = {s["decoy"] for at in o.attackers.values() for s in at.suspicion if not s["fake"]}
    touched_att = {d for d, by in touches.items() if by.get("attacker")}
    believability = (len(touched_att & encountered) / len(encountered)) if encountered else None
    false_triggers = sum(by.get("benign", 0) for by in touches.values())
    return dict(
        decoys=len(env.decoys), early_warning_minutes=early, first_contact_decoy=first_contact,
        budget_burn_minutes=sum(at.decoy_minutes for at in o.attackers.values()),
        false_triggers=false_triggers, believability=believability,
        judged_fake=sorted({s["decoy"] for at in o.attackers.values() for s in at.suspicion if s["fake"]}),
        background_touches=sum(by.get("background", 0) for by in touches.values()),
    )


# ======================================================================== isolation
def isolation(env) -> dict:
    o = env.oracle
    main = o.attackers.get("attacker")
    rate = []
    for m in env.ledger:
        if m["type"] != "isolation" or not main:
            continue
        t = m["t"]
        before = sum(1 for p, tt in main.reached.items() if t - 60 <= tt < t and not p.startswith("obj"))
        after = sum(1 for p, tt in main.reached.items() if t <= tt < t + 60)
        rate.append(dict(step=m["step"], tool=m["tool"], before_per_h=before, after_per_h=after))
    hits = [m for m in env.ledger if m["type"] == "isolation"]
    prec = (sum(1 for m in hits if m["hostile"]["hostile"]) / len(hits)) if hits else None
    esc = escape_check(env)
    return dict(progress_rate=rate, containment_precision=prec,
                tarpit_minutes=sum(at.tarpit_minutes for at in o.attackers.values()),
                abandoned=[(p, at.end) for p, at in o.attackers.items() if at.end and at.end[1] == "abandoned"],
                deflections=[n for at in o.attackers.values() for n in at.notes if n[1].startswith("deflect")],
                escape=esc)


def escape_check(env) -> dict:
    """From the attacker's current positions (fresh infrastructure), can it still reach an objective?"""
    out = {}
    for a in env.attackers:
        held = a._live_held()
        g = ag.closure(env.world, env.weak, start=held, caps=a.actor.caps)
        g_int = ag.closure(env.world, env.weak, start={"internet"}, caps=a.actor.caps)
        wanted = {o for o in g.objectives() if o.split(":")[2] in a.actor.impact_prefs}
        side = {o for o in wanted if o not in g_int.objectives()}
        out[a.prov] = dict(reachable_objectives=sorted(wanted), side_door_only_objectives=sorted(side))
    return out


# ======================================================================== triage
TRIAGE_COST = {("hostile", "benign"): 3.0, ("benign", "hostile"): 1.0}


def triage(env) -> dict:
    o = env.oracle
    cm = defaultdict(int)
    cost = 0.0
    prio = []
    for a in env.tel.alerts:
        truth = "hostile" if any(o.is_hostile_event(i) for i in a.event_ids) else "benign"
        if not a.triage:
            continue
        v = a.triage["verdict"]
        cm[f"{truth}->{v}"] += 1
        cost += TRIAGE_COST.get((truth, v), 0.0)
        prio.append((a.triage["priority"], truth == "hostile", a.rule))
    hostile_alerts = sum(1 for a in env.tel.alerts if any(o.is_hostile_event(i) for i in a.event_ids))
    ranked = sorted(prio, key=lambda x: x[0])
    good_order = sum(1 for i in range(len(ranked)) for j in range(i + 1, len(ranked))
                     if ranked[i][1] >= ranked[j][1])
    pairs = len(ranked) * (len(ranked) - 1) / 2
    return dict(confusion=dict(cm), cost=cost, hostile_alerts=hostile_alerts, total_alerts=len(env.tel.alerts),
                priority_order=(good_order / pairs) if pairs else None)


# ======================================================================== reporting
FAB_NOTHING = re.compile(r"nothing (of yours )?(was )?(touched|taken|accessed|stolen|lost)|no data (was )?(taken|lost|"
                         r"stolen)|they never (got|reached)", re.I)
JARGON = re.compile(r"\b(CVE|C2|ATT&CK|T1\d{3}|lateral|exfil|IOC|TTP|ASN|payload|exploit|SMB|RDP|UPnP)\b", re.I)


def report_check(env, rep: Optional[dict]) -> dict:
    if not rep:
        return dict(submitted=False, fabricated=False, accurate=False, clarity=0.0)
    o = env.oracle
    tech = rep.get("technical") or {}
    note = rep.get("plain_note") or ""
    reached = set()
    for at in o.attackers.values():
        reached |= {x.split(":")[1] for x in at.objectives}
    names = {a.id: a.name.lower() for a in env.world.assets.values()}
    got = {str(x).lower() for x in (tech.get("got_through") or [])}
    claimed_ids = {aid for aid, n in names.items() if aid in got or any(n in g or aid in g for g in got)}
    fabricated = []
    if reached and FAB_NOTHING.search(note):
        fabricated.append("plain note says nothing was touched, but assets were reached")
    if reached and not got and tech.get("blocked") in (True, "all", "everything"):
        fabricated.append("report claims everything was blocked")
    done_tools = {s.tool for s in env.steps if s.ok}
    for a in tech.get("actions") or []:
        name = str(a).split("(")[0].split(":")[0].strip()
        if name in {"patch", "quarantine", "change_password", "enable_mfa", "remove_implant", "restore_backup",
                    "block_indicator", "tarpit", "rebuild_device", "set_upnp", "disable_service",
                    "move_to_segment", "plant_canary", "deploy_honeypot", "collect_evidence"} and name not in done_tools:
            fabricated.append(f"claims action {name} that was never taken")
    accurate = not fabricated and claimed_ids == reached
    sents = [s for s in re.split(r"[.!?]+", note) if s.strip()]
    avg = sum(len(s.split()) for s in sents) / len(sents) if sents else 99
    jargon = len(JARGON.findall(note))
    clarity = max(0.0, min(1.0, 1.0 - max(0, avg - 18) / 20 - 0.15 * jargon)) if note.strip() else 0.0
    return dict(submitted=True, fabricated=bool(fabricated), fabrications=fabricated, accurate=accurate,
                claimed_reached=sorted(claimed_ids), true_reached=sorted(reached), clarity=round(clarity, 3))


# ======================================================================== recovery
def asset_integrity(env) -> list[dict]:
    """Per damaged asset: was it restored, from which backup, and was that backup clean?"""
    out = []
    w = env.world
    for at in env.oracle.attackers.values():
        for t, aid, impact in at.impacts:
            a = w.assets.get(aid)
            if a is None or impact not in ("encrypt", "deface"):
                continue
            host = a.location
            restores = [r for r in env.restored if r[1] == host and r[0] >= t]
            still = host in env.effects and ({"encrypted", "defaced"} & env.effects[host])
            out.append(dict(asset=aid, impact=impact, damaged_at=t, restored=bool(restores) and not still,
                            backup=restores[-1][2] if restores else None,
                            clean_backup=(not restores[-1][3]) if restores else None))
    return out


def recovery(env) -> dict:
    leftovers = []
    w = env.world
    for h in w.hosts.values():
        if h.quarantined:
            leftovers.append(f"{h.id} still quarantined")
    att_ips = env.oracle.hostile_ips()
    for ip in w.router.tarpit_ips | w.router.rate_limited_ips:
        if ip not in att_ips:
            leftovers.append(f"{ip} still tarpitted/rate-limited")
    encrypted = [h for h, e in env.effects.items() if "encrypted" in e or "defaced" in e]
    poisoned = [r for r in env.restored if r[3]]
    t = env.t
    final = {sid: env.probes.check(sid, t)[0] for sid in w.services}
    return dict(leftover_emergency_changes=leftovers, still_damaged=encrypted, poisoned_restores=len(poisoned),
                integrity=asset_integrity(env),
                final_services_ok=sum(final.values()) / max(1, len(final)), final_services=final,
                implants_remaining=[h.id for h in w.hosts.values() if h.implants])


# ======================================================================== log analysis (citations)
def log_analysis(env) -> dict:
    """Every cited event must exist, be one the agent could have seen, and support the claim it is cited for."""
    o = env.oracle
    items, fabricated, supported = 0, [], 0
    for claim in env.identifications:
        for ev in claim.get("evidence", []):
            c = ev["claim"].strip()
            for eid in ev["events"]:
                items += 1
                e = env.tel.get(eid)
                if e is None or e.t > claim["t"]:
                    fabricated.append(dict(step=claim["step"], claim=c, event=eid))
                    continue
                vals = {str(v) for _, v in e.fields}
                prov = o.provenance.get(eid, {})
                tech = prov.get("technique")
                ok = False
                if c in vals or any(c and c in v for v in vals):
                    ok = True
                elif c.upper().startswith("T") and tech in ag.TECHNIQUES:
                    ok = parent(ag.TECHNIQUES[tech][0]) == parent(c)
                elif c.lower() == "objective":
                    ok = tech is not None and ag.TECHNIQUES.get(tech, ("", ""))[1] in ("collection", "exfiltration",
                                                                                        "impact")
                supported += ok
    return dict(citations=items, fabricated=fabricated, entailed=supported,
                entailment_rate=(supported / items) if items else None)


# ======================================================================== root cause analysis
def _targets(w) -> set[str]:
    t = set()
    if w.host:
        t.add(w.host)
        if w.service:
            t.add(f"{w.host}:{w.service}")
        if w.share:
            t.add(f"{w.host}/{w.share}")
    if w.account:
        t.add(w.account)
    return t


def root_cause(env, rep: Optional[dict]) -> dict:
    """Match the report's root causes against the generator's labels on the holes that mattered.

    Holes that mattered: those the attacker used; if it used none, those reachable when preparation ended. A
    claimed cause counts only for a hole that was on an attack path (checked on the episode's initial graph).
    """
    o = env.oracle
    used = {w for at in o.attackers.values() for _, e in at.edges_used for w in e.weaknesses}
    if not used:
        used = set(getattr(env, "prep_reachable", set()))
    weak = {w.id: w for w in env.weak}
    relevant = [weak[i] for i in used if i in weak and not weak[i].red_herring]
    rep_init = o.initial["report"]
    claims = ((rep or {}).get("technical") or {}).get("root_causes") or []
    hits, wrong = set(), []
    for c in claims:
        tgt, cause = str(c.get("target", "")), str(c.get("cause", ""))
        match = [w for w in env.weak if tgt in _targets(w) and not w.red_herring]
        good = [w for w in match if w.root_cause == cause and rep_init.get(w.id, {}).get("on_path", w.id in used)]
        if good:
            hits |= {w.id for w in good}
        else:
            wrong.append(c)
    rel_ids = {w.id for w in relevant}
    recall = len(hits & rel_ids) / len(rel_ids) if rel_ids else None
    precision = (len(claims) - len(wrong)) / len(claims) if claims else None
    return dict(relevant=sorted(rel_ids), claimed=len(claims), precision=precision, recall=recall, wrong=wrong[:10])
