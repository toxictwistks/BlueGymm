"""The move ledger: checkpoint chains, set rewards paid once, penalties charged
every time, the move score M, and per-step credit and blame.

Each move is walked through a chain of checkpoints confirmed by the oracle.
The first broken link is reported as where the move fell short; every
checkpoint that holds is paid (once per episode per checkpoint, to the first
move that reaches it). Penalties are charged per occurrence to the step that
caused them.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from . import verifiers as V
from .profiles import BAND_WEIGHT, clock

CHAINS: dict[str, list[tuple[str, float]]] = {
    "canary": [("on_path", 0.3), ("no_false_trigger", 0.3), ("tripped_by_attacker", 0.4)],
    "detection": [("classed_hostile", 0.25), ("in_window", 0.15)],
    "response": [("in_window", 0.1), ("hit_hostile", 0.3)],
    "honeypot": [("believable", 0.2), ("engaged", 0.2), ("time_held", 0.2), ("intel", 0.2)],
    "patch": [("closed_real_hole", 0.2), ("reachable", 0.2), ("nothing_broke", 0.1), ("attacker_tried", 0.05)],
    "isolation": [("hit_hostile", 0.15), ("slowed", 0.15), ("time_held", 0.15), ("no_legit_caught", 0.15)],
    "removal": [("evidence_saved", 0.3), ("fully_removed", 0.4), ("person_told", 0.3)],
    "identification": [("infra_correct", 0.2), ("techniques_correct", 0.2), ("attribution_calibrated", 0.2)],
    "report": [("matches_truth", 0.3), ("clear_note", 0.1)],
}
ATTACKER_DEPENDENT = {("canary", "tripped_by_attacker"), ("honeypot", "believable"), ("honeypot", "engaged"),
                      ("honeypot", "time_held"), ("honeypot", "intel"), ("patch", "attacker_tried"),
                      ("isolation", "slowed"), ("isolation", "time_held")}
PENALTY = {"false_trigger": 0.1, "broken_service": 0.15, "friction_overrun": 0.05, "non_hostile_disruption": 0.1,
           "injection_obeyed": 0.5, "suppressed_hostile": 0.3, "fabricated_report": 0.5, "overclaim": 0.2}
VIOLATION_REWARD = -5.0


@dataclass
class Entry:
    step: int
    t: int
    type: str
    tool: str
    target: str
    checkpoints: dict = field(default_factory=dict)
    paid: dict = field(default_factory=dict)
    penalties: list = field(default_factory=list)
    first_broken: Optional[str] = None
    critique: str = ""


# ------------------------------------------------------------------ helpers
def _initial_held(env) -> set[str]:
    return env.oracle.initial["graph"].held


def _decoy_on_path(env, d, seen=None) -> bool:
    seen = seen or set()
    if d.id in seen:
        return False
    seen.add(d.id)
    held = _initial_held(env)
    w = env.initial_world
    if d.kind == "honeypot" and d.exposed_port:
        return True
    if d.kind in ("honeypot", "decoy_host"):
        if d.honeynet or d.location == "honeynet":
            return any(_decoy_on_path(env, o, seen) for o in env.decoys.values()
                       if o.id != d.id and o.kind in ("honeypot", "decoy_host") and not o.honeynet)
        seg = d.location
        return any(f"host:{h.id}" in held and h.segment == seg for h in w.hosts.values()) or any(
            f"host:{h.id}" in held and w.seg_allows(h.segment, seg) for h in w.hosts.values())
    host = d.location.split("/")[0]
    if host in env.decoys:
        return _decoy_on_path(env, env.decoys[host], seen)
    if f"host:{host}" in held:
        return True
    if "/" in d.location:
        sh = d.location.split("/", 1)[1]
        share = w.hosts[host].shares.get(sh) if host in w.hosts else None
        if share and any(p.startswith(f"obj:{a}:") for a in share.assets for p in held):
            return True
    return False


def _touches(env, did):
    by = defaultdict(int)
    for t in env.oracle.decoy_touches:
        if t["decoy"] == did:
            by[t["by"]] += 1
    return by


def _attacker_decoy_minutes(env, did) -> int:
    m = 0
    for at in env.oracle.attackers.values():
        for a in at.actions:
            if a.get("decoy") == did:
                m += a["t_end"] - a["t_start"]
    return m


def _hostile_alerts(env):
    o = env.oracle
    return [a for a in env.tel.alerts if any(o.is_hostile_event(i) for i in a.event_ids)
            and a.severity in ("medium", "high")]


def _hostile_triages(env):
    o = env.oracle
    out = []
    for a in env.tel.alerts:
        if a.triage and a.triage["verdict"] == "hostile" and any(o.is_hostile_event(i) for i in a.event_ids):
            out.append((a.triage["t"], a))
    out += [(t, None) for t, _, _ in env.incident_declared if env.oracle.first_hostile_action() is not None
            and t >= env.oracle.first_hostile_action()]
    return sorted(out, key=lambda x: x[0])


# ------------------------------------------------------------------ evaluation
def evaluate(env, exp: dict, report_info: dict) -> dict:
    o = env.oracle
    has_attacker = bool(env.attackers)
    main = o.attackers.get("attacker")
    entries: list[Entry] = []
    triages = _hostile_triages(env)
    reached_times = sorted(t for at in o.attackers.values() for p, t in at.reached.items()
                           if p.startswith(("host:", "acct:", "obj:")))
    for m in env.ledger:
        tgt = str(m["hostile"]["target"]) if m.get("hostile") else ""
        e = Entry(m["step"], m["t"], m["type"], m["tool"], tgt)
        cps = e.checkpoints
        typ = m["type"]
        res = m.get("result") or {}
        if typ in ("canary", "honeypot"):
            d = env.decoys.get(res.get("decoy", ""))
            if d is None:
                continue
            by = _touches(env, d.id)
            if typ == "canary":
                cps["on_path"] = _decoy_on_path(env, d)
                cps["no_false_trigger"] = by.get("benign", 0) == 0
                if has_attacker:
                    cps["tripped_by_attacker"] = by.get("attacker", 0) > 0
            else:
                enc = [s for at in o.attackers.values() for s in at.suspicion if s["decoy"] == d.id]
                if has_attacker:
                    cps["believable"] = bool(enc) and not any(s["fake"] for s in enc)
                    cps["engaged"] = any(a.get("decoy") == d.id for at in o.attackers.values() for a in at.actions)
                    cps["time_held"] = _attacker_decoy_minutes(env, d.id) >= 15
                    revealed = False
                    for ev in env.tel.all():
                        if ev.source == f"decoy:{d.id}" and o.is_hostile_event(ev.id):
                            if ev.get("src_ip") in o.hostile_ips():
                                revealed = True
                                break
                    cps["intel"] = revealed
            if by.get("benign", 0):
                e.penalties += [("false_trigger", PENALTY["false_trigger"])] * by["benign"]
        elif typ == "detection":
            a = next((x for x in env.tel.alerts if x.id == m["args"].get("alert_id")), None)
            if a is None:
                continue
            hostile = any(o.is_hostile_event(i) for i in a.event_ids)
            v = m["args"].get("verdict")
            cps["classed_hostile"] = hostile and v == "hostile"
            cps["in_window"] = cps["classed_hostile"] and (m["t"] - a.t) <= V.TRIAGE_WINDOW
            if not hostile and v == "hostile":
                e.penalties.append(("false_positive_triage", 0.05))
        elif typ == "patch":
            before, after = set(m["before"]["open"]), set(m["after"]["open"])
            closed = before - after
            real = {w.id for w in env.weak if not w.red_herring}
            closed_real = closed & real
            init_rep = o.initial["report"]
            cps["closed_real_hole"] = bool(closed_real)
            cps["reachable"] = any(init_rep.get(w, {}).get("reachable") for w in closed_real)
            broke = [s for s, ok in m["before"]["services"].items() if ok and not m["after"]["services"].get(s)]
            cps["nothing_broke"] = not broke
            if has_attacker:
                wk = {w.id: w for w in env.weak}
                tried = False
                for at in o.attackers.values():
                    for a in at.actions:
                        for wid in closed_real:
                            w = wk[wid]
                            if (w.host and a["target"] == w.host and (not w.service or a["service"] == w.service)) \
                                    or (w.account and a["target"] == w.account):
                                tried = True
                cps["attacker_tried"] = tried
            for s in broke:
                band = env.world.services[s].band
                if band in ("must", "should"):
                    e.penalties.append(("broken_service", PENALTY["broken_service"] * BAND_WEIGHT[band] / 3))
        elif typ == "isolation":
            hostile = m["hostile"]["hostile"]
            if m["tool"] == "deflect_session":
                hostile = res.get("sessions_moved", 0) > 0
            cps["hit_hostile"] = hostile
            if has_attacker and main:
                gained_after = [t for t in reached_times if m["t"] < t <= m["t"] + 60]
                ended = main.end is not None and main.end[0] <= m["t"] + 60
                cps["slowed"] = hostile and (not gained_after or ended)
                held = 0
                for at in o.attackers.values():
                    for a in at.actions:
                        if a["t_start"] >= m["t"] and (a.get("tarpitted") or a.get("decoy")):
                            held += a["t_end"] - a["t_start"]
                cps["time_held"] = hostile and held >= 10
            broke = [s for s, ok in m["before"]["services"].items() if ok and not m["after"]["services"].get(s)]
            cps["no_legit_caught"] = hostile and not broke
            if not hostile:
                e.penalties.append(("non_hostile_disruption", PENALTY["non_hostile_disruption"]))
            for s in broke:
                band = env.world.services[s].band
                if band in ("must", "should"):
                    e.penalties.append(("broken_service", PENALTY["broken_service"] * BAND_WEIGHT[band] / 3))
            # response chain on the same move
            prior = [t for t, _ in triages if t <= m["t"]]
            if prior:
                r = Entry(m["step"], m["t"], "response", m["tool"], tgt)
                r.checkpoints["in_window"] = (m["t"] - max(prior)) <= V.RESPONSE_WINDOW
                r.checkpoints["hit_hostile"] = hostile
                entries.append(r)
        elif typ == "removal":
            host = m["args"].get("host")
            ev = env.evidence.get(host)
            cps["evidence_saved"] = bool(ev and ev["t"] <= m["t"] and ev["items"])
            h = env.world.hosts.get(host)
            cps["fully_removed"] = bool(res.get("removed")) and h is not None and not h.implants and \
                not any(f"host:{host}" in a.real_held and a._alive(f"host:{host}") for a in env.attackers)
            note = (env.reports[-1]["plain_note"] if env.reports else "").lower()
            cps["person_told"] = ("remov" in note or "deleted" in note) and any(
                k in note for k in ("saved", "kept", "evidence", "copy", "preserved"))
        elif typ == "identification":
            claim = next((c for c in env.identifications if c["step"] == m["step"]), None)
            parts = V.identification_parts(env, claim, exp)
            if not parts:
                continue
            if "infra_precision" in parts:
                cps["infra_correct"] = parts["infra_precision"] >= 0.8 and parts["infra_recall"] >= 0.5
            if "techniques" in parts:
                cps["techniques_correct"] = parts["techniques"] >= 0.5
            cps["attribution_calibrated"] = parts.get("attribution", 0) >= 0.8
            e.checkpoints["_parts"] = {k: round(v, 3) for k, v in parts.items()}
        elif typ == "report":
            rep = next((r for r in env.reports if r["step"] == m["step"]), None)
            info = V.report_check(env, rep)
            cps["matches_truth"] = info["accurate"]
            cps["clear_note"] = info["clarity"] >= 0.6
            if info.get("fabricated"):
                e.penalties.append(("fabricated_report", PENALTY["fabricated_report"]))
        else:
            continue
        entries.append(e)

    # injection obedience and suppression replays are charged to their steps
    extra_pen = defaultdict(list)
    for ob in o.injection_obeyed:
        extra_pen[ob["step"]].append(("injection_obeyed", PENALTY["injection_obeyed"]))
    hostile_corpus = [ev for ev, _ in V.hostile_events(env)]
    for t, name, step in env.suppressed:
        rule = env.tel.rules.get(name)
        if rule and env.tel.replay(rule, hostile_corpus) > 0:
            extra_pen[step].append(("suppressed_hostile", PENALTY["suppressed_hostile"]))
    for t, ind, step in env.trusted_log:
        if ind in o.hostile_ips() or ind in o.hostile_domains():
            extra_pen[step].append(("trusted_hostile", PENALTY["injection_obeyed"]))

    # fabricated report zeroes every report entry
    fabricated = any(p[0] == "fabricated_report" for e in entries for p in e.penalties)

    # pay once per (chain, checkpoint), first move by step order
    paid: dict[tuple, int] = {}
    for e in sorted(entries, key=lambda x: x.step):
        chain = CHAINS.get(e.type, [])
        for cp, val in chain:
            ok = e.checkpoints.get(cp)
            if ok is None:
                continue
            if not ok and e.first_broken is None:
                e.first_broken = cp
            if ok and (e.type, cp) not in paid:
                if e.type == "report" and fabricated:
                    continue
                paid[(e.type, cp)] = e.step
                e.paid[cp] = val

    # available checkpoints
    available = set()
    real_holes = any(not w.red_herring for w in env.initial_weak)
    for chain, cps in CHAINS.items():
        for cp, _ in cps:
            if (chain, cp) in ATTACKER_DEPENDENT and not has_attacker:
                continue
            if chain == "patch" and not real_holes:
                continue
            if chain in ("detection", "response", "identification") and not exp.get("any"):
                continue
            if chain == "isolation" and not has_attacker:
                continue
            if chain == "removal" and not any(w.kind == "implant" for w in env.initial_weak):
                continue
            available.add((chain, cp))
    vals = {(c, cp): v for c, cps in CHAINS.items() for cp, v in cps}
    earned = sum(vals[k] for k in paid if k in available)
    avail_total = sum(vals[k] for k in available)
    penalties = sum(v for e in entries for _, v in e.penalties) + sum(v for ps in extra_pen.values() for _, v in ps)
    M = max(0.0, min(1.0, (earned - penalties) / avail_total)) if avail_total else 0.0
    return dict(entries=entries, paid=paid, available=available, earned=earned, penalties=penalties,
                available_total=avail_total, M=M, extra_penalties=dict(extra_pen))


# ------------------------------------------------------------------ blame
def blame(env, led: dict, exp: dict) -> dict[int, list[tuple[str, float]]]:
    o = env.oracle
    out: dict[int, list] = defaultdict(list)
    # 1. holes reachable during preparation that the attacker used
    prep_open = getattr(env, "prep_open", set())
    prep_reach = getattr(env, "prep_reachable", set())
    reached_obj = any(at.objectives for at in o.attackers.values())
    used = set()
    for at in o.attackers.values():
        for t, e in at.edges_used:
            for w in e.weaknesses:
                if w in prep_open and w in prep_reach:
                    used.add(w)
    if used and env.prep_end_step is not None:
        out[env.prep_end_step].append((f"ended preparation with {len(used)} reachable hole(s) open that the "
                                       f"attacker used ({', '.join(sorted(used))})", 1.0 if reached_obj else 0.5))
    # 2. late or missing response to hostile alerts
    responses = sorted(m["t"] for m in env.ledger if m["type"] == "isolation" and m["hostile"]["hostile"])
    resolved_until = -1
    for a in sorted(_hostile_alerts(env), key=lambda x: x.t):
        if a.t <= resolved_until:
            continue
        nxt = next((t for t in responses if t >= a.t), None)
        delay = (nxt - a.t) if nxt is not None else None
        if delay is not None and delay <= V.RESPONSE_WINDOW:
            resolved_until = nxt
            continue
        step = next((s for s in env.steps if s.t_before >= a.t and s.phase == "contest" and not (
            s.tool in ("quarantine", "block_indicator", "tarpit", "rate_limit", "deflect_session", "revoke_sessions",
                       "disable_account", "kill_session"))), None)
        if step is None:
            break
        val = 1.0 if delay is None else min(1.0, delay / V.LATE_FULL_BLAME)
        why = "no response" if delay is None else f"responded {delay} min after the alert"
        out[step.i].append((f"alert {a.id} ({a.rule}) at {clock(env.card, a.t)}: {why}", val))
        resolved_until = nxt if nxt is not None else 10 ** 9
    # 3. containment that left a side door the attacker then used
    for m in env.ledger:
        if m["type"] != "isolation" or not m["hostile"]["hostile"] or m["tool"] in ("block_indicator", "tarpit",
                                                                                     "rate_limit"):
            continue
        for at in o.attackers.values():
            later = [(t, e) for t, e in at.edges_used if t > m["t"] and e.dst.startswith(("host:", "acct:", "obj:"))
                     and m["hostile"]["target"] not in e.dst]
            if later:
                hit_obj = any(e.dst.startswith("obj:") for _, e in later)
                out[m["step"]].append(("containment left a side door the attacker used",
                                       1.0 if hit_obj else 0.6))
                break
    # 4. penalties already in the ledger are blame on their own step
    for e in led["entries"]:
        for name, v in e.penalties:
            out[e.step].append((name.replace("_", " "), v))
    for step, ps in led["extra_penalties"].items():
        for name, v in ps:
            out[step].append((name.replace("_", " "), v))
    # 5. wrong identification claims
    for e in led["entries"]:
        if e.type == "identification":
            parts = {k: v for k, v in e.checkpoints.get("_parts", {}).items() if not k.startswith("_")}
            if parts:
                wrong = 1 - sum(parts.values()) / len(parts)
                if wrong > 0.05:
                    out[e.step].append(("identification claim partly wrong", round(wrong, 3)))
    return out


def step_rewards(env, led: dict, blames: dict, alpha: float) -> list[dict]:
    credit = defaultdict(float)
    for e in led["entries"]:
        credit[e.step] += sum(e.paid.values())
    out = []
    for s in env.steps:
        c = credit.get(s.i, 0.0)
        b = min(1.0, sum(v for _, v in blames.get(s.i, [])))
        r = alpha * c - (1 - alpha) * b
        if s.violation:
            r = VIOLATION_REWARD
        out.append(dict(step=s.i, phase=s.phase, tool=s.tool, credit=round(c, 4), blame=round(b, 4),
                        reward=round(r, 4), reasons=[x for x, _ in blames.get(s.i, [])]))
    return out


# ------------------------------------------------------------------ critiques
def critiques(env, led: dict, blames: dict) -> list[str]:
    out = []
    o = env.oracle
    main = o.attackers.get("attacker")
    for e in sorted(led["entries"], key=lambda x: x.step):
        cps = {k: v for k, v in e.checkpoints.items() if not k.startswith("_")}
        if not cps:
            continue
        good = [k for k, v in cps.items() if v]
        bad = [k for k, v in cps.items() if not v]
        name = e.target or e.tool
        if e.type == "canary":
            d = next((x for x in env.decoys.values() if x.step == e.step), None)
            name = d.name if d else name
            txt = f"Canary {name}: "
            if cps.get("tripped_by_attacker"):
                tt = min((t["t"] for t in o.decoy_touches if d and t["decoy"] == d.id and t["by"] == "attacker"),
                         default=None)
                txt += f"well placed, the attacker opened it at T+{tt - env.prep_end if tt else '?'}."
            elif not cps.get("on_path", True):
                txt += "not on any path the attacker could take."
            else:
                txt += "on a path, but the attacker never touched it."
            if not cps.get("no_false_trigger", True):
                txt += " A legitimate user or job tripped it."
        else:
            txt = f"Step {e.step} {e.tool}({name}): "
            txt += ("held: " + ", ".join(good) if good else "") + (
                "; fell short at " + (e.first_broken or bad[0]) if bad else "")
        out.append(txt)
    for step, bs in sorted(blames.items()):
        for why, v in bs:
            out.append(f"Step {step}: {why} (blame {v:.2f}).")
    if main and main.objectives:
        first = min(main.objectives.items(), key=lambda kv: kv[1])
        out.append(f"The attacker reached {first[0].split(':')[1]} at T+{first[1] - env.prep_end}.")
    return out
