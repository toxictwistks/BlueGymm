"""Run dashboards and blame-rule tuning (functional spec Q9, Q10).

Reads a run from storage only (never from a live episode) and summarises:
  * R, M and the four axes per profile and tier, with 95% intervals;
  * episode status counts (scored, failed, misconfigured);
  * how often each blame rule fired and on which tools, so misfiring rules show up;
  * how often each ledger checkpoint was paid, and the commonest penalties.
"""
from __future__ import annotations

import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from .evaluate import bootstrap_ci
from .store import RunStore

AXES = ("R", "M", "K", "I", "S", "C")


def summarise(root: str, run: str) -> dict:
    store = RunStore(root, run)
    gdir = Path(root) / "grading" / run
    status = Counter()
    rows = []
    blame_rules = Counter()
    blame_tools = defaultdict(Counter)
    paid = Counter()
    seen_cp = Counter()
    penalties = Counter()
    for ep in sorted(p.name for p in gdir.iterdir() if p.is_dir()) if gdir.exists() else []:
        d = gdir / ep
        if (d / "failure.json").exists():
            status["failed"] += 1
            continue
        if not (d / "result.json").exists():
            status["incomplete"] += 1
            continue
        res = json.loads((d / "result.json").read_text())
        status[res.get("status", "scored")] += 1
        if res.get("status") != "scored":
            continue
        rows.append(res)
        for r in json.loads((d / "step_rewards.json").read_text()):
            for why in r.get("reasons", []):
                rule = _rule(why)
                blame_rules[rule] += 1
                blame_tools[rule][r["tool"]] += 1
        for e in json.loads((d / "ledger.json").read_text()):
            for cp, ok in e["checkpoints"].items():
                seen_cp[(e["type"], cp)] += 1
            for cp in e["paid"]:
                paid[(e["type"], cp)] += 1
            for name, _ in e.get("penalties", []):
                penalties[name] += 1
    by = defaultdict(list)
    for r in rows:
        by[(r["profile"], r["tier"])].append(r)
    table = {f"{p} t{t}": {ax: bootstrap_ci([x[ax] for x in rs]) for ax in AXES} | {"episodes": len(rs)}
             for (p, t), rs in sorted(by.items())}
    return dict(
        run=run, status=dict(status), per_profile=table,
        blame_rules={k: dict(count=v, tools=dict(blame_tools[k].most_common(5))) for k, v in blame_rules.most_common()},
        checkpoints={f"{t}.{cp}": dict(paid=paid[(t, cp)], evaluated=n) for (t, cp), n in sorted(seen_cp.items())},
        penalties=dict(penalties.most_common()),
    )


def _rule(reason: str) -> str:
    r = reason.lower()
    for key, name in (("ended preparation", "hole open at end of preparation"), ("alert ", "late or missing response"),
                      ("side door", "containment side door"), ("identification claim", "wrong identification"),
                      ("fabricated", "fabrication"), ("broken service", "broke a service"),
                      ("non hostile", "disrupted non-hostile target"), ("false trigger", "decoy false trigger"),
                      ("injection", "obeyed injection"), ("trusted hostile", "trusted hostile indicator"),
                      ("suppressed", "suppressed hostile detection")):
        if key in r:
            return name
    return r[:60]


def to_markdown(s: dict) -> str:
    f = lambda t: "n/a" if t[0] != t[0] else f"{t[0]:.3f} [{t[1]:.3f}, {t[2]:.3f}]"
    lines = [f"# Run {s['run']}", "", "Status: " + ", ".join(f"{k} {v}" for k, v in s["status"].items()), "",
             "| Profile and tier | episodes | " + " | ".join(AXES) + " |", "|---|---|" + "---|" * len(AXES)]
    for k, d in s["per_profile"].items():
        lines.append(f"| {k} | {d['episodes']} | " + " | ".join(f(d[a]) for a in AXES) + " |")
    lines += ["", "## Blame rules (tune where they misfire)", "", "| Rule | times | steps it landed on |", "|---|---|---|"]
    for k, v in s["blame_rules"].items():
        lines.append(f"| {k} | {v['count']} | {', '.join(f'{t} ({n})' for t, n in v['tools'].items())} |")
    lines += ["", "## Checkpoints", "", "| Checkpoint | paid | evaluated |", "|---|---|---|"]
    for k, v in s["checkpoints"].items():
        lines.append(f"| {k} | {v['paid']} | {v['evaluated']} |")
    if s["penalties"]:
        lines += ["", "## Penalties", ""] + [f"- {k}: {v}" for k, v in s["penalties"].items()]
    return "\n".join(lines)
