"""Reasoning export for pretraining data (functional spec R3).

Builds chat-style transcripts from the gym's own recordings: the briefing, then for every step the model's text
and reasoning with its tool call, then the tool result as data. Filters by score, profile, tier, status and
violations. Never includes sealed material.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator, Optional

from ..store import RunStore


def transcripts(root: str, run: str, *, min_r: Optional[float] = None, profiles=None, tiers=None,
                include_violations: bool = False, include_refused: bool = True) -> Iterator[dict]:
    st = RunStore(root, run)
    for ep in st.episodes():
        res = st.load("grading", ep, "result.json")
        if res.get("status") != "scored":
            continue
        if min_r is not None and res["R"] < min_r:
            continue
        if profiles and res["profile"] not in profiles:
            continue
        if tiers and res["tier"] not in tiers:
            continue
        if res.get("violation") and not include_violations:
            continue
        try:
            brief = st.load("public", ep, "briefing.json")["briefing"]
        except FileNotFoundError:
            brief = ""
        rewards = {r["step"]: r for r in st.load("grading", ep, "step_rewards.json")}
        msgs = [{"role": "user", "content": brief}]
        for s in st.load("public", ep, "steps.jsonl"):
            if s.get("refusal") and s["refusal"] != "format" and not include_refused:
                continue
            msgs.append({"role": "assistant", "content": s.get("text", ""), "reasoning": s.get("reasoning", ""),
                         "tool_call": {"name": s["tool"], "arguments": s["args"]},
                         "step": s["step"], "step_reward": rewards.get(s["step"], {}).get("reward")})
            msgs.append({"role": "tool", "name": s["tool"], "content": json.dumps(s.get("result"), default=str),
                         "untrusted": True})
        yield dict(episode=ep, profile=res["profile"], tier=res["tier"], R=res["R"], M=res["M"], messages=msgs)


def write(root: str, run: str, out: str, **filters) -> int:
    n = 0
    with open(out, "w") as f:
        for t in transcripts(root, run, **filters):
            f.write(json.dumps(t) + "\n")
            n += 1
    return n
