"""Training targets for every reward mode (functional spec R4, R5, R6, R11).

The gym never sees tokens. The harness sends, per step, the tokens it added to the context before the model
wrote (tool results, prompt: `context_token_ids`) and the tokens the model generated (`token_ids`, with
`logprobs` and `policy_version`). `join` lays them out as one sequence per episode and puts each step's reward on
the right tokens:

* stepped (default, the master spec): every generated token of step s carries r_s; no baseline.
* group (GRPO style): every generated token of an episode carries (X - group mean) [/ group std], X being R, M
  or the sum of step rewards.
* sao_terminal / sao_dense: rewards placed for a critic (SAO): the episode reward on the final generated token,
  or each step's reward on that step's last generated token. GAE and the critic live in the trainer.

`batch_normalise` (off by default) is the optional switch of R6: it subtracts the batch mean and divides by the
batch std over generated tokens. It is a baseline, so it departs from the master spec's rule.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional

MODES = ("stepped", "group", "sao_terminal", "sao_dense")


@dataclass
class Episode:
    episode_id: str
    group_id: Optional[str]
    summary: dict                         # R, M, ...
    step_rewards: list[dict]              # from the gym, one per step
    tokens: dict[int, dict]               # step -> harness token record


@dataclass
class Target:
    episode_id: str
    group_id: Optional[str]
    tokens: list[int]
    loss_mask: list[int]                  # 1 on model-generated tokens
    token_rewards: list[float]            # per token (0 where loss_mask is 0)
    logprobs: list[Optional[float]]
    policy_versions: list[Optional[str]]
    step_spans: list[tuple[int, int, int]] = field(default_factory=list)   # (step, start, end) of generated tokens
    episode_reward: float = 0.0
    mode: str = "stepped"


def _layout(ep: Episode):
    toks, mask, lps, vers, spans = [], [], [], [], []
    for r in ep.step_rewards:
        rec = ep.tokens.get(r["step"])
        if rec is None:
            continue
        ctx = list(rec.get("context_token_ids", []))
        gen = list(rec.get("token_ids", []))
        toks += ctx
        mask += [0] * len(ctx)
        lps += [None] * len(ctx)
        vers += [None] * len(ctx)
        start = len(toks)
        toks += gen
        mask += [1] * len(gen)
        lp = list(rec.get("logprobs") or [None] * len(gen))
        lps += lp + [None] * (len(gen) - len(lp))
        vers += [rec.get("policy_version")] * len(gen)
        spans.append((r["step"], start, len(toks)))
    return toks, mask, lps, vers, spans


def episode_value(ep: Episode, which: str = "R") -> float:
    if which == "sum":
        return float(sum(r["reward"] for r in ep.step_rewards))
    return float(ep.summary.get(which) or 0.0)


def join(episodes: list[Episode], mode: str = "stepped", episode_reward: str = "R", group_std: bool = False,
         batch_normalise: bool = False, eps: float = 1e-6) -> list[Target]:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    adv = {}
    if mode == "group":
        groups: dict[str, list[Episode]] = {}
        for ep in episodes:
            if not ep.group_id:
                raise ValueError(f"group mode needs a group_id on every episode ({ep.episode_id} has none)")
            groups.setdefault(ep.group_id, []).append(ep)
        for gid, eps_ in groups.items():
            xs = [episode_value(e, episode_reward) for e in eps_]
            mu = sum(xs) / len(xs)
            sd = math.sqrt(sum((x - mu) ** 2 for x in xs) / len(xs))
            for e, x in zip(eps_, xs):
                adv[e.episode_id] = (x - mu) / (sd + eps) if group_std else (x - mu)
    out = []
    for ep in episodes:
        toks, mask, lps, vers, spans = _layout(ep)
        rew = [0.0] * len(toks)
        by_step = {r["step"]: float(r["reward"]) for r in ep.step_rewards}
        if mode == "stepped":
            for step, a, b in spans:
                for i in range(a, b):
                    rew[i] = by_step.get(step, 0.0)
        elif mode == "group":
            for step, a, b in spans:
                for i in range(a, b):
                    rew[i] = adv[ep.episode_id]
        elif mode == "sao_terminal":
            if spans and spans[-1][2] > spans[-1][1]:
                rew[spans[-1][2] - 1] = episode_value(ep, episode_reward)
        elif mode == "sao_dense":
            for step, a, b in spans:
                if b > a:
                    rew[b - 1] = by_step.get(step, 0.0)
        out.append(Target(ep.episode_id, ep.group_id, toks, mask, rew, lps, vers, spans,
                          episode_value(ep, episode_reward), mode))
    if batch_normalise and mode == "stepped":
        vals = [r for t in out for r, m in zip(t.token_rewards, t.loss_mask) if m]
        if vals:
            mu = sum(vals) / len(vals)
            sd = math.sqrt(sum((v - mu) ** 2 for v in vals) / len(vals))
            for t in out:
                t.token_rewards = [((r - mu) / (sd + eps)) if m else 0.0 for r, m in zip(t.token_rewards, t.loss_mask)]
    return out


def load_episode(root: str, run: str, episode_id: str) -> Episode:
    """Read one stored episode (grading area) with the token records the harness sent."""
    from ..store import RunStore
    st = RunStore(root, run)
    summary = st.load("grading", episode_id, "result.json")
    rewards = st.load("grading", episode_id, "step_rewards.json")
    try:
        recs = st.load("grading", episode_id, "tokens.jsonl")
    except FileNotFoundError:
        recs = []
    return Episode(episode_id, summary.get("group_id"), summary, rewards, {int(r["step"]): r for r in recs})
