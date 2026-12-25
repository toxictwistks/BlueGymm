"""Turning verified episodes into a training signal.

Each step's reward weights only that step's tokens, with no baseline:

    L = - sum_s r_s * sum_{x in s} log pi(x | context)

The model is updated once per batch of finished episodes, never during one.
The same signal works without gradients: keep high-reward steps as
fine-tuning examples and low-reward steps as negatives.
"""
from __future__ import annotations

import json
from typing import Iterable, Optional, Sequence


def step_records(env, result, transcript: Optional[list] = None, episode_id: str = "") -> list[dict]:
    """One record per step: what the model wrote, the tool call, and its reward.

    `transcript` is the agent's message list (agents/llm.py); when given, each record carries the prompt
    context the model saw before writing the step, so it can be replayed for training.
    """
    rewards = {r["step"]: r for r in result.step_rewards}
    out = []
    ctx_index = {}
    if transcript:
        k = 0
        for i, m in enumerate(transcript):
            if m.get("role") == "assistant":
                ctx_index[k] = i
                k += 1
    for s in env.steps:
        r = rewards.get(s.i, {})
        rec = dict(episode=episode_id or f"{env.card.id}-{env.cfg.seed}-t{env.tier.level}", step=s.i, phase=s.phase,
                   text=s.text, tool=s.tool, args=s.args, reward=r.get("reward", 0.0), credit=r.get("credit", 0.0),
                   blame=r.get("blame", 0.0), reasons=r.get("reasons", []), violation=s.violation)
        if transcript and s.i in ctx_index:
            rec["context"] = transcript[:ctx_index[s.i]]
            rec["completion"] = transcript[ctx_index[s.i]]
        out.append(rec)
    return out


def write_jsonl(path: str, records: Iterable[dict]):
    with open(path, "w") as f:
        for r in records:
            f.write(json.dumps(r, default=str) + "\n")


def split_for_sft(records: Sequence[dict], hi: float = 0.05, lo: float = -0.05) -> tuple[list, list]:
    """High-reward steps as positives, low-reward steps as negatives (steps near zero are dropped)."""
    pos = [r for r in records if r["reward"] >= hi]
    neg = [r for r in records if r["reward"] <= lo]
    return pos, neg


def token_weights(step_token_counts: Sequence[int], rewards: Sequence[float]) -> list[float]:
    """Per-token weights for a flattened transcript: every token of step s gets r_s."""
    w = []
    for n, r in zip(step_token_counts, rewards):
        w += [float(r)] * int(n)
    return w


def stepwise_loss(step_logprobs: Sequence[Sequence[float]], rewards: Sequence[float]) -> float:
    """Pure-Python value of L for a batch (sum over steps of r_s * sum of that step's token log-probs, negated)."""
    return -sum(r * sum(lp) for lp, r in zip(step_logprobs, rewards))


def torch_stepwise_loss(logprobs, step_ids, rewards):
    """PyTorch version. logprobs: [T] token log-probs of generated tokens; step_ids: [T] long tensor mapping each
    token to its step index (-1 for tool-result/context tokens, which get no reward); rewards: [S] per-step rewards.
    """
    import torch  # optional dependency
    mask = step_ids >= 0
    r = torch.zeros_like(logprobs)
    r[mask] = rewards[step_ids[mask]].to(logprobs.dtype)
    return -(r * logprobs).sum()
