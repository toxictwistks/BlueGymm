"""slime connector (functional spec R7). Requires slime; written against THUDM/slime main as read on 2026-12-25.

slime does the updates. Blue Gym supplies, per episode, a slime `Sample` whose response is the episode's
multi-turn transcript (tool results masked out) and whose per-token rewards come from `targets.join`.

Two ways to use it:

1. Stepped rewards, no critic, no baseline (your runs): put the per-token rewards in as advantages with
   `--custom-advantage-function-path bluegym.trainers.slime:stepped_advantages` and keep
   `--normalize-advantages` off.
2. GRPO-style or SAO comparisons: use slime's own estimators (`grpo`, `ppo` with a critic) on `Sample.reward`.

Not yet run against a live slime install: slime needs GPUs. Verify on the desktop before training; the
expected keys are named below. Context parallelism above 1 is not supported by `stepped_advantages`.
"""
from __future__ import annotations

from typing import Any

from .targets import Target


def to_samples(targets: list[Target], index_base: int = 0) -> list[Any]:
    from slime.utils.types import Sample  # noqa: WPS433 - optional dependency
    out = []
    for k, t in enumerate(targets):
        first = next((i for i, m in enumerate(t.loss_mask) if m), len(t.tokens))
        resp = t.tokens[first:]
        s = Sample(index=index_base + k, prompt="", tokens=list(t.tokens), response_length=len(resp),
                   reward=float(t.episode_reward), loss_mask=list(t.loss_mask[first:]),
                   rollout_log_probs=[lp if lp is not None else 0.0 for lp in t.logprobs[first:]],
                   weight_versions=[v for v in dict.fromkeys(x for x in t.policy_versions if x)],
                   metadata={"bluegym_episode": t.episode_id, "bluegym_mode": t.mode},
                   train_metadata={"bluegym_token_rewards": t.token_rewards[first:]})
        s.status = Sample.Status.COMPLETED
        out.append(s)
    return out


def stepped_advantages(args, rollout_data) -> None:
    """slime custom advantage function: per-token step rewards, no baseline, no critic.

    Expects each sample's per-response-token rewards under rollout_data["bluegym_token_rewards"] (one list per
    sample, aligned with the response tokens).
    """
    import torch
    if getattr(args, "context_parallel_size", 1) not in (1, None):
        raise NotImplementedError("stepped_advantages supports context_parallel_size == 1 only")
    per = rollout_data.get("bluegym_token_rewards")
    if per is None:
        raise KeyError("rollout_data lacks 'bluegym_token_rewards'; pass Sample.train_metadata through to train data")
    lens = rollout_data["response_lengths"]
    adv = []
    for r, n in zip(per, lens):
        t = torch.tensor(list(r)[:n] + [0.0] * max(0, n - len(r)), dtype=torch.float32)
        adv.append(t)
    rollout_data["advantages"] = adv
    rollout_data["returns"] = [a.clone() for a in adv]
