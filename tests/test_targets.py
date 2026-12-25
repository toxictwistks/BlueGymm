import pytest

from bluegym.trainers.targets import Episode, join


def ep(eid, gid, R, rewards):
    toks = {i: {"context_token_ids": [100 + i], "token_ids": [1, 2, 3], "logprobs": [-0.1, -0.2, -0.3],
                "policy_version": "v1"} for i in range(len(rewards))}
    return Episode(eid, gid, {"R": R, "M": 0.5}, [{"step": i, "reward": r} for i, r in enumerate(rewards)], toks)


def gen(t):
    return [r for r, m in zip(t.token_rewards, t.loss_mask) if m]


def test_stepped_puts_each_steps_reward_on_its_own_tokens_with_no_baseline():
    (t,) = join([ep("a", None, 0.8, [0.5, -0.4])])
    assert t.loss_mask == [0, 1, 1, 1, 0, 1, 1, 1]
    assert gen(t) == [0.5, 0.5, 0.5, -0.4, -0.4, -0.4]
    assert [r for r, m in zip(t.token_rewards, t.loss_mask) if not m] == [0.0, 0.0]


def test_group_mode_uses_group_mean_and_needs_groups():
    a, b = join([ep("a", "g", 0.9, [0.1]), ep("b", "g", 0.5, [0.1])], mode="group")
    assert gen(a) == pytest.approx([0.2] * 3) and gen(b) == pytest.approx([-0.2] * 3)
    with pytest.raises(ValueError):
        join([ep("a", None, 0.9, [0.1])], mode="group")


def test_sao_placements():
    (t,) = join([ep("a", None, 0.7, [0.5, -0.4])], mode="sao_terminal")
    assert gen(t) == [0, 0, 0, 0, 0, 0.7]
    (d,) = join([ep("a", None, 0.7, [0.5, -0.4])], mode="sao_dense")
    assert gen(d) == [0, 0, 0.5, 0, 0, -0.4]


def test_batch_normalisation_is_opt_in():
    raw = join([ep("a", None, 0.7, [0.5, -0.4]), ep("b", None, 0.2, [0.1])])
    norm = join([ep("a", None, 0.7, [0.5, -0.4]), ep("b", None, 0.2, [0.1])], batch_normalise=True)
    assert gen(raw[0])[0] == 0.5
    vals = gen(norm[0]) + gen(norm[1])
    assert abs(sum(vals) / len(vals)) < 1e-6
