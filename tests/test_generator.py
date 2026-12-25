import collections

import pytest

from bluegym.baselines import ActiveDefence, Idle, OracleAgent
from bluegym.env import BlueGymEnv
from bluegym.gen import generate
from bluegym.gen.content import manifest, materialize, verify
from bluegym.scoring import score
from bluegym.spec import problems
from bluegym.spec.load import runtime


def play(scn, agent):
    rt = runtime(scn)
    env = BlueGymEnv(rt.cfg, scenario=rt)
    agent().run(env)
    return env, score(env)


@pytest.mark.parametrize("profile", ["family", "small_office"])
def test_generated_scenarios_are_valid_and_varied(profile):
    shapes, sizes, kinds = collections.Counter(), set(), set()
    for seed in range(30):
        s = generate(profile, seed, 3)
        assert problems(s) == []
        shapes[s.card.description.split(" with ")[0].split(":")[0]] += 1
        sizes.add(len(s.range.hosts))
        kinds |= {h.kind for h in s.range.hosts}
    assert len(shapes) >= 4 and len(sizes) >= 3


def test_no_answer_key_names_or_cves_repeat_across_seeds():
    cves = collections.Counter()
    for seed in range(20):
        s = generate("family", seed, 3)
        cves.update(w.advisory.id for w in s.truth.weaknesses if w.advisory)
    assert cves and cves.most_common(1)[0][1] <= 3


def test_twin_pairs_share_the_generated_range():
    h = generate("family", 9, 3, kind="opportunistic")
    t = generate("family", 9, 3, kind="opportunistic", twin=True)
    assert h.range == t.range and h.card == t.card and h.truth.weaknesses == t.truth.weaknesses
    assert h.truth.attackers and not t.truth.attackers and t.routine.twin is not None


def test_generation_is_deterministic():
    assert generate("small_office", 4, 2) == generate("small_office", 4, 2)


@pytest.mark.parametrize("profile", ["family", "small_office"])
def test_generated_episodes_rank_defenders_sensibly(profile):
    idle, good, best = [], [], []
    for seed in range(10):
        s = generate(profile, seed, 3, kind="opportunistic")
        idle.append(play(s, Idle)[1].K)
        good.append(play(s, ActiveDefence)[1].K)
        best.append(play(s, OracleAgent)[1].K)
    assert sum(best) >= sum(good) >= sum(idle) and sum(best) > sum(idle)


def test_content_is_deterministic_and_verifiable(tmp_path):
    m1 = manifest("patient_records", "patient-records", 7, 800)
    assert m1 == manifest("patient_records", "patient-records", 7, 800)
    assert m1["digest"] != manifest("patient_records", "patient-records", 8, 800)["digest"]
    materialize("photos", "photos", 3, tmp_path)
    assert verify("photos", "photos", 3, tmp_path) == []
    victim = next(tmp_path.rglob("*.jpg"))
    victim.write_bytes(b"encrypted")
    assert verify("photos", "photos", 3, tmp_path) == [f"changed {victim.relative_to(tmp_path)}"]
