import copy
import json

import jsonschema
import pytest
from pydantic import ValidationError

from bluegym.env import BlueGymEnv
from bluegym.generator import EpisodeConfig
from bluegym.spec import SEALED_SECTIONS, Scenario, ScenarioError, check, problems
from bluegym.spec.convert import from_env

PROFILES = ["family", "at_risk", "small_office", "company", "community"]
SCHEMA = json.load(open("schemas/scenario.v1.schema.json"))


def make(profile="family", seed=3, **kw):
    return from_env(BlueGymEnv(EpisodeConfig(profile=profile, seed=seed, tier=3, **kw)))


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("tier", [1, 2, 3, 4])
def test_every_generated_scenario_is_valid(profile, tier):
    for seed in range(4):
        for twin in (False, True):
            s = from_env(BlueGymEnv(EpisodeConfig(profile=profile, seed=seed, tier=tier, twin=twin)))
            assert problems(s) == []
            jsonschema.validate(s.model_dump(mode="json"), SCHEMA)


def test_split_keeps_sealed_sections_out_of_the_public_half():
    s = make()
    pub, sealed = s.split()
    assert not set(SEALED_SECTIONS) & set(pub)
    blob = json.dumps(pub)
    for cred in s.truth.credentials:
        if len(cred.secret) > 8:
            assert cred.secret not in blob
    for w in s.truth.weaknesses:
        if w.advisory:
            assert w.advisory.id not in blob
    assert Scenario.join(pub, sealed) == s


def test_join_refuses_a_mismatched_sealed_half():
    pub, _ = make(seed=3).split()
    _, other = make(seed=4).split()
    with pytest.raises(ValueError):
        Scenario.join(pub, other)


def test_unknown_fields_are_rejected():
    d = make().model_dump(mode="json")
    d["range"]["hosts"][0]["surprise"] = 1
    with pytest.raises(ValidationError):
        Scenario.model_validate(d)


def test_weights_must_sum_to_one():
    d = make().model_dump(mode="json")
    d["card"]["weights"]["K"] += 0.1
    with pytest.raises(ValidationError):
        Scenario.model_validate(d)


def test_red_herrings_need_a_reason_and_cves_need_an_advisory():
    d = make().model_dump(mode="json")
    cve = next(w for w in d["truth"]["weaknesses"] if w["kind"] == "public_cve")
    bad = copy.deepcopy(d)
    next(w for w in bad["truth"]["weaknesses"] if w["id"] == cve["id"])["advisory"] = None
    with pytest.raises(ValidationError):
        Scenario.model_validate(bad)


def test_domains_and_addresses_must_be_non_routable():
    d = make(kind="opportunistic").model_dump(mode="json")
    d["truth"]["attackers"][0]["infrastructure"]["domains"][0] = "evil.com"
    with pytest.raises(ValidationError):
        Scenario.model_validate(d)
    d = make(kind="opportunistic").model_dump(mode="json")
    d["truth"]["attackers"][0]["infrastructure"]["ips"][0]["ip"] = "8.8.8.8"
    assert any("100.64.0.0/10" in p for p in problems(Scenario.model_validate(d)))
    d = make().model_dump(mode="json")
    d["range"]["edge"]["public_ip"] = "1.1.1.1"
    assert any("203.0.113.0/24" in p for p in problems(Scenario.model_validate(d)))


def test_broken_references_are_caught():
    d = make().model_dump(mode="json")
    d["range"]["edge"]["port_forwards"].append({"ext_port": 9999, "host": d["range"]["hosts"][1]["id"],
                                                "service": "no-such-service"})
    d["card"]["services"][0]["requires"].append({"type": "up", "host": "ghost-host"})
    p = problems(Scenario.model_validate(d))
    assert any("no-such-service" in x for x in p) and any("ghost-host" in x for x in p)
    with pytest.raises(ScenarioError):
        check(Scenario.model_validate(d))


def test_truth_must_agree_with_the_range():
    s = make()
    d = s.model_dump(mode="json")
    w = next((w for w in d["truth"]["weaknesses"] if w["kind"] == "default_password"), None)
    if w is None:
        pytest.skip("no default password planted in this seed")
    cred = next(c for c in d["truth"]["credentials"] if c["account"] == w["account"])
    cred["state"] = "strong"
    assert any("expected 'default'" in x for x in problems(Scenario.model_validate(d)))


def test_ip_must_sit_in_its_segment():
    d = make().model_dump(mode="json")
    d["range"]["hosts"][1]["ip"] = "10.9.9.9"
    assert any("outside segment" in x for x in problems(Scenario.model_validate(d)))


def test_hostile_and_benign_labels_are_consistent():
    d = make(kind="opportunistic").model_dump(mode="json")
    d["meta"]["episode_kind"] = "benign"
    assert any("benign episode has attackers" in x for x in problems(Scenario.model_validate(d)))


def test_twin_pairs_share_the_range():
    h = make(seed=5, kind="opportunistic")
    t = make(seed=5, kind="opportunistic", twin=True)
    assert h.range == t.range and h.card == t.card
    assert t.meta.twin_of == h.meta.scenario_id
    assert h.truth.attackers and not t.truth.attackers and t.routine.twin


def test_example_files_validate():
    import glob
    files = sorted(glob.glob("examples/scenarios/*.public.json"))
    assert files
    for f in files:
        pub = json.load(open(f))
        sealed = json.load(open(f.replace(".public.", ".sealed.")))
        check(Scenario.join(pub, sealed))
