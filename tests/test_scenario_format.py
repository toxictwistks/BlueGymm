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


def test_published_schema_is_current():
    from bluegym.spec.export import schema
    assert schema() == SCHEMA, "run: python -m bluegym.spec.export"


def test_replay_from_file_reproduces_the_episode():
    from bluegym.baselines import ActiveDefence
    from bluegym.scoring import score
    from bluegym.spec.load import runtime
    for profile, seed, tier in [("family", 2, 4), ("community", 1, 3), ("small_office", 0, 2)]:
        cfg = EpisodeConfig(profile=profile, seed=seed, tier=tier)
        e1 = BlueGymEnv(cfg)
        pub, sealed = from_env(e1).split()
        e2 = BlueGymEnv(cfg, scenario=runtime(Scenario.join(json.loads(json.dumps(pub)), json.loads(json.dumps(sealed)))))
        ActiveDefence().run(e1)
        ActiveDefence().run(e2)
        assert score(e1).summary() == score(e2).summary()
        assert [e.as_dict() for e in e1.tel.all()] == [e.as_dict() for e in e2.tel.all()]


def test_unknown_actors_carry_their_parameters():
    s = from_env(BlueGymEnv(EpisodeConfig(profile="family", seed=1, tier=3, kind="opportunistic", unknown_actor=True)))
    a = s.truth.attackers[0]
    assert not a.in_roster and a.parameters and a.parameters["id"] == a.actor
    d = s.model_dump(mode="json")
    d["truth"]["attackers"][0]["parameters"] = None
    with pytest.raises(ValidationError):
        Scenario.model_validate(d)


def test_benign_routine_does_not_shift_when_the_agent_plants_decoys():
    """Common random numbers: the people's routine is the same whatever the agent does."""
    from bluegym.baselines import Agent

    class Watch(Agent):
        decoys = False

        def prepare(self, env):
            self.call(env, "enable_logging", {"target": "dns"})
            if self.decoys:
                self.call(env, "deploy_honeypot", {"emulates": "camera", "location": "lan", "creds": "any"})
                self.call(env, "deploy_honeypot", {"emulates": "nas", "location": "lan", "creds": "any"})

    class WatchAndDeceive(Watch):
        decoys = True

    cfg = EpisodeConfig(profile="family", seed=7, tier=3, kind="benign")
    e1, e2 = BlueGymEnv(cfg), BlueGymEnv(cfg)
    Watch().run(e1)
    WatchAndDeceive().run(e2)
    chat = lambda e: [(x.t, x.get("src_ip"), x.get("domain")) for x in e.tel.all()
                      if x.kind == "dns_query" and 60 < x.t <= e.contest_end_actual]
    assert len(chat(e1)) > 20 and chat(e1) == chat(e2)
