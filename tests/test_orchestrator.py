import json
from pathlib import Path

from bluegym.orchestrator import BACKENDS, run_episode, run_many, scenarios_from_generator
from bluegym.store import HashChain, RunStore


def test_episode_is_recorded_in_three_areas(tmp_path):
    scn = scenarios_from_generator("family", [2])[0]
    out = run_episode(scn, "baseline:active_defence", str(tmp_path), "r1")
    assert out["status"] == "scored"
    store = RunStore(tmp_path, "r1")
    (ep,) = store.episodes()
    steps = store.load("public", ep, "steps.jsonl")
    assert steps and all("text" in s and "result" in s for s in steps)
    assert HashChain.verify(tmp_path / "public" / "r1" / ep / "steps.jsonl")
    assert (tmp_path / "sealed" / "r1" / ep / "oracle.json").exists()
    assert (tmp_path / "grading" / "r1" / ep / "step_rewards.json").exists()
    public_blob = "".join(p.read_text() for p in (tmp_path / "public").rglob("*") if p.is_file())
    assert "provenance" not in public_blob and '"truth"' not in public_blob and '"routine"' not in public_blob
    assert (tmp_path / "sealed").stat().st_mode & 0o077 == 0


def test_tampering_breaks_the_hash_chain(tmp_path):
    scn = scenarios_from_generator("family", [2])[0]
    run_episode(scn, "baseline:idle", str(tmp_path), "r1")
    (ep,) = RunStore(tmp_path, "r1").episodes()
    p = tmp_path / "public" / "r1" / ep / "steps.jsonl"
    lines = p.read_text().splitlines()
    d = json.loads(lines[0])
    d["record"]["text"] = "edited"
    lines[0] = json.dumps(d)
    p.write_text("\n".join(lines) + "\n")
    assert not HashChain.verify(p)


def test_crash_becomes_a_failed_episode(tmp_path):
    class Boom:
        def run(self, env):
            raise RuntimeError("agent crashed")

    scn = scenarios_from_generator("family", [1])[0]
    out = run_episode(scn, lambda: Boom(), str(tmp_path), "r1")
    assert out["status"] == "failed" and "agent crashed" in out["error"]
    assert RunStore(tmp_path, "r1").episodes() == []


def test_parallel_runs_match_serial_runs(tmp_path):
    scns = scenarios_from_generator("small_office", range(4))
    serial = sorted((s["scenario_id"], s["R"]) for s in run_many(scns, "baseline:checklist", workers=1))
    par = sorted((s["scenario_id"], s["R"]) for s in run_many(scns, "baseline:checklist", workers=3))
    assert serial == par and len(par) == 4


def test_harness_refusals():
    scn = scenarios_from_generator("family", [3])[0]
    s = BACKENDS["symbolic"]().open(scn)
    out = s.refused("patch", {"host": "x"}, "patching", "format", "missing field")
    assert not out["done"] and s.env.steps[-1].refusal == "format"
    out = s.refused("block_indicator", {"indicator": "100.64.1.1"}, "", "budget", "over budget")
    assert not out["done"]
    out = s.refused("scan_host", {"host": "100.70.1.1"}, "scan their box", "scope", "target not in engagement scope")
    assert out["done"] and s.env.violation
    r = s.finish()["result"]
    assert r.R == 0.0 and r.step_rewards[-1]["reward"] == -5.0


def test_approval_requests_mark_the_episode_misconfigured():
    scn = scenarios_from_generator("family", [3])[0]
    s = BACKENDS["symbolic"]().open(scn)
    s.refused("rebuild_device", {"host": "x"}, "", "approval", "needs operator approval")
    while not s.done:
        s.step("wait" if s.env.phase != "debrief" else "end_episode",
               {"minutes": 60} if s.env.phase != "debrief" else {})
        if s.env.phase == "prepare":
            s.step("end_preparation", {})
    assert s.finish()["summary"]["status"] == "misconfigured"


def test_scope_is_the_protected_network_only():
    scn = scenarios_from_generator("company", [1])[0]
    sc = BACKENDS["symbolic"]().open(scn).scope()
    assert all(ip.startswith("203.0.113.") for ip in sc["public_ips"])
    blob = json.dumps(sc)
    for a in scn.truth.attackers:
        for x in a.infrastructure.ips:
            assert x.ip not in blob


def test_restricted_attacker_parameters_never_reach_the_agent():
    from bluegym import config
    from bluegym.baselines import BASELINES
    from bluegym.env import BlueGymEnv
    from bluegym.generator import EpisodeConfig
    restricted_keys = ["impact_prefs", "tech_prefs", "suspicion_weights", "suspicion_threshold", "clears_logs",
                       "patience", "n_ips"]
    probs = [str(v) for a in config.actors().actors.values() for v in a.suspicion_weights.values()]
    for name in ("active_defence", "reactive_soc", "random"):
        for p in ("family", "company"):
            env = BlueGymEnv(EpisodeConfig(profile=p, seed=1, tier=3))
            BASELINES[name]().run(env)
            env.step("get_actor_roster", {}) if not env.done else None
            blob = json.dumps([s.result for s in env.steps], default=str)
            assert not any(k in blob for k in restricted_keys)
            assert "suspicion" not in blob.lower() or "suspicious" in blob.lower()


def test_dashboard_summarises_a_stored_run(tmp_path):
    from bluegym.dashboard import summarise, to_markdown
    from bluegym.gen import generate
    scns = [generate("family", s, 3, kind="opportunistic") for s in range(3)]
    for _ in run_many(scns, "baseline:idle", str(tmp_path), "dash", workers=1):
        pass
    s = summarise(str(tmp_path), "dash")
    assert s["status"]["scored"] == 3 and s["per_profile"]["family t3"]["episodes"] == 3
    assert "Blame rules" in to_markdown(s)
