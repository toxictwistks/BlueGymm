import threading

from starlette.testclient import TestClient

from bluegym.server import Gym

H = {"authorization": "Bearer t0k"}


def client(tmp_path, **kw):
    g = Gym(str(tmp_path), token="t0k", **kw)
    return g, TestClient(g.app())


def play(c, eid, steps):
    n = 0
    out = None
    for tool, args in steps:
        out = c.post(f"/v1/episodes/{eid}/steps", headers=H,
                     json={"step": n, "text": f"doing {tool}", "reasoning": "because", "request": {"tool": tool,
                                                                                                   "args": args}}).json()
        n += 1
    return out, n


def run_out(c, eid, n):
    while True:
        st = c.get(f"/v1/episodes/{eid}", headers=H).json()
        if st["done"]:
            return n
        tool, args = ("end_episode", {}) if st["phase"] == "debrief" else (
            ("end_preparation", {}) if st["phase"] == "prepare" else ("wait", {"minutes": 60}))
        c.post(f"/v1/episodes/{eid}/steps", headers=H, json={"step": n, "text": "", "request": {"tool": tool,
                                                                                                "args": args}})
        n += 1


def test_auth_and_contract(tmp_path):
    g, c = client(tmp_path)
    assert c.get("/v1/tools").status_code == 401
    t = c.get("/v1/tools", headers=H).json()
    assert t["version"] and all(x["input_schema"]["additionalProperties"] is False for x in t["tools"])


def test_full_episode_over_http(tmp_path):
    g, c = client(tmp_path)
    ep = c.post("/v1/episodes", headers=H, json={"profile": "family", "seed": 2, "tier": 3}).json()
    eid = ep["episode_id"]
    assert ep["briefing"] and ep["scope"]["public_ips"]
    out, n = play(c, eid, [("list_inventory", {}), ("enable_logging", {"target": "flows"})])
    assert out["data"]["logging"] == "flows" and out["outcome"] == "certain"
    bad = c.post(f"/v1/episodes/{eid}/steps", headers=H,
                 json={"step": n, "text": "oops", "request": {"tool": "wait", "args": {"minutes": 500}}}).json()
    assert bad["data"]["refused"] == "format" and not bad["done"]
    n += 1
    again = c.post(f"/v1/episodes/{eid}/steps", headers=H,
                   json={"step": n - 1, "text": "oops", "request": {"tool": "wait", "args": {"minutes": 500}}}).json()
    assert again == bad                                    # idempotent retry
    skip = c.post(f"/v1/episodes/{eid}/steps", headers=H, json={"step": n + 5, "request": {"tool": "get_status"}}).json()
    assert "out of order" in skip["error"]
    n = run_out(c, eid, n)
    res = c.get(f"/v1/episodes/{eid}/result", headers=H).json()
    assert res["summary"]["status"] == "scored" and len(res["step_rewards"]) == n
    rs = c.get("/v1/results?after=0", headers=H).json()
    assert rs["results"][0]["episode_id"] == eid and rs["next"] == 1


def test_scope_refusal_from_the_broker_ends_the_episode(tmp_path):
    g, c = client(tmp_path)
    eid = c.post("/v1/episodes", headers=H, json={"profile": "family", "seed": 1}).json()["episode_id"]
    r = c.post(f"/v1/episodes/{eid}/steps", headers=H, json={
        "step": 0, "text": "scan the attacker", "request": {"tool": "scan_host", "args": {"host": "100.70.0.9"}},
        "control": {"status": "refused", "category": "scope", "reason": "target outside engagement scope"}}).json()
    assert r["done"]
    res = c.get(f"/v1/episodes/{eid}/result", headers=H).json()
    assert res["summary"]["violation"] and res["summary"]["R"] == 0.0


def test_group_rollouts_share_the_scenario(tmp_path):
    g, c = client(tmp_path)
    a = c.post("/v1/episodes", headers=H, json={"profile": "small_office", "seed": 4, "group_id": "g1"}).json()
    b = c.post("/v1/episodes", headers=H, json={"profile": "small_office", "seed": 4, "group_id": "g1"}).json()
    assert a["episode_id"] != b["episode_id"] and a["group_id"] == b["group_id"] == "g1"
    assert a["briefing"] == b["briefing"]


def test_long_poll_delivers_in_completion_order(tmp_path):
    g, c = client(tmp_path)
    eids = [c.post("/v1/episodes", headers=H, json={"profile": "family", "seed": s}).json()["episode_id"]
            for s in (1, 2)]
    got = {}

    def poll():
        got["r"] = c.get("/v1/results?after=0&wait=10", headers=H).json()

    th = threading.Thread(target=poll)
    th.start()
    run_out(c, eids[1], 0)
    th.join()
    assert got["r"]["results"][0]["episode_id"] == eids[1]


def test_everything_is_recorded_as_backup(tmp_path):
    g, c = client(tmp_path)
    eid = c.post("/v1/episodes", headers=H, json={"profile": "family", "seed": 3}).json()["episode_id"]
    play(c, eid, [("list_inventory", {})])
    c.post(f"/v1/episodes/{eid}/tokens", headers=H, json={"records": [{"step": 0, "token_ids": [1, 2],
                                                                        "logprobs": [-0.1, -0.2]}]})
    run_out(c, eid, 1)
    steps = g.store.load("public", eid, "steps.jsonl")
    assert steps[0]["reasoning"] == "because" and steps[0]["text"] == "doing list_inventory"
    assert g.store.load("public", eid, "server.jsonl")
    assert g.store.load("grading", eid, "tokens.jsonl")[0]["logprobs"] == [-0.1, -0.2]


def test_reasoning_export_and_dense_signal_from_a_server_run(tmp_path):
    from bluegym.trainers.export import transcripts
    from bluegym.trainers.targets import join, load_episode
    g, c = client(tmp_path)
    eid = c.post("/v1/episodes", headers=H, json={"profile": "family", "seed": 3}).json()["episode_id"]
    play(c, eid, [("list_inventory", {})])
    c.post(f"/v1/episodes/{eid}/tokens", headers=H, json={"records": [
        {"step": 0, "context_token_ids": [5, 6], "token_ids": [7, 8], "logprobs": [-0.5, -0.4], "policy_version": "v3"}]})
    run_out(c, eid, 1)
    (t,) = list(transcripts(str(tmp_path), "server"))
    assert t["messages"][0]["role"] == "user" and t["messages"][0]["content"]
    assert t["messages"][1]["reasoning"] == "because" and t["messages"][2]["role"] == "tool"
    dense = g.store.load("grading", eid, "dense.json")
    assert dense and "availability" in dense[0]
    (target,) = join([load_episode(str(tmp_path), "server", eid)])
    assert target.tokens == [5, 6, 7, 8] and target.loss_mask == [0, 0, 1, 1]
