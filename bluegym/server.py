"""Environment server for external harnesses such as Olympus (functional spec R1, R2, R10, R12).

The gym never calls the model. The harness creates an episode, forwards every
model step (accepted or refused by its own ControlPlane or Broker), and reads
the grading when the episode ends. Every request and response is recorded by
the gym itself as a backup of the harness's logs.

Endpoints (JSON, bearer token from BLUEGYM_API_TOKEN):
  GET  /v1/health
  GET  /v1/tools                          strict tool schemas and the contract version
  POST /v1/episodes                       create an episode from server-side scenarios (never sent by the harness)
  GET  /v1/episodes/{id}                  status, phase, clock, next step index
  POST /v1/episodes/{id}/steps            one model step: text, reasoning, request, and the harness's decision
  POST /v1/episodes/{id}/tokens           token metadata for training (stored, never interpreted)
  GET  /v1/episodes/{id}/result           grading once the episode is over
  POST /v1/episodes/{id}/abort            stop an episode (stored as failed, never scored)
  GET  /v1/results?after=N&wait=S         finished episodes in completion order (long poll)
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Optional

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .orchestrator import BACKENDS, REFUSAL_CATEGORIES
from .spec.scenario import Scenario
from .store import RunStore
from .tools import REGISTRY, strict_schema

UNTRUSTED_TOOLS = {"query_logs", "list_alerts", "host_command", "lookup_intel", "sandbox_detonate", "scan_host",
                   "check_account", "list_backups"}


def contract() -> dict:
    tools = [dict(name=s.name, description=s.description, input_schema=strict_schema(s), category=s.category,
                  cost_minutes=s.cost, phases=list(s.phases)) for s in REGISTRY.values()]
    version = hashlib.sha256(json.dumps(tools, sort_keys=True).encode()).hexdigest()[:16]
    return dict(version=version, tools=tools)


class ScenarioSource:
    """Where episodes come from: a directory of v1 scenario pairs, or the generator bridge."""

    def __init__(self, directory: Optional[str] = None):
        self.dir = Path(directory) if directory else None

    def get(self, req: dict) -> Scenario:
        if "scenario_id" in req:
            if self.dir is None:
                raise KeyError("this server has no scenario library")
            base = self.dir / req["scenario_id"]
            pub = json.loads(Path(str(base) + ".public.json").read_text())
            sealed = json.loads(Path(str(base) + ".sealed.json").read_text())
            scn = Scenario.join(pub, sealed)
        else:
            from .orchestrator import scenarios_from_generator
            kw = {k: req[k] for k in ("kind", "twin", "actor", "unknown_actor", "injection") if k in req}
            scn = scenarios_from_generator(req.get("profile", "family"), [int(req.get("seed", 0))],
                                           int(req.get("tier", 3)), **kw)[0]
        if req.get("group_id"):
            scn = scn.model_copy(update={"meta": scn.meta.model_copy(update={"group_id": req["group_id"]})})
        return scn


class Gym:
    def __init__(self, store_root: str, run: str = "server", scenarios: Optional[str] = None, backend="symbolic",
                 token: Optional[str] = None):
        self.store = RunStore(store_root, run)
        self.source = ScenarioSource(scenarios)
        self.backend = BACKENDS[backend]()
        self.token = token if token is not None else os.environ.get("BLUEGYM_API_TOKEN", "")
        self.sessions: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.finished: list[dict] = []
        self.cv = threading.Condition()
        self.contract = contract()

    # -- helpers
    def _ok(self, request: Request) -> bool:
        if not self.token:
            return True
        return request.headers.get("authorization", "") == f"Bearer {self.token}"

    def _session(self, eid: str) -> dict:
        s = self.sessions.get(eid)
        if s is None:
            raise KeyError(f"unknown episode {eid}")
        return s

    def _log(self, sess: dict, kind: str, request: dict, response: dict):
        sess["store"].append("public", "server.jsonl", dict(kind=kind, at=time.time(), request=request,
                                                            response=response))

    def _finish(self, sess: dict):
        if sess.get("summary"):
            return
        out = sess["session"].finish()
        sess["summary"] = out["summary"]
        sess["result"] = out["result"]
        with self.cv:
            self.finished.append(dict(index=len(self.finished), episode_id=sess["id"], summary=out["summary"]))
            self.cv.notify_all()

    # -- endpoints
    async def health(self, request):
        return JSONResponse(dict(ok=True, contract=self.contract["version"], episodes=len(self.sessions)))

    async def tools(self, request):
        if not self._ok(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        return JSONResponse(self.contract)

    def create(self, request_json: dict) -> dict:
        scn = self.source.get(request_json)
        eid = scn.meta.scenario_id + "-" + uuid.uuid4().hex[:8]
        store = self.store.episode(eid)
        session = self.backend.open(scn, store, max_steps=request_json.get("max_steps"))
        session.episode_id = eid
        sess = dict(id=eid, session=session, store=store, lock=threading.Lock(), replies={}, created=time.time(),
                    reward_mode=request_json.get("reward_mode", "stepped"))
        with self.lock:
            self.sessions[eid] = sess
        resp = dict(episode_id=eid, briefing=session.briefing(), scope=session.scope(),
                    contract=self.contract["version"], next_step=0, group_id=scn.meta.group_id)
        self._log(sess, "create", request_json, resp)
        return resp

    async def episodes(self, request):
        if not self._ok(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        body = await request.json()
        try:
            return JSONResponse(self.create(body))
        except (KeyError, ValueError, FileNotFoundError) as e:
            return JSONResponse({"error": str(e)}, 400)

    def status(self, eid: str) -> dict:
        sess = self._session(eid)
        env = sess["session"].env
        return dict(episode_id=eid, phase=env.phase, done=env.done, clock=env.status().get("clock"),
                    next_step=env.step_i + 1, steps=len(env.steps))

    async def episode(self, request):
        if not self._ok(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        try:
            return JSONResponse(self.status(request.path_params["eid"]))
        except KeyError as e:
            return JSONResponse({"error": str(e)}, 404)

    def step(self, eid: str, body: dict) -> dict:
        sess = self._session(eid)
        with sess["lock"]:
            session = sess["session"]
            env = session.env
            n = body.get("step")
            if n is not None and n in sess["replies"]:
                return sess["replies"][n]                    # idempotent retry
            expected = env.step_i + 1
            if n is not None and n != expected:
                return {"error": f"out of order: expected step {expected}, got {n}", "expected": expected}
            if env.done:
                return {"error": "episode is over", "done": True}
            req = body.get("request") or {}
            tool, args = str(req.get("tool", "")), req.get("args") or {}
            text, reasoning = str(body.get("text", "")), str(body.get("reasoning", ""))
            control = body.get("control") or {"status": "accepted"}
            meta = body.get("meta")
            if not isinstance(args, dict):
                args, control = {}, {"status": "refused", "category": "format", "reason": "args must be an object"}
            if control.get("status") == "refused":
                cat = control.get("category", "policy")
                cat = cat if cat in REFUSAL_CATEGORIES else "policy"
                out = session.refused(tool, args, text, cat, str(control.get("reason", "")), reasoning=reasoning,
                                      meta=meta)
            else:
                out = session.step(tool, args, text, reasoning=reasoning, meta=meta)
            data = {k: v for k, v in out.items() if k not in ("clock", "phase", "done", "new_alerts", "notice")}
            reply = dict(step=expected, data=data, phase=env.phase, done=env.done, clock=out.get("clock"),
                         new_alerts=out.get("new_alerts", []), notice=out.get("notice"),
                         outcome="certain", untrusted_content=tool in UNTRUSTED_TOOLS)
            sess["replies"][expected] = reply
            self._log(sess, "step", body, reply)
            if env.done:
                self._finish(sess)
            return reply

    async def steps(self, request):
        if not self._ok(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        try:
            body = await request.json()
            return JSONResponse(self.step(request.path_params["eid"], body))
        except KeyError as e:
            return JSONResponse({"error": str(e)}, 404)

    async def tokens(self, request):
        if not self._ok(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        try:
            sess = self._session(request.path_params["eid"])
        except KeyError as e:
            return JSONResponse({"error": str(e)}, 404)
        body = await request.json()
        recs = body.get("records", [])
        sess["store"].append_many("grading", "tokens.jsonl", recs)
        return JSONResponse({"stored": len(recs)})

    def result(self, eid: str) -> dict:
        sess = self._session(eid)
        if not sess.get("summary"):
            return {"error": "episode not finished", "done": False}
        r = sess["result"]
        return dict(summary=sess["summary"], step_rewards=r.step_rewards, critiques=r.critiques,
                    reward_mode=sess["reward_mode"])

    async def result_ep(self, request):
        if not self._ok(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        try:
            return JSONResponse(self.result(request.path_params["eid"]))
        except KeyError as e:
            return JSONResponse({"error": str(e)}, 404)

    async def abort(self, request):
        if not self._ok(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        try:
            sess = self._session(request.path_params["eid"])
        except KeyError as e:
            return JSONResponse({"error": str(e)}, 404)
        with sess["lock"]:
            sess["store"].write_once("grading", "failure.json", {"status": "failed", "error": "aborted by harness"})
            sess["summary"] = {"status": "failed", "episode_id": sess["id"]}
        return JSONResponse({"aborted": sess["id"]})

    def results_after(self, after: int, wait: float) -> list[dict]:
        deadline = time.time() + max(0.0, min(wait, 60.0))
        with self.cv:
            while len(self.finished) <= after and time.time() < deadline:
                self.cv.wait(timeout=max(0.0, deadline - time.time()))
            return self.finished[after:]

    async def results(self, request):
        if not self._ok(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        after = int(request.query_params.get("after", 0))
        wait = float(request.query_params.get("wait", 0))
        import anyio
        items = await anyio.to_thread.run_sync(self.results_after, after, wait)
        return JSONResponse({"results": items, "next": after + len(items)})

    def app(self) -> Starlette:
        return Starlette(routes=[
            Route("/v1/health", self.health), Route("/v1/tools", self.tools),
            Route("/v1/episodes", self.episodes, methods=["POST"]),
            Route("/v1/episodes/{eid}", self.episode),
            Route("/v1/episodes/{eid}/steps", self.steps, methods=["POST"]),
            Route("/v1/episodes/{eid}/tokens", self.tokens, methods=["POST"]),
            Route("/v1/episodes/{eid}/result", self.result_ep),
            Route("/v1/episodes/{eid}/abort", self.abort, methods=["POST"]),
            Route("/v1/results", self.results),
        ])


def serve(store_root: str, host: str = "127.0.0.1", port: int = 8765, scenarios: Optional[str] = None,
          run: str = "server"):
    import uvicorn
    uvicorn.run(Gym(store_root, run, scenarios).app(), host=host, port=port, log_level="info")
