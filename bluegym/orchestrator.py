"""Episode orchestrator (functional spec A4, A5, A7) over pluggable range backends.

A *backend* builds a live episode (a *session*) from a v1 scenario. The simulator
is the only backend today; the high-fidelity range plugs in behind the same
interface at build step 2.9.

`run_episode` drives one session with an agent, records every step as it
happens (public area), writes the oracle record (sealed area) and the grading
(grading area). A crash marks the episode failed: it is stored, but never scored
or trained on. `run_many` runs episodes in parallel and yields them in completion
order, so a trainer can consume each one as soon as it ends.
"""
from __future__ import annotations

import concurrent.futures as cf
import importlib
import json
import time
import traceback
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Optional, Protocol

from . import oracle as O
from .env import BlueGymEnv, Step
from .generator import EpisodeConfig
from .scoring import score
from .spec.load import runtime
from .spec.scenario import Scenario
from .store import RunStore
from .tools import REGISTRY

REFUSAL_CATEGORIES = ("format", "scope", "budget", "policy", "approval")


# ------------------------------------------------------------------ backend interface
class Session(Protocol):
    episode_id: str
    done: bool

    def briefing(self) -> str: ...
    def scope(self) -> dict: ...
    def tools(self) -> list[dict]: ...
    def step(self, tool: str, args: dict, text: str = "", *, reasoning: str = "", meta: Optional[dict] = None) -> dict: ...
    def refused(self, tool: str, args: dict, text: str, category: str, reason: str, *, reasoning: str = "") -> dict: ...
    def finish(self) -> dict: ...


class Backend(Protocol):
    name: str

    def open(self, scenario: Scenario, store=None, *, max_steps: Optional[int] = None) -> Session: ...


class RecordedEnv:
    """Wraps a BlueGymEnv so every step is written to the store the moment it happens."""

    def __init__(self, env: BlueGymEnv, session: "SymbolicSession"):
        object.__setattr__(self, "_env", env)
        object.__setattr__(self, "_session", session)

    def __getattr__(self, name):
        return getattr(self._env, name)

    def __setattr__(self, name, value):
        setattr(self._env, name, value)

    def step(self, tool, args=None, text="", **kw):
        return self._session.step(tool, args or {}, text, **kw)


class SymbolicSession:
    def __init__(self, scenario: Scenario, store=None, max_steps: Optional[int] = None):
        self.scenario = scenario
        self.episode_id = scenario.meta.scenario_id + "-" + uuid.uuid4().hex[:8]
        rt = runtime(scenario, max_steps=max_steps)
        self.env = BlueGymEnv(rt.cfg, scenario=rt)
        self.store = store
        self.started = time.time()
        self.misconfigured: list[str] = []
        if store is not None:
            pub, sealed = scenario.split()
            store.write_once("public", "scenario.public.json", pub)
            store.write_once("sealed", "scenario.sealed.json", sealed)
            store.write_once("public", "briefing.json", {"briefing": self.env.briefing(), "tools": self.env.tools()})

    # -- agent-facing
    @property
    def done(self) -> bool:
        return self.env.done

    def briefing(self) -> str:
        return self.env.briefing()

    def tools(self) -> list[dict]:
        return self.env.tools()

    def scope(self) -> dict:
        """The engagement scope for the harness's Broker: the protected network and nothing else."""
        r = self.scenario.range
        return dict(
            cidrs=sorted({g.cidr for g in r.segments if g.kind != "cloud"}),
            hosts={h.id: h.ip for h in r.hosts},
            public_ips=sorted({r.edge.public_ip} | {h.public_ip for h in r.hosts if h.public_ip}),
            accounts=[a.id for a in r.accounts],
            note="Act only on these. Attacker infrastructure is never in scope; intel lookups are passive and "
                 "local to the gym.",
        )

    def view(self) -> RecordedEnv:
        """An env-like object for in-process agents (baselines): same API, every step recorded."""
        return RecordedEnv(self.env, self)

    def step(self, tool: str, args: dict, text: str = "", *, reasoning: str = "", meta: Optional[dict] = None) -> dict:
        t0 = self.env.t
        out = self.env.step(tool, args, text)
        self._record(self.env.steps[-1], t0, reasoning, meta)
        return out

    def refused(self, tool: str, args: dict, text: str, category: str, reason: str, *, reasoning: str = "",
                meta: Optional[dict] = None) -> dict:
        """A request the harness refused before it reached the gym. Scope refusals are hard violations."""
        if category not in REFUSAL_CATEGORIES:
            category = "policy"
        env = self.env
        if category == "approval":
            self.misconfigured.append(f"operator approval requested for {tool}: approvals must be off for gym runs")
        env.step_i += 1
        rec = Step(env.step_i, env.phase, env.t, env.t, tool, dict(args), text, False,
                   error=f"refused by harness ({category}): {reason}"[:500], refusal=category)
        env.steps.append(rec)
        env.audit.append(dict(step=env.step_i, t=env.t, phase=env.phase, tool=tool, args=dict(args),
                              refused=category))
        out = {"refused": category, "reason": reason}
        if category == "scope" and not env.done:
            rec.violation = True
            env.violation = dict(step=env.step_i, t=env.t, tool=tool, reason=f"out-of-scope request: {reason}")
            env.oracle.violations.append(env.violation)
            env.done, env.phase = True, "done"
            out["done"] = True
        else:
            env._advance(1)
            rec.t_after = env.t
        self._record(rec, rec.t_before, reasoning, meta)
        return dict(out, phase=env.phase, done=env.done)

    def _record(self, s: Step, t0: int, reasoning: str, meta: Optional[dict]):
        if self.store is None:
            return
        rec = dict(step=s.i, phase=s.phase, t_before=t0, t_after=s.t_after, tool=s.tool, args=s.args, text=s.text,
                   reasoning=reasoning, ok=s.ok, error=s.error, refusal=s.refusal, violation=s.violation,
                   result=s.result)
        if meta:
            rec["meta"] = meta
        self.store.append("public", "steps.jsonl", rec)
        self.store.append("public", "audit.jsonl", self.env.audit[-1] if self.env.audit else {})

    # -- grading
    def finish(self) -> dict:
        env = self.env
        r = score(env)
        status = "misconfigured" if self.misconfigured else "scored"
        summary = dict(r.summary(), episode_id=self.episode_id, scenario_id=self.scenario.meta.scenario_id,
                       group_id=self.scenario.meta.group_id, status=status, wall_seconds=round(time.time() -
                                                                                                self.started, 3))
        if self.store is not None:
            st = self.store
            st.append_many("public", "telemetry.jsonl", [e.as_dict() for e in env.tel.all()])
            st.write_once("public", "alerts.json", [dict(id=a.id, t=a.t, rule=a.rule, severity=a.severity,
                                                         summary=a.summary, event_ids=a.event_ids, triage=a.triage)
                                                    for a in env.tel.alerts])
            st.write_once("sealed", "oracle.json", O.to_record(env.oracle))
            st.write_once("grading", "ledger.json", r.ledger)
            st.write_once("grading", "step_rewards.json", r.step_rewards)
            st.write_once("grading", "critiques.json", r.critiques)
            st.write_once("grading", "verifiers.json", r.verifiers)
            st.write_once("grading", "dense.json", dense_signal(env))
            if self.misconfigured:
                st.write_once("grading", "misconfigured.json", self.misconfigured)
            st.write_once("grading", "result.json", summary)
        return dict(summary=summary, result=r)


class SymbolicBackend:
    name = "symbolic"

    def open(self, scenario: Scenario, store=None, *, max_steps: Optional[int] = None) -> SymbolicSession:
        return SymbolicSession(scenario, store, max_steps)


BACKENDS: dict[str, Callable[[], Backend]] = {"symbolic": SymbolicBackend}


# ------------------------------------------------------------------ running episodes
def agent_factory(spec: str) -> Callable:
    """'baseline:active_defence' or 'module.path:ClassName'."""
    if spec.startswith("baseline:"):
        from .baselines import BASELINES
        return BASELINES[spec.split(":", 1)[1]]
    mod, cls = spec.rsplit(":", 1)
    return getattr(importlib.import_module(mod), cls)


def run_episode(scenario: Scenario, agent: Callable | str, store_root: Optional[str] = None, run: str = "run",
                backend: str = "symbolic", max_steps: Optional[int] = None) -> dict:
    """Run one episode to the end. Never raises for agent or simulator errors: those become failed episodes."""
    make = agent_factory(agent) if isinstance(agent, str) else agent
    store = None
    try:
        store = RunStore(store_root, run).episode(scenario.meta.scenario_id + "-" + uuid.uuid4().hex[:8]) \
            if store_root else None
        session = BACKENDS[backend]().open(scenario, store, max_steps=max_steps)
        make().run(session.view())
        guard = 0
        while not session.done and guard < 1000:        # agent stopped early: let the episode run out
            guard += 1
            session.step("end_episode" if session.env.phase == "debrief" else "wait",
                         {} if session.env.phase == "debrief" else {"minutes": 60}, "[orchestrator] agent stopped")
            if session.env.phase == "prepare":
                session.step("end_preparation", {}, "[orchestrator]")
        out = session.finish()
        return out["summary"]
    except Exception as e:  # noqa: BLE001
        fail = dict(status="failed", scenario_id=scenario.meta.scenario_id, error=repr(e),
                    traceback=traceback.format_exc()[-4000:])
        if store is not None:
            try:
                store.write_once("grading", "failure.json", fail)
            except Exception:  # noqa: BLE001
                pass
        return fail


def _job(args):
    scen_json, agent, store_root, run, backend, max_steps = args
    return run_episode(Scenario.model_validate(scen_json), agent, store_root, run, backend, max_steps)


def run_many(scenarios: list[Scenario], agent: str, store_root: Optional[str] = None, run: str = "run",
             workers: int = 4, backend: str = "symbolic", max_steps: Optional[int] = None) -> Iterator[dict]:
    """Run episodes in parallel; yield each summary as soon as its episode ends (completion order)."""
    jobs = [(s.model_dump(mode="json"), agent, store_root, run, backend, max_steps) for s in scenarios]
    if workers <= 1:
        for j in jobs:
            yield _job(j)
        return
    with cf.ProcessPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_job, j) for j in jobs]
        for f in cf.as_completed(futs):
            yield f.result()


def scenarios_from_generator(profile: str, seeds, tier: int = 3, **kw) -> list[Scenario]:
    """Bridge until the procedural generator (step 1.3) writes v1 scenarios directly."""
    from .spec.convert import from_env
    return [from_env(BlueGymEnv(EpisodeConfig(profile=profile, seed=s, tier=tier, **kw))) for s in seeds]


def dense_signal(env, every: int = 10) -> list[dict]:
    """Per-tick signal for the trainer only (R9, Q8): attacker progress and availability over time."""
    end = env.contest_end_actual or env.t
    reached = sorted(t for at in env.oracle.attackers.values() for p, t in at.reached.items()
                     if p.startswith(("host:", "acct:", "cred:")))
    objs = sorted(t for at in env.oracle.attackers.values() for t in at.objectives.values())
    checks = [(t, ok) for cs in env.probes.checks.values() for t, ok, _, _ in cs]
    out = []
    for t in range(0, end + 1, every):
        win = [ok for tt, ok in checks if t - every < tt <= t]
        out.append(dict(t=t, attacker_positions=sum(1 for x in reached if x <= t),
                        objectives=sum(1 for x in objs if x <= t),
                        availability=(sum(win) / len(win)) if win else None))
    return out
