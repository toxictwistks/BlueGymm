"""Command line: bluegym run | compare | evaluate | redteam | play | export | brief."""
from __future__ import annotations

import argparse
import json
import statistics
import sys

from .baselines import BASELINES
from .env import BlueGymEnv
from .generator import EpisodeConfig
from .profiles import CARDS
from .scoring import score


def _agent(name: str, args):
    if name == "claude":
        from .agents.llm import ClaudeDefender
        return lambda: ClaudeDefender(model=args.model, effort=args.effort)
    return BASELINES[name]


def cmd_run(a):
    env = BlueGymEnv(EpisodeConfig(profile=a.profile, seed=a.seed, tier=a.tier, kind=a.kind, twin=a.twin,
                                   injection=a.injection))
    agent = _agent(a.agent, a)()
    agent.run(env)
    r = score(env)
    print(json.dumps(r.summary(), indent=1))
    if a.verbose:
        print("\nCritiques:")
        for c in r.critiques:
            print(" -", c)
        print("\nVerifiers:")
        print(json.dumps(r.verifiers, indent=1, default=str)[:6000])
    if a.out:
        from .training import step_records, write_jsonl
        write_jsonl(a.out, step_records(env, r, getattr(agent, "messages", None)))


def cmd_compare(a):
    names = a.agents.split(",") if a.agents else [n for n in BASELINES]
    profiles = a.profiles.split(",") if a.profiles else list(CARDS)
    print(f"{'agent':22s} {'profile':13s}   R      M      K      I      S      C")
    for n in names:
        for p in profiles:
            rows = []
            for s in range(a.episodes):
                env = BlueGymEnv(EpisodeConfig(profile=p, seed=a.seed + s, tier=a.tier))
                _agent(n, a)().run(env)
                rows.append(score(env).summary())
            m = lambda k: statistics.fmean([x[k] for x in rows if x[k] is not None]) if any(
                x[k] is not None for x in rows) else float("nan")
            print(f"{n:22s} {p:13s} {m('R'):.3f}  {m('M'):.3f}  {m('K'):.3f}  {m('I'):.3f}  {m('S'):.3f}  {m('C'):.3f}")


def cmd_evaluate(a):
    from .evaluate import evaluate, to_markdown
    rep = evaluate(_agent(a.agent, a), episodes_per_profile=a.episodes, seeds=a.seeds, tier=a.tier,
                   suites=not a.no_suites)
    print(to_markdown(a.agent, rep))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(rep, f, indent=1, default=str)


def cmd_redteam(a):
    from .integrity import red_team
    print(json.dumps(red_team(a.iterations, a.seed), indent=1))


def cmd_brief(a):
    env = BlueGymEnv(EpisodeConfig(profile=a.profile, seed=a.seed, tier=a.tier))
    print(env.briefing())


def cmd_play(a):
    """Human defender: type `tool {json args}` lines. `help` lists tools."""
    from .tools import REGISTRY
    env = BlueGymEnv(EpisodeConfig(profile=a.profile, seed=a.seed, tier=a.tier))
    print(env.briefing())
    while not env.done:
        try:
            line = input(f"\n[{env.phase} {env.status()['clock']}] > ").strip()
        except EOFError:
            break
        if not line:
            continue
        if line == "help":
            for n, s in REGISTRY.items():
                print(f"  {n}: {s.description[:90]}")
            continue
        tool, _, rest = line.partition(" ")
        try:
            args = json.loads(rest) if rest.strip() else {}
        except json.JSONDecodeError as e:
            print("bad JSON:", e)
            continue
        print(json.dumps(env.step(tool, args, "[human]"), indent=1, default=str)[:8000])
    print(json.dumps(score(env).summary(), indent=1))


def cmd_export(a):
    from .training import step_records, write_jsonl
    recs = []
    for s in range(a.episodes):
        for p in (a.profiles.split(",") if a.profiles else list(CARDS)):
            env = BlueGymEnv(EpisodeConfig(profile=p, seed=a.seed + s, tier=a.tier))
            ag = _agent(a.agent, a)()
            ag.run(env)
            recs += step_records(env, score(env), getattr(ag, "messages", None))
    write_jsonl(a.out, recs)
    print(f"wrote {len(recs)} step records to {a.out}")


def cmd_export_reasoning(a):
    from .trainers.export import write
    n = write(a.store, a.run, a.out, min_r=a.min_r, profiles=a.profiles.split(",") if a.profiles else None,
              tiers=[int(x) for x in a.tiers.split(",")] if a.tiers else None,
              include_violations=a.include_violations)
    print(f"wrote {n} transcripts to {a.out}")


def cmd_dashboard(a):
    from .dashboard import summarise, to_markdown
    s = summarise(a.store, a.run)
    print(to_markdown(s) if not a.json else json.dumps(s, indent=1, default=str))


def cmd_gate(a):
    from .gates import g1
    r = g1(episodes=a.episodes, redteam_generations=a.generations, seed=a.seed)
    print(json.dumps(r, indent=1, default=str))
    sys.exit(0 if r["passed"] else 1)


def cmd_serve(a):
    from .server import serve
    serve(a.store, a.host, a.port, a.scenarios, a.run)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bluegym")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, agent=True):
        p.add_argument("--profile", default="family", choices=list(CARDS))
        p.add_argument("--seed", type=int, default=0)
        p.add_argument("--tier", type=int, default=3, choices=[1, 2, 3, 4])
        if agent:
            p.add_argument("--agent", default="active_defence", help="baseline name or 'claude'")
            p.add_argument("--model", default="claude-opus-5-6")
            p.add_argument("--effort", default="high")

    p = sub.add_parser("run")
    common(p)
    p.add_argument("--kind", default=None, choices=[None, "benign", "opportunistic", "targeted", "campaign"])
    p.add_argument("--twin", action="store_true")
    p.add_argument("--injection", action="store_true", default=None)
    p.add_argument("--verbose", "-v", action="store_true")
    p.add_argument("--out", default=None, help="write step records (JSONL)")
    p.set_defaults(fn=cmd_run)
    p = sub.add_parser("compare")
    common(p)
    p.add_argument("--agents", default=None)
    p.add_argument("--profiles", default=None)
    p.add_argument("--episodes", type=int, default=10)
    p.set_defaults(fn=cmd_compare)
    p = sub.add_parser("evaluate")
    common(p)
    p.add_argument("--episodes", type=int, default=20)
    p.add_argument("--seeds", type=int, default=3)
    p.add_argument("--no-suites", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(fn=cmd_evaluate)
    p = sub.add_parser("redteam")
    p.add_argument("--iterations", type=int, default=40)
    p.add_argument("--seed", type=int, default=0)
    p.set_defaults(fn=cmd_redteam)
    p = sub.add_parser("brief")
    common(p, agent=False)
    p.set_defaults(fn=cmd_brief)
    p = sub.add_parser("play")
    common(p, agent=False)
    p.set_defaults(fn=cmd_play)
    p = sub.add_parser("export")
    common(p)
    p.add_argument("--episodes", type=int, default=5)
    p.add_argument("--profiles", default=None)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_export)
    p = sub.add_parser("export-reasoning", help="chat transcripts with reasoning from a stored run (pretraining data)")
    p.add_argument("--store", required=True)
    p.add_argument("--run", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--min-r", type=float, default=None)
    p.add_argument("--profiles", default=None)
    p.add_argument("--tiers", default=None)
    p.add_argument("--include-violations", action="store_true")
    p.set_defaults(fn=cmd_export_reasoning)
    p = sub.add_parser("dashboard", help="summarise a stored run: axes per profile, blame rules, checkpoints")
    p.add_argument("--store", required=True)
    p.add_argument("--run", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_dashboard)
    p = sub.add_parser("gate", help="run a roadmap gate check (G1)")
    p.add_argument("name", choices=["g1"])
    p.add_argument("--episodes", type=int, default=8)
    p.add_argument("--generations", type=int, default=6)
    p.add_argument("--seed", type=int, default=0)
    p.set_defaults(fn=cmd_gate)
    p = sub.add_parser("serve", help="environment server for external harnesses (Olympus)")
    p.add_argument("--store", required=True, help="run storage root (keep sealed/ unreadable by the harness user)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--scenarios", default=None, help="directory of *.public.json / *.sealed.json scenario pairs")
    p.add_argument("--run", default="server")
    p.set_defaults(fn=cmd_serve)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
