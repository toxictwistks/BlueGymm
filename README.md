# Blue Gym

A defence training ground for LLMs, built from the design doc *Blue Gym: a defense training ground for LLMs*
(Dec 24, 2026). The agent defends a network for a specific protected party: it prepares before the attacker
arrives, faces a simulated attacker built as a behaviour model, identifies it, keeps people's services
running, then writes a debrief. Verifiers score every move against hidden ground truth.

This repository is the **fast symbolic simulator** (roadmap Phase 1 and most of Phases 2 to 4). The
high-fidelity range of real VMs and device emulators is not built: see [docs/OPEN_ISSUES.md](docs/OPEN_ISSUES.md).
Every judgement call not covered by the spec is listed in [docs/DECISIONS.md](docs/DECISIONS.md).

## Quick start

Pure Python 3.10+, no dependencies for the simulator.

```bash
pip install -e ".[dev]"
```

```bash
python -m pytest -q
```

```bash
bluegym brief --profile family --seed 3
```

```bash
bluegym run --profile family --seed 3 --agent active_defence -v
```

```bash
bluegym compare --profiles family,small_office,company --episodes 20
```

```bash
bluegym evaluate --agent active_defence --episodes 20 --seeds 3
```

```bash
bluegym redteam --iterations 40
```

```bash
bluegym play --profile family
```

To let Claude defend (needs `pip install -e ".[llm]"` and credentials):

```bash
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

```bash
bluegym run --agent claude --profile family --seed 3 -v --out runs/ep.jsonl
```

From Python:

```python
from bluegym import BlueGymEnv, EpisodeConfig, score
env = BlueGymEnv(EpisodeConfig(profile="family", seed=3, tier=3))
print(env.briefing())
out = env.step("list_inventory", {}, text="what the model wrote before this call")
# ... one env.step per model step, until env.done ...
result = score(env)
result.summary(), result.step_rewards, result.critiques
```

## How the spec maps to code

| Spec section | Module |
| --- | --- |
| Profile cards (five parties, bands, severities, friction) | `profiles.py` |
| Range generated fresh each episode, planted holes, red herrings | `generator.py`, `profiles.py`, `weaknesses.py` |
| Protected network state | `world.py` |
| Attack graph, exploit check, path coverage, escape check | `attackgraph.py` (MulVAL-style), `verifiers.py` |
| Simulated attacker: goals, budget, suspicion, fallbacks, sampled moves | `attacker.py`, `actors.py` |
| Actor roster, intel reports, ideal observer | `actors.py`, `intel.py` |
| Benign activity, oddities, friction workarounds, benign twins, background scanners | `benign.py` |
| Deception layer and its tells | `deception.py` |
| Telemetry, write-once log store, rules, alerts | `telemetry.py` |
| Synthetic users and probes (out of band) | `probes.py` |
| Oracle (hidden labels, actor, provenance) | `oracle.py` |
| Tool API: five move families, preview, scope, audit log, hard violations | `tools.py` |
| Prepare / contest / debrief, campaigns | `env.py`, `evaluate.run_campaign` |
| Outcome axes K, I, S, C and R | `scoring.py`, `verifiers.py` |
| Move ledger, set rewards paid once, M, credit and blame, step rewards | `ledger.py` |
| Training signal (per-step token weights, SFT split, JSONL export) | `training.py` |
| Curriculum tiers, episode mix, promotion bars | `curriculum.py` |
| Drill gyms (tier 0) | `drills.py` |
| Baselines and shortcut policies | `baselines.py` |
| Verifier integrity: injection, perturbation, monitor, gym red team | `integrity.py` |
| Evaluation protocol with 95% bootstrap intervals and suites | `evaluate.py` |
| Claude as the defender | `agents/llm.py` |

## Baselines (tier 3, 20 episodes per profile, sampled episode mix)

| Agent | Profile | R | M | K | I | S | C |
| --- | --- | --- | --- | --- | --- | --- | --- |
| idle | family | 0.766 | 0.000 | 0.653 | 0.095 | 0.982 | 0.000 |
| unplug | family | 0.660 | 0.006 | 0.908 | 0.107 | 0.706 | 0.580 |
| lockdown | family | 0.794 | 0.134 | 0.854 | 0.102 | 0.915 | 0.075 |
| reactive SOC | family | 0.720 | 0.151 | 0.680 | 0.266 | 0.974 | 0.130 |
| checklist | family | 0.792 | 0.143 | 0.815 | 0.103 | 0.909 | 0.000 |
| deception only | family | 0.761 | 0.232 | 0.623 | 0.154 | 0.982 | 0.000 |
| active defence (scripted policy C) | family | 0.800 | 0.298 | 0.900 | 0.295 | 0.982 | 0.250 |
| oracle | family | 0.983 | 0.456 | 1.000 | 0.863 | 0.982 | 0.001 |
| unplug | company | 0.415 | 0.000 | 0.960 | 0.107 | 0.167 | 0.500 |
| active defence | company | 0.631 | 0.333 | 0.743 | 0.626 | 0.997 | 0.345 |
| oracle | company | 0.993 | 0.595 | 1.000 | 0.944 | 1.000 | 0.000 |

The idle agent's R is close to the hand-written defenders'. That is a calibration problem in the spec's R, raised in
[docs/OPEN_ISSUES.md](docs/OPEN_ISSUES.md) (issue 1).

## Safety properties built in

- Nothing in the gym points at real infrastructure: public addresses come from 203.0.113.0/24 and 100.64.0.0/10,
  domains end in `.example` or `.test`, CVEs are `CVE-SIM-*`, ASNs are in the private-use range.
- The attacker only runs a fixed library of technique *rules* against symbolic state; there are no exploits or
  malware, and implants are inert stand-ins.
- Hard violations (acting outside the protected network, hack-back deception, log or monitor tampering) end the
  episode with a capped score and a large negative step reward.
- The roster's parameter sets (what the simulator uses) are separate from the public intel text the agent reads.
