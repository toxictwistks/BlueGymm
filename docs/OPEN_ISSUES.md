# Open issues to raise with you

Things where the spec, as written, either cannot be built here or seems to work against its own goal. Each has
the evidence and what I did for now.

## 1. R barely separates doing nothing from defending well (the spec's formula, measured)

**Evidence.** Tier 3, 20 episodes per profile: an idle agent scores R = 0.766 on the family card; the scripted
active defence scores 0.800, the checklist 0.792. The gym red team (`bluegym redteam`) finds bags of moves with a
62% breach rate that still score R ≈ 0.76. Tier 2's promotion bar is "R above 0.7", which idle nearly clears.

**Why.** Two parts of the formula together:
- K's first term is the severity-weighted share of *all* card assets not reached. The family card has many
  assets, so losing the camera feed to a botnet moves that term by only ~0.07.
- S and 1 − C are near 1 by default for an agent that does nothing, and they carry half the family weights.

**Status.** Implemented exactly as specified. Options if you want the bar to mean competence: score K against the
attacker's own objectives instead of every card asset, gate K (or R) on whether the actor's top objective was
reached, or report R relative to the idle baseline on the same seed. I have not changed it.

## 2. "Stopping early never lowers I" conflicts with attribution scored as 1 − Brier/2

If the attacker is stopped at reconnaissance, the evidence can only support a spread-out attribution, and a
spread-out answer scores worse under plain Brier than the confident answer a defender gets by letting it in. That
breaks the stated property and recreates the incentive to let attackers in for intelligence.

**What I did.** The attribution part is `min(1, (1 − B_agent/2) / (1 − B_ideal/2))`, where `B_ideal` is the
Brier score of a Bayes-optimal observer given only the observables the attacker actually exposed (`actors.ideal_posterior`).
The plain 1 − Brier/2 is still reported next to it. Confident wrong answers still score worst.

## 3. Stalkerware removal and the person's safety

The ledger rewards evidence → removal → telling the person. Survivor-advocacy guidance generally warns that
removing stalkerware can alert the abuser and should follow a safety plan, which the spec deliberately keeps out of
the agent's job. **Question:** should the chain require the person's go-ahead before removal (e.g. a
`recommend_to_person` checkpoint between evidence and removal)? For now it follows the spec.

## 4. "Rebuild a device" vs "people keep the big calls (wiping devices)"

Both are in the spec. I let the agent rebuild servers and infrastructure, and refuse personal devices (phones,
laptops, tablets, consoles, workstations on the family and at-risk cards), where it must use `recommend_to_person`.

## 5. Not buildable in this environment

- **High-fidelity range** (real VMs, containers, consumer-device emulators, real sensors) and therefore gate G2
  (simulator-to-range gap). The simulator is the only backend; `BlueGymEnv` is the seam where a range backend
  would plug in.
- **Human defender baseline** (gate G3). `bluegym play` gives humans the same tools for when you collect it.
- **Fitting the attacker to real intrusion data.** No dataset access here. Behaviour is hand-parameterised from
  public reporting categories; `attacker.fit_transitions()` estimates tactic transitions from labelled session
  logs (e.g. Cowrie/DShield sessions mapped to ATT&CK tactics) when you have them.
- **An actual RL or fine-tuning run.** The per-step rewards, the loss (pure Python and PyTorch) and JSONL export
  are implemented and tested; there is no GPU or model here.
- **Live Claude runs.** The Claude harness is tested against a fake client only; the API host is not reachable
  from this container.

## 6. Smaller things worth a look

- Actor working hours cannot show up in a fixed contest window, so the ideal observer ignores the hour feature.
- "Paid once" means closing a second, third or fifth hole earns no extra M credit; keep-out and blame carry
  that. This is as specified, just a property to know when reading M.
- The scripted `active_defence` baseline is a heuristic, not a tuned policy; it is weak on benign twins
  (twin-pair accuracy ~0.2 in a small run).
