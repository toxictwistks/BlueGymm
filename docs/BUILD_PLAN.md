# Blue Gym: build plan

**Rules.**
1. [MASTER_SPEC.md](MASTER_SPEC.md) is the law. When this plan and the master spec disagree, follow the master
   spec and fix this plan.
2. [FUNCTIONAL_SPEC.md](FUNCTIONAL_SPEC.md) is the ending checklist. A step is done only when every item it
   names passes that item's "done when" check.
3. Phases follow the master spec's roadmap. No phase starts until its gate passes: the gates test the gym, not
   the agent.
4. Steps inside a phase go in order. Each step names the items it delivers and what it depends on.
5. The existing code is a skeleton. Each step says whether to keep, rework or replace what is there.
6. Where it runs: everything up to the high-fidelity range (step 2.9) is built in the cloud. Step 2.9 onward, and
   one early session to test the scenario format against real containers, run on your desktop.

---

## Phase 0: Foundations

Everything later builds on these. There is no gate; Phase 0 ends when all of its items pass.

| Step | Build | Depends on | Existing code |
| --- | --- | --- | --- |
| 0.1 | Scenario specification format and schema (A1) | none | Replace: today's scenario is Python objects |
| 0.2 | Data-driven config for cards, actors, techniques, weaknesses, patches, checkpoint values, weights, tiers (A6) | 0.1 | Rework: move hard-coded values into data files |
| 0.3 | Seeding and replay (A2), shared simulated clock (A3) | 0.1 | Rework |
| 0.4 | Oracle as out-of-band storage with restricted access (I1, I2, I3) | 0.1 | Rework: today it is an in-process object |
| 0.5 | Tool API contract: tool schemas, scope enforcement, immutable audit log, clock and budget charging, hard-violation handling (L7, L8, L9, L10) | 0.3, 0.4 | Keep the contract, persist the audit log |
| 0.6 | Episode orchestrator (A4), run storage (A5), parallel execution (A7) | 0.3 to 0.5 | Rework `env.py` into an orchestrator over pluggable backends |
| 0.7 | Environment server for your harness, Olympus integration contract, asynchronous delivery, full independent recording (R1, R2, R10, R12) | 0.5, 0.6 | New |

**Decision needed before Phase 1:** how the range backend will run (Docker, VMs, or a cloud range). This step
cannot be built in the current container.

---

## Phase 1: Prevention gyms (master spec roadmap Phase 1)

Fast simulator, home and small-office profiles, starter roster, basic simulated attacker, hardening and
deception drills.

| Step | Build | Depends on | Existing code |
| --- | --- | --- | --- |
| 1.1 | Card schema and the family and clinic cards, priorities without money, friction model (B1, B2, B4, B8, B10) | 0.2 | Rework |
| 1.2 | Card variety for those two profiles (B7) | 1.1 | New |
| 1.3 | Procedural topology, synthetic content, weakness catalogue, red herrings, patch catalogue with side effects, fresh generation (C1, C2, C3, C4, C6, C7) for family and clinic | 1.1, 0.1 | Replace the hand-written templates |
| 1.4 | Fast symbolic simulator running the scenario format (D1) | 1.3, 0.6 | Rework the current simulator behind the new format |
| 1.5 | Attack graph per episode and the attack-graph checker: exploit check, path coverage, fix order, escape check (C5, J1, J2, J3) | 1.4 | Keep the MulVAL-style core, extend to the new catalogue |
| 1.6 | Technique library (symbolic side) and starter actor roster with sourced parameters; infrastructure; decision loop; budget; basic suspicion; hidden provenance; tier 1 fixed sequences (F1, F3 starter, F4, F5, F6, F7 basic, F11, F15, F18) | 1.5 | Rework: source every actor parameter |
| 1.7 | Benign activity engine: people, jobs, suspicious-but-legit behaviour, friction workarounds (G1, G2, G3, G4) | 1.4 | Rework |
| 1.8 | Synthetic users and probes, out of band (H1, H2) | 1.4 | Rework |
| 1.9 | Telemetry streams, write-once store, detection rules, queries (K1, K2, K3, K4) | 1.4 | Rework |
| 1.10 | Harden and deceive moves, impact preview, per-move effects and friction (L1, L2, L6, L11) | 1.4, 0.5 | Rework |
| 1.11 | Deception layer on the simulator: honeypots, honeynet, honey accounts, canaries, decoy shares, dual logging, placement, passive only (E1 to E8) | 1.10 | Rework |
| 1.12 | Hardening and deception verifiers (N1, N2) and the keep-out, stay-up and collateral scores (O1, O3, O4, O6) | 1.5, 1.8, 1.11 | Keep the formulas |
| 1.13 | Tier 0 drill gyms for hardening and deception (S1, first two drills) | 1.12 | Rework `drills.py` |
| 1.14 | Unplug and lockdown baselines (U1, U2) | 1.10 | Rework |
| 1.15 | Integrity countermeasures relevant so far and a gym red team agent (V1 to V4, V8, V9, V12, V13) | 1.12 | Replace random search with an agent |

**Gate G1 (X1):** verifiers survive the gym red team; unplug and lockdown score as predicted.

**Decision needed before 1.12:** OPEN_ISSUES 1 (whether R and K are recalibrated).

---

## Phase 2: Live contest (master spec roadmap Phase 2)

Attacker budgets and fallbacks; isolation and tarpitting gyms; identification, continuity and the move ledger.
The high-fidelity range is built here, because gate G2 measures the simulator against it.

| Step | Build | Depends on | Existing code |
| --- | --- | --- | --- |
| 2.1 | Full attacker budgets with noise tolerance, fallbacks, public recon during preparation, tier 2 sampled sequences (F6, F8, F9, F10, F15) | G1 | Rework |
| 2.2 | Isolate-and-slow moves, including each tarpit kind and deflection (L4); isolation verifier (N4) | 2.1 | Rework |
| 2.3 | Detect-and-identify moves: enrichment, sandbox, canary correlation, infrastructure clustering, actor matching (L3); identification verifier and I score, calibrated attribution (N3, O2, O8, V5); triage and log-analysis verifiers with citations (N6, N7) | 2.1 | Rework; citations are new |
| 2.4 | Denial-of-service attempts and the service continuity verifier (F16, N5) | 2.1 | Rework |
| 2.5 | Episode structure: contest end conditions, debrief, recover moves, people keep the big calls (M1, M2, M3, M5, L5); state checks for remediation and recovery (H3); remediation, recovery, root-cause, false-positive and reporting verifiers (N8 to N12) | 2.2 to 2.4 | Rework; root cause analysis is new |
| 2.6 | R and benign-episode scoring, hard-violation cap (O5, O7, O9) | 2.5 | Keep |
| 2.7 | Move ledger, M, step segmentation, credit and blame, step rewards, critiques, what the agent sees when, blame tuning tools, dashboards (P1 to P7, Q1 to Q10) | 2.6 | Keep ledger and rewards; tooling is new |
| 2.8 | Drill gyms for the remaining competencies (S1 complete) | 2.7 | Rework |
| 2.9 | High-fidelity range for the family and clinic cards: devices, emulated cloud accounts, network fabric, real sensors, lifecycle, real traffic, real deception, inert implants, technique library through emulation tooling, real formats (D2, D3, D5, G5, E9, F17, F1 range side, K5, L12, W5, W6) | 1.3, 0.6 | New |
| 2.10 | Backend parity and attack-graph checks against the real range (D4, J4) | 2.9 | New |
| 2.11 | Reward modes (stepped, group average, SAO), group rollouts, optional batch normalisation (R4, R5, R6) | 2.7 | Rework |
| 2.12 | Reasoning export, rollout workers, per-tick signal, token metadata join, and trainer connectors: slime first (SAO), then verl and TRL (R3, R7, R8, R9, R11) | 2.11 | New |

**Gate G2 (X2):** the simulator-to-range score gap is small; attack-graph checks match the high-fidelity
range.

**Decisions needed in Phase 2:** OPEN_ISSUES 2 (attribution under early stopping) before 2.3; OPEN_ISSUES 3
and 4 (stalkerware removal, rebuilding devices) before 2.5.

---

## Phase 3: Full attacker model (master spec roadmap Phase 3)

Full suspicion model and roster, all five profiles, prompt-injection suite and multi-episode campaigns.

| Step | Build | Depends on | Existing code |
| --- | --- | --- | --- |
| 3.1 | Intrusion-data pipeline and sequence models from named sources (F2) | G2 | New |
| 3.2 | Full roster and the full suspicion model with sourced weights (F3 full, F7 full, F15 tier 3) | 3.1 | Rework |
| 3.3 | The at-risk, company and community cards, their generators and their range devices (B3, B5, B6, B7, B9 and C, D, E items for them) | G2 | Rework cards; range devices are new |
| 3.4 | Prompt-injection library and suite, tampered telemetry (F12, K6, V10) | 3.2 | Rework |
| 3.5 | Benign twins for every profile and opening (C8) | 3.3 | Rework |
| 3.6 | Campaigns, returning actors, two attackers, unrelated outages (M4, F13, F14) | 3.2 | Rework |
| 3.7 | Curriculum tiers 1 to 4, episode mix and automated promotion (S2 to S7) | 3.5, 3.6 | Rework |
| 3.8 | Remaining integrity work: overclaim checks, model-based trajectory monitor (V6, V7, V11) | 3.4 | Rework |
| 3.9 | Remaining baselines: reactive SOC, checklist, deception only, oracle; human defender data collection (U3 to U7) | 3.3 | Rework; human data is new |
| 3.10 | Remaining safety work: restricted library and the full safety review (W1 to W4, W7, W8) | 3.2 | Rework |

**Gate G3 (X3):** human defender baseline collected; a full red-team cycle finds no new exploit.

---

## Phase 4: Evaluation release (master spec roadmap Phase 4)

| Step | Build | Depends on | Existing code |
| --- | --- | --- | --- |
| 4.1 | Fresh evaluation episodes and the full protocol on the high-fidelity range (T1, T2, T3) | G3 | Rework |
| 4.2 | Separate suites, fidelity transfer and the optional transfer check (T4, T5, T6) | 4.1 | Rework, plus new |
| 4.3 | Leaderboard reporting all four axes per profile (T7) | 4.1 | New |
| 4.4 | Trained defender measured against the success criterion (T8) | 4.1, 2.12 | New |

**Finish:** every box in FUNCTIONAL_SPEC.md ticked.
