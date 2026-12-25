# Scenario format v1 (functional spec A1)

One scenario file describes one episode completely. Both range backends build from it: the fast simulator now,
the high-fidelity range from build step 2.9. Code: `bluegym/spec/`. Schema: `schemas/scenario.v1.schema.json`.
Examples: `examples/scenarios/`.

## Two halves, stored apart

| Half | Sections | Who may see it |
| --- | --- | --- |
| public | `meta`, `card`, `clock`, `range` | Facts a real defender could know from its own inventory. The agent's inventory view is derived from these. |
| sealed | `routine`, `truth` | Oracle only. Never mounted, served or logged anywhere the agent can reach (I2). |

`Scenario.split()` returns `(public, sealed)`; `Scenario.join(public, sealed)` refuses a sealed half from another
scenario. Secrets, CVE ids and attacker plans exist only in the sealed half (a test checks this).

## Sections

- **meta**: scenario id, seed, tier, profile type, episode kind, `twin_of` (minimal pairs), `group_id`
  (rollouts that replay the same randomness, for GRPO-style groups), campaign info, generator name and version.
- **card**: the profile card (B1): users with friction tolerance and skill; services in three bands with typed
  requirements (`up`, `egress`, `service`, `reach`, `inbound`, `public`, `account`, `latency`, `port_mapping`)
  and routine times; sensitive assets with per-impact severity and critical impacts; constraints; outcome
  weights (must sum to 1); preparation and contest length; eligible actors.
- **clock**: local start time and time zone.
- **range**: segments (CIDR, VLAN), segment rules, the edge (router, public IP, UPnP, remote admin, port
  forwards, DNS filter), hosts, accounts, cloud services, assets, sensors, backups.
  - A **host** has kind, OS and firmware, segment and IP, owner, whether a sensor agent can run on it, services
    (port, software and version, authentication mode and account, banner, public or not), shares, files
    (including credential stores that hold a secret in clear) and assets.
  - Each host carries a **realization**: the simulator kind (required) and, filled in at step 2.9, the container
    image, VM template or emulator, CPU and memory.
- **routine** (sealed): benign activities with times, scheduled jobs, the benign twin's opening move, the
  background-scanner rate, whether the friction model is on.
- **truth** (sealed): every account's credential state and generated secret; weaknesses (kind, targets,
  advisory with affected and fixed versions, red-herring reason, source); patch side effects; implants; poisoned
  backups; camera remote-access modes; attacker plans (actor, arrival, seed, infrastructure, tier modes, prompt
  injection with its demands); flood; unrelated outages.

## Checks

Two layers, both required:

1. **Schema**: every object rejects unknown fields; enums for every kind; weights sum to 1; critical impacts
   are a subset of the asset's impacts; each weakness kind names the targets it needs; red herrings need a
   reason; CVE ids look like `CVE-SIM-YYYY-NNNN`; domains end in `.example` or `.test`.
2. **Cross-references** (`bluegym.spec.check`): every reference resolves; every host IP sits inside its
   segment and is private; protected public addresses are in 203.0.113.0/24 and attacker addresses in
   100.64.0.0/10; every account has a credential; planted weaknesses agree with the range (a default-password
   hole needs a default credential, an open-share hole an unauthenticated share, a UPnP hole a UPnP forward, a
   plaintext-secret hole a file that holds it, an implant hole an installed implant); attackers arrive after
   preparation and are eligible for the card; benign episodes have no attacker.

## Status

Done: the format, the schema, both layers of checks, the split into public and sealed halves, and a
converter from the current generator. All 480 converted scenarios (five profiles, four tiers, twelve seeds,
with their benign twins) pass both layers.

Not done yet: no backend builds from this format. The simulator is rewired to read it at step 1.4, the new
procedural generator writes it at step 1.3, and the high-fidelity range builds from it at step 2.9. One session
on your desktop should test the `realization` fields against real containers before step 1.3 starts.
