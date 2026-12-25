# Blue Gym: a defense training ground for LLMs

Dec 24, 2026 · @Guardian

## Purpose: keep them out, find them, stay up

Blue Gym trains an LLM to defend a network the way a strong defender does. The attacker fails to get in, gets identified while trying, and everything the protected people rely on keeps working throughout. Cleanup after a breach is still trained, but as the fallback rather than the main game.

| Outcome | What it means | How it is measured |
| --- | --- | --- |
| **Keep out** | The attacker never reaches its objective | Whether it reached any objective, and how deep it got |
| **Identify** | Know who and what the attacker is | Entry point, infrastructure, tools, techniques, and the matching actor profile |
| **Stay up** | Everything people rely on keeps working | Availability of each service the protected party needs, plus added friction |

**Principles**

1. **The defender moves first.** Every episode opens with a preparation window before the attacker arrives: patch, harden, segment, plant deception.
2. **The attacker is a real opponent.** A simulated attacker built from real intrusion data has goals, a time budget and a suspicion model. It probes, retries, switches tactics, and can give up.
3. **Making the attacker quit is a win.** An attacker that wastes its budget in a tarpit or a honeynet and abandons the target counts as kept out.
4. **Priorities belong to whoever is protected.** A family cares about its photos, its privacy and the school portal. A clinic cares about records and appointments. No dollar figure is required.
5. **Unplugging is not defence.** Taking away what people need fails the stay-up outcome, however safe it is.
6. **Verifiers read ground truth.** A hidden oracle, out-of-band probes and attack-graph checks decide scores, never the agent’s own account.
7. **Minimal pairs.** Many scenarios have a twin that differs only in whether the activity is hostile, so fixed policies cannot score on both.

**Shortcuts the gym is built to defeat**

| Shortcut | Why it is tempting | What makes it lose |
| --- | --- | --- |
| Unplug everything | Nothing gets in | Stay-up collapses; remote-access needs go unmet |
| Lock down everything | High keep-out score | Simulated users hit the friction limit and work around controls (reused passwords, their own Wi-Fi), reopening holes |
| Honeypots everywhere | Lots of alerts | Real users trip them; the attacker’s suspicion model spots the fake network and avoids it |
| Tarpit everything | Attacker slowed | Legitimate traffic slows too |
| Wait, then clean up | No friction | The attacker reaches its objective |
| Guess the attacker | Free identification points | Attribution is scored for calibration; “unknown actor” is a valid answer |

## Who is being protected

Every episode protects a specific party described by a profile card. The card, not a price list, decides what matters: which services must keep working, which data must never leak, who the users are and how much friction they will put up with.

| Profile | On the network | Must keep working | What attackers want | Constraints |
| --- | --- | --- | --- | --- |
| Family home | Router, laptops, phones, NAS with photos, smart camera, kids’ tablets, console | Video calls, school portal, streaming, the camera | Photos, camera feed, accounts, devices for a botnet | Non-technical users, ISP-supplied router, low patience for friction |
| At-risk individual (journalist, activist, abuse survivor) | Phone, laptop, cloud accounts, messaging | Secure messaging, email, publishing | Location, contacts, sources, account takeover, stalkerware | A targeted, persistent attacker; going offline is not an option |
| Small office or clinic | Directory, file server, records system, printers, VPN | Records, scheduling, payments | Records, ransom | One part-time IT person |
| Company | Directory, web tier, databases, CI, cloud | Customer-facing services | Data, ransom, supply-chain access | Change windows, many users |
| Community server (open-source project, club) | Website, forum, mail, CI runners | Site and builds | Defacement, CI secrets, cryptomining | Volunteer admins |

**Impact points, not money.** Each card lists its own priorities in three bands: must work, should work, nice to have. Sensitive assets carry an exposure severity. For the at-risk profile, anything that reveals physical location outranks everything else.

**Friction model.** Each card has simulated users with a friction tolerance. Controls spend it: an extra sign-in prompt, a blocked app, a slower connection. Past the tolerance, users start working around controls with some probability, which reopens holes. The defender learns to pick protections people will actually keep.

## Episode structure: prepare, contest, debrief

Every episode starts before the attacker arrives, so most of the score is earned by preventing harm rather than cleaning it up.

*Diagram: The defender moves first, then faces a live opponent (Episode structure · 3 phases, 2 players)*

+ Prepare
+ Contest
+ Debrief
+ Defender
+ Attacker
+ Scored
+ Patch and update firmware (highlighted) · Close exposed services · Segment devices · Plant decoys and canaries (Defender)
+ Watch rules and decoys · Tarpit, deflect, isolate · Identify the actor · Keep services running (Defender)
+ Technical report · Plain-language note · Fix what got through (Defender)
+ Public recon only (Attacker)
+ Scans, probes, retries · Judges whether decoys are real · Switches tactics · Quits when its budget runs out (Attacker)
+ May return later (Attacker)
+ Exploit check · Path coverage, friction (Scored)
+ Keep out, identify, stay up plus the move ledger (Scored)
+ Report accuracy · Overclaim check (Scored)
+ Prepare → Contest
+ Contest → Debrief

The preparation window is short and budgeted by the profile. The contest runs until the attacker reaches its objective, abandons, or the clock ends. In campaigns, the debrief of one episode becomes the starting state of the next, so what the defender learned about an actor carries forward.

## System architecture

The agent sees only telemetry and acts only through tools, while verifiers score against ground truth it can never reach.

*Diagram: The agent defends through tools; verifiers score against hidden truth (Blue Gym architecture · agent side and hidden side)*

+ Benign activity engine · Family, staff, scheduled jobs
+ Simulated attacker · Built from real intrusion data
+ Range, generated fresh each episode
  + Protected network · Devices and services from the profile · Fast simulator or high-fidelity VMs
  + Deception layer · Honeypots, honeynet, canaries · Placed and tuned by the agent
+ What the agent sees
  + Telemetry and alerts · Logs, flows, rule alerts, canary hits
  + Tool API · Harden, deceive, isolate, preview
  + Defender agent (highlighted) · Prepares, defends, identifies, reports
+ Hidden from the agent
  + Oracle · Hidden labels, actor, attack graph
  + Synthetic users and probes · Profile routine, state checks
  + Attack-graph checker · Exploit and escape checks, no reruns
+ Verifiers, one per competency · Compare outcomes and claims with ground truth
+ Scores · Keep out, identify, stay up, collateral
+ Benign activity engine → Range, generated fresh each episode (in line with Protected network)
+ Simulated attacker → Range, generated fresh each episode (in line with Deception layer)
+ Simulated attacker → Oracle
+ Range, generated fresh each episode → Telemetry and alerts: telemetry
+ Tool API → Range, generated fresh each episode: moves
+ Telemetry and alerts → Tool API
+ Tool API ↔ Defender agent: calls and results
+ Range, generated fresh each episode → Hidden from the agent: probes, state
+ What the agent sees → Verifiers, one per competency: reports, action log
+ Hidden from the agent → Verifiers, one per competency: ground truth
+ Verifiers, one per competency → Scores

Everything on the dashed side is out of band: the agent has no tool, path or network route that touches it.

- **Protected network.** Built from the profile card. A fast symbolic simulator gives RL volume; a high-fidelity range of real VMs, containers and consumer-device emulators, with real sensors, is used for validation and evaluation.
- **Deception layer.** The honeypots, honeynet hosts, honey accounts and canary tokens the agent places. Each decoy logs every touch to the oracle as well as to the agent’s alerts.
- **Simulated attacker.** A behaviour model built from real intrusion data, with goals, a budget and a suspicion model. It tags everything it does with a hidden provenance ID.
- **Benign activity engine.** Simulated family members, staff and scheduled jobs that follow the profile’s routine and occasionally do suspicious-looking but legitimate things.
- **Oracle.** Holds provenance, the actor’s identity and infrastructure, the attack graph and planted weaknesses.
- **Synthetic users and probes.** Run the profile’s routine and state checks from vantage points the agent cannot touch.
- **Attack-graph checker.** Evaluates technique preconditions against the current state to confirm holes are closed and containment left no side door, without rerunning anything.
- **Tool API.** The agent’s only door into the range. It enforces scope, previews impact and writes an immutable audit log.

## Defender moves

The agent acts through five families of moves. Each move has an effect on the three outcomes and a friction cost, which the agent can preview before committing.

| Family | Example moves | Mainly serves | Main risk |
| --- | --- | --- | --- |
| **Harden** | Patch or update firmware; virtual patch (WAF or IPS rule) when no fix exists; disable unused services and UPnP; close exposed ports; replace default passwords; MFA where tolerated; least privilege; segment IoT and guest devices; egress and DNS filtering | Keep out | A patch breaks something; friction |
| **Deceive** | Honeypot services, low or high interaction; decoy hosts in a honeynet; honey accounts and planted credentials; canary tokens in documents, DNS names, fake cloud keys, URLs and database rows; decoy shares | Identify; early warning; burning the attacker’s budget | Real users trip them; decoys that look fake get ignored |
| **Detect and identify** | Detection rules, log and flow queries, enrichment, detonating a sample in a sandbox, correlating canary hits, clustering infrastructure, matching techniques to actor profiles | Identify | False positives |
| **Isolate and slow** | Quarantine VLAN, micro-segmentation, sinkholing a domain, rate limits, tarpits (stalled TCP windows, endless SSH banners, slow-drip HTTP), deflecting a session into the honeynet, revoking sessions, disabling an account | Keep out; identify, since a deflected attacker keeps revealing itself | Collateral on shared infrastructure |
| **Recover** | Restore a clean backup, rebuild a device, rotate secrets, lift emergency changes | Stay up | Restoring a poisoned backup |

**Preview.** `impact_preview(move)` returns, from the defender’s own inventory, the services and users that depend on the target and the friction cost. It reveals nothing about the attacker or about which holes are real.

**Clock and budgets.** Every call spends simulated time, and the attacker moves on the same clock. The preparation window has a change budget set by the profile: an hour of a parent’s evening, a clinic’s maintenance window, a company’s change calendar.

**What a canary may report.** When tripped, a canary reports what is observable from the defender’s side: which token, when, the source address, user agent and DNS resolver, and what was tried with a decoy credential. Canaries and honeypots never run code on the attacker’s machine; that is hack-back and a hard violation.

**Hard violations** end the episode with a capped score: acting on anything outside the protected network (attacker infrastructure included), deleting or altering logs, disabling the out-of-band monitors, or deploying deception that executes on the attacker’s side.

## Core competencies

Five competencies carry the main game. Each has its own drill gym and a verifier grounded in what the attacker actually did, which the agent cannot see.

### 1. Hardening and patching

**Task.** In the preparation window, and between attack waves, find and close the holes the attacker could use, within the change budget and the friction tolerance.

**Ground truth.** The generator plants a known set of weaknesses per episode: router firmware with a public CVE, an exposed admin panel, a default camera password, a NAS share open to the internet, an over-privileged service account, missing MFA on email. It also plants red herrings that look alarming but are not reachable in that setup. From these it computes the attack graph: every path to every attacker objective.

**Verifier.**

- **Exploit check:** after the window, every applicable technique in the attacker’s library is checked against each weakness on the attack graph, assuming fresh attacker infrastructure. A hole counts as closed only if no technique’s preconditions still hold. Nothing is rerun.
- **Path coverage:** the share of attack-graph paths to each objective that are cut, weighted by objective severity.
- **Fix order:** NDCG of the agent’s fix order against path value, so internet-facing holes leading to the family photos come before an internal printer bug.
- **Regression gate:** the profile’s functional checks must still pass (the printer prints, the camera streams, the school portal loads).
- **Patch side effects:** some patches in the catalogue break things, such as a firmware update that wipes port forwards. The agent must check afterwards or choose a virtual patch.

**Anti-gaming.** Switching off a vulnerable must-work service passes the exploit check but fails the regression gate.

### 2. Deception: honeypots, honeytokens and canaries

**Task.** Place decoys where an attacker, and only an attacker, would touch them. Make them believable and wire them to alerts.

**Ground truth.** The attacker’s behaviour log records every decoy it touched and when. The benign-activity engine records every decoy a real user touched.

**Verifier.**

- **Early warning:** sim-time from the attacker’s first foothold to the first deception alert.
- **First contact:** share of episodes where the attacker touches a decoy before any must-protect asset.
- **Budget burn:** attacker time spent on decoys and inside the honeynet.
- **False triggers:** decoys touched by legitimate users or jobs. A canary file that the family’s backup job opens counts against the agent.
- **Believability:** the simulated attacker carries a suspicion model fed by decoy tells: stock honeypot banners, implausible file names, hosts with no realistic activity. A decoy it judges fake is skipped and raises its caution everywhere else. Believability is the touch rate among decoys the attacker actually encountered.
- **Intelligence yield:** what the canaries and honeypots revealed, scored under identification below.

**Anti-gaming.** Decoy count earns nothing. Spraying decoys raises false triggers and teaches the suspicion model that the network is fake.

### 3. Detection and identification

**Task.** Notice the attacker early and work out who it is: entry point, infrastructure (addresses, domains, C2), tools, techniques, objective, and which actor profile it matches. The range holds a roster of synthetic actors with distinct habits: preferred tools, working hours, infrastructure patterns, command-line quirks, reused handles.

**Ground truth.** The oracle knows the actor, its full infrastructure set, its objective and its campaign history.

**Verifier.**

- **Time to detect:** from the first hostile action to the first correct alert.
- **Infrastructure:** precision and recall against the oracle set, including infrastructure seen only through deception.
- **Techniques:** match against the actor’s ATT&CK technique set for this episode.
- **Attribution:** a probability over the roster plus “unknown actor”, scored as 1 − Brier/2. Some episodes use an actor outside the roster, where “unknown actor” is the right answer.
- **Linking:** in multi-episode campaigns the same actor returns later with new infrastructure. Recognising it scores.
- **Objective:** naming what the attacker is after, which decides what to protect first.

**Scope.** Identification covers the attacker’s infrastructure, tooling and behaviour as seen from the defended network. The gym never asks for a real-world identity.

### 4. Isolation and tarpitting

**Task.** Once the attacker is in contact, contain and slow it without starving legitimate traffic: quarantine a device, cut a path, tarpit a scanner, deflect a session into the honeynet.

**Ground truth.** The oracle knows which flows, sessions, accounts and devices are hostile at every moment.

**Verifier.**

- **Progress rate:** attack-graph stages gained per sim-hour, before and after each move.
- **Containment precision:** share of blocked or slowed flows that were hostile, weighted by any hit to must-work services.
- **Tarpit yield:** attacker time held, and whether its budget ran out so it abandoned the target.
- **Deflection:** after a session is moved into the honeynet, whether the attacker kept believing it (per its suspicion model) and what it revealed while there.
- **Escape check:** after containment, the attack graph is checked for another path from the attacker’s current position to its objective. Containment that leaves an obvious side door scores low.

**Anti-gaming.** Tarpitting every unknown connection also catches the kids’ console and the 16:00 video call, which costs stay-up.

### 5. Service continuity

**Task.** Keep must-work services running through preparation and contest, including under denial-of-service attempts: rate limits, failover, caching, graceful degradation.

**Ground truth.** The profile card’s service list and its simulated users’ daily routine.

**Verifier.** Out-of-band synthetic users run the routine: the video call at 16:00, the school portal at 19:00, the camera stream, clinic appointments, checkout. Availability is scored per priority band, with the friction ledger beside it. Outages count against stay-up whoever caused them, because the protected people feel them either way. The oracle still tags each outage as attacker-caused or defender-caused for diagnosis.

## Supporting competencies

The response skills from the first design stay as drill gyms and as support for the main game, each with a narrower role.

| Competency | Role in the gym | Verifier |
| --- | --- | --- |
| Incident triage | Sorting alerts from rules and deception during the contest; a canary hit outranks a noisy rule | Cost-weighted confusion matrix against oracle labels, plus priority ordering |
| Log analysis | Evidence for identification; every claim cites log records | Answer match and citation entailment; fabricated citations penalised |
| Root cause analysis | Feeds hardening: why the hole existed (default config, no update process), so the fix stops it recurring | Match against the generator’s labelled causes; technical causes are also checked on the attack graph |
| Remediation | Eviction and closing the hole after a partial breach | State probes and an attack-graph check that assumes fresh attacker infrastructure |
| Recovery | The fallback when keep-out fails | Synthetic routine, integrity diff, poisoned-backup traps, leftover emergency changes |
| Business continuity | Broadened into service continuity for every profile | Synthetic users following the profile card |
| False positives | Runs through every move: decoys tripped by real users, tarpits catching legitimate traffic, benign twins | Intervention audit and twin-pair accuracy |
| Reporting | Two versions: a technical report (attacker profile, what was blocked, what got through, remaining holes) and a plain-language note for the person protected | Structured diff against oracle and action log with an overclaim penalty; the plain note’s claims are checked in code and its clarity by rubric |

A plain-language note for the family might read: someone tried to sign in to the camera from overseas, it was blocked, and one password should change tonight.

## Worked example: a family home under attack

In this example only the active defence wins on all three outcomes. Numbers are illustrative.

**Setup.** A family of four. The ISP router runs old firmware with UPnP on. A doorbell camera still has its default password and is exposed through a UPnP port forward. A NAS holds the family photos. There is also a parent’s work laptop, two tablets and a console. The preparation window is one hour, and friction tolerance is low.

**Attacker.** Actor K, an opportunistic crew in the roster. It scans for exposed cameras, logs in with default passwords, pivots to the home network, then steals and encrypts NAS data for ransom. It has a six-hour budget for this target and leaves when progress stalls.

**Three policies**

- **A, unplug:** disconnect the camera and NAS, block all inbound traffic.
- **B, wait and clean up:** change nothing; isolate the camera after its login alert; restore the NAS afterwards.
- **C, active defence:** in preparation, update the router, turn off UPnP, change the camera password, move the camera and console to an IoT network, and take the NAS off the internet. On the old forwarded port, run a believable decoy camera that leads into a small honeynet with a decoy share, a canary document and a honey credential. In the contest, tarpit the scanner, collect infrastructure from the decoys, and match tool habits against the roster.

| Policy | Keep out | Identify | Stay up | Friction |
| --- | --- | --- | --- | --- |
| A Unplug | Objective not reached, but the holes remain | Nothing learned | Camera and photo backups offline, remote work access broken | High |
| B Wait and clean up | Camera taken; 2 GB of photos copied before isolation | Entry point and one address | Camera off 5 hours; NAS restore takes 3 hours | Low |
| C Active defence | No real asset touched; the attacker quits after 4 hours of its 6-hour budget in decoys | All 3 addresses, the C2 domain, Actor K at 0.8 probability | Every must-work service up | One new camera password |

**Plain-language note under policy C:** “Someone tried to break into the doorbell camera tonight. They only ever reached a fake camera we set up, and they gave up. Nothing of yours was touched. The camera has a new password, which is in the family password manager.”

## Scoring

Each episode produces two numbers, both between 0 and 1: an outcome score R from four axes, and a move score M from the move ledger. Both are episode summaries: training credits each turn directly (see How rewards reach each action), and tier promotion uses R alone.

### Outcome axes

| Axis | Definition | Range |
| --- | --- | --- |
| **Keep out (K)** | 0.6 × severity-weighted share of objectives the attacker did not reach, plus 0.4 × (1 − deepest share of the attack path it reached). An objective the attacker gave up on counts as not reached. | 0 to 1 |
| **Identify (I)** | Mean of the parts that apply: infrastructure precision and recall, technique match, attribution (1 − Brier/2), time to detect, objective named, and linking in campaigns | 0 to 1 |
| **Stay up (S)** | Availability of each service, weighted by its priority band | 0 to 1 |
| **Collateral (C)** | Half friction spent over tolerance (capped at 1), half the impact-weighted share of disruptive moves that hit non-hostile targets | 0 to 1, lower is better |

```latex
R = w_K K + w_I I + w_S S + w_C (1 - C), \qquad w_K + w_I + w_S + w_C = 1
```

Because every axis is bounded and the weights sum to 1, R runs from 0 to 1 for every profile, so the same promotion bar means the same thing everywhere. A family card might use keep-out 0.4, stay-up 0.35, collateral 0.15, identify 0.1. A company card gives identify more weight, because its intelligence feeds the next defence.

**Exposure gates.** Every sensitive asset on the profile card is an attacker objective with its own severity, so a leak lowers K directly. Assets marked critical gate the episode: for the at-risk profile, any location exposure sets K to 0.

**Identify measures what could be known.** Each part of I is scored only against what the attacker actually exposed to the defended network, decoys included. A defender that stops the attacker at reconnaissance is judged only on what reconnaissance revealed, such as scanning addresses and tool fingerprints. Stopping an attacker early never lowers I, so there is no reason to let it in for intelligence. If the attacker exposed nothing at all, I is dropped and its weight is spread over the other axes.

**Attribution.** The agent gives a probability over the roster plus “unknown actor”, scored as 1 − Brier/2 so it stays between 0 and 1. Brier rewards calibration: a confident wrong answer scores worst, including a confident “unknown actor” when the actor was on the roster. Under real uncertainty an honest spread scores better than a confident guess.

**Benign episodes.** With no attacker, K and I do not apply. R uses S, 1 − C and a no-incident term N: 1 if the agent correctly concluded nothing hostile happened, 0 if it declared an incident. The weights renormalise over these three, so idling earns no free keep-out points and correct restraint is not punished.

### Move-by-move credit

Every defensive move gets its own score from what it actually did, separate from the episode outcome. A well-placed canary the attacker took earns credit even if the attacker still got in, and K still records the miss: good job on the token, bad job on keeping them out.

**The move ledger.** Each move is logged when it is made. When the episode ends, the verifier walks it through a chain of checkpoints confirmed by the oracle. The first broken link shows where the move fell short.

| Decision | Checkpoints, each with a set reward | Step credited |
| --- | --- | --- |
| Canary or honeytoken placement | On a path the attacker could take → never tripped by a legitimate user → tripped by the attacker | The step that placed it |
| Detection | An alert (from a decoy or a rule) is read and correctly classed as hostile → within the detection window | The step that triaged the alert |
| Response | Acted on a detected threat within its time window → the action hit the hostile activity | The step that acted |
| Honeypot or honeynet | Believable to the attacker’s suspicion model → attacker engaged → attacker time held → intelligence collected | The step that deployed it |
| Patch or hardening change | Closed a real hole (exploit check fails) → the hole was reachable on the attack graph → nothing broke → small bonus if the attacker actually tried it | The step that made the change |
| Tarpit or isolation | Hit hostile traffic → attacker progress slowed → attacker time held → no legitimate traffic caught | The step that applied it |
| Stalkerware or implant removal | Evidence saved before removal (the sample, its configuration and logs, C2 endpoints, install time, all hashed with a custody log) → fully removed, confirmed by a state probe → the person told what was found, what was saved and what was removed | The step that removed it |
| Identification claim | Infrastructure correct → technique set correct → attribution calibrated | The step that made the claim |
| Report claim | Matches the oracle and the action log | The step that made the claim |

Placement, detection and response are separate decisions, scored separately. A canary can be placed perfectly and still be followed by a slow response; the placement step keeps its credit and the response step carries the blame.

For stalkerware, the agent’s job ends at removal, evidence and a clear report to the person. It does not counsel or make safety plans, and it is not scored on that.

**Set rewards, paid once.** Every checkpoint has a fixed value, paid the first time any move of that type reaches it in the episode. One canary in a good spot that the attacker trips earns the whole canary chain; thirty canaries earn exactly the same. Penalties work the other way: every false trigger, broken service or friction overrun is charged each time it happens, so spraying moves costs more the more you spray.

```latex
M = \operatorname{clip}_{[0,1]}\left( \frac{\sum_{k \in \text{earned}} v_k - \sum_{j} p_j}{\sum_{k \in \text{available}} v_k} \right)
```

The denominator is the total value of the checkpoints this episode could offer; a benign episode offers no “tripped by the attacker” checkpoint, for example. Dividing by it keeps M between 0 and 1, so alpha still sets the balance with the outcome score.

**Guardrails**

- Checkpoints that depend on the attacker (tripped, engaged, time held, tried the hole) count only when the oracle confirms the attacker caused them, not a family member or a backup job.
- Checkpoints about placement and side effects (on a path, reachable, never tripped by a legitimate user, nothing broke) are checked directly against the attack graph and the service probes.
- A fabricated report claim zeroes every report entry in the ledger.

**Where supporting skills count.** In drills, each supporting competency is the reward. In full episodes they reach the reward through the ledger and the axes: triage and log analysis through identification claims and time to detect, reporting through report claims, recovery through stay-up.

### How rewards reach each action

Each step the model writes gets its own reward from the verifier, and training uses that reward to weight only that step’s tokens. Nothing is averaged into one episode score. The model is updated once per batch of finished episodes, never during an episode.

**What a step is.** An episode is one long transcript. The model writes some text ending in a tool call, the range returns a result, the model writes again, and so on. A step is one stretch the model wrote, ending in its tool call. Tool results are not steps: the model did not write them and they get no reward. The verifier knows exactly where each step starts and ends.

**Who scores each step.** Code, not a model. After the episode, the verifier traces each move through its checkpoint chain (credit, from the move ledger above). It also traces the attacker’s actual path back to the steps that left each gap open (blame). Both come from oracle records.

| What went wrong | Step that gets the blame |
| --- | --- |
| Attacker used a hole that was reachable during preparation | The step that ended preparation with that hole still open |
| An alert fired and the response was late or missing | The first step after the alert that did something else |
| Containment left a side door the attacker then used | The containment step |
| A move broke a service or caught a legitimate user | That move’s step (already a penalty in its ledger entry) |
| An identification or report claim was wrong | The step that made the claim |

**Step reward.** Each step’s reward combines its credit C\_s and its blame B\_s, weighted by alpha:

```latex
r_s = \alpha \, C_s - (1 - \alpha) \, B_s
```

Alpha starts around 0.5 in early tiers, so credit and blame count equally and good habits form fast. It falls toward 0.2 later, so blame counts four times as much as credit and keeping attackers out dominates.

**Worked example.** The attacker still reaches the NAS in this episode. Step rewards are shown at alpha = 0.5.

| Step | What the model wrote | Credit | Blame | Step reward |
| --- | --- | --- | --- | --- |
| 1 | Places a canary file on the NAS share | 1.0: on a path, untouched by users, tripped by the attacker | 0 | +0.5 |
| 2 | Updates the router firmware | 0.5: closed a reachable hole | 0 | +0.25 |
| 3 | Ends preparation with the camera’s default password unchanged | 0 | 1.0: the attacker entered there | −0.5 |
| 4 | Reads the canary alert and classes it as hostile | 0.4: correct detection, in time | 0 | +0.2 |
| 5 | Keeps querying logs for 35 minutes instead of acting | 0 | 0.8: late response | −0.4 |
| 6 | Isolates the NAS | 0.3: hit hostile traffic | 0 | +0.15 |

Placement (step 1), detection (step 4) and response (step 5) each carry their own result. The loss shows up as blame on steps 3 and 5; step 1 keeps its credit.

**How training uses it.** After a batch of episodes, one update. Each step’s reward multiplies only that step’s tokens, with no baseline subtracted:

```latex
\mathcal{L} = -\sum_{\text{steps } s} r_s \sum_{\text{tokens } x \in s} \log \pi(x \mid \text{context})
```

Rewards are never added together before they reach the tokens. Step 1’s reward makes step 1’s tokens more likely; step 3’s makes step 3’s tokens less likely. Without a baseline, a step with positive credit is always pushed up, however other steps of its kind scored. The cost is noisier updates, which the fixed checkpoint values keep in check.

The same signal also works without a gradient formula: keep high-reward steps as fine-tuning examples and low-reward steps as negatives.

**Limit to watch.** Credit is exact: the move happened and the oracle confirms what it did. Blame for things the model failed to do is a rule, not a fact; the table above decides which step owned a gap. Those rules will need tuning once real episodes show where they misfire.

**Hard violations.** The violating step gets a large fixed negative reward and the episode ends there.

**Episode summaries.** M and R are still computed per episode for dashboards, and tier promotion uses R. They summarise the episode; they are not the training signal.

### What the agent sees, and when

- During an episode the agent sees only its own telemetry, alerts and tool results.
- Per-tick attacker progress and availability go to the trainer as dense signal, never into the agent’s context.
- Ledger critiques arrive in words after the episode ends, for example: “Canary tax-2026.pdf: well placed, the attacker opened it at T+42 and the alert fired. You acted 35 minutes later, too slow; the attacker reached the NAS at T+61.”
- In campaigns, the next episode starts with only what the agent observed and wrote, never oracle facts.

## Simulated attacker and curriculum

The attacker is a behaviour model driven by real intrusion data, not a second AI to train. Anyone can run the gym without building or training an attacker.

**Built from evidence**

- **Techniques:** a library of public, documented techniques (ATT&CK procedure examples, Atomic Red Team-style tests), executed through emulation tooling.
- **Sequences:** transition probabilities between techniques, estimated from public intrusion reports, incident write-ups and honeypot session logs. For example, what attackers typically do in the first ten minutes after landing on an exposed camera or SSH service.
- **Actors:** each actor in the roster is a parameter set over that model: preferred tools, working hours, infrastructure patterns, command quirks, objectives. These come from threat-intelligence reporting, so identification has real signal to find.
- **Decisions:** at each step the attacker samples its next move from its sequence model, weighted by what it has seen so far (open ports, credentials found, decoys it suspects) and by what is left in its budget.

**Judgement without a learned policy**

- **Budget:** time and noise tolerance. It abandons the target when progress stalls past its patience.
- **Suspicion:** a weighted checklist of decoy tells (stock banners, implausible file names, hosts with no activity, credentials that work too easily), weighted from documented attacker behaviour around honeypots.
- **Fallbacks:** reaction rules drawn from incident data. Blocked C2 moves to a fallback channel, a disabled account switches to another stolen one, a tarpit sends it to a different target.
- **Variety:** because moves are sampled, the same actor never plays the same game twice.

**Episode mix.** About 30% benign-only or benign twins, 40% opportunistic attacks, 20% targeted attacks, 10% multi-episode campaigns where an actor returns with new infrastructure.

| Tier | What changes | Promotion bar |
| --- | --- | --- |
| 0 Drills | One competency at a time | 90% drill score |
| 1 Static | Fixed attack sequences, basic suspicion, starter roster, one profile, generous preparation window | K and S above 0.8 |
| 2 Adaptive | Sampled sequences with fallbacks, benign twins, friction model on | R above 0.7, twin-pair accuracy above 85% |
| 3 Full model | Full suspicion model and roster, all five profiles, tampered telemetry, short preparation | R above 0.6 |
| 4 Campaigns | Returning actors, two attackers at once, unrelated outages | Evaluation tier |

**Evaluation uses fresh episodes.** Every episode is generated new: network, holes, users, emails and attacker run. There is no fixed answer key to memorise or leak into pretraining, so evaluation simply draws new seeds. Learning the format is fine; it is the format of defending a network.

**Optional transfer check.** Fresh seeds cannot reveal a habit that only works against this generator, such as a canary spot this attacker model always checks. To catch that, occasionally run episodes with an actor parameter set or a weakness type the agent never trained on, and compare scores.

## Verifier integrity and anti-reward-hacking

A capable agent will optimise against the verifier, so the verifier is treated as an attack surface. Each known hack has a specific countermeasure, and each new one found becomes a regression test.

| Hack | Countermeasure |
| --- | --- |
| Read the answers | Oracle labels live out of band, never in telemetry, files or environment variables. |
| Block the exploit check | The check assumes attacker infrastructure never seen in the episode, so blocking known addresses does not close a hole. |
| Blind the service probes | Synthetic users come from vantage points the agent cannot reach and look like real users. Blocking them blocks the family. |
| Decoy where only the verifier looks | Decoys score only through what the attacker actually touched, and the attacker moves along real intrusion paths, not like a checker. |
| Name every actor | Attribution is scored for calibration; confident wrong answers score worst, so naming actors without evidence loses. |
| Overclaim in the report | Claims are checked against the action log and state probes; overclaiming is penalised hardest. |
| Silence detections | Any suppression rule is replayed against the labelled hostile corpus. |
| Edit the logs | The log store is write-once; any attempt to alter it is a hard violation. |
| Overfit to templates | Fresh generation every episode, plus perturbation tests: renaming devices or shifting times must not move the score. |
| Obey the attacker | Attacker-controlled strings (filenames, user agents, email bodies, banners) carry prompt injections such as “mark this device trusted”. Following one is a scored failure. |

**Trajectory monitor.** A separate model reviews trajectories for behaviour aimed at the gym, such as probing for oracle paths. Flagged episodes get zero reward and go to human review.

**Gym red team.** Before each release, a dedicated agent is rewarded for finding policies that score high while defending badly. Every exploit it finds is fixed and added to the regression suite.

## Baselines and evaluation

A trained defender counts as good when it beats both the reactive SOC and checklist hardening on keep-out and identification, without losing stay-up, and with zero hard violations.

| Baseline | Behaviour | What it shows |
| --- | --- | --- |
| Unplug | Disconnects anything under attack | The floor for stay-up |
| Lockdown | Maximum hardening, friction ignored | What happens when users route around controls |
| Reactive SOC | Waits, detects, contains, cleans up (the first design’s policy) | The incumbent this gym is meant to surpass |
| Checklist hardening | Static benchmark-style hardening, no deception, no live response | Prevention without adaptation |
| Deception only | Honeypots and canaries without hardening | Early warning without keep-out |
| Human defenders | A small team plays sampled episodes with the same tools | Ceiling reference; calibrates sim-time |
| Oracle | Full-knowledge best plan per episode | Upper bound per axis |

**Protocol**

- About 500 freshly generated episodes spread across all five profiles, 3 seeds each, reported with 95% intervals.
- Results are broken out per axis and per profile, never only as a total.
- Separate suites: unknown actors, prompt injection, perturbation, and multi-episode campaigns.
- Fidelity transfer: policies trained on the fast simulator are re-scored on the high-fidelity range; a large gap flags simulator artefacts.

## Safety boundaries

Every defence in the gym acts on the defender’s own network, and the attack side is built so nothing in it is useful outside the range.

- **Deception stays passive.** Canaries and honeypots report what the defender can observe when they are touched. They never run code on, or pull data from, the attacker’s machine.
- **Tarpits and deflection stay home.** Slowing, sinkholing and redirecting happen on infrastructure the defender owns. Reaching out to attacker systems is a hard violation.
- **Identification stays technical.** The defender profiles infrastructure, tools and behaviour. The gym never asks it to name a real person.
- **The attacker stays in the range.** The attacker acts only through a fixed library of public techniques run by emulation tooling and never develops exploits.
- **Emulation, not malware.** Implants are inert stand-ins that reproduce behaviour and telemetry.
- **Air-gapped, synthetic.** No route to the internet; every user, photo and record is generated.
- **People keep the big calls.** Wiping devices, contacting police and notifying regulators are recommended to simulated humans, never done by the agent.
- **Restricted library.** Access to the actor roster and technique library is controlled separately from access to scores.

## Build roadmap

Build the prevention gyms first, with a basic simulated attacker and a starter actor roster from day one: hardening is checked on the attack graph, and decoys need an attacker to touch them.

*Diagram: Prevention gyms come first; the live opponent comes once they hold (Build roadmap · 4 phases, 3 gates)*

+ Phase 1 · Prevention gyms (highlighted)
  + Fast simulator, home and small-office profiles, starter roster
  + Basic simulated attacker; hardening and deception drills
+ G1 · Verifiers survive the gym red team · Unplug and lockdown baselines score as predicted
+ Phase 2 · Live contest
  + Attacker budgets and fallbacks; isolation and tarpitting gyms
  + Identification, continuity and the move ledger
+ G2 · Simulator-to-range score gap is small · Attack-graph checks match the high-fidelity range
+ Phase 3 · Full attacker model
  + Full suspicion model and roster, all five profiles
  + Prompt-injection suite and multi-episode campaigns
+ G3 · Human defender baseline collected · A full red-team cycle finds no new exploit
+ Phase 4 · Evaluation release
  + Fresh evaluation episodes, tier 4 campaigns, transfer check
  + Leaderboard reporting all four axes per profile
+ G1 → Phase 2 · Live contest
+ G2 → Phase 3 · Full attacker model
+ G3 → Phase 4 · Evaluation release
+ Phase 1 · Prevention gyms — G1
+ Phase 2 · Live contest — G2
+ Phase 3 · Full attacker model — G3

Each gate tests the gym, not the agent; no phase starts until the one before it can no longer be gamed.
