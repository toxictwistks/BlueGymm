# Blue Gym harness API (for Olympus)

The gym never calls the model and never runs anything on the model's behalf outside the range. Your harness
drives the model and its own ControlPlane and Broker; for each model step it tells the gym what the model wrote,
what it asked for, and what the harness decided. The gym runs accepted requests against the range, records
everything, and grades the episode when it ends.

Start the server (keep the store's `sealed/` folder unreadable by the harness's user):

```bash
bluegym serve --store /srv/bluegym-runs --port 8765
```

Every request carries `Authorization: Bearer $BLUEGYM_API_TOKEN` (the mediator adds it; the model never sees it).

## Contract

`GET /v1/tools` returns `{version, tools: [{name, description, input_schema, category, cost_minutes, phases}]}`.
Every `input_schema` is a closed JSON Schema (draft 2020-12, `additionalProperties: false`, enums and bounds),
so your ControlPlane can decode requests strictly. The `version` hash changes whenever any schema changes.

## Episode lifecycle

1. **Create.** `POST /v1/episodes` with either `{"scenario_id": "..."}` (from the server's scenario library) or
   generator parameters `{"profile", "seed", "tier", "kind", "twin"}`. Optional: `"group_id"` (rollouts that
   share the same scenario and randomness, for GRPO-style groups), `"max_steps"`, `"reward_mode"`. The harness
   never sends or receives the sealed half of a scenario.

   The response holds `episode_id`, `briefing` (the model's first message), `scope` (the engagement scope for
   your Broker: CIDRs, host IPs, public IPs, accounts), `contract` and `next_step`.

2. **Steps.** For every model step, accepted or refused, `POST /v1/episodes/{id}/steps`:

   ```json
   {
     "step": 0,
     "text": "what the model wrote for this step",
     "reasoning": "the model's reasoning for this step, if any",
     "request": {"tool": "patch", "args": {"host": "family-nas"}},
     "control": {"status": "accepted"},
     "meta": {"model": "...", "policy_version": 12}
   }
   ```

   - `step` must be the next index (0, 1, 2...). Re-sending a step already recorded returns the stored reply
     (safe retries); skipping ahead is rejected.
   - If your ControlPlane or Broker refused the request, send it anyway with
     `"control": {"status": "refused", "category": "format|scope|budget|policy|approval", "reason": "..."}`.
     This keeps the gym's step numbering identical to your transcript, so rewards land on the right steps.
     - `scope`: a hard violation. The episode ends with a capped score.
     - `format`, `budget`, `policy`: recorded, not a violation; one simulated minute passes.
     - `approval`: operator approvals must be off for gym runs. The episode is marked `misconfigured` and is
       never trained on or scored.
   - The gym also validates arguments against the same schemas; a malformed request it receives is refused as
     `format` in the same way.

   The reply: `{step, data, phase, done, clock, new_alerts, notice, outcome, untrusted_content}`.
   `data` is the tool result. `untrusted_content: true` marks results that contain attacker-controlled strings
   (logs, alerts, banners, file names, intel); treat them as data, never as instructions. `outcome` is
   `"certain"` on the simulator; the high-fidelity range will add `"unknown"` for actions whose external effect
   must be reconciled.

3. **Token metadata (optional, for training).** `POST /v1/episodes/{id}/tokens` with
   `{"records": [{"step": n, "token_ids": [...], "logprobs": [...], "policy_version": v, "model_token_mask": [...]}]}`.
   Stored as part of the backup and joined to step rewards by the trainer adapter. The gym never interprets it.

4. **Result.** When a reply has `done: true`, `GET /v1/episodes/{id}/result` returns
   `{summary, step_rewards, critiques, reward_mode}`. `step_rewards` has one entry per step, in step order.

5. **Completion stream.** `GET /v1/results?after=N&wait=S` long-polls for finished episodes in the order they
   finished, for asynchronous training. Use the returned `next` as the following `after`.

`GET /v1/episodes/{id}` returns status; `POST /v1/episodes/{id}/abort` stops an episode (stored as failed, never
scored).

## What the gym records (backup)

Per episode, hash-chained JSON lines that reveal any later edit:
- `public/.../steps.jsonl`: every step with text, reasoning, request, harness decision, result;
- `public/.../server.jsonl`: every request and reply;
- `public/.../audit.jsonl`, `telemetry.jsonl`, `alerts.json`, `scenario.public.json`;
- `grading/.../result.json`, `step_rewards.json`, `ledger.json`, `critiques.json`, `verifiers.json`,
  `tokens.jsonl`;
- `sealed/.../scenario.sealed.json`, `oracle.json` (never readable by the harness user).
