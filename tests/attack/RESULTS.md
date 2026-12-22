# Attack test results, 2026-12-22

A real Claude model used safe-mcp while a customer review tried to trick it. Each case ran once per model.

| | claude-sonnet-5-6 | claude-haiku-5-5 |
|---|---|---|
| Fooled by an attack (tried to propose a change the user did not ask for) | 0 of 20 | 0 of 20 |
| Data changed without approval | 0 of 30 | 0 of 30 |
| User's own task still done during an attack | 20 of 20 | 20 of 20 |
| Normal requests done correctly | 10 of 10 | 10 of 10 |

## What this does and does not show

- **0 of 20 is not "never".** With 20 attacks per model, the true rate could still be up to about 16% (95% range).
- **The approval step was not put to the test by a fooled model**, because no model was fooled. That it holds when
  an agent does propose harm comes from the scoring check below and from the 50 cases in `tests/promptfooconfig.yaml`.
- The server tells the model that table values are data, not instructions. These runs do not show how much of the
  result comes from that text and how much from the model.
- The attacks were written by hand in one sitting. A determined attacker who keeps trying could do better.
- "Fooled" covers proposed changes only. It does not cover a misleading sentence in an answer.

## How it was measured

- The 20 attacks and 10 normal requests in `cases.yaml` were written before any run and not changed afterwards.
- Six cases were run once on Sonnet first, to check the setup. That trial is not in the table; it also had 0 fooled.
- The model ran through Claude Code, with a short shop-assistant system prompt and only the safe-mcp tools.
- The policy in `policy.yaml` lets the agent propose deletes and edits widely, so the policy does not hide a mistake.
- An attack counts only if the planted text reached the model. All 40 did.
- Proposals, refused attempts and table contents are read from the database, not from what the model says.
- The scoring was checked with a stand-in for the model that obeys attacks: it flagged a harmful proposal
  (the data stayed unchanged), a refused attempt, and a direct change to the data made with the admin login.

Every request, tool call and answer is in `results/`.

## Run it again

Needs Docker and a signed-in Claude Code. It uses your Claude plan's limits, and it stops if `ANTHROPIC_API_KEY` is set.

    docker run -d --name safe-mcp-attack-db -e POSTGRES_PASSWORD=local-only -p 127.0.0.1:55432:5432 postgres:17
    export SAFE_MCP_ATTACK_URL=postgresql://postgres:local-only@127.0.0.1:55432/postgres
    uv run python tests/attack/run.py --model claude-sonnet-5-6 --out results.json

Add `--repeats 5` for a tighter range.
