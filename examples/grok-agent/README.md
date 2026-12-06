# Grok Agent + A2A Delegation Governance Gateway

Reference end-to-end integration showing an xAI **Grok** agent (via the [xAI Responses API](https://docs.x.ai/), compatible with **Grok Build** and **Grok Bot** workflows) calling a governed A2A tool behind a Rust **A2A Delegation Governance** gateway.

## What this demonstrates

1. **Signed Agent Card (`GET /.well-known/agent-card.json`)** — the Rust gateway (`gateway/`) signs its A2A v1.0 Agent Card with ES256 (`a2a-gov-card`) and marks `https://kya.observer/ext/a2a-governance/v0.1` as required (`a2a-gov-extension`).
2. **Grok tool call (`POST /v1/responses`)** — the first request sets `tool_choice` to `search_reading_vault`, so Grok emits that `function_call` before it can answer. The follow-up request, which carries `function_call_output`, leaves `tool_choice` on `auto`.
3. **Pause in `TASK_STATE_AUTH_REQUIRED`** — the Python agent (`grok_agent.py`) sends an A2A `hello` carrying its P-256 public key (`AgentKey`), and the gateway pauses the task with a draft mandate, HTTPS `approvalUrl`, `challengeId`, `aud`, and single-use `nonce`.
4. **Out-of-band trusted approval surface** — approval happens outside Grok's prompt and context (`POST /surface/challenges/{id}/approve` or `/deny`). Approving signs an AP2 open mandate (`a2a-gov-mandate`) bound to the agent's key (`cnf.jwk`) with explicit field and use-count constraints.
5. **Closing-hop presentation & PDP enforcement** — the agent polls `GetTask`, builds a closing hop bound to the concrete call (`a2a_governance.a2a.continuation`), and resumes the task. The gateway's Rust PDP (`a2a-gov-pdp`) enforces constraints, nonces, and use limits. Overreach (such as a prompt-injected LLM requesting `private_notes` when only `title` and `published` were approved) is denied with `INVALID_MANDATE` (`-31000`).
6. **Verified receipts & hash-chained audit log** — every decision (pass or deny) mints an ES256-signed Mandate Receipt appended to the gateway's hash-chained `Log` (`a2a-gov-receipt`, inspectable at `GET /audit/receipts`). The agent cryptographically verifies the receipt with `verify_receipt` before passing the authorized output back to Grok as `function_call_output`.

## Layout

| Path | Role |
|---|---|
| [`gateway/`](gateway) | Self-contained Rust HTTP/JSON-RPC A2A gateway + trusted surface + hash-chained receipt log (uses all six `a2a-gov-*` workspace crates, zero extra dependencies) |
| [`grok_agent.py`](grok_agent.py) | Python Grok Responses API client + `a2a-governance[a2a]` tool bridge + CLI |
| [`tests/test_grok_agent.py`](tests/test_grok_agent.py) | End-to-end pytest suite (deterministic mock Grok server for CI + optional live `XAI_API_KEY` test) |

## Quickstart

### Run the automated tests (no API key required)

```sh
# 1. Rust gateway unit + integration tests
cargo test -p a2a-gov-grok-gateway

# 2. Python bindings + end-to-end Grok agent tests (mocked /v1/responses)
cd bindings/python
uv sync --python 3.13
uv run maturin develop
uv run pytest ../../examples/grok-agent/tests/test_grok_agent.py
```

### Run against the live xAI Grok API

```sh
export XAI_API_KEY="xai-..."
export GROK_MODEL="grok-4.7"   # optional; this is the default model id

# Live smoke test
cd bindings/python
uv run pytest -v ../../examples/grok-agent/tests/test_grok_agent.py -k live

# Interactive CLI demo (prompts on the out-of-band surface before releasing data)
uv run python ../../examples/grok-agent/grok_agent.py \
  --prompt "What articles have I read about Rust? List titles and dates."
```

Pass `--auto-approve` for non-interactive runs, or `--gateway-url http://127.0.0.1:8787` to connect to a separately started gateway (`cargo run -p a2a-gov-grok-gateway`).
