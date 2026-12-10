# SelamatPay AI Fraud-Support Agent

A Python agent for the SelamatPay simulator. It uses a deterministic policy engine to gate actions, a model adapter for language understanding, case-scoped verification, human handover and a tamper-evident JSONL audit log.

## Run on macOS

1. From the project root, create/activate your Python environment and install the OpenAI SDK:

   ```bash
   python -m pip install -U openai
   ```

2. Copy `.env.example` to `.env` in the project root and fill in your own values. Never commit `.env`.
3. Start the simulator using the supplied `system_start.command` from the project root.
4. In another terminal:

   ```bash
   cd agent_skeleton
   python agent.py
   ```

5. In the simulator Setup screen, set the agent URL to `http://host.docker.internal:9001` if `AGENT_PORT=9001`.

## Configuration

Required: `SIM_TOKEN` must match the simulator Setup screen; `MODEL_API_KEY` must be a valid model provider key; `MODEL_NAME` should be a model supported by that key; `SIM_URL` defaults to `http://127.0.0.1:8100`; `AGENT_PORT` defaults to `9000` (use `9001` in this project setup if port `9000` is occupied by ClickHouse).

## Components

- `agent.py`: HTTP-facing conversation orchestration, verification and handover.
- `policy_engine.py`: deterministic risk and action authorization. It does not call tools.
- `policy_v1.json`: versioned machine-readable baseline policy.
- `tools.py`: supplied simulator tool client.
- `model.py`: OpenAI-compatible model adapter.
- `audit.py`: privacy masking, SHA-256 hash-chain writer and verifier.
- `verify_chain.py`: standalone tamper check.

## Safety defaults

All financial and account-change actions start in Shadow. A-04 holds are never run automatically in this baseline. High risk and A4 mandatory triggers always hand over. The emergency exception is limited to medium-risk pending holds, requires the configured waiting period and safeguards, and cannot bypass any H-01 through H-09 trigger. CR-001 is not applied: autonomous confidence remains 0.85 pending comparative evidence and approval.

## Important current limitations

This is the first integrated implementation pass, not a claim of production readiness. The simulator's verification answer parser currently accepts explicit key/value answers only; test it against the supplied customer flows. Model classification is schema-checked but requires a real configured API key. Daily hold counters, persistent stage approvals, promotion/demotion evidence windows, staff approval reconciliation, and comprehensive evaluation reporting still need simulator-backed integration tests before any action stage is promoted. Keep action stages in Shadow until those tests pass.
