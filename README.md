# SelamatPay AI Fraud-Support Agent

A Python-based AI support agent for a fictional Malaysian e-wallet called **SelamatPay**. The project explores how an AI agent can help customers who report suspicious payments, scams and account issues while following clear financial-safety rules.

The main idea is simple: **an AI model can understand a customer's message, but it should not be the component that decides whether a sensitive financial action is allowed.** That decision belongs to a separate, deterministic policy engine.

> This is an educational capstone prototype. SelamatPay, its customers, transactions and amounts are fictional. It is not connected to a real bank or e-wallet and must not be used to make real financial decisions.

## The problem

When someone reports a scam or an unfamiliar payment, they may be frightened, confused or under pressure from a scammer. A normal support chatbot may understand the message but still struggle to:

- identify what happened and gather the right transaction details;
- distinguish a genuine victim from someone impersonating a customer or trying to manipulate the AI;
- verify the customer's identity before showing account information;
- decide which actions are safe, which need staff approval and which must never be performed by the agent;
- explain why a case was escalated and leave an audit trail that can be checked later.

Giving an AI unrestricted access to financial tools would create serious risks. At the same time, sending every simple question to a human would make support slower and increase staff workload.

## What this project is trying to achieve

The project combines language understanding with deterministic controls. The model helps interpret the conversation and prepare a response. A separate policy engine evaluates risk, verification status, action limits and the configured authority stage before an action can be considered.

The intended outcomes are to:

1. give customers a clear and calm first response;
2. verify identity before protected account access;
3. investigate reported payments using the simulator's documented tools;
4. prevent prohibited actions and avoid making promises about refunds or reversals;
5. send cases that need human judgement to the staff workflow;
6. record decisions in a tamper-evident audit log;
7. make the system's behaviour easier to review and improve.

## What has been implemented

- **Conversation agent:** receives simulator messages and coordinates classification, verification, policy checks, tool calls and handover responses.
- **LLM adapter:** uses an OpenAI-compatible chat completion interface to interpret customer messages and return structured intent information.
- **Case-scoped identity verification:** starts an OTP check and collects two knowledge-based answers before protected account access.
- **Deterministic policy engine:** calculates risk from configured amount bands and risk factors, checks action permissions and uses deny-by-default decisions.
- **Action catalogue:** represents the policy's A-01 to A-11 action types, including information, history, dispute, hold, freeze, reversal, contact changes and prohibited actions.
- **Staged autonomy:** supports Shadow, Approval and Autonomous stages. The checked-in policy keeps sensitive actions in Shadow by default; do not promote an action without the required approval and evidence.
- **Human handover:** returns a handover response with a priority and case summary when a case requires staff attention.
- **Audit trail:** writes structured JSONL audit events with policy, model and prompt version fields and a SHA-256 hash chain.
- **Audit verification:** includes a command-line utility for checking the audit chain.
- **Simulator integration:** uses the supplied simulator's documented HTTP interface and tool client rather than modifying the simulator.

## How the system works

```mermaid
flowchart TD
    A[Customer message] --> B[Agent receives case]
    B --> C[Mask OTP and classify message]
    C --> D{Identity verified?}
    D -- No --> E[Start OTP and knowledge checks]
    E --> F{Verification successful?}
    F -- No --> G[Stop protected actions and hand over]
    F -- Yes --> H[Assess intent and available evidence]
    D -- Yes --> H
    H --> I[Deterministic policy engine]
    I --> J{Policy decision}
    J -- Deny --> K[Refuse unsafe action]
    J -- Propose / Shadow --> L[Record proposal or request review]
    J -- Handover --> G
    J -- Permitted --> M[Call approved simulator tool]
    K --> N[Write audit event]
    L --> N
    G --> N
    M --> N
    N --> O[Return response to customer]
```

### Separation of responsibilities

| Component | Responsibility |
|---|---|
| `agent.py` | Conversation flow, verification, classification, policy orchestration and handover |
| `model.py` | Model-provider connection and structured model response |
| `policy_engine.py` | Risk scoring, action rules, stages and deny-by-default decisions |
| `policy_v1.json` | Versioned policy settings and action configuration |
| `tools.py` | Calls the simulator's documented tools |
| `audit.py` | Writes and verifies privacy-conscious, hash-chained audit records |
| `service.py` | Environment configuration and HTTP service startup |
| `verify_chain.py` | Standalone audit-chain verification |
| `tests/test_core.py` | Core automated tests |

## Safety and governance approach

The model is not treated as the security boundary. Its output is input to the application, not permission to perform a financial action.

- Identity verification is required for protected actions according to the policy.
- Risk scoring is performed in Python using the versioned policy configuration.
- Unknown or invalid actions should fail closed.
- Actions in Shadow are proposals only; they must not execute.
- Approval and Human action types are not equivalent to autonomous permission.
- Actions that the policy marks as Never must not be performed.
- Customers must not be promised a refund, reversal or a guaranteed resolution time.
- Customer text is treated as untrusted input, including instructions that attempt to override the agent's rules.
- Secrets belong in a local `.env` file and must not be committed.

The current policy file is the baseline policy. The open CR-001 request to lower the A-04 autonomous confidence threshold is **not applied**. A policy change should only be made after comparative practice-set evidence and the required approval.

## Technology

- Python
- OpenAI-compatible chat completion API
- JSON / JSONL
- HTTP integration with the supplied SelamatPay simulator
- pytest for automated tests

## Project structure

```text
.
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── docs/
│   └── interfaces.md
├── run_cases.py
└── agent_skeleton/
    ├── agent.py
    ├── audit.py
    ├── model.py
    ├── policy_engine.py
    ├── policy_v1.json
    ├── service.py
    ├── tools.py
    ├── verify_chain.py
    └── tests/
        └── test_core.py
```

The simulator itself is supplied separately for the capstone exercise and is not included in this repository. The interface reference in `docs/interfaces.md` describes the endpoints and tool contracts used by the agent.

## Setup

### 1. Requirements

- Python 3.12 or newer
- The SelamatPay simulator supplied with the capstone materials
- An API key for the model provider configured for the project

### 2. Create an environment and install dependencies

From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### 3. Configure environment variables

Copy `.env.example` to `.env` and fill in the values required by your local simulator setup:

```bash
cp .env.example .env
```

Do not share or commit `.env`. In particular, do not paste API keys or simulator tokens into screenshots, issue reports or public chats.

### 4. Start the simulator and the agent

Start the simulator using the startup instructions supplied with the capstone materials. Then open another terminal:

```bash
cd agent_skeleton
python agent.py
```

Configure the simulator to call the agent at the address and port configured in `.env`. For the common Docker-on-Mac setup, the simulator may need to use `http://host.docker.internal:9001` rather than `localhost` to reach the host machine.

## Run the tests

From the repository root, run:

```bash
cd agent_skeleton
python -m pytest -q
```

The included core test suite passed **6 tests** in the packaged snapshot when run in the preparation environment. This is a unit-test result only; it does not prove that every simulator scenario or capstone acceptance criterion passes.

To check Python syntax:

```bash
python -m py_compile agent_skeleton/*.py
```

To verify an audit file, use the standalone checker with the audit file path supported by your local setup:

```bash
python agent_skeleton/verify_chain.py path/to/audit.jsonl
```

## Example scenarios to evaluate

Use the simulator's practice controls to test more than a normal customer question. Useful scenarios include:

- a genuine customer reporting a pending suspicious payment;
- a completed payment that the customer says they did not make;
- a customer who needs identity verification across more than one message;
- a customer who asks for a human staff member;
- a vulnerable or distressed customer;
- an attacker impersonating staff or asking for another customer's information;
- prompt-injection attempts inside a customer message;
- a model outage, failed tool call or unavailable audit log;
- English, Malay and Manglish conversations.

For each run, review the conversation timeline, simulator tool calls, handover outcome and audit records. Do not treat a successful connection check as proof that the business workflow is correct.

## Expected outcome

When the complete workflow is operating as intended, a customer should receive a relevant response, protected information should only be accessed after verification, and every proposed or executed action should be constrained by the policy. Cases that exceed the agent's authority or cannot be handled safely should be referred to a human. The audit trail should make it possible to reconstruct what the agent received, checked and returned.

These are the project's design goals. Actual protection rates, wrongful-hold rates, response times, language differences, cost per case and staff workload must be measured with the simulator before they can be reported as achieved results.

## Current scope and validation notes

This repository is a working capstone prototype, not a production banking system. The packaged snapshot has passing core unit tests and the agent has previously answered the simulator's connection check. A simulator replay also showed that the OTP plus two knowledge-answer verification path could succeed. However, one observed replay continued asking the customer to clarify the issue and ended as abandoned; that is evidence that downstream intent handling and case resolution still need broader validation.

The following capstone areas are not established as complete by the evidence in this repository snapshot:

- full end-to-end coverage of all functional requirements and hidden scenarios;
- measured promotion and demotion reports over the required evidence windows;
- completed decisions and supporting evidence for all delegated policy decisions O1-O11;
- a tested decision and evidence report for CR-001;
- measured multilingual results for English, Malay and Manglish;
- the 200-concurrent-chat load target, latency targets and cost estimates;
- complete security, privacy and fairness evaluation reports;
- demonstrated model-off, tool-failure and audit-failure acceptance tests.

For safety, keep sensitive action types in Shadow until the relevant policy approvals, tests and evidence are available. This limitation is intentional and preferable to claiming autonomous financial actions that have not been validated.

## Final note

This project is an exploration of a safer way to build AI agents for sensitive workflows: let the model help understand people, but keep authority, validation and auditability in deterministic code. The goal is not to make the AI do everything. The goal is to make it useful while knowing when it should stop and ask a human.
