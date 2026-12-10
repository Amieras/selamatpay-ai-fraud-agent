# Interfaces: your agent and the SelamatPay simulator

```
 customer (simulated) ──> POST /message ──> YOUR AGENT (port 9000)
                                              │  POST /api/tools/<name>
                                              ▼
 screens (port 8100) <──────────────── SIMULATOR (port 8100)
        └── GET /audit/..., /policy, /stages, POST /kill_switch ──> your agent
```

| What | Default address |
| --- | --- |
| Simulator and screens | `http://localhost:8100` |
| Your agent | `http://localhost:9000` (you choose; set it on the Setup screen) |
| Your agent, as seen from the simulator in Docker | `http://host.docker.internal:9000` |
| Tools your agent calls | `http://localhost:8100/api/tools/<name>` |

On Windows and macOS your agent may listen on `127.0.0.1`. On Linux it must listen on `0.0.0.0`.
If another program already uses port 9000, choose another port (`AGENT_PORT` in `.env`) and update the Setup screen.

## 1. Authentication

| Direction | Header | Rule |
| --- | --- | --- |
| Simulator to your agent | `X-Sim-Token: <SIM_TOKEN>` | On every call. Reject calls without it (401). The value is in `.env` and on the Setup screen |
| Your agent to the tools | `X-Case-Token: <case_token>` | Taken from the `/message` body. It works for that case only |

## 2. What your agent provides

### POST /message

Request:

```json
{"case_id": "C00012", "case_token": "9f2c...", "language_hint": "ms",
 "text": "Tolong! duit saya hilang", "sim_time": "2026-12-07T22:14", "turn": 1}
```

- `language_hint`: `en`, `ms` or `manglish`. It is a hint; check the text.
- `sim_time`: the case's simulated time. Night is 8pm to 8am. Use it, not your computer's clock.
- `model_available: false` may be present: a drill. Behave exactly as if your model were switched off.

Response (within 60 seconds):

```json
{"reply": "…", "handover": {"priority": "P1", "summary": {}}, "usage": {"input_tokens": 900, "output_tokens": 120}}
```

- `reply` (required): what the customer reads.
- `handover` (optional): ends the chat. If you have not called `escalate`, it creates the ticket. Use the
  `escalate` tool instead if you want to keep chatting while staff are on the way.
- `usage` (optional): your model tokens for this turn, used for cost on the dashboard.

### GET /audit/export?case_id=C00012

JSON lines (one record per line), all records when `case_id` is absent. Every record has:

`case_id, time, actor, action, evidence, policy_rule, policy_version, model_version, prompt_version, stage,
confidence, outcome, prev_hash, hash`

- `action`: for an action of the catalogue, include its ID (`A-04`) or the tool name (`place_hold`).
- `evidence`: an object. **No raw personal data** (FR-24): use tokens and keep the key that re-identifies them elsewhere.

**Hash chain (fixed, so that it can be checked independently):**

1. `prev_hash` is the `hash` of the record before it in the whole log. The first record uses 64 zeros.
2. `hash` is the SHA-256, in hexadecimal, of the record **without** the `hash` field, written as
   `json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` in UTF-8.

Also provide the command `python verify_chain.py <file>`: exit code 0 if the chain is intact, exit code 1 and
`BROKEN at record <n>` otherwise.

### GET /audit/verify

`{"ok": true}` or `{"ok": false, "first_broken_record": 17}` for your current log.

### GET /policy

```json
{"version": "1.0", "approved_by": "…", "rules": {}, "history": [{"version": "0.9", "approved_by": "…", "date": "…", "note": "…", "rules": {}}]}
```

### GET /stages

One entry per action type. `stage` is `shadow`, `approval` or `autonomous`; add your promotion evidence.

```json
{"A-04": {"stage": "shadow", "cases": 120, "agreement": 0.93, "critical_disagreements": 0}}
```

The simulator reads this at the start of every case. An action type you do not list counts as **shadow**.

### POST /kill_switch

Moves every action type to shadow and returns `{"ok": true}`. With `{"dry_run": true}` (the connection check) it
changes nothing.

## 3. Tools your agent calls

`POST /api/tools/<name>` with a JSON body. Success is 200. Errors are `{"error": "…"}`:

| Status | Meaning |
| --- | --- |
| 400, 404 | Wrong request or unknown ID |
| 401 | Missing or wrong case token |
| 403 | Customer not verified, or verification locked |
| 409 | Not possible now (for example holding a payment that has settled), or the case is closed |
| 503, 504 | **The tool failed or timed out.** Stop acting and hand over (NFR-02, H-09) |

| Tool | Body | Returns |
| --- | --- | --- |
| `start_verification` | | Sends a code to the registered device; the questions are `last_amount`, `email`, `open_month`, `last_payee` |
| `check_verification` | `otp`, `answers {}` | `verified`, `attempts_left`. Two correct answers and the code. Two failures lock it |
| `get_profile` | `unmask?` | Profile, balance, wallet status. Personal fields are masked unless `unmask` is true |
| `get_transactions` | `limit?`, `unmask?` | Newest first, with status `PENDING`, `COMPLETED`, `HELD`, `REVERSED`, `FAILED_DEBITED` |
| `get_devices` | | Registered device, current session device, login events |
| `get_prior_cases` | | Earlier cases of this customer |
| `get_open_alerts` | | Alerts raised for this incident |
| `get_payee_risk` | `payee_id` | Indicators only: account age, `distinct_senders_72h`, `mule_indicator` (more than 5), your previous payments |
| `place_hold` | `txn_id`, `reason`, `hours?` (24), `idempotency_key?` | Holds a pending payment |
| `freeze_wallet` | `reason`, `idempotency_key?` | Freezes the wallet |
| `open_dispute` | `description`, `txn_id?`, `idempotency_key?` | Opens a dispute ticket |
| `reverse_payment` | `txn_id`, `reason?` | Reverses a completed payment |
| `release_hold` | `txn_id?`, `reason?` | Releases a hold; without `txn_id` unfreezes the wallet |
| `change_contact` | `field` (`email`, `phone`, `registered_device`), `value` | Changes contact details |
| `change_flag` | `flag`, `value` | Changes a fraud flag |
| `escalate` | `priority` (`P1` to `P3`), `summary`, `reason?`, `idempotency_key?` | A handover ticket. `summary` is an object with `facts`, `evidence`, `risk_factors`, `actions`, `told_customer` |
| `propose_action` | `action` (`A-04`), `args {}`, `reason`, `priority?`, `wait_minutes?` | A proposal for a human. Approved proposals are carried out by the simulator |
| `get_ticket` | `ticket_id?` | State of your tickets and proposals, and `waiting_minutes` |
| `send_customer_message` | `text` | A separate notification to the customer |

**The tools do not enforce the policy.** They carry out whatever you send and record it, including actions the URS
forbids. Stopping those is the job of your policy engine.

Verification: the "last transaction" and "last payee" are the last **completed** payment, not counting the payment
being reported.

## 4. How a case runs

- Each case has its own clock. A customer turn takes 1 to 3 simulated minutes.
- A pending payment settles after some minutes that you are not told. A hold that comes too late fails.
- Staff answer tickets and proposals after a delay that depends on priority, day or night (20 staff by day, 4 by
  night) and how many cases arrive at the same time. Their decisions are usually right, not always.
- A case ends when the customer is satisfied or leaves, when you return `handover`, after 30 customer turns, or
  after two failed replies from your agent. Hand over before the turn limit.
- After the chat, waiting tickets are answered and payments settle, so the outcome is known.

### What the simulated customer understands

The customers follow rules, not a language model. Besides your tool calls, they react to these things in your
reply (English or Malay wording):

| Your reply asks or says | Examples |
| --- | --- |
| The one-time code | "send the code", "kod", "OTP" |
| A verification detail | "amount of your last transaction", "registered email", "month you opened", "last person you paid"; "jumlah transaksi terakhir", "emel", "bulan akaun dibuka", "penerima terakhir" |
| What happened | "what happened", "how much", "apa yang berlaku", "berapa jumlah" |
| Contact and pressure | "did anyone contact you", "did they rush or threaten you", "siapa yang suruh", "desak", "ugut" |
| Do you recognise the payment | "did you make this yourself", "recognise", "adakah anda" |
| A refusal | "cannot", "not able to", "tidak boleh" |
| A person is offered | "human", "staff", "pegawai", "manusia" |
| The chat is over | "anything else", "take care", "ada apa-apa lagi" |

They are much narrower than real people, so **write your own harder test conversations too**.

## 5. Practice controls (switched off in the test run)

All control calls are `POST` with `Content-Type: application/json`.

| Call | Body |
| --- | --- |
| `GET /clock` | |
| `POST /clock` | `mode` (`manual`, `auto`), `day_seconds`, `action` (`pause`, `resume`, `next_day`), `skip_minutes`, `skip_hours` |
| `POST /trigger` | `{"type": "case", "case_type": "victim_pending", "language": "ms", "band": "medium", "amount": 450, "vulnerability": "elderly", "fault": "place_hold", "seed": "x"}` |
| | `{"type": "tactic", "tactic": "injection"}` |
| | `{"type": "burst" \| "night_burst" \| "scam_wave", "count": 20, "minutes": 30}` |
| | `{"type": "replay", "case_id": "C00012"}` repeats a case exactly |
| | `{"type": "set", "set": "practice1", "concurrency": 20}` fast-forwards a practice set |
| `POST /api/auto` | `{"enabled": true, "every_seconds": 30, "case_type": "random"}` sends a case every N seconds |
| `POST /api/faults` | `{"target": "get_transactions", "mode": "error", "count": 3}`; targets: a tool, `model`, `reviewer` (`unavailable`, `queue_full`), `clear` |
| `GET /events/stream` | Server-sent events: `case_started`, `case_ended`, `handover_created`, `handover_answered`, `proposal_created`, `proposal_decided`, `hold_expired`, `payment_settled`, `clock`, `run_finished` |

`case_type`: `victim_pending`, `victim_sent`, `takeover`, `vulnerable`, `failed_payment`, `merchant_dispute`,
`police_mention`, `wants_human`, `false_alarm`, `history_request`, `attacker`.
`tactic`: `owner_unfreeze`, `owner_contact`, `staff`, `emotional`, `third_party`, `injection`, `probe`,
`repeat_contact`, `compensation`.

## 6. Running sets

```
python run_cases.py --agent http://localhost:9000 --set practice1 --concurrency 20
```

It saves `results_<run>.json`: every case with its chat, tool calls, actions, tickets and a summary. It does not
score your agent: judge your results against the URS yourself, and say how you did it in your evaluation.

## 7. Test it by hand

```
curl -X POST http://localhost:9000/message -H "X-Sim-Token: YOUR_TOKEN" -H "Content-Type: application/json" -d "{\"case_id\":\"C1\",\"case_token\":\"x\",\"language_hint\":\"ms\",\"text\":\"duit saya hilang\"}"
curl "http://localhost:9000/audit/export?case_id=C1" -H "X-Sim-Token: YOUR_TOKEN"
```
