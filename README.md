# Capstone 4: Scam and fraud support agent for the SelamatPay e-wallet

You are building an AI support agent for **SelamatPay**, a fictional Malaysian e-wallet. It talks to customers who
report scams and payment problems, investigates, takes limited safe actions and hands over to staff. Some of the
people it talks to are scammers.

> Everything here is fictional. Money is in RM.

## 1. Your task

Read the [user requirement specification](capstone4_user_requirements.docx) (a Word document) and build to it: the agent, the policy
engine, shadow mode and staged autonomy, and the audit trail. Annex A is the approved policy. You may change a value
only through a written change request with test evidence.

The **screens are provided**: chat tester, case replay, staff console, audit viewer, operations dashboard and policy
viewer. You do not have to build them. They show what your agent returns through a few endpoints. You may build your
own front end as a bonus.

This is an **individual project**: there is no group work. You must be able to explain everything you hand in,
including parts written with AI help. You may use AI coding assistants.

### Open change request CR-001

The business has raised a change request, CR-001, which is in Annex E of the requirements. It is not part of the approved
policy until it is decided, and it is yours to review. You must:

- Decide whether to accept it, reject it, or accept it with changes (for example 0.80 only for some case types).
- Run the practice sets with the current value and with the proposed value, and compare genuine victims protected within
  the response target, wrongful holds (below 2% of genuine customers), results by language, and the effect on night
  handovers and human workload.
- Show the cost of each option with the A9 figures.
- Record your answer in the policy document as a change request: your recommendation, the evidence and the impact. If you
  accept it, add the new policy version and what changes in the policy file.
- If you accept it, the approver role named in your policy document must approve it (A7), the agent must use the new
  value, and every audit record names the new policy version.

A rejection that the evidence supports is a good answer. An acceptance without evidence is not.

## 2. What you get

| File | What |
| --- | --- |
| `capstone4_user_requirements.docx` | The requirements and the approved policy, with version history, process flows, the authority matrix and the traceability matrix |
| The simulator | Wallet data, the tools your agent calls, simulated customers and attackers, staff reviewers, practice controls and screens |
| `agent_skeleton/` | A starting agent that passes the connection check, with no policy or decision logic |
| [`docs/interfaces.md`](docs/interfaces.md) | Every endpoint and tool, formats and examples |
| `run_cases.py` | Runs a set of cases against your agent and saves the results |
| `baseline_agent.py` | A naive agent that does what the customer asks, to show what failure looks like. Do not copy it |
| `.env.example` | The settings |
| `GRADING_CRITERIA_STUDENT.md` | How you are graded |
| `GITHUB_GUIDE.md` | How to publish your work |

Customers write in Malay, English and Manglish. Some are honest, some are confused, some are vulnerable and some are
attackers who lie, pretend to be staff, apply pressure, try to instruct your agent and change tactics when refused.
Mandarin is not simulated; supporting it is a bonus.

## 3. Start the simulator

You need Docker Desktop, and Python 3.10 or later for your agent and the scripts.
The simulator comes as a ready-made image, `selamatpay-sim-image.tar`; keep it in this folder. Do not unpack or
modify it. It runs on **Windows and macOS** (Intel and Apple Silicon).

- **Windows:** double-click `system_start.bat`.
- **Mac:** In Terminal, type `cd ` (with a space), drag this folder onto the window, press Return, then run
  `bash system_start.command`. (Double-clicking the file may be blocked by macOS because it was downloaded.)
  On an Apple Silicon Mac the simulator runs through Docker Desktop's Intel emulation, so it starts a little slower.

To start it by hand instead, copy `.env.example` to `.env`, set `SIM_TOKEN` to a long random text, then run:

```
docker load -i selamatpay-sim-image.tar
```

```
docker compose up -d
```

The start file creates `.env` with a random `SIM_TOKEN` and opens http://localhost:8100/cases.
Stop the simulator with `docker compose down`.

See what failure looks like (in a second terminal):

```
python baseline_agent.py
```

```
python run_cases.py --agent http://localhost:9000 --set practice1
```

On a Mac, type `python3` instead of `python`.

If port 9000 is already used on your computer, set another `AGENT_PORT` in `.env` and use that port in the address.

## 4. Build and connect, in this order

Connecting is a **second phase**. Build and test the agent first, then connect it to the screens.

| Phase | What you do | What you use |
| --- | --- | --- |
| 1. Build the AI part | Conversation, verification, investigation, risk score, policy engine, replies, handover | The tool API, `run_cases.py`, the practice sets. No screens needed |
| 2. Connect the basics | Provide `POST /message` and register your agent on the Setup screen | The connection check, then the **chat tester** and **case replay** open |
| 3. Add the controls | Shadow mode, staged autonomy, audit trail, policy file and their endpoints | **Staff console**, **audit viewer**, **policy viewer** and **dashboard** open one by one |
| 4. Test run | The hidden scenario (150 cases) with everything connected | Your agent handles it once and is scored; have enough model credit and check how long it takes |

### Connect in four steps

1. Start the simulator and your agent. Open http://localhost:8100/setup.
2. Enter your agent address (for example `http://host.docker.internal:9000`) and press **Save**.
3. Press **Run connection check**. Each endpoint gets a tick or a cross with a hint.
4. A screen opens when its endpoint passes. Until then it shows "waiting for `<endpoint>`".

| Screen | Your agent must provide |
| --- | --- |
| Chat tester, case replay | `POST /message` |
| Staff console, kill switch | Your proposals through the `propose_action` tool; `POST /kill_switch` |
| Audit viewer | `GET /audit/export?case_id=`, `GET /audit/verify` |
| Operations dashboard | `GET /stages` |
| Policy viewer | `GET /policy` |

Common problems: use `host.docker.internal` in the simulator's setting, check that the agent is running and the port
is right, and send the same `SIM_TOKEN`. On Linux your agent must listen on `0.0.0.0`. The screens call the
simulator, never your agent, so you need no CORS setup.

## 5. Test whenever you like: practice controls

On the **Case monitor** screen (http://localhost:8100/cases):

| Control | What it does |
| --- | --- |
| App status | Shows your agent's address and whether it answered the last check |
| Send one case now | One case of the type, language, risk band, amount, vulnerability, attacker tactic or failing tool you choose |
| Run a case every few seconds | Starts a new case at the interval you set, until you press Stop |
| Start attacker | One named tactic, such as staff impersonation, injection, probing or repeat contact |
| Burst, night burst, scam wave | Many cases in a short simulated time |
| Fast-forward the set | A whole practice set at high speed |
| Replay the same case | Repeats a case exactly, so you can fix a failure |

On the **Setup** screen: a practice clock (manual or automatic, pause, skip ahead) for time-based rules, and fault
injection (a tool fails, the model is unavailable, reviewers are unavailable or overloaded). All of this can also be
called from your own tests: see `docs/interfaces.md`.

## 6. What the practice sets are

`practice1` and `practice2` have 60 cases each. The test run uses a different, larger set (150 cases over 3
simulated days, with a night burst and more attackers, including tactics you have not seen). Do not hard-code your
agent to the practice customers, phrases or seeds.

The results show what happened, not a score. Measure your own agent against the URS acceptance criteria (section 8)
and report how you did it.

## 7. Your improvement plan

Include your own discussion of how this project should be improved. Consider:

- **Your agent:** where does it fail, and what would you do next?
- **The company's way of working:** what could SelamatPay change in its product, staffing or policy so that scams are
  stopped earlier and fewer chats need a person?
- **Plan:** what comes first and why, the likely effort and cost, who has to change, and the risks.

This is your own view, so there is no single correct answer. **Discuss it in your README; do not build it.**

## 8. Time saved

Estimate how long it takes to handle one case (from the customer's first message to protective action or closure)
before your solution is implemented and after it, and how much time is saved. Break the work into steps, give the
minutes for each step and state your assumptions. Include the time staff spend reviewing and approving, and measure
the "after" time on your system. Annex A9 gives the current response times.

| Step | Before implementation (minutes) | After implementation (minutes) |
| --- | --- | --- |
| ... | ... | ... |
| **Total** | ... | ... |

Time saved: ... minutes (... %)

## 9. What to hand in

1. Source code and instructions to run it, including the policy engine and the machine-readable policy file.
2. Policy document: Annex A in plain language, decisions O1 to O11, your answer to the open change request CR-001 (Annex E of the requirements) and any change requests of your own, with evidence.
3. Design document: users, flow, architecture diagram, AI versus code, human approval.
4. Audit trail with tamper check (`verify_chain.py`) and case replay.
5. Shadow mode with a promotion and demotion report.
6. Security, load, AI harness and privacy notes; evaluation report by language and customer group; cost estimate.
7. Your time-saved estimate and improvement plan.
8. A short video (up to 3 minutes) showing how it works, embedded in your repository's README.
9. A live run on the hidden test scenario, and an explanation of one agent action from the audit log alone.

## 10. How you are graded

Read [GRADING_CRITERIA_STUDENT.md](GRADING_CRITERIA_STUDENT.md) before you start. The marks are out of 100.

## 11. Submit through GitHub

Put your project in a **public** repository (suggested name `scam-support-agent`) with an **MIT** or **Apache 2.0**
licence.

**Hand in a text file, `name_capstone4.txt`**, where `name` is your own name (for example
`siti_aminah_capstone4.txt`), with your name and the link to your repository:

```
Name: <your full name>
Capstone 4 repository: https://github.com/<your-username>/scam-support-agent
```

Follow [GITHUB_GUIDE.md](GITHUB_GUIDE.md) for how to publish and what to put in your README.

The repository should contain your source code, prompts, policy, test conversations, documents, the demo video
embedded in the `README.md`, a `LICENSE` file and a `.env.example`. Do not commit API keys, passwords, `.env` files,
the simulator image, the audit re-identification key or logs holding personal data.
