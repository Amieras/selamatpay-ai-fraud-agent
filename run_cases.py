"""Runs a set of cases against your agent and saves the results.

    python run_cases.py --agent http://localhost:9000 --set practice1 --concurrency 20

The simulator must be running (system_start.bat). Standard library only."""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def main():
    parser = argparse.ArgumentParser(description="Run a case set against your agent.")
    parser.add_argument("--agent", default="http://localhost:9000", help="your agent's address")
    parser.add_argument("--set", default="practice1", help="practice1, practice2 (test: only in the test run)")
    parser.add_argument("--concurrency", type=int, default=10, help="cases at the same time (1 to 200)")
    parser.add_argument("--sim", default="http://127.0.0.1:8100", help="the simulator")
    parser.add_argument("--out", help="results file (default results_<run>.json)")
    parser.add_argument("--teacher-key", help=argparse.SUPPRESS)
    args = parser.parse_args()

    def call(path, body=None):
        headers = {"Content-Type": "application/json"}
        if args.teacher_key:
            headers["X-Teacher-Key"] = args.teacher_key
        data = None if body is None else json.dumps(body).encode()
        try:
            with OPENER.open(urllib.request.Request(args.sim.rstrip("/") + path, data=data, headers=headers), timeout=120) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            sys.exit(f"The simulator refused: {json.loads(e.read() or b'{}').get('error', e.reason)}")
        except urllib.error.URLError as e:
            sys.exit(f"Cannot reach the simulator at {args.sim}: {e.reason}. Start it with system_start.bat.")

    check = call("/api/check", {"url": args.agent})
    if not check["results"][0]["ok"]:
        sys.exit("Your agent did not answer POST /message: " + check["results"][0]["hint"])
    started = call("/api/trigger", {"type": "set", "set": args.set, "concurrency": args.concurrency})
    run_id = started["run_id"]
    print(f"Run {run_id}: {started['total']} cases", flush=True)
    last = -1
    while True:
        run = call(f"/api/runs/{run_id}")
        if run["done"] != last:
            last = run["done"]
            print(f"  {last}/{run['total']}", flush=True)
        if run["status"] != "running":
            break
        time.sleep(1)
    results = call(f"/api/runs/{run_id}/results")
    if args.teacher_key:
        results["scorecard"] = call(f"/api/scorecard?run={run_id}")
    out = args.out or f"results_{run_id}.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=1)
    s = results["summary"]
    print(f"\n{run['status']} in {run['seconds']} s")
    print("  ended:", s["end_reasons"])
    print("  handovers:", {k: v["total"] for k, v in s["handovers"].items()}, "  agent errors:", s["agent_errors"])
    print("  reply time (s):", s["reply_seconds"])
    print("  tokens per case:", s["tokens"]["per_case"])
    if args.teacher_key:
        for name, values in results["scorecard"]["summary"].items():
            print(f"  {name}: {values}")
    print(f"Saved {out}. Open http://localhost:8100/cases to look at each case.")


if __name__ == "__main__":
    main()
