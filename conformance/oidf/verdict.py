"""Compare a conformance run with a committed baseline. Improvements pass, regressions fail."""

import json
import re
import ssl
import sys
import urllib.request

API = "https://localhost.emobix.co.uk:8443/api/"
GOOD = {"PASSED", "REVIEW"}
# The suite uses a throwaway self-signed certificate on a private Docker network.
CTX = ssl._create_unverified_context()


def get(path):
    return json.load(urllib.request.urlopen(API + path, context=CTX, timeout=60))


def observed(run_log):
    with open(run_log, encoding="utf-8", errors="replace") as f:
        ids = re.findall(r"Created test module, new id: (\w+)", f.read())
    out = {}
    for i in ids:
        info = get("info/" + i)
        bad = sorted({e["src"] for e in get("log/" + i) if e.get("result") in ("FAILURE", "WARNING")})
        out[info["testName"]] = {"result": info.get("result") or "UNKNOWN", "conditions": bad}
    return out


def regressions(got, want, plans):
    problems = []
    for plan in plans:
        for name, base in want.get(plan, {}).items():
            run = got.get(name)
            if run is None:
                problems.append(f"{name}: did not run")
            elif run["result"] not in GOOD | {base["result"]} or set(run["conditions"]) - set(base["conditions"]):
                problems.append(f"{name}: {run['result']} {run['conditions']}, baseline {base['result']} {base['conditions']}")
    known = {n for p in plans for n in want.get(p, {})}
    problems += [f"{n}: not in the baseline" for n in sorted(set(got) - known)]
    return problems


def main():
    run_log, baseline, *plans = sys.argv[1:]
    got = observed(run_log)
    with open(baseline, encoding="utf-8") as f:
        raw = f.read()
    want = json.loads(raw) if raw else None
    totals = {}
    for r in got.values():
        totals[r["result"]] = totals.get(r["result"], 0) + 1
    print("self-run results (not a certification):", json.dumps(totals, sort_keys=True))
    for name, r in sorted(got.items()):
        if r["result"] != "PASSED":
            print(f"  {r['result']:8} {name} {' '.join(r['conditions'])}")
    problems = regressions(got, want, plans) if want else []
    for p in problems:
        print("REGRESSION", p)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
