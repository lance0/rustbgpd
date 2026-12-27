"""Check hold, fire and expiry with the shipped series and original rule times."""

from pathlib import Path
import re
import subprocess
import tempfile

import yaml


RULES = Path(__file__).resolve().parents[3] / "examples/prometheus"
PROMETHEUS = (
    "prom/prometheus:v3.17.0@"
    "sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c"
)


def seconds(duration):
    return sum(int(n) * {"s": 1, "m": 60, "h": 3600}[unit]
               for n, unit in re.findall(r"(\d+)([smh])", duration))


def replay():
    rules = yaml.safe_load((RULES / "rustbgpd-alerts.yml").read_text())
    tests = yaml.safe_load((RULES / "rustbgpd-alerts_test.yml").read_text())
    remaining = {r["alert"]: seconds(r.get("for", "0s"))
                 for group in rules["groups"] for r in group["rules"]}
    total = len(remaining)
    for case in tests["tests"]:
        for check in list(case["alert_rule_test"]):
            name = check["alertname"]
            if not check["exp_alerts"] or name not in remaining:
                continue
            hold = remaining.pop(name)
            # An empty exp_alerts alone cannot distinguish pending from inactive.
            # Look for the pending series before the first positive assertion.
            at = check["eval_time"]
            pending = f'ALERTS{{alertname="{name}",alertstate="pending"}}'
            case.setdefault("promql_expr_test", []).append({
                "expr": f"max(max_over_time({pending}[{seconds(at) + 1}s]))",
                "eval_time": at,
                "exp_samples": [{"labels": "{}", "value": 1}] if hold else [],
            })
            # Let every input stop; wait out the longest event window and
            # evaluation interval. This checks expiry, not a healthy recovery.
            samples = max(sum(int(token.split("x")[1]) + 1 if "x" in token else 1
                              for token in s["values"].split()) for s in case["input_series"])
            end = samples * seconds(case["interval"]) + 7200
            case["promql_expr_test"].append({
                "expr": f'ALERTS{{alertname="{name}"}}',
                "eval_time": f"{end}s",
                "exp_samples": [],
            })
    if remaining:
        raise ValueError(f"Missing positive alert fixtures: {sorted(remaining)}")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "rustbgpd-alerts.yml").write_bytes((RULES / "rustbgpd-alerts.yml").read_bytes())
        (work / "tests.yml").write_text(yaml.safe_dump(tests))
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", "0:0",
                        "-v", f"{work}:/rules:ro", "--entrypoint", "/bin/promtool",
                        PROMETHEUS, "test", "rules", "/rules/tests.yml"], check=True)
    print(f"Replayed {total} alerts with original holds and series expiry")


if __name__ == "__main__":
    replay()
