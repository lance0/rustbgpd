#!/usr/bin/env python3
"""Check verification and argument boundaries without starting containers."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "labs/sonic"


def run(*args, **env):
    return subprocess.run(["bash", str(LAB / "lab.sh"), *args], cwd=ROOT,
                          env=os.environ | env, capture_output=True, text=True)


# Both ends of the session are written down twice; they have to agree.
config = tomllib.loads((LAB / "rustbgpd.toml").read_text())
peer_range = json.loads((LAB / "switch.json").read_text())[0]["value"]["RUSTBGPD"]
assert peer_range["ip_range"] == [f"{config['global']['listen_addresses'][0]}/32"]
assert peer_range["src_address"] == config["neighbors"][0]["address"]
assert peer_range["peer_asn"] == str(config["global"]["asn"])
assert config["global"]["listen_port"] != 179

with tempfile.TemporaryDirectory() as directory:
    temporary = Path(directory)
    docker = temporary / "docker"
    docker.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
Path(os.environ["CALLS"]).touch()
scenario = os.environ.get("SCENARIO", "healthy")
if "neighbor" in sys.argv:
    print(json.dumps([{"address": "10.1.0.1",
                       "state": "Active" if scenario == "down" else "Established"}]))
elif "hget" in sys.argv:
    print("" if scenario == "no-discard" else "true")
else:
    sys.exit(99)
''')
    docker.chmod(0o755)
    calls = temporary / "calls"
    environment = {"PATH": f"{temporary}:{os.environ['PATH']}", "CALLS": str(calls)}
    for scenario in ("healthy", "down", "no-discard"):
        result = run("verify", **environment, SCENARIO=scenario)
        assert (result.returncode == 0) == (scenario == "healthy"), (scenario, result.stderr)
    calls.unlink()
    for args in ([], ["../up"], ["verify", "extra"], ["$(touch unexpected)"]):
        result = run(*args, **environment)
        assert result.returncode == 2 and not calls.exists(), result.stderr
    result = run("up", **environment, SONIC_VS_IMAGE=str(temporary / "missing"))
    assert result.returncode == 1 and not calls.exists(), result.stderr
print("SONiC lab verification and argument checks passed.")
