"""Exercise the local FlowSpec controller on the isolated RS soak daemon."""

import json
import subprocess
import sys


DESTINATION = "203.0.113.7/32"


def cycle(rbgp: str, socket: str) -> None:
    def invoke(*args: str):
        output = subprocess.check_output(
            [rbgp, "-s", socket, "-j", "flowspec", *args], timeout=5,
        )
        return json.loads(output)

    family = ("-a", "ipv4_flowspec")
    key = (*family, "--match", f"dest={DESTINATION}")
    local = ("received", "0.0.0.0", *family)
    added = invoke("add", *key, "--action", "drop")
    if added.get("ok") is not True or added.get("outcome") != "created":
        raise ValueError(f"expected a new FlowSpec rule, got {added}")
    print("created")
    rows = invoke(*local)
    if not isinstance(rows, list) or len(rows) != 1:
        raise ValueError(f"expected one local FlowSpec rule, got {rows}")
    row = rows[0]
    route = row["route"]
    if (row["selected"] is not True or row["pending"] is not False
            or route["peer_address"] != "0.0.0.0"
            or route["afi_safi"] != "ipv4_flowspec" or route["actions"] != ["drop"]
            or route["components"] != [f"dest={DESTINATION}"]):
        raise ValueError(f"wrong local FlowSpec selection: {row}")
    print("selected")
    deleted = invoke("delete", *key)
    if deleted.get("ok") is not True or deleted.get("outcome") != "deleted":
        raise ValueError(f"expected FlowSpec deletion, got {deleted}")
    print("deleted")
    # Check both local intent and the selected table: deletion must clear both.
    for view in (local, family):
        remaining = invoke(*view)
        if remaining != []:
            raise ValueError(f"FlowSpec rules after deletion ({view}): {remaining}")
    print("empty")


if __name__ == "__main__":
    cycle(*sys.argv[1:])
