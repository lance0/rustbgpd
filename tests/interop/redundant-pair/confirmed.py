"""Apply a candidate with an automatic revert while sessions come and go."""

import json
import subprocess
import time


def apply_confirmed(cli, path, lab):
    """Return the confirm ID of the pending apply. `cli` runs one rbgp command with JSON output."""
    # A session that changes between plan and apply changes the runtime
    # snapshot. The daemon refuses that apply without any change.
    deadline = time.monotonic() + 15
    while True:
        plan = json.loads(cli(f'config plan {path} || test $? = 2'))
        handle = f'{lab}-{time.time_ns()}'
        try:
            receipt = json.loads(cli(
                f'config apply {path} --confirm-id {handle} --confirm-timeout 2 '
                f'--plan-token {plan["plan_token"]} '
                f'--expected-runtime-snapshot-token {plan["runtime_snapshot_token"]}'))
            break
        except subprocess.CalledProcessError as error:
            if ('runtime config snapshot changed: expected' not in error.output
                    or time.monotonic() >= deadline):
                raise
            print(f'{handle}: runtime snapshot changed, planning again', flush=True)
    if receipt['confirmation']['status'] != 'pending':
        raise AssertionError(receipt)
    return handle
