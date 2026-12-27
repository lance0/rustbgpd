# Concurrent operator histories

Race three to eight callers on a fresh daemon with four loopback BGP neighbors.
Use Linux and Python 3.11 or later. Run from the repository root:

```sh
cargo build --locked --bin rustbgpd --bin rbgp
python3 -m pip install grpcio-tools googleapis-common-protos
python3 tests/interop/operators-at-once/run.py
python3 tests/interop/operators-at-once/run.py --count 32 --bird
```

The default runs 1,000 histories with eight daemons in parallel (`--jobs`).
Seeds 12, 268 and so on shorten a shared lease and check both withdrawals.
`--bird` replaces one speaker with a local BIRD 2 process on seeds 14, 30,
46 and so on. Put `bird` and `birdc` on `PATH`. No root or containers needed.
Use `--bin-dir` to select another build.

Each seed fixes the requests, not their completion order. A barrier releases
independent callers. The checker searches orders that respect completed calls.
A lost reply leaves the write open until observation or restart. One order
must explain the replies and the saved and running settings, confirmation,
neighbor state and leased routes. The speakers check what reached the wire.
Seed 0 also drops eight model updates one at a time and requires a mismatch.
It then clears the drain with `enabled = false` and checks the new updates.
Peer enable events at startup report state, not a caller's identity.

The model covers the fields changed here, not arbitrary TOML. The scenario
selects a confirmed commit, an intervening file edit, a policy reload, a
partial OPEN handshake, competing owners, interrupted requests or a restart.
The expiry case withholds the last Apply frame until rollback. Restart cases
signal after a seeded number of responses, then check the new process.
The ten-second stop limit is a lab guard, not a documented shutdown guarantee.

On failure, keep the printed directory. `history.json` lists the batch and
reply intervals. Replay with `--seed N --count 1` and the same BIRD setting.
Add `--only 0 2` to keep just the first and third calls after setup.
