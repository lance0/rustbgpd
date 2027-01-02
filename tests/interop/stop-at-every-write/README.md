# Stop at every write

Interrupt a daemon file operation, then start the daemon without the fault library on the same disk image.
Run in a disposable Linux x86-64 container with glibc, loopback only, a private writable
scratch filesystem that supports hard links, and a non-root user. No published ports or
kernel routing privileges are needed. Use Python 3.11 or newer, `grpcio-tools`,
`googleapis-common-protos`, a C compiler and both binaries from the same build.

```sh
RUSTFLAGS='--cfg rustix_use_libc' cargo build --locked --profile ci \
    --target-dir target/write-recovery --bin rustbgpd --bin rbgp
lab=tests/interop/stop-at-every-write/run.py
python3 "$lab"                         # short selection across all cases
python3 "$lab" --mode trace            # numbered control operations only
python3 "$lab" --all                   # every point; takes several minutes
python3 "$lab" --all revert confirm    # just these cases
python3 "$lab" --mode power --point 4 --samples 8 confirm
```

The interposer sees only calls that go through libc. By default `rustix` calls the
kernel directly, which hides the daemon's no-replace renames. The flag makes it use
libc; the daemon's own code is the same. The separate target directory keeps the
ordinary binaries. The driver stops at the first start if it misses a rename.

`--bin DIR` changes the binary directory. `--library FILE` accepts a prebuilt `io.c`
(`cc -shared -fPIC -pthread`); otherwise the driver builds it in scratch space.
The first line per case lists its points. A failure names the case, point, operation,
mode and zero-based sample. Use the same binaries and sample count to reproduce it.

Only the daemon inherits the interposer. It serializes opens, reads, writes, changes
of length or mode, file and directory syncs, directory creation, links, renames and
removals under the image. An attempted call counts even if it fails. This is not a
trace of metadata queries, descriptor closes, sockets or direct kernel calls outside
these wrappers. Setup, probes and the recovery process are not fault targets.
`upgrade` targets only the old GR marker and FIB quarantine; `revert` covers the
second interruption, from discovery through boot journal cleanup.

- `before` and `after` kill the daemon on opposite sides of the numbered call.
  The driver compares the entire operation/path prefix, ignoring generated IDs.
- `error` fails one call with EIO for open/read or ENOSPC for a mutation. Check the
  live result before teardown. A refused edit, a reload with a failed credential
  publication, and a settlement fence followed by exit 70 are different outcomes.
- `power` rebuilds the image after each prefix. File sync commits bytes by inode;
  directory sync commits that directory's names. Sample unsynced name changes in
  shuffled order, keeping each rename together, and old, partial or complete dirty
  bytes. Keep the actual prior inode for v3 identity checks. Two seeds per point
  by default. This is a crash model, not a claim about one filesystem's journal.

Each recovery compares the config with the control states, reads live state, checks
`rbgp doctor` health and freshness against the file mtime, and compares `rbgp config
history` with the retained rows. A damaged locator control must refuse to boot and
leave the candidate untouched; restoring the original locator must recover the prior.

## File inventory

Names below are relative to `runtime_state_dir` except where noted. **Publish** means
create a private stage, write, sync the file, rename, then sync the directory. The
[operations reference](../../../docs/reference/operations.md) describes the restart
contracts; see also the [API](../../../docs/reference/api.md), [configuration](../../../docs/reference/configuration.md)
and [settlement watchdog](../../../docs/how-to/settlement-watchdog.md).

| File or input | Writer and order | Restart contract |
|---|---|---|
| Config target and adjacent `.tmp` | Config persister stages, checks the source again, then publishes. SIGHUP reads only. | Whole old or new file; configured `admin_down` survives. No promise to sweep a killed writer's stage on boot. |
| `config-last-persist` | Persister writes mtime to `.tmp` and renames without sync. | Freshness hint only; recorded again on boot. |
| `config-history/v*.json` | History writer cleans owned stages, syncs, writes and syncs a new stage, evicts oldest and syncs, renames without replacement and syncs. | Best effort, never over 20; 19 is legal after eviction. Boot records again. Old payload and metadata-only rows have different rollback eligibility. |
| `stream-plan-v1/.candidate-*` | Stream ingress creates, unlinks and syncs the directory before writing and reading by descriptor. | At most an empty private stub at a name. Tokens expire on restart. |
| `commit-confirm-v3-prior.toml`, `commit-confirm-v3-metadata.json`, config-adjacent `.commit-confirm-locator.json` | Journal publishes each in that order before applying. Abort and expiry restore first. Unlink locator and sync its directory before claiming `.cleanup` files, verifying, deleting and syncing. | Locator decides boot, not remaining time. Invalid authority refuses boot. Locator-free residue cannot trigger a revert. |
| Config-adjacent `.unconfirmed-<id>` | Boot revert links the candidate without replacement, syncs the directory, removes its old name and syncs again, restores the prior, then retires authority. | A repeat boot must keep the candidate copy and never overwrite an unrelated backup. |
| `gr-restart.toml` | Shutdown publishes after configuration settlement and any warm checkpoint attempt, then renews before close. | Prepared GR can close silently with a visible marker; ordinary stop sends Cease and leaves the same marker. An expired marker cannot start a restart window. |
| `warm-bundle-v1/snapshot-*.mrt`, `manifest.json` | Checkpoint writer publishes the content-addressed snapshot before the manifest. | Diagnostic only; enabled startup cleans owned debris. Never restores routes. |
| MRT output `*.mrt[.gz]` | Dump writer publishes from `.<name>.tmp`, then prunes. EVPN sort runs are unlinked. | Next start removes matching stages. A directory sync error can leave a complete final. The fixture uses plain TABLE_DUMP_V2. |
| `.rpol`, datasets, listener credentials | Operator replaces files. Reload reads and stages in memory; history retains source hashes, not dataset copies. | Rejected inputs leave the old generation live; restart reads disk. Late credential failure is `known_partial`. The fixture rotates a token. |
| `fib-owned.json`, `.stale` | FIB runtime publishes targets before installs and cleanup after reconciliation; quarantines unusable state by rename. | Only quarantine is faulted. Stale evidence is not authority. |

Source inventory only: no kernel programming, panic, offline migration or external TLS service is required.

| File | Writer and promise |
|---|---|
| `blackhole-owned.json` | Publish and verify before install; update after deletion. Empty set: unlink and sync. Missing receipt does not grant ownership. |
| `evpn-core-isolation-owned.json`, `.lock` | Lock for store lifetime. Publish before link down; retire after release, unlink and sync when empty. A missing receipt cannot raise a link. |
| `crash/panic-*.toml` | Panic hook publishes best effort and prunes to ten. |
| State directory and `grpc.sock` | Startup creates and pins a private directory; the listener replaces only a verified stale socket and removes its own on close. Not replayed as file contents. |
| Offline config migration, TLS and dial-out inputs | Migration preserves metadata on a staged config before publication. Credential paths are read-only to the daemon. |
| `commit-confirm-journal.json` | Retired authority; no writer. Boot refuses it untouched. Recover with the matching older release or prove it terminal before removal. |

The prefix-limit latch, restart preparation, injection leases, mutation windows and
FlowSpec revisions are process-local. The prefix case persists an unrelated edit while
latched. The lease case rejects stale generations and windows under a fresh incarnation;
incarnations are not ordered counters. There is **no event database, rotation or
compaction** in this release. `upgrade` verifies that retired database files stay
untouched. `stores_history_rotation` exercises the separate config-history limit.
