### Added
- **A rerun kit for the IXP route-server matrix.**
  `bench/scale/matrix/rerun.sh` checks a Linux host, builds pinned versions,
  and runs rustbgpd, BIRD 3.4.1, OpenBGPD 9.3, and GoBGP 4.12.0 through the
  same harness. A daemon that does not finish is reported with the limit it
  reached. Smoke mode takes only the shared host lock; a full run keeps the
  exclusive lock for its legs, and a separate reservation refuses a second
  matrix run with exit code 75 before it touches the ports or run names. The
  manifest records the daemon worker-thread setting, and interrupted legs run
  again. The [guide](../docs/how-to/rerun-ixp-matrix.md)
  states each daemon's configuration and how to report a different result or a
  tuning correction.
