### Added

- [Rerun the IXP matrix](../docs/how-to/rerun-ixp-matrix.md) on Linux with
  `bench/scale/matrix/rerun.sh`. It checks the host, builds rustbgpd from the
  checkout and pinned BIRD 3.4.1, OpenBGPD 9.3 and GoBGP 4.13.0, and reports
  limits reached. Smoke takes the host lock shared; a full run's legs take it
  exclusively. A concurrent run exits 75 before using ports or names.
  Interrupted legs rerun. Saved passes must match the builds and include every
  round. Keep `manifest.txt` (settings), `builds.txt` and each leg's
  `provenance.json` with logs. See the guide for settings and corrections.
