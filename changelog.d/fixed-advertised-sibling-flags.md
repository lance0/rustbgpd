### Fixed

- [Advertised routes](../docs/reference/api.md) no longer show `stale: true`
  long after a neighbor's restart ended. This happened when a client was sent
  the route during the restart and the neighbor has several paths for the
  prefix, only some of them with the `LLGR_STALE` community. The daemon now
  compares the `stale` and `llgr_stale` flags of the paths separately. It does
  the same for the RPKI and ASPA verdicts, so a lasting difference in one no
  longer keeps an old value of the other. Only the listings were wrong, not
  the routes sent.
