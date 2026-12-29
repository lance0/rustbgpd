### Upgrade notes

- Some refusals of the gRPC API have a new status code, so that a client can
  tell a retry (`UNAVAILABLE`) from a refusal that a retry cannot clear. Check
  automation that matches on these codes; `rbgp` exit codes do not change.
  The new answers are listed here by method.
- `EnableNeighbor`: a busy session was `INTERNAL`, and a dampening stop that
  is not finished was `INVALID_ARGUMENT`; both are now `UNAVAILABLE`. A dynamic
  peer without a matching range, or without room in route-flap dampening, was
  `INVALID_ARGUMENT` and is now `FAILED_PRECONDITION`.
- `ResetNeighbor`: a busy session was `INTERNAL` and is now `UNAVAILABLE`. The
  message says whether a pending inbound connection was closed.
- `AddNeighbor`: a RIB too busy for the neighbor's conditional advertisements
  was `FAILED_PRECONDITION` and is now `UNAVAILABLE`.
- `DeleteNeighbor` for a dynamic peer: was `INVALID_ARGUMENT`, now
  `FAILED_PRECONDITION`.
- `RefreshOutbound`: a RIB that does not answer was `INTERNAL` and is now
  `UNAVAILABLE`. `ReplayOutbound`: a busy RIB, BMP queue or earlier replay was
  `FAILED_PRECONDITION` and is now `UNAVAILABLE`. A replay that is not
  scheduled within 5 seconds was `INTERNAL` and is now also `UNAVAILABLE`; the
  collector's view may already be empty, so repeat the replay.
- `SetGracefulShutdown`: a session that does not take the setting in time was
  `INTERNAL` and is now `UNAVAILABLE`. The setting is stored as before, and
  repeating the call is safe.
- Policy, neighbor-set, chain and peer-group changes: a busy session or RIB was
  `FAILED_PRECONDITION` with `policy_preflight_rejected` or another `policy_*`
  code and is now `UNAVAILABLE`, with `policy_preflight_busy` for a busy
  session. An Established neighbor without Route Refresh stays
  `FAILED_PRECONDITION` with `policy_preflight_rejected`. A SIGHUP reload
  reports the same new code.
- `SetPolicy` and the other changes that name an undefined neighbor set: was
  `INVALID_ARGUMENT`, now `NOT_FOUND`.
- Neighbor, dynamic-neighbor, peer-group and policy changes that a config
  transaction blocks keep `FAILED_PRECONDITION` and now carry an `ErrorInfo`
  reason such as `CONFIG_TRANSACTION_PENDING`. During shutdown they, and
  `SetFibTable` and `DeleteFibTable`, return `UNAVAILABLE` instead of
  `FAILED_PRECONDITION`.
- `SetFibTable` and `DeleteFibTable`: a change that reached the kernel and was
  put back keeps its code and now carries the
  `rustbgpd-runtime-config-outcome: fully-compensated` marker.
- `PlanConfigTransaction`: a RIB that does not answer was `INTERNAL` with
  `CONFIG_OPERATOR_REQUIRED` and is now `UNAVAILABLE` with
  `CONFIG_RETRY_LATER`. `ApplyConfigTransaction` returns `UNAVAILABLE` with
  `CONFIG_RETRY_LATER` for a busy session or RIB, where it returned
  `FAILED_PRECONDITION` with `CONFIG_OPERATOR_REQUIRED`.
- `ValidateRouteOrigin`, `LookupAspa` and `VerifyAsPath` before the first
  snapshot of a configured cache: was `FAILED_PRECONDITION`, now `UNAVAILABLE`.
  Without a configured cache the code stays `FAILED_PRECONDITION` and the
  message now says `no RPKI cache is configured`.
- `ExplainAdvertisedRoute` and `ExplainBestPath` for a neighbor while the
  daemon still registers its configured neighbors: was `NOT_FOUND`, now
  `UNAVAILABLE`.
- `ListInjectionLeases` with a malformed `owner`: was an empty answer, now
  `INVALID_ARGUMENT`.
- Route listings without a match for a link-local neighbor that only the RIB
  still knows: with the right interface was `NOT_FOUND`, now an empty answer.
  With another interface it could be an empty answer, now `NOT_FOUND`.
- `ApplyEvpnRuntime` below the `operator` role when the accepted config file
  was replaced on disk: was `INVALID_ARGUMENT`, now `FAILED_PRECONDITION`.
