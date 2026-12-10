### Fixed

- A frame admitted past a fleet-wide RIB ingest hold while an Enhanced
  Route Refresh boundary was still held for the RIB could miscount
  max-prefix on the live path: with a `BoRR` held, the UPDATE's
  identities landed behind the boundary's RIB snapshot, so the local
  sweep forgot what the RIB kept and undercounted; with an `EoRR`
  held, the UPDATE counted identities the sweep was about to remove
  and could trip max-prefix that in stream order would not trip. The
  past-hold guard now holds back non-liveness frames while any same
  session refresh boundary (BoRR, EoRR or a timed-out window's
  correction) is queued, so a boundary's local bookkeeping applies in
  RIB stream order before the frame is counted.
  **Operator-visible:** near-limit enhanced-refresh peers no longer
  produce spurious max-prefix Cease notifications under the fleet-wide
  ingest hold, and a real breach in that window is reported at full
  count. Accepted trade-off, the same policy a timed-out window's
  correction already has: while a boundary is held, a KEEPALIVE that
  sits behind a held non-liveness frame is no longer admitted past the
  hold, so a fleet hold that outlasts about two parked-hold renewals
  can end such a session with Cease/Out-of-Resources where the frame
  admissions used to extend it. This applies only to sessions whose
  single past-hold frame was a BoRR or EoRR.
