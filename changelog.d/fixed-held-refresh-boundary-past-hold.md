### Fixed

- A frame admitted past a fleet-only RIB ingest hold while an Enhanced
  Route Refresh boundary was still held for the RIB could miscount
  max-prefix on the live path: with a `BoRR` held, the UPDATE's
  identities landed behind the boundary's RIB snapshot, so the local
  sweep forgot what the RIB kept and undercounted; with an `EoRR`
  held, the UPDATE counted identities the sweep was about to remove
  and could trip max-prefix that in stream order would not trip. The
  past-hold guard now holds back non-liveness frames while any same
  session refresh boundary (BoRR, EoRR or a timed-out window's
  correction) is queued, matching what the closed-connection drain
  already does.
  **Operator-visible:** near-limit enhanced-refresh peers no longer
  produce spurious max-prefix Cease notifications under sustained RIB
  load, and a real breach in that window is reported at full count.
