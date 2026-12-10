### Fixed

- After an import policy change commits, a disconnect no longer keeps routes
  under GR or LLGR if the peer still owes a replay under the new policy. This
  includes a refresh queued but not yet completed, and one deferred after a
  state query timed out. For a peer without Enhanced Route Refresh, a drop
  within five minutes of sending the refresh withdraws all its routes; after
  that, retention resumes unless the peer sent no UPDATE for a family with
  routes during its window. This applies to catalog and named-set edits that
  change the peer's import policy. Basic refresh assumes replay finished;
  Enhanced Route Refresh sweeps routes the peer did not resend.
  If a collision failback requests the same family while a basic import
  refresh is already queued, the peer receives one request.
  `bgp_messages_sent_total{type="route_refresh"}` counts it once at admission.
  See the [reload matrix](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
