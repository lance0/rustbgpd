### Upgrade notes

- SIGHUP now rejects a TCP-AO rotation or listener MD5/GTSM edit combined
  with changes to both export policy and export settings for the same
  neighbor or dynamic range. This includes enabling `route_server_client`.
  Check with `rustbgpd --diff`. Reload authentication separately, then
  reload the policy and export settings together.
