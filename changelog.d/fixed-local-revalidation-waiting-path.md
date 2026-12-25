### Fixed

- With `[rpki] local_revalidation`, a path that waits for room under the Add-Path
  receive limit is no longer lost when an RPKI or ASPA change takes the session's
  retained rejected routes over their bound of 65,536. The session then clears
  its saved copy of the routes as received, which it uses to evaluate them
  again, and now requests a route refresh for that path too. Accepted routes
  stay in use.
- `bgp_add_path_receive_limit_attempts_total` counts a path once when an import
  policy change and an RPKI or ASPA change both have it evaluated again.
