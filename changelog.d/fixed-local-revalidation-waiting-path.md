### Fixed

- With `[rpki] local_revalidation`, a path that waits for room under the Add-Path
  receive limit is no longer lost when an RPKI or ASPA change takes the session's
  kept rejects over their bound of 65,536. The session drops what it kept and now
  requests a route refresh for that path too.
- `bgp_add_path_receive_limit_attempts_total` counts a path once when an import
  policy change and an RPKI or ASPA change both have it evaluated again.
