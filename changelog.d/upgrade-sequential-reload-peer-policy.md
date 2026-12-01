### Upgrade notes

- Operators who added or changed an eBGP neighbor during a sequential reload
  with an outstanding `honor_graceful_shutdown` or `honor_blackhole` retry
  should verify its received and advertised routes against the intended
  policies. With `ebgp_requires_policy = false`, a newly added neighbor could
  receive routes its configured export policy denied. With
  `ebgp_requires_policy = true`, it could miss routes its policy permitted.
  Neither setting prevents every form of this policy mismatch.
