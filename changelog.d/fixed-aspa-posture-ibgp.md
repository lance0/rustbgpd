### Fixed

- `rbgp doctor` and `GetValidationPolicyPosture` no longer count iBGP sessions
  as missing an ASPA-invalid import-policy deny. ASPA validation does not
  apply to iBGP routes, so those scopes report ASPA as not applicable while
  RPKI posture still includes them.
