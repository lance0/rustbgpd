### Removed

- The daemon no longer refuses to boot when
  `RUSTBGPD_EVPN_ADOPTION_ACCEPT_LEGACY` is set. The escape hatch itself
  was removed in v0.50.0 and has had no effect since; a leftover variable
  is now ignored like any other unknown environment variable.
