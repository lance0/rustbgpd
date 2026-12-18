### Fixed

- Fast external failover no longer waits for a configuration change that is
  itself waiting on the RIB. A link going down during a dataset-only reload's
  export re-evaluation, a conditional advertisement install, or another step
  outside the policy walk, while the RIB was busy or its queue was full,
  closed the affected eBGP sessions only after that step finished (up to the
  change's settlement budget). The peer manager now asks sessions to check
  their links while it waits, as it already did inside the policy walk.
