### Documentation

- The published [configuration schema](../docs/reference/rustbgpd.schema.json)
  no longer gives `false` as the default of `ebgp_requires_policy`, which is
  `true` under `config_epoch = 2`. It now also gives the defaults of
  `max_tier`, the RPKI record limits, the unnumbered keys and others that lacked
  one, and corrects the descriptions of the FIB allow-lists,
  Graceful Restart timers, control communities and several EVPN keys. What the
  daemon accepts does not change.
