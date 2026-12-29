### Documentation

- Clarified standalone library-embedding guides in
  [rustbgpd-wire README](../crates/wire/README.md),
  [rustbgpd-fsm README](../crates/fsm/README.md),
  [rustbgpd-rpki README](../crates/rpki/README.md),
  [embedding.md](../docs/reference/embedding.md), and crate rustdoc: added an
  RFC 7606 `parse_revised` plus `validate_update_attributes` example, noted
  UPDATE size packing, `tokio-codec` `Framed` dependencies, wire Cargo
  features, FSM reconnect-from-`Idle`, collision Cease/7, and
  `PeerConfig::send_hold_time` behavior, and documented `rustbgpd-rpki`
  shutdown and current `tokio` dependency scope.
