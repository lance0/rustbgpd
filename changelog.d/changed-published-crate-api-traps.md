### Changed

- The Rust crates have fewer ways to compile and do the wrong thing.
  `rustbgpd-wire` 0.31.0 refuses body prefixes with
  `Ipv4UnicastMode::MpReach`, recognizes End-of-RIB markers with
  `ParsedUpdate::end_of_rib_family` and builds plain unicast MP attributes
  with `MpReachNlri::unicast` and `MpUnreachNlri::unicast`. `rustbgpd-fsm`
  0.18.0 gives the Add-Path arguments for `UpdateMessage::parse` with
  `NegotiatedSession::add_path_receive_args`. `rustbgpd-rpki` 0.13.0 requests
  fewer Tokio features, drops `rustc-hash` and depends directly on `socket2`.
  See the [embedding guide](../docs/reference/embedding.md).
