### Fixed

- `rustbgpd-wire` now rejects `MP_REACH_NLRI` and `MP_UNREACH_NLRI` payloads
  that do not match the declared AFI before writing bytes: unicast prefixes
  whose family differs from the MP AFI, an IPv4 next hop under an IPv6 AFI,
  and a second link-local next hop for a family or primary next hop that does
  not send one. `encode_path_attributes` and `UpdateMessage::try_build` return
  `EncodeError::ValueOutOfRange`; before, they emitted frames this crate's
  decoder rejected or silently dropped the second next hop.
