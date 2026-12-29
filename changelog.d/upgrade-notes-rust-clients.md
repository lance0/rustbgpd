### Upgrade notes

- Upgrade `rustbgpd-wire` to 0.31.0, `rustbgpd-fsm` to 0.18.0 and
  `rustbgpd-rpki` to 0.13.0 together if your Rust program shares wire types
  between them. The FSM crate changes its wire dependency, and `validate_open`
  now uses the last repeated Long-Lived Graceful Restart capability, as it
  already did for Graceful Restart.
- If your Rust program uses `VrpManager`, change it for `rustbgpd-rpki` 0.13.0.
  Pass one `mpsc::Sender<ValidationTableUpdate>` to `VrpManager::new` and remove
  `with_aspa_tx`. Install `vrps` and `aspas` in one step when both are present,
  and keep the old table for a `None` field. If you use only VRPs, ignore
  `aspas`. See the [crate changelog](../crates/rpki/CHANGELOG.md) and
  [embedding guide](../docs/reference/embedding.md).
- In a program that uses `rustbgpd-wire` 0.31.0 or `rustbgpd-rpki` 0.13.0, add
  `..` to patterns on the result and configuration structs that are now
  `#[non_exhaustive]`, and replace struct literals of them. Drop the `is_ebgp`
  argument of the `validate_update_attributes` functions. They now require
  NEXT_HOP for IPv4 body announcements on iBGP too. Pass no body prefixes
  with `Ipv4UnicastMode::MpReach`. Enable the `tokio` features that your own
  code uses, because `rustbgpd-rpki` no longer enables all of them. The
  changelogs of the [wire](../crates/wire/CHANGELOG.md) and
  [rpki](../crates/rpki/CHANGELOG.md) crates name each type and its
  replacement.
- `rustbgpd-wire` 0.31.0 decodes and encodes some inputs differently. Labels in labeled-unicast and VPN routes
  always have `traffic_class` 0 when decoded, and the encoders clear the
  reserved label bits: a nonzero `traffic_class` up to 7 is accepted but not
  sent. The withdrawal decoders accept the `0x800000` and `0x000000`
  compatibility values with any reserved bits set; `MplsLabelEntry::from_raw`
  and `raw_value` keep all 24 bits. A BGP-LS Attribute whose only fault is the
  Partial flag is reported as `AttributeDiscard`, so keep its routes. See the
  [crate changelog](../crates/wire/CHANGELOG.md).
- With `rustbgpd-wire` 0.31.0, encode unchecked attributes through
  `encode_path_attributes`, `UpdateMessage::try_build` or
  `UpdateMessage::try_build_from_attribute_iter`, and handle
  `EncodeError::ValueOutOfRange`. They now also report unsupported multiprotocol
  address families and second IPv6 next hops outside `fe80::/10`.
  `UpdateMessage::build` panics for both.
- `encode_optional_parameters` now rejects capabilities totaling 254 or
  255 bytes. With the two-byte header they exceed the one-byte length.
  `OpenMessage::encode` already uses extended lengths for these inputs.
- If you parse `rustbgpd-wire` error text, including in the daemon log,
  update the parser. A malformed
  capability now reports the offset of its enclosing OPEN parameter in
  `DecodeError::MalformedOptionalParameter::offset`; it reported 0 or the start
  of its value before. A truncated OPEN parameter reports the bytes available.
  `DecodeError::InvalidLength` and `EncodeError::MessageTooLong` no longer print
  a 4,096-byte limit.
