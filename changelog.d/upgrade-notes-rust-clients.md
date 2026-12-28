### Upgrade notes

- If your Rust program uses `VrpManager`, change it for `rustbgpd-rpki` 0.13.0.
  Pass one `mpsc::Sender<ValidationTableUpdate>` to `VrpManager::new` and remove
  `with_aspa_tx`. Install `vrps` and `aspas` in one step when both are present,
  and keep the old table for a `None` field. If you use only VRPs, ignore
  `aspas`. See the [crate changelog](../crates/rpki/CHANGELOG.md) and
  [embedding guide](../docs/reference/embedding.md).
- If you build `rustbgpd-wire` from this repository, encode unchecked attributes
  with `UpdateMessage::try_build` and handle `EncodeError::ValueOutOfRange`. It
  now reports unsupported multiprotocol address families and second IPv6 next
  hops outside `fe80::/10`. `UpdateMessage::build` panics for both.
- If you parse `rustbgpd-wire` error text, update the parser. A malformed
  capability now reports the offset of its OPEN parameter. A truncated OPEN
  parameter reports the bytes available. Message length and size errors no
  longer print a 4,096-byte limit.
