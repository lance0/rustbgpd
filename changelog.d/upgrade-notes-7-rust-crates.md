### Upgrade notes

- **Rust crates.** Upgrade `rustbgpd-wire` to 0.31.0, `rustbgpd-fsm` to 0.18.0
  and `rustbgpd-rpki` to 0.13.0 together if your program shares wire types
  between them. The [wire](../crates/wire/CHANGELOG.md) and
  [rpki](../crates/rpki/CHANGELOG.md) changelogs name each changed type and its
  replacement.
  - `VrpManager::new` takes one `mpsc::Sender<ValidationTableUpdate>`; remove
    `with_aspa_tx`. Install `vrps` and `aspas` in one step when both are
    present, and keep the old table for `None`. If you use only VRPs, ignore
    `aspas`. See the [embedding guide](../docs/reference/embedding.md).
  - Add `..` to patterns on structs that are now `#[non_exhaustive]`, and
    replace struct literals of them.
  - Drop the `is_ebgp` argument of the `validate_update_attributes` functions.
    They now require NEXT_HOP for IPv4 body announcements on iBGP too.
  - Pass no body prefixes with `Ipv4UnicastMode::MpReach`.
  - Enable the `tokio` features that your own code uses; `rustbgpd-rpki` no
    longer enables all of them.
  - Encode unchecked attributes with `encode_path_attributes`,
    `UpdateMessage::try_build` or
    `UpdateMessage::try_build_from_attribute_iter`, and handle
    `EncodeError::ValueOutOfRange`. They now also report unsupported
    multiprotocol families and second IPv6 next hops outside `fe80::/10`;
    `UpdateMessage::build` panics for both.
  - `encode_optional_parameters` rejects capabilities totaling 254 or 255 bytes.
    `OpenMessage::encode` uses extended lengths for them.
  - Labeled-unicast and VPN labels always decode with `traffic_class` 0.
    Encoders accept values up to 7 but do not send them. Withdrawal decoders
    accept `0x800000` and `0x000000` with any reserved bits;
    `MplsLabelEntry::from_raw` and `raw_value` keep all 24 bits.
  - A BGP-LS Attribute whose only fault is the Partial flag is now
    `AttributeDiscard`: keep its routes.
  - `validate_open` in `rustbgpd-fsm` uses the last repeated Long-Lived Graceful
    Restart capability.
  - If you parse error text, also in the daemon log:
    `DecodeError::MalformedOptionalParameter::offset` is now the offset of the
    enclosing OPEN parameter, a truncated OPEN parameter reports the bytes
    available, and `DecodeError::InvalidLength` and
    `EncodeError::MessageTooLong` no longer name a 4,096-byte limit.
