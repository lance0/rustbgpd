### Documentation

- The `rustbgpd-wire` malformed-attribute documentation now states that a
  BGP-LS Attribute (type 29) whose only flag error is the Partial bit keeps
  attribute-discard (RFC 9552 §8.2.2), matching the decoder and the path
  attribute registry.
