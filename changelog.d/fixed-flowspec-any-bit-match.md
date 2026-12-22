### Fixed

- Copying a FlowSpec TCP flag or fragment mask from a listing into a new
  rule now preserves any-bit matching. For example, `0x0012/any` matches
  SYN or ACK. Previously, adding the listed `0x0012` required both bits
  and created a different rule.
