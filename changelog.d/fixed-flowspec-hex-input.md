### Fixed

- FlowSpec masks now reject a plus sign after `0x` or `0X`. Use `0x01`, not
  `0x+1`. Pass `ListLeasedKeys` page tokens back unchanged: a sign in place
  of a hex digit in the rule or route distinguisher is invalid. FlowSpec
  operator errors identify the term by position, and `rbgp` reports the byte
  count of malformed snapshot hex instead of printing the whole value.
