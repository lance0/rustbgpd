### Fixed

- A reload that only clears `admin_down` no longer releases a max-prefix or
  session-crash latch. The in-place reload path used to enable the peer and
  drop both latches, while a reload that also rebuilt the session kept them.
  Both paths now record the cleared key and leave a latched peer disabled,
  with its latch and error in `rbgp neighbor`, until
  `rbgp neighbor <addr> enable`; the reload logs a warning naming that
  command. See
  [Administrative state](../docs/reference/reload-matrix.md#administrative-state).
