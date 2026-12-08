### Fixed

- A reload that only clears `admin_down` no longer releases a max-prefix or
  session-crash latch, or resets a peer's crash history. The in-place reload
  path used to enable the peer through the explicit-enable path, dropping both
  latches and the crash record, while a reload that also rebuilt the session
  kept them. A clear on a peer under a dampening capacity block failed the
  reload. Both paths now record the cleared key and leave a held peer
  disabled, with its latch and error in `rbgp neighbor`, until
  `rbgp neighbor <addr> enable`; the reload logs a warning naming that
  command. See
  [Administrative state](../docs/reference/reload-matrix.md#administrative-state).
