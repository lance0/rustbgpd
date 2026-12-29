### Fixed

- Undoing a config transaction, by a failed apply, an abort or a missed
  confirmation, no longer loses what an operator set on a dynamic neighbor. A
  disabled or latched peer of a range that the transaction removed was released
  at once and came back enabled; it now stays until the transaction is final,
  and its prefix-limit countdown goes on. A graceful-shutdown request saved for
  a range is no longer used up by a session that a narrower range, added by the
  transaction, accepted meanwhile.
