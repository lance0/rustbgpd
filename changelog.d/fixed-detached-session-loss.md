### Fixed

- Session history and live events now report `SESSION_LOST` when deleting or
  replacing an established neighbor closes its session, or when a disabled
  dynamic neighbor is released before its session has ended. Previously the
  flap counter could increase without a corresponding loss event. A
  `SESSION_ESTABLISHED` still queued at that moment is reported too.
