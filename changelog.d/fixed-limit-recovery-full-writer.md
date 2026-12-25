### Fixed

- A client whose outbound prefix limit recovery was waiting behind a slow
  client with a full outbound channel now recovers on the next resync tick
  instead of waiting one second per slow client. A full client keeps its
  recovery queued and runs it when its channel has room; a client above a new
  limit still ends its recovery without a replay.
