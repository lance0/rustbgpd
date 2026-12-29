### Fixed

- When a reload changes a static neighbor and its rebuild fails, the refresh,
  export or graceful-shutdown request saved for a dynamic neighbor last seen at
  the same address now ends, as for any other removal. A dynamic neighbor that
  connects there later no longer inherits it.
