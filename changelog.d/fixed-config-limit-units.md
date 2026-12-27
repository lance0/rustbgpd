### Fixed

- Streamed config plan and apply errors now give the maximum chunk or
  candidate size in bytes. History and confirmed-apply errors distinguish
  `.rpol` file and dataset counts from byte limits and name the setting to
  reduce.
