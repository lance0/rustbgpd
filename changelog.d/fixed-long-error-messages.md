### Fixed

- A very long API error, for example for a config file with a syntax error on a
  long line, now reaches the client with its status code. Clients reported a
  broken connection instead. Messages over 1.5 KiB lose their middle part, marked
  `... [truncated] ...`. For a config error, look at the line and column at the
  start and the cause at the end
  ([API reference](../docs/reference/api.md#error-taxonomy)).
