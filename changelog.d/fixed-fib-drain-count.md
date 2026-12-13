### Fixed

- General FIB shutdown warnings report `remaining_owned_rows` once the drain
  starts. A clean exit can leave routes forwarding. Before retiring a table,
  [check for leftover routes](../docs/reference/configuration.md#fib_tables).
