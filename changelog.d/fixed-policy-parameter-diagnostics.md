### Fixed

- A `.rpol` policy that uses a `u32` parameter after `has` or
  `set next-hop` now gets an error that names the parameter's type and the type
  needed there. Before, the error called the parameter unknown.
