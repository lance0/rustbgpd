### Fixed

- With `[flowspec] validation = "rfc9117"`, an UPDATE with a few FlowSpec rules
  looks up each rule in the received tables. Two or more rules used to read
  every received FlowSpec rule.
