### Fixed

- When a client's first table started over in batches, a path that export
  policy denied or the local BGP role blocked could stay in the RIB's record
  after it had left the table. A later denial or role block of the same path
  was then not reported again. The RIB now forgets that record with the table
  restart, so the next denial or role block is reported again.
