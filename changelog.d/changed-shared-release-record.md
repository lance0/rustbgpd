### Changed

- When route selection resumes after a planned restart, clients that connected
  before the first awaited neighbor and were sent no routes yet share one
  record of the prefixes that they are sent. With many such clients and large
  tables, separate records exceeded their memory limit, and the RIB sent some
  clients their whole table again.
