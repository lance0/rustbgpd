### Changed

- When route selection resumes after a planned restart, clients that have no
  routes yet share one list of the prefixes that they are sent, and each
  client's own record is one bit per prefix. With many such clients and large
  tables, separate records exceeded their memory limit, and the RIB sent some
  clients their whole table again.
