### Fixed

- Boot rollback now syncs the unconfirmed candidate's backup name before
  removing the original. A power loss between those steps can no longer
  lose both names on storage that reorders directory changes.
