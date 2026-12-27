### Changed

- The `rbgp config import` text report now explains which BGP capabilities
  rustbgpd offers by default and how to retain Add-Path receive when
  migrating from FRR. Skipped peer roles, dynamic ranges, and retained
  import tables now name the settings to review. This advice does not
  change the import exit code.
