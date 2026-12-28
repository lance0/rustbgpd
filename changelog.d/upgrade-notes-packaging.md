### Upgrade notes

- Update scripts that search Debian or RPM package output for
  `rustbgpd upgraded`. After an upgrade, downgrade or reinstall it now says
  `rustbgpd package replaced`. Running services still need a restart to load the
  installed binary.
- `install.sh --prefix` now stops if it cannot check that the directory is
  empty, for example without `find`. Before, it could overwrite an existing
  installation.
