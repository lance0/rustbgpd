### Fixed

- `rbgp config diff`, `config plan` and `rustbgpd --diff` no longer list every
  neighbor as `import policy resolved differently` when an `.rpol` edit only
  renumbers its sets, for example when a member with its own prefix set is
  added. They now use the comparison with which a reload keeps an installed
  policy. A neighbor whose policy changes in effect is still listed.
