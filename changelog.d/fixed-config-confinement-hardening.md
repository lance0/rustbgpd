### Security

- Candidate policy-import resolution now skips a path outside confinement when
  a later admitted policy root has the same relative import, and a derived
  non-directory parent is no longer accepted as an exact-file root.
- A protected credential or config file moved aside by rename remains refused
  under its new name by its accepted file identity, while an unreadable
  protected path no longer blocks unrelated confined source reads.
