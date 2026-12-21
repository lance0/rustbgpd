### Upgrade notes

- `rs-config-render` now sets `[rpki] local_revalidation = true` when any
  member rejects ASPA-invalid routes on import. Applying this change requires
  a restart. Budget memory for retained input from all validation-dependent
  peers, including those using origin validation, in exchange for fewer
  Route Refresh requests on cache changes.
