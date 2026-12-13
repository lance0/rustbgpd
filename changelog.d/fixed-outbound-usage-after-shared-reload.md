### Fixed

- Previously, an export-policy reload that changed a shared update group
  could leave a client's outbound prefix usage gauge at its old value until
  the next route change for that client. The gauge now follows the routes the
  client was sent as soon as the reload commits.
