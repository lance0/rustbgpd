### Fixed

- If a dynamic neighbor went down before an import policy change, rolling
  back a failed configuration publication could withdraw its graceful restart
  routes when the disconnect was processed during rollback. Those routes now
  keep their original expiry time.
