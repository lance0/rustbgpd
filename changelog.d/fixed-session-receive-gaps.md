### Fixed
- A large NOTIFICATION that a neighbor sends before the session is established
  is now read completely, so its reason shows up in the neighbor's last error.
- A neighbor that supports prefix filters (ORF) or enhanced refresh but does
  not announce basic Route Refresh can now request a refresh. Before, such a
  neighbor with `prefix_orf_receive = true` never got its routes.
- Disabling or resetting a neighbor that uses Graceful Restart notifications
  no longer hides the earlier error.
