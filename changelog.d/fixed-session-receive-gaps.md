### Fixed
- A large NOTIFICATION that a neighbor sends before the session is established
  is now read completely, so its reason shows up in the neighbor's last error.
- Any neighbor without basic Route Refresh can now request a refresh, because
  our own announcement allows it. Before, a neighbor that had negotiated ORF
  and `prefix_orf_receive = true` but not basic Route Refresh never got its
  routes. The old "ignoring ROUTE-REFRESH from peer without capability"
  warning is gone.
- Disabling or resetting a neighbor that uses Graceful Restart notifications
  no longer hides the earlier error.
