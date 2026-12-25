### Changed

- L3VPN update-group distribution now stages, sends, and frees one update
  group at a time, reuses one export attribute memo across the keys of each
  group pass, and avoids allocating unicast probe caches for non-unicast
  batches. In a post-restart release of 100,000 VPNv4 routes across 16
  clients with separate export policies, peak resident memory fell from
  1,617 MB to 872 MB (-46%) and release duration fell from 3.08 s to 2.84 s
  without changing advertised routes.
