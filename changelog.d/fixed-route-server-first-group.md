### Fixed

- A single-best route-server client using control communities can now
  build a new unicast group in pages, so other peers' updates can run
  between pages. When any registered peer already uses controls, a paged
  per-client-best build also indexes control tags for a transparent first
  client, avoiding a full index scan when a controlled client joins.
