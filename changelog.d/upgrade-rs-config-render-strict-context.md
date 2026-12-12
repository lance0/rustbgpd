### Upgrade notes

- `rs-config-render` now refuses some contexts that it rendered before while
  ignoring a setting. `rfc1997_wellknown_communities.policy: rfc1997` exits 2;
  set it to `pass`, which is what the rendered sessions do. A nonzero
  `graceful_shutdown.local_pref` with graceful shutdown enabled exits 2; set
  it to 0. A configured entry of `communities` that the renderer does not know
  exits 2; unset it. An unknown key at any level the renderer reads under
  `cfg` or in a client exits 1 and names the key; remove it. A context that
  arouteserver 1.23.2 produced with none of these settings renders
  the same files as before.
