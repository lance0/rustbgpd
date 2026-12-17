### Fixed

- Store per-receiver labeled-unicast Adj-RIB-Out route bodies in a segmented slab behind sharded handle and prefix-path-ID indexes instead of inline in a late-splitting map, preventing multi-second RIB pauses when private labeled-unicast receivers double or split their tables together during ordinary bursts.
