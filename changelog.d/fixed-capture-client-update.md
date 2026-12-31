### Fixed

- `rbgp diff snapshot from-bgp` checks client UPDATEs with the Add-Path
  direction negotiated for that stream. Only reflector routes and End-of-RIB
  markers contribute to the snapshot.
