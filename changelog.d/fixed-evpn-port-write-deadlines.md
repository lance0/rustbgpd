### Fixed

- EVPN BUM flood-flag (`SetBumPortFlags`) and single-active AC-gate
  (`SetAcPortState`) bridge-port netlink writes now run over the bounded
  request socket with a 2-second reply deadline instead of waiting
  indefinitely on the observer handle. Timeouts and closed reply streams
  retire the request socket and record the port as unconfirmed until a
  subsequent complete link dump settles its observed flood flags or
  bridge-port state (or drops vanished/recreated ports). Shutdown drain
  revalidates and restores unconfirmed ports, logs failed restores at
  `WARN`, and no longer treats an incomplete or failed port restore as
  clean. Also fixed an AC-gate bug where a failed or unconfirmed unblock
  transition while a port remained managed cleared its tracked blocked
  state and could leave the CE port disabled on shutdown.
