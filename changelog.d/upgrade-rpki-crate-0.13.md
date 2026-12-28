### Upgrade notes

- `rustbgpd-rpki` moves to 0.13.0. `VrpManager` sends VRP and ASPA changes in
  one `ValidationTableUpdate` on one channel, and `with_aspa_tx` is gone. The
  crate changelog describes the migration. It pairs with `rustbgpd-wire` 0.30
  and `rustbgpd-fsm` 0.17.
