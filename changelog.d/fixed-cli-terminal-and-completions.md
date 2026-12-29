### Fixed

- `rbgp top` no longer cuts large numbers. AS 4200000010 was shown as
  `4200000` and 1,050,000 prefixes as `1,050,00` at any terminal width, and a
  large MED lost digits in the same way. Update rates and flap counts now
  keep all their digits too. Columns grow with their values,
  and a narrow terminal leaves out whole columns, such as Flaps and Upd/s,
  instead of cutting all of them.
- In a narrow terminal, the header of `rbgp top` keeps the peer and route
  counts, and long text in the neighbor detail, route explanation, help and key
  hints continues on the next line. `h` opens the help from every view.
- `rbgp top` sorts neighbor addresses by value, so 192.0.2.9 comes before
  192.0.2.10, and uses no color when `TERM=dumb`.
- Fish completions now offer the options of three-level commands such as
  `rbgp policy chain set-import` and `rbgp evpn explain mac-ip`, and no longer
  offer the options of `rbgp rib received` under `rbgp rib vpn received`.
- `rbgp neighbor --wide` keeps its columns aligned after descriptions with
  double-width characters, such as Japanese.
- `rbgp policy stats` prints `No policy terms recorded` for a chain without
  terms instead of an empty table.
