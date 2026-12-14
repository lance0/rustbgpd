### Changed

- In a local benchmark of 64 announcements, the EVPN and VPN export check
  ran about 13 times faster when routes shared one set of attributes. The
  VPN check ran 3–10% slower when every route had a different MED. These
  figures cover only the check, not the full send.
