### Fixed

- A received-prefix limit in `block` mode now keeps withheld rejections out
  of the rejected-route list and local validation replay. The first such
  rejection also suppresses pre-policy route counts until the session resets,
  just like a withheld announcement that passed import policy.
  BMP type 22 counts retained policy denials only. If a limit is enabled on a
  live session, a withheld replay removes the earlier denial from that count.
