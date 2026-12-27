### Upgrade notes

- Check `.rpol` terms that set `self` or an IPv6 next hop and then an IPv4
  next hop. On IPv6 unicast routes the earlier next hop now takes effect;
  before, neither did, unless the two statements were in separate terms.
  `rbgp policy stats` shows one more row for such a term.
- Rerun policy tests that assert the removal of a raw route target or route
  origin. An assertion and a fixture value that name the same target in
  different encodings now match, so `not removed` can fail and `removes`
  can pass where they did not before. The routes that a policy changes are
  the same.
