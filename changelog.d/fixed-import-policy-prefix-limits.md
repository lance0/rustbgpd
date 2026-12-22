### Fixed

- A live import policy change now takes its inbound prefix limits with it,
  including on rollback. Previously, `block` could admit routes above the
  new limit, and a dynamic neighbor could run the new policy without the
  new limit until reconnect. With `shutdown`, routes accepted before the
  change have five minutes to fall within the new limit during replay,
  plus up to five seconds if input is waiting for RIB admission.
  Upgrade note: if `--diff` rejects a combined authentication, import policy
  and prefix-limit edit, reload authentication separately, then reload the
  policy and limits together.
