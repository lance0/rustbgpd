### Changed

- [`rustbgpd.schema.json`](../docs/reference/rustbgpd.schema.json) now lists the
  accepted values for policy `action` and `default_action` (`permit`, `deny`),
  `max_prefix_action` (`shutdown`, `block`, `warning`) and `remove_private_as`
  (`remove`, `all`, `replace`). Editors reject other spellings; existing valid
  files are unchanged. Schema-generated types may narrow.
