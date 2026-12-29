### Documentation

- The [`rbgp` peer-group commands](../crates/cli/README.md#peers-and-bfd)
  now warn that `peer-group get --json` is a readable view, not a
  `peer-group set --from-file` input, and show a complete definition example.
  Use the original definition; the view's `name` and inline policy counts are
  rejected as unknown keys, and stripping them would replace the inline
  policies with empty lists.
