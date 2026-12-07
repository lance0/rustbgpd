### Documentation

- The hosting-provider example config and its
  [use-case guide](../docs/explanation/use-cases.md) no longer claim that
  `[rpki]` stops rustbgpd from announcing prefixes it cannot prove it holds.
  RTR caches only mark each route's origin validation state; an import or
  export policy that matches `route.rpki` decides what is rejected. The
  [rpol language reference](../docs/reference/rpol-language.md) now says `;`
  is accepted only after a `let` binding, an `apply` call, a `default-action`
  or an action, and that a test without `peer { local-as }` pins
  `prepend as self` as `error absent-prepend-operand`, not `reject`.
