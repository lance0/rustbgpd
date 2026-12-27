### Documentation

- The [gNMI reference](../docs/reference/gnmi.md) now states that request
  extensions on Capabilities, Get, and Subscribe, `use_models`, `qos`, and
  `allow_aggregation` are accepted and ignored. The gNMI specification does not
  require a target to refuse them; Set extensions keep their existing
  validation.
