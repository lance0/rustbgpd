### Upgrade notes

- Controllers that parse `FlowSpecComponent.value` and scripts that read
  `rbgp flowspec` text or JSON (`components` or `component_details`) must
  accept `/any` on any-bit masks, for example `0x0012/any` instead of
  `0x0012`. Re-read old listings after upgrading. Older daemons reject
  `/any`; stripping it changes the rule. Bare masks and `/match` still
  require all masked bits on input.
