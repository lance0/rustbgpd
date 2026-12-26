### Upgrade notes

- Replace `address = "0.0.0.0"` in `[[neighbors]]` with the peer's actual
  address before upgrading. The daemon rejects that neighbor address because
  `0.0.0.0` selects local injections. Listener addresses are unaffected.
