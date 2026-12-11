### Changed

- The gNMI dial-out, MCP, and `rs-config-render` TLS clients now prefer the `X25519MLKEM768` post-quantum hybrid key exchange where the server offers it while keeping classical and TLS 1.2 compatibility for external peers. `rs-config-render` also configures its `rustls` crypto provider explicitly on its HTTP client rather than relying on a process-default provider.
