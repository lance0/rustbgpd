### Upgrade notes

- ASPA Valid and Unknown now tie before LOCAL_PREF. A Valid eBGP path
  no longer overrides a higher LOCAL_PREF on an Unknown path. Invalid
  still ranks below both. Before rolling out, review exits, advertised
  routes and ECMP groups where Valid and Unknown paths compete. Routers
  on different versions may choose different paths during the upgrade.
