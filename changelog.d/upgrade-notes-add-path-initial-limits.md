### Upgrade notes

- No configuration change is needed for the Add-Path initial limit fix. After
  a restart, rustbgpd may send fewer initial UPDATE and End-of-RIB messages
  on affected new sessions.
