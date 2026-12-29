### Upgrade notes

- rustbgpd now requests DSCP CS6 for both BGP and BFD over IPv4 and IPv6.
  Check that firewalls, QoS policies and policers admit CS6 on both paths.
  There is no setting to turn it off. BMP and RTR keep the system default.
