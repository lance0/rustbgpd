### Upgrade notes

- BGP packets now carry DSCP CS6. If a firewall, QoS policy or policing rule
  between BGP peers matches on DSCP, check that it admits CS6. There is no
  setting to turn it off. BFD, BMP and RTR packets do not change.
