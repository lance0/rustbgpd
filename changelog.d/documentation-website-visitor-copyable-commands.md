### Documentation
- Removed leading `$ ` shell prompts and separated sample output from command blocks in the policy, route-reflector, route-server, and EVPN route-reflector cookbooks so copied commands run without shell errors, and replaced `kill -HUP $(pidof rustbgpd)` in the policy quickstart with `rbgp reload`.
