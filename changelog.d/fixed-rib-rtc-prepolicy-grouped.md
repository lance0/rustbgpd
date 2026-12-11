### Fixed

- Grouped RT-Constrain peers now gate VPNv4/VPNv6 advertisement, explain, and membership-change deltas on each route's received (pre-policy) Route Targets, matching private peers so export policies that add or strip Route Targets no longer flip a peer's advertised set across regrouping or slow-peer isolation.
