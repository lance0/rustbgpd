# Kubernetes cluster neighbors

> **Document class: CURRENT.**

Connect a Kubernetes cluster to your network with rustbgpd as the router next to the nodes.

**When this is you:** the cluster nodes run MetalLB, Cilium, Calico or kube-router and announce addresses over BGP. You want one router, or a pair, that spreads traffic over the nodes and passes their routes on.

The nodes announce service addresses (the external IPs of Kubernetes Services) and pod networks. rustbgpd runs on a Linux host in the node network, outside the cluster. It writes the routes into a Linux route table, and the kernel forwards the packets.

**Writing routes to Linux is alpha.** This page needs `[[fib_tables]]`, which is outside the [v1 compatibility promise](../reference/v1-stable-contract.md#role-matrix): its configuration and behavior can change in any release. Read the release notes before each upgrade.

The examples use these addresses:

| Role | Addresses | ASN |
|---|---|---|
| Routers A and B | `172.31.250.10` and `.11`, `fd00:250::10` and `::11` | 65000 |
| Rest of the network (upstream) | `172.31.250.12` | 65100 |
| Cluster nodes | `172.31.250.0/24`, `fd00:250::/64` | 65010 |
| Services; pods | `198.51.100.0/24`, `2001:db8:100::/64`; `10.244.0.0/16`, `fd00:10:244::/56` | |

## Which design

| Design | Choose it when | How it works |
|---|---|---|
| Top-of-rack (ToR) router, eBGP | You start new, or nodes only need a default route | The cluster has its own ASN. The router installs all equal node paths and announces each prefix upstream with itself as next hop. |
| Route reflector, iBGP | Nodes must learn each other's pod networks, for example Calico without its node mesh | The router has the cluster's ASN and passes routes between nodes. It keeps the node as next hop, so nodes on one subnet send to each other directly. |

In both designs, traffic from the rest of the network passes through the router, so both need the route table below. If maintenance must not interrupt traffic, use two routers and connect every node and the upstream to both.

## Router configuration

Start from [`rustbgpd-tor.toml`](../../examples/kubernetes/rustbgpd-tor.toml), the complete file for router A. These are the main parts to change:

```toml
[global]
asn = 65000
router_id = "172.31.250.10"

[peer_groups.k8s-nodes]
md5_password = "change-me"

[[dynamic_neighbors]]
prefix = "172.31.250.0/24"
peer_group = "k8s-nodes"
remote_asn = 65010

[[fib_tables]]
table_id = 1000
maximum_paths = 4
```

- **Password:** replace `change-me` everywhere: in this file, in the cluster files below and on the upstream router. The upstream address is inside the node range, so its session needs a password too.
- **Policy:** the router accepts only service and pod prefixes from nodes and announces only a default route to them. Put your prefixes in the `policy.definitions` blocks. If the upstream sends the cluster's own routes back, the router rejects them as `as_path_loop`; that is normal.
- **New nodes:** `[[dynamic_neighbors]]` accepts every node in the range without a configuration change. The node opens the session; the router never does. `dynamic_neighbor_limit` counts sessions, so a node with an IPv4 and an IPv6 session counts twice.
- **Shared traffic:** `maximum_paths` limits how many nodes can share one prefix. Raise it for more than four nodes.
- **Router B:** give it its own `router_id` and `local_ipv6_nexthop`.

Prepare the host, and make these settings permanent with your distribution's tools:

```sh
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
sysctl -w net.ipv4.fib_multipath_hash_policy=1 net.ipv6.fib_multipath_hash_policy=1
ip rule add pref 100 lookup 1000
ip -6 rule add pref 100 lookup 1000
```

The hash policy spreads the connections of one client over several nodes; by default, they all use one. The rules make Linux look in table 1000 first. rustbgpd needs `CAP_NET_ADMIN` to write routes. With systemd, install the [dataplane drop-in](../how-to/deployment.md#kernel-dataplane-opt-in-privilege-drop-in). If the daemon started without any `[[fib_tables]]` block, restart it to add the first one.

Check the file with `rustbgpd --check --strict rustbgpd-tor.toml` and start the daemon. Once the cluster side is ready, look at the result:

```sh
rbgp neighbor              # sessions and prefix counts
rbgp rib fib               # each prefix with its node next hops
```

**Default route.** Nodes receive the default route that the upstream announces. If there is none, add one with `rbgp rib add 0.0.0.0/0 --next-hop 172.31.250.10` and `rbgp rib add ::/0 --next-hop fd00:250::10`. Added routes are lost at a restart. MetalLB needs an extra `FRRConfiguration` to accept received routes, and Cilium does not install them; those nodes keep the host's default route.

**BFD** finds a dead node in about a second. Without it, the node's routes stay until the hold timer ends, and longer if graceful restart applies. MetalLB and kube-router support BFD. To use it, uncomment the `[[bfd_profiles]]` block and both `bfd` lines in the router file. For sessions from a range, BFD must be set [on the range](../reference/configuration.md#dynamic-range-bfd), not on the peer group.

**Route reflector.** Start from the same file and make these changes. Set `route_reflector_client` on both node groups, change `local_ipv6_nexthop` to `fd00:250::11` in both groups and the upstream neighbor, and add one export statement for each pod and service prefix:

```toml
[global]
asn = 65010
router_id = "172.31.250.11"
cluster_id = "172.31.250.11"

[peer_groups.k8s-nodes]
route_reflector_client = true
local_ipv6_nexthop = "fd00:250::11"

[[policy.definitions.k8s-export.statements]]
prefix = "10.244.0.0/16"
le = 32
action = "permit"
# Repeat for 198.51.100.0/24 (le = 32), and for fd00:10:244::/56 and
# 2001:db8:100::/64 with le = 128.
```

## Cluster configuration

These versions were tested in three-node dual-stack clusters with Kubernetes 1.34.3 or 1.36.4, rustbgpd 0.90.4 and FRR 10.7.1 as upstream. Each file starts with the commands to run first. The Calico and kube-router tests used `externalIPs` on the Service, a field that Kubernetes has deprecated since 1.36.

| Project | Version | File | Sessions from each node to a router | BFD |
|---|---|---|---|---|
| MetalLB | 0.16.2 | [`metallb.yaml`](../../examples/kubernetes/metallb.yaml) | one for both families | yes |
| Cilium | 1.20.6 | [`cilium.yaml`](../../examples/kubernetes/cilium.yaml) | one per family | no |
| Calico open source | 3.33.1 | [`calico-tor.yaml`](../../examples/kubernetes/calico-tor.yaml), [`calico-rr.yaml`](../../examples/kubernetes/calico-rr.yaml) | one per family | no |
| kube-router | 2.12.1 | [`kube-router.yaml`](../../examples/kubernetes/kube-router.yaml) | one for both families | optional |

### MetalLB

Use the FRR-K8s mode, which is the default. The older FRR mode takes the same resources, but MetalLB has deprecated it. The file turns BFD on, so turn it on in the router file too.

Choose the addresses of a Service with the annotation `metallb.io/loadBalancerIPs`. Nodes with the label `node.kubernetes.io/exclude-from-external-load-balancers`, often the control plane, open a session but announce nothing. Check with `kubectl -n metallb-system get bgpsessionstates -o wide`; the status can take about 30 s to update.

### Cilium

Install Cilium with `bgpControlPlane.enabled=true` and `ipv6.enabled=true`. The test also used `kubeProxyReplacement=true`, `ipam.mode=kubernetes`, `routingMode=native`, `autoDirectNodeRoutes=true`, the API server address in `k8sServiceHost` and `k8sServicePort`, and the pod ranges in `ipv4NativeRoutingCIDR` and `ipv6NativeRoutingCIDR`. Label each Service `advertise: bgp`, and choose its addresses with the annotation `lbipam.cilium.io/ips`. Check with `kubectl -n kube-system exec ds/cilium -c cilium-agent -- cilium bgp peers`.

Keep the separate IPv4 and IPv6 peers. On an IPv4 session, Cilium sent IPv6 routes with the next hop `::ffff:172.31.250.x`. The router accepts such routes but cannot install them: `rbgp rib fib` shows `next_hop_unresolved`.

### Calico

The test installed Calico without IP-in-IP (`CALICO_IPV4POOL_IPIP=Never`) and with IPv6 enabled. With the default traffic policy, every node announces the whole service range, not single addresses. Check with `kubectl -n kube-system exec ds/calico-node -c calico-node -- birdcl show protocols` (`birdcl6` for IPv6).

`calico-tor.yaml` turns the node mesh off, so nodes need another way to pods on other nodes. An eBGP router cannot simply send the pod routes back: by default, Calico rejects routes that contain its own ASN. Choose one; until you do, requests to pods on other nodes can fail:

- Keep the mesh with `nodeToNodeMeshEnabled: true`.
- Make the router the default route of every node.
- Use the route reflector design with the peers in `calico-rr.yaml`.

### kube-router

The file runs kube-router for BGP only, next to the cluster's CNI and kube-proxy. For BFD, add `--enable-bfd=true` and remove `--bgp-graceful-restart=true`; kube-router advises against using both. Check with `kubectl -n kube-system exec ds/kube-router -- gobgp neighbor`.

## Maintenance

### Two routers: no lost requests

1. Check that B has all its sessions and that the upstream has a path through both routers.
2. On A, run `rbgp gshut --all --yes`. It marks A's routes with the [`GRACEFUL_SHUTDOWN` community](../reference/operations.md#rfc-8326-graceful-shutdown-community-planned-maintenance), which asks neighbors to prefer another path.
3. On the upstream, check that the best path goes through B. If nodes send traffic through A, check that they moved too.
4. Set [`admin_down = true`](../reference/configuration.md#administrative-down-admin_down) on the upstream neighbor in A's file, without a reload. A starts with that upstream session closed, so it cannot announce routes upstream or learn a default route to announce to nodes before its node routes are installed. Do not add an injected default route yet. Then restart A.
5. Wait until the node sessions are up and `rbgp rib fib` shows the routes as `installed`. Dynamic node sessions accepted after the restart do not inherit the earlier `gshut --all`; keep the upstream hold until the routes are installed.
6. Run `rbgp neighbor 172.31.250.12 enable`, remove the `admin_down = true` line and run `rbgp reload`. If you inject a default route by hand, add it only after the node routes are installed; otherwise nodes can send traffic to A before A can forward it. Repeat the steps for B.

With `admin_down`, all 2,400 requests per address family succeeded in the MetalLB test. Node sessions can take about 30 seconds to reconnect.

A different test repeated `gshut --all` immediately after restart instead of holding the upstream session down. No request failed in those runs: 1,920 per address family with MetalLB, 2,080 with Cilium and 1,200 each with Calico and kube-router. That timing is not guaranteed. Without either precaution, 9 of 3,508 requests failed because A announced routes about 190 ms before installing them in the kernel. The tests also ran `rbgp prepare-restart` before the stop. A router that forwards traffic does not need it.

### One router: a short outage

An ordinary stop removes the kernel routes of rustbgpd, so traffic is lost until it is back and the nodes have connected again. That took 3.2 s with MetalLB and 6.8 to 7.0 s with Cilium. [`rbgp prepare-restart`](../reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors) leaves the `[[fib_tables]]` routes in the kernel, but neighbors can still remove the routes that they learned from this router. Plan for an outage with it too; these times were measured without kept kernel routes.

## What to expect

One client sent a new HTTP request every 50 to 200 ms to an IPv4 service address. The cluster used MetalLB in FRR mode with BFD. These are single runs in a small lab, not limits.

| Event | Failed requests | What happened |
|---|---|---|
| Service created, then deleted | | First reply after 3.8 s; traffic stopped 0.1 s after deletion |
| Pod moved, `externalTrafficPolicy: Local` | 9 of 320 | 3 s gap until the new node's route was installed |
| Node drained, policy `Cluster` | 16 of 360 | 1.6 s gap while pods moved; routes did not change |
| Node lost, policy `Local` | 2 of 150 | BFD reported it after 0.25 s; new route after 0.46 s |
| Node lost, policy `Cluster` | 98 of 275 | Routes changed quickly, but the other node sent requests to the dead pod for 49 s, until Kubernetes marked the node not ready |
| MetalLB speaker restarted | 0 of 320 | Routes moved to the other node; session back after 13 s |
| Router policy reloaded, same routes | 0 of 200 | Sessions stayed up |
| One router restarted or upgraded | 7 of 320 | 3 s without kernel routes |

Two limits protect the router:

- **Too many prefixes.** `max_prefixes_ipv4_unicast` and `max_prefixes_ipv6_unicast` count prefixes that the import policy accepted. `max_prefixes_received_ipv4_unicast` and its IPv6 counterpart count before the policy. When a node goes over a limit, the router closes the session and shows `Idle (PfxCt)`; `rbgp neighbor <address>` names the limit. With `max_prefix_restart_seconds`, the router accepts the node again after that time. To accept it earlier, remove the extra prefixes and run `rbgp neighbor <address> enable`. Then allow time for the node to connect: with a 15 s setting, MetalLB was back after 32 s.
- **Too many sessions.** At `dynamic_neighbor_limit`, the router refuses new nodes, logs `dynamic neighbor limit reached` and counts them in `bgp_inbound_connections_dropped_total{reason="dynamic_limit"}`.

## Limits

The tests do not show throughput or the behavior of large clusters or large route tables. `/readyz` tells you that the daemon answers. It does not tell you that sessions are up or that routes are installed; use `rbgp neighbor` and `rbgp rib fib`. To run rustbgpd itself in a pod, see [Kubernetes probes](../how-to/deployment.md#kubernetes-probes).
