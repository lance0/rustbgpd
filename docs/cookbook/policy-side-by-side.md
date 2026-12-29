# Policy side by side

> **Document class: CURRENT.**

Use this page when you translate BIRD 2.20.1 filters or FRR 10.7.1 route-maps
into rustbgpd's [`.rpol` language](../reference/rpol-language.md). Find the task
in the index and copy the policy. All three versions of each policy ran over
live sessions with the same 20,000 IPv4 and IPv6 routes; the index gives the
number of routes each daemon kept and which of the
[known differences](#observed-default-and-language-differences) applies.

Most entries do one thing and belong in a policy chain
(`import_policy_chain` or `export_policy_chain`):

- `accept` passes the route to the next policy in the chain. `reject` ends the
  chain. A route must pass every policy.
- Modifications are staged across the chain and applied once after every
  policy accepts. Matches always read the route as received, not earlier
  members' staged changes: #15 followed by #24 still honors an incoming
  `64100:70` even though #15 removes it.
- A policy that "accepts the rest" is not a filter for a customer on its own.
  Add one that rejects the rest, such as #7 or #9.
- Order matters only for the resulting attributes where two policies touch the
  same one. Remove your own communities (#15, #33) before you add them (#14,
  #32); the last `set local-pref` wins.

The examples use AS 64100 as the local AS, AS 64101 as the import neighbor and
AS 64102 as the export neighbor. Replace these, the sample customer prefixes and
the sample customer ASNs with your own.

## Index by task

### Bogons and prefix bounds

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 1 | [Reject IPv4 bogons](#1-reject-ipv4-bogons) | import | Chain, accepts the rest | 19445 | 19393 | 19395 | 1, 2, 3 |
| 2 | [Reject IPv6 bogons](#2-reject-ipv6-bogons) | import | Chain, accepts the rest | 19700 | 19696 | 19700 | 1, 2, 3 |
| 3 | [Enforce IPv4 prefix length (/8 to /24)](#3-enforce-ipv4-prefix-length-8-to-24) | import | Chain, accepts the rest | 18529 | 18473 | 18479 | 1, 2, 3 |
| 4 | [Enforce IPv6 prefix length (/19 to /48)](#4-enforce-ipv6-prefix-length-19-to-48) | import | Chain, accepts the rest | 19219 | 19215 | 19219 | 1, 2, 3 |
| 5 | [Export only /8-/24 IPv4 and /19-/48 IPv6](#5-export-only-8-24-ipv4-and-19-48-ipv6) | export | Chain, rejects the rest | 16552 | 16548 | 16099 | 1, 3, 4 |

### AS-path checks and peer locking

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 6 | [Limit AS-path length to 10 hops](#6-limit-as-path-length-to-10-hops) | import | Chain, accepts the rest | 17957 | 17908 | 17913 | 1, 2, 3 |
| 35 | [Reject private and reserved ASNs in AS_PATH](#35-reject-private-and-reserved-asns-in-as_path) | import | Chain, accepts the rest | 15961 | 15917 | 15922 | 1, 2, 3 |
| 36 | [Block a transit AS and boost a direct partner](#36-block-a-transit-as-and-boost-a-direct-partner) | import | Chain, accepts the rest | 18255 | 18206 | 18209 | 1, 2, 3 |
| 37 | [Peer-lock against Tier-1 transit ASNs](#37-peer-lock-against-tier-1-transit-asns) | import | Chain, accepts the rest | 18807 | 18754 | 18759 | 1, 2, 3 |

### IRR and customer cone

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 7 | [Allow only IRR customer prefixes](#7-allow-only-irr-customer-prefixes) | import | Chain, rejects the rest | 1350 | 1350 | 1350 | 2, 3 |
| 8 | [Allow only IRR customer origin ASNs](#8-allow-only-irr-customer-origin-asns) | import | Chain, rejects the rest | 5581 | 5569 | 5569 | 1, 2, 3 |
| 9 | [Filter a full customer cone on import](#9-filter-a-full-customer-cone-on-import) | import | Alone, rejects the rest | 655 | 655 | 655 | Exact match |
| 10 | [Export customer-cone routes to transit](#10-export-customer-cone-routes-to-transit) | export | Alone, rejects the rest | 663 | 663 | 631 | 3, 4 |

### RPKI origin validation

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 11 | [Reject RPKI-invalid routes](#11-reject-rpki-invalid-routes) | import | Chain, accepts the rest | 18364 | 18308 | 18314 | 1, 2, 3 |
| 12 | [Prefer RPKI-valid routes with local-pref](#12-prefer-rpki-valid-routes-with-local-pref) | import | Chain, accepts the rest | 18364 | 18308 | 18314 | 1, 2, 3 |
| 13 | [Tag RPKI validation state with communities](#13-tag-rpki-validation-state-with-communities) | import | Chain, accepts the rest | 18364 | 18308 | 18314 | 1, 2, 3 |

### Standard communities

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 14 | [Tag ingress routes and set local-pref](#14-tag-ingress-routes-and-set-local-pref) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3 |
| 15 | [Strip internal communities on ingress](#15-strip-internal-communities-on-ingress) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3 |
| 16 | [Replace standard communities while keeping well-known](#16-replace-standard-communities-while-keeping-well-known) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3, 5 |
| 17 | [Attach NO_EXPORT on export by community](#17-attach-no_export-on-export-by-community) | export | Chain, accepts the rest | 18596 | 18544 | 17989 | 1, 3, 4 |
| 18 | [Strip internal communities on eBGP export](#18-strip-internal-communities-on-ebgp-export) | export | Chain, accepts the rest | 18596 | 18544 | 17989 | 1, 3, 4 |

### Blackhole (RTBH)

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 19 | [Accept customer /32 and /128 blackhole routes](#19-accept-customer-32-and-128-blackhole-routes) | import | Chain, accepts normal lengths | 18039 | 18035 | 18039 | 1, 2, 3 |
| 20 | [Rewrite next-hop on BLACKHOLE routes](#20-rewrite-next-hop-on-blackhole-routes) | export | Chain, accepts the rest | 18596 | 18544 | 17989 | 1, 3, 4 |

### AS-path prepending

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 21 | [Prepend local ASN twice on export](#21-prepend-local-asn-twice-on-export) | export | Chain, accepts the rest | 18596 | 18544 | 17989 | 1, 3, 4 |
| 22 | [Prepend 1x, 2x, or 3x by community](#22-prepend-1x-2x-or-3x-by-community) | export | Chain, accepts the rest | 18596 | 18544 | 17989 | 1, 3, 4 |
| 23 | [Prepend peer ASN on import by community](#23-prepend-peer-asn-on-import-by-community) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3 |

### Local preference and MED

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 24 | [Set local-pref by standard community](#24-set-local-pref-by-standard-community) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3 |
| 25 | [Set local-pref by large community](#25-set-local-pref-by-large-community) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3 |
| 26 | [Reset inbound MED to 0](#26-reset-inbound-med-to-0) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3 |
| 27 | [Depreference routes with MED 500 or higher](#27-depreference-routes-with-med-500-or-higher) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3, 6 |
| 28 | [Set outbound MED by region community](#28-set-outbound-med-by-region-community) | export | Chain, accepts the rest | 18596 | 18544 | 17989 | 1, 3, 4 |

### Edge hygiene and GTSM

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 29 | [Apply single-hop GTSM eBGP edge hygiene](#29-apply-single-hop-gtsm-ebgp-edge-hygiene) | import | Chain, accepts the rest | 13650 | 13650 | 13650 | 2, 3 |
| 30 | [Strip communities when a route carries 30 or more](#30-strip-communities-when-a-route-carries-30-or-more) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3, 5 |
| 31 | [Set next-hop self and tag on iBGP export](#31-set-next-hop-self-and-tag-on-ibgp-export) | export | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3 |

### Large communities

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 32 | [Match a large community and tag](#32-match-a-large-community-and-tag) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3 |
| 33 | [Scrub own large-community namespace on ingress](#33-scrub-own-large-community-namespace-on-ingress) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 2, 3 |
| 34 | [Control export and prepends with large communities](#34-control-export-and-prepends-with-large-communities) | export | Chain, accepts the rest | 17618 | 17568 | 17015 | 1, 3, 4 |

### Default-only and graceful shutdown

| # | Task | Dir | Use | rustbgpd | BIRD 2.20.1 | FRR 10.7.1 | Diffs |
|---|------|-----|----------------|---------:|------------:|-----------:|-------|
| 38 | [Accept default routes only](#38-accept-default-routes-only) | import | Alone, rejects the rest | 2 | 2 | 2 | Exact match |
| 39 | [Lower local-pref on graceful shutdown](#39-lower-local-pref-on-graceful-shutdown) | import | Chain, accepts the rest | 19953 | 19897 | 19903 | 1, 3 |
| 40 | [Tag outbound graceful shutdown](#40-tag-outbound-graceful-shutdown) | export | Chain, accepts the rest | 18596 | 18544 | 17989 | 1, 3, 4 |

## Policies

### 1. Reject IPv4 bogons

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19445`, BIRD `19393`, FRR `19395`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
prefix-set bogons-v4 {
    0.0.0.0/8 le 32,
    10.0.0.0/8 le 32,
    100.64.0.0/10 le 32,
    127.0.0.0/8 le 32,
    169.254.0.0/16 le 32,
    172.16.0.0/12 le 32,
    192.0.2.0/24 le 32,
    192.168.0.0/16 le 32,
    198.18.0.0/15 le 32,
    198.51.100.0/24 le 32,
    203.0.113.0/24 le 32,
    224.0.0.0/3 le 32
}

policy in-bogon-v4 {
    term reject-bogons { if route.prefix in bogons-v4 { reject } }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
define BOGONS_V4 = [
    0.0.0.0/8+,
    10.0.0.0/8+,
    100.64.0.0/10+,
    127.0.0.0/8+,
    169.254.0.0/16+,
    172.16.0.0/12+,
    192.0.2.0/24+,
    192.168.0.0/16+,
    198.18.0.0/15+,
    198.51.100.0/24+,
    203.0.113.0/24+,
    224.0.0.0/3+
];

filter in_bogon_v4 {
    if net.type = NET_IP4 && net ~ BOGONS_V4 then reject;
    accept;
}
```

**FRR 10.7.1**

```text
ip prefix-list BOGONS-V4 seq 10 permit 0.0.0.0/8 le 32
ip prefix-list BOGONS-V4 seq 20 permit 10.0.0.0/8 le 32
ip prefix-list BOGONS-V4 seq 30 permit 100.64.0.0/10 le 32
ip prefix-list BOGONS-V4 seq 40 permit 127.0.0.0/8 le 32
ip prefix-list BOGONS-V4 seq 50 permit 169.254.0.0/16 le 32
ip prefix-list BOGONS-V4 seq 60 permit 172.16.0.0/12 le 32
ip prefix-list BOGONS-V4 seq 70 permit 192.0.2.0/24 le 32
ip prefix-list BOGONS-V4 seq 80 permit 192.168.0.0/16 le 32
ip prefix-list BOGONS-V4 seq 90 permit 198.18.0.0/15 le 32
ip prefix-list BOGONS-V4 seq 100 permit 198.51.100.0/24 le 32
ip prefix-list BOGONS-V4 seq 110 permit 203.0.113.0/24 le 32
ip prefix-list BOGONS-V4 seq 120 permit 224.0.0.0/3 le 32
route-map POL deny 10
 match ip address prefix-list BOGONS-V4
route-map POL permit 20
```

### 2. Reject IPv6 bogons

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19700`, BIRD `19696`, FRR `19700`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
prefix-set bogons-v6 {
    ::/128,
    ::1/128,
    ::ffff:0:0/96 le 128,
    100::/64 le 128,
    2001:db8::/32 le 128,
    fc00::/7 le 128,
    fe80::/10 le 128,
    ff00::/8 le 128
}

policy in-bogon-v6 {
    term reject-bogons { if route.prefix in bogons-v6 { reject } }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
define BOGONS_V6 = [
    ::/128,
    ::1/128,
    ::ffff:0:0/96+,
    100::/64+,
    2001:db8::/32+,
    fc00::/7+,
    fe80::/10+,
    ff00::/8+
];

filter in_bogon_v6 {
    if net.type = NET_IP6 && net ~ BOGONS_V6 then reject;
    accept;
}
```

**FRR 10.7.1**

```text
ipv6 prefix-list BOGONS-V6 seq 10 permit ::/128
ipv6 prefix-list BOGONS-V6 seq 20 permit ::1/128
ipv6 prefix-list BOGONS-V6 seq 30 permit ::ffff:0:0/96 le 128
ipv6 prefix-list BOGONS-V6 seq 40 permit 100::/64 le 128
ipv6 prefix-list BOGONS-V6 seq 50 permit 2001:db8::/32 le 128
ipv6 prefix-list BOGONS-V6 seq 60 permit fc00::/7 le 128
ipv6 prefix-list BOGONS-V6 seq 70 permit fe80::/10 le 128
ipv6 prefix-list BOGONS-V6 seq 80 permit ff00::/8 le 128
route-map POL deny 10
 match ipv6 address prefix-list BOGONS-V6
route-map POL permit 20
```

### 3. Enforce IPv4 prefix length (/8 to /24)

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18529`, BIRD `18473`, FRR `18479`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
prefix-set valid-v4-len { 0.0.0.0/0 ge 8 le 24 }

policy in-pfxlen-v4 {
    term v4-bounds { if route.family == ipv4-unicast && !(route.prefix in valid-v4-len) { reject } }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
define VALID_V4_LEN = [ 0.0.0.0/0{8,24} ];

filter in_pfxlen_v4 {
    if net.type = NET_IP4 && !(net ~ VALID_V4_LEN) then reject;
    accept;
}
```

**FRR 10.7.1**

```text
ip prefix-list VALID-V4-LEN seq 10 permit 0.0.0.0/0 ge 8 le 24
ipv6 prefix-list ANY-V6 seq 10 permit ::/0 le 128
route-map POL permit 10
 match ip address prefix-list VALID-V4-LEN
route-map POL permit 20
 match ipv6 address prefix-list ANY-V6
```

### 4. Enforce IPv6 prefix length (/19 to /48)

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19219`, BIRD `19215`, FRR `19219`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
prefix-set valid-v6-len { ::/0 ge 19 le 48 }

policy in-pfxlen-v6 {
    term v6-bounds { if route.family == ipv6-unicast && !(route.prefix in valid-v6-len) { reject } }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
define VALID_V6_LEN = [ ::/0{19,48} ];

filter in_pfxlen_v6 {
    if net.type = NET_IP6 && !(net ~ VALID_V6_LEN) then reject;
    accept;
}
```

**FRR 10.7.1**

```text
ip prefix-list ANY-V4 seq 10 permit 0.0.0.0/0 le 32
ipv6 prefix-list VALID-V6-LEN seq 10 permit ::/0 ge 19 le 48
route-map POL permit 10
 match ip address prefix-list ANY-V4
route-map POL permit 20
 match ipv6 address prefix-list VALID-V6-LEN
```

### 5. Export only /8-/24 IPv4 and /19-/48 IPv6

- **eBGP export** · chain member, rejects the rest
- **20,000-route run:** rustbgpd `16552`, BIRD `16548`, FRR `16099`. [Differences](#observed-default-and-language-differences): 1, 3, 4.

**rustbgpd (`.rpol`)**

```rpol
prefix-set export-len { 0.0.0.0/0 ge 8 le 24, ::/0 ge 19 le 48 }

policy out-pfxlen-strict {
    default-action reject
    term allowed-len { if route.prefix in export-len { accept } }
}
```

**BIRD 2.20.1**

```text
define EXPORT_V4_LEN = [ 0.0.0.0/0{8,24} ];
define EXPORT_V6_LEN = [ ::/0{19,48} ];

filter out_pfxlen_strict {
    if net.type = NET_IP4 && net ~ EXPORT_V4_LEN then accept;
    if net.type = NET_IP6 && net ~ EXPORT_V6_LEN then accept;
    reject;
}
```

**FRR 10.7.1**

```text
ip prefix-list EXPORT-V4-LEN seq 10 permit 0.0.0.0/0 ge 8 le 24
ipv6 prefix-list EXPORT-V6-LEN seq 10 permit ::/0 ge 19 le 48
route-map POL permit 10
 match ip address prefix-list EXPORT-V4-LEN
route-map POL permit 20
 match ipv6 address prefix-list EXPORT-V6-LEN
```

### 6. Limit AS-path length to 10 hops

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `17957`, BIRD `17908`, FRR `17913`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
policy in-max-aspath {
    term too-long { if route.as-path.len >= 11 { reject } }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
filter in_max_aspath {
    if bgp_path.len > 10 then reject;
    accept;
}
```

**FRR 10.7.1**

```text
bgp as-path access-list LONG-ASPATH seq 10 permit ^([0-9]+ ){10}[0-9]+
route-map POL deny 10
 match as-path LONG-ASPATH
route-map POL permit 20
```

### 7. Allow only IRR customer prefixes

- **eBGP import** · chain member, rejects the rest
- **20,000-route run:** rustbgpd `1350`, BIRD `1350`, FRR `1350`. [Differences](#observed-default-and-language-differences): 2, 3.

**rustbgpd (`.rpol`)**

```rpol
prefix-set irr-customer-prefixes {
    45.10.0.0/16 ge 16 le 24,
    45.11.0.0/16 ge 20 le 24,
    185.10.0.0/16 ge 22 le 24,
    2a00:1000::/32 ge 32 le 48,
    2a01:2000::/32 ge 40 le 48
}

policy in-irr-prefix-set {
    default-action reject
    term irr-prefixes { if route.prefix in irr-customer-prefixes { accept } }
}
```

**BIRD 2.20.1**

```text
define IRR_V4 = [
    45.10.0.0/16{16,24},
    45.11.0.0/16{20,24},
    185.10.0.0/16{22,24}
];
define IRR_V6 = [
    2a00:1000::/32{32,48},
    2a01:2000::/32{40,48}
];

filter in_irr_prefix_set {
    if net.type = NET_IP4 && net ~ IRR_V4 then accept;
    if net.type = NET_IP6 && net ~ IRR_V6 then accept;
    reject;
}
```

**FRR 10.7.1**

```text
ip prefix-list IRR-V4 seq 10 permit 45.10.0.0/16 ge 16 le 24
ip prefix-list IRR-V4 seq 20 permit 45.11.0.0/16 ge 20 le 24
ip prefix-list IRR-V4 seq 30 permit 185.10.0.0/16 ge 22 le 24
ipv6 prefix-list IRR-V6 seq 10 permit 2a00:1000::/32 ge 32 le 48
ipv6 prefix-list IRR-V6 seq 20 permit 2a01:2000::/32 ge 40 le 48
route-map POL permit 10
 match ip address prefix-list IRR-V4
route-map POL permit 20
 match ipv6 address prefix-list IRR-V6
```

### 8. Allow only IRR customer origin ASNs

- **eBGP import** · chain member, rejects the rest
- **20,000-route run:** rustbgpd `5581`, BIRD `5569`, FRR `5569`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
asn-set irr-customer-asns { 64111, 64112, 64113, 200001, 395001 }

policy in-irr-as-set {
    default-action reject
    term irr-origins { if route.origin-as in irr-customer-asns { accept } }
}
```

**BIRD 2.20.1**

```text
define IRR_ASNS = [ 64111, 64112, 64113, 200001, 395001 ];

filter in_irr_as_set {
    if bgp_path.last ~ IRR_ASNS then accept;
    reject;
}
```

**FRR 10.7.1**

```text
bgp as-path access-list IRR-ORIGINS seq 10 permit _(64111|64112|64113|200001|395001)$
route-map POL permit 10
 match as-path IRR-ORIGINS
```

### 9. Filter a full customer cone on import

- **eBGP import** · stands alone, rejects the rest
- **20,000-route run:** rustbgpd `655`, BIRD `655`, FRR `655`. Exact match across all three daemons.
- **Note:** Requires an active RTR cache on all three daemons (FRR started with `-M rpki`).

**rustbgpd (`.rpol`)**

```rpol
prefix-set bogons-v4 {
    0.0.0.0/8 le 32,
    10.0.0.0/8 le 32,
    100.64.0.0/10 le 32,
    127.0.0.0/8 le 32,
    169.254.0.0/16 le 32,
    172.16.0.0/12 le 32,
    192.0.2.0/24 le 32,
    192.168.0.0/16 le 32,
    198.18.0.0/15 le 32,
    198.51.100.0/24 le 32,
    203.0.113.0/24 le 32,
    224.0.0.0/3 le 32
}
prefix-set bogons-v6 {
    ::/128,
    ::1/128,
    ::ffff:0:0/96 le 128,
    100::/64 le 128,
    2001:db8::/32 le 128,
    fc00::/7 le 128,
    fe80::/10 le 128,
    ff00::/8 le 128
}
prefix-set irr-customer-prefixes {
    45.10.0.0/16 ge 16 le 24,
    45.11.0.0/16 ge 20 le 24,
    185.10.0.0/16 ge 22 le 24,
    2a00:1000::/32 ge 32 le 48,
    2a01:2000::/32 ge 40 le 48
}
asn-set irr-customer-asns { 64111, 64112, 64113, 200001, 395001 }
asn-set private-asns { 0, 23456, 64496..64511, PRIVATE_AS, 65535..65551, 4294967295 }
community-set internal-tags { 64100:* }

policy in-customer-cone {
    default-action reject
    term drop-bogons { if route.prefix in bogons-v4 || route.prefix in bogons-v6 { reject } }
    term drop-long-path { if route.as-path.len >= 11 { reject } }
    term drop-private-asn {
        for asn in route.as-path {
            if asn in private-asns { reject }
        }
    }
    term drop-rpki-invalid { if route.rpki == invalid { reject } }
    term accept-customer {
        if route.prefix in irr-customer-prefixes && route.origin-as in irr-customer-asns {
            remove community in internal-tags;
            add community 64100:100;
            add large-community 64100:1:100;
            set local-pref 200;
            accept
        }
    }
}
```

**BIRD 2.20.1**

```text
define BOGONS_V4 = [
    0.0.0.0/8+,
    10.0.0.0/8+,
    100.64.0.0/10+,
    127.0.0.0/8+,
    169.254.0.0/16+,
    172.16.0.0/12+,
    192.0.2.0/24+,
    192.168.0.0/16+,
    198.18.0.0/15+,
    198.51.100.0/24+,
    203.0.113.0/24+,
    224.0.0.0/3+
];
define BOGONS_V6 = [
    ::/128,
    ::1/128,
    ::ffff:0:0/96+,
    100::/64+,
    2001:db8::/32+,
    fc00::/7+,
    fe80::/10+,
    ff00::/8+
];
define IRR_V4 = [
    45.10.0.0/16{16,24},
    45.11.0.0/16{20,24},
    185.10.0.0/16{22,24}
];
define IRR_V6 = [
    2a00:1000::/32{32,48},
    2a01:2000::/32{40,48}
];
define IRR_ASNS = [ 64111, 64112, 64113, 200001, 395001 ];
define PRIVATE_ASNS = [
    0,
    23456,
    64496..64511,
    64512..65534,
    65535..65551,
    4200000000..4294967294,
    4294967295
];

filter in_customer_cone {
    if net.type = NET_IP4 && net ~ BOGONS_V4 then reject;
    if net.type = NET_IP6 && net ~ BOGONS_V6 then reject;
    if bgp_path.len > 10 then reject;
    if bgp_path ~ PRIVATE_ASNS then reject;
    if net.type = NET_IP4 && roa_check(r4, net, bgp_path.last_nonaggregated) = ROA_INVALID then reject;
    if net.type = NET_IP6 && roa_check(r6, net, bgp_path.last_nonaggregated) = ROA_INVALID then reject;
    if ((net.type = NET_IP4 && net ~ IRR_V4) || (net.type = NET_IP6 && net ~ IRR_V6)) && bgp_path.last ~ IRR_ASNS then {
        bgp_community.delete([(64100, *)]);
        bgp_community.add((64100, 100));
        bgp_large_community.add((64100, 1, 100));
        bgp_local_pref = 200;
        accept;
    }
    reject;
}
```

**FRR 10.7.1**

```text
ip prefix-list BOGONS-V4 seq 10 permit 0.0.0.0/8 le 32
ip prefix-list BOGONS-V4 seq 20 permit 10.0.0.0/8 le 32
ip prefix-list BOGONS-V4 seq 30 permit 100.64.0.0/10 le 32
ip prefix-list BOGONS-V4 seq 40 permit 127.0.0.0/8 le 32
ip prefix-list BOGONS-V4 seq 50 permit 169.254.0.0/16 le 32
ip prefix-list BOGONS-V4 seq 60 permit 172.16.0.0/12 le 32
ip prefix-list BOGONS-V4 seq 70 permit 192.0.2.0/24 le 32
ip prefix-list BOGONS-V4 seq 80 permit 192.168.0.0/16 le 32
ip prefix-list BOGONS-V4 seq 90 permit 198.18.0.0/15 le 32
ip prefix-list BOGONS-V4 seq 100 permit 198.51.100.0/24 le 32
ip prefix-list BOGONS-V4 seq 110 permit 203.0.113.0/24 le 32
ip prefix-list BOGONS-V4 seq 120 permit 224.0.0.0/3 le 32
ipv6 prefix-list BOGONS-V6 seq 10 permit ::/128
ipv6 prefix-list BOGONS-V6 seq 20 permit ::1/128
ipv6 prefix-list BOGONS-V6 seq 30 permit ::ffff:0:0/96 le 128
ipv6 prefix-list BOGONS-V6 seq 40 permit 100::/64 le 128
ipv6 prefix-list BOGONS-V6 seq 50 permit 2001:db8::/32 le 128
ipv6 prefix-list BOGONS-V6 seq 60 permit fc00::/7 le 128
ipv6 prefix-list BOGONS-V6 seq 70 permit fe80::/10 le 128
ipv6 prefix-list BOGONS-V6 seq 80 permit ff00::/8 le 128
ip prefix-list IRR-V4 seq 10 permit 45.10.0.0/16 ge 16 le 24
ip prefix-list IRR-V4 seq 20 permit 45.11.0.0/16 ge 20 le 24
ip prefix-list IRR-V4 seq 30 permit 185.10.0.0/16 ge 22 le 24
ipv6 prefix-list IRR-V6 seq 10 permit 2a00:1000::/32 ge 32 le 48
ipv6 prefix-list IRR-V6 seq 20 permit 2a01:2000::/32 ge 40 le 48
bgp as-path access-list IRR-ORIGINS seq 10 permit _(64111|64112|64113|200001|395001)$
bgp as-path access-list PRIVATE-ASNS seq 10 permit _(0|23456)_
bgp as-path access-list PRIVATE-ASNS seq 20 permit _(6449[6-9]|6450[0-9]|6451[0-9]|645[2-9][0-9]|64[6-9][0-9][0-9]|65[0-4][0-9][0-9]|655[0-4][0-9]|6555[0-1])_
bgp as-path access-list PRIVATE-ASNS seq 30 permit _42[0-8][0-9]{7}_
bgp as-path access-list PRIVATE-ASNS seq 40 permit _429[0-3][0-9]{6}_
bgp as-path access-list PRIVATE-ASNS seq 50 permit _4294[0-8][0-9]{5}_
bgp as-path access-list PRIVATE-ASNS seq 60 permit _42949[0-5][0-9]{4}_
bgp as-path access-list PRIVATE-ASNS seq 70 permit _429496[0-6][0-9]{3}_
bgp as-path access-list PRIVATE-ASNS seq 80 permit _4294967[0-1][0-9]{2}_
bgp as-path access-list PRIVATE-ASNS seq 90 permit _42949672[0-8][0-9]_
bgp as-path access-list PRIVATE-ASNS seq 100 permit _429496729[0-5]_
bgp as-path access-list LONG-ASPATH seq 10 permit ^([0-9]+ ){10}[0-9]+
bgp community-list expanded INTERNAL-TAGS seq 10 permit 64100:[0-9]+
route-map POL deny 10
 match ip address prefix-list BOGONS-V4
route-map POL deny 15
 match ipv6 address prefix-list BOGONS-V6
route-map POL deny 20
 match as-path LONG-ASPATH
route-map POL deny 25
 match as-path PRIVATE-ASNS
route-map POL deny 30
 match rpki invalid
route-map POL permit 40
 match ip address prefix-list IRR-V4
 match as-path IRR-ORIGINS
 set comm-list INTERNAL-TAGS delete
 set community 64100:100 additive
 set large-community 64100:1:100 additive
 set local-preference 200
route-map POL permit 50
 match ipv6 address prefix-list IRR-V6
 match as-path IRR-ORIGINS
 set comm-list INTERNAL-TAGS delete
 set community 64100:100 additive
 set large-community 64100:1:100 additive
 set local-preference 200
```

### 10. Export customer-cone routes to transit

- **eBGP export** · stands alone, rejects the rest
- **20,000-route run:** rustbgpd `663`, BIRD `663`, FRR `631`. [Differences](#observed-default-and-language-differences): 3, 4.

**rustbgpd (`.rpol`)**

```rpol
prefix-set irr-customer-prefixes {
    45.10.0.0/16 ge 16 le 24,
    45.11.0.0/16 ge 20 le 24,
    185.10.0.0/16 ge 22 le 24,
    2a00:1000::/32 ge 32 le 48,
    2a01:2000::/32 ge 40 le 48
}
community-set internal-tags { 64100:* }

policy out-customer-cone {
    default-action reject
    term customer-routes {
        if route.communities has 64100:100 && route.prefix in irr-customer-prefixes {
            remove community in internal-tags;
            accept
        }
    }
}
```

**BIRD 2.20.1**

```text
define IRR_V4 = [
    45.10.0.0/16{16,24},
    45.11.0.0/16{20,24},
    185.10.0.0/16{22,24}
];
define IRR_V6 = [
    2a00:1000::/32{32,48},
    2a01:2000::/32{40,48}
];

filter out_customer_cone {
    if (64100, 100) ~ bgp_community && ((net.type = NET_IP4 && net ~ IRR_V4) || (net.type = NET_IP6 && net ~ IRR_V6)) then {
        bgp_community.delete([(64100, *)]);
        accept;
    }
    reject;
}
```

**FRR 10.7.1**

```text
ip prefix-list IRR-V4 seq 10 permit 45.10.0.0/16 ge 16 le 24
ip prefix-list IRR-V4 seq 20 permit 45.11.0.0/16 ge 20 le 24
ip prefix-list IRR-V4 seq 30 permit 185.10.0.0/16 ge 22 le 24
ipv6 prefix-list IRR-V6 seq 10 permit 2a00:1000::/32 ge 32 le 48
ipv6 prefix-list IRR-V6 seq 20 permit 2a01:2000::/32 ge 40 le 48
bgp community-list standard CUST-TAG seq 10 permit 64100:100
bgp community-list expanded INTERNAL-TAGS seq 10 permit 64100:[0-9]+
route-map POL permit 10
 match community CUST-TAG
 match ip address prefix-list IRR-V4
 set comm-list INTERNAL-TAGS delete
route-map POL permit 20
 match community CUST-TAG
 match ipv6 address prefix-list IRR-V6
 set comm-list INTERNAL-TAGS delete
```

### 11. Reject RPKI-invalid routes

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18364`, BIRD `18308`, FRR `18314`. [Differences](#observed-default-and-language-differences): 1, 2, 3.
- **Note:** Requires an active RTR cache on all three daemons (FRR started with `-M rpki`).

**rustbgpd (`.rpol`)**

```rpol
policy in-rpki-reject-invalid {
    term drop-invalid { if route.rpki == invalid { reject } }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
filter in_rpki_reject_invalid {
    if net.type = NET_IP4 && roa_check(r4, net, bgp_path.last_nonaggregated) = ROA_INVALID then reject;
    if net.type = NET_IP6 && roa_check(r6, net, bgp_path.last_nonaggregated) = ROA_INVALID then reject;
    accept;
}
```

**FRR 10.7.1**

```text
route-map POL deny 10
 match rpki invalid
route-map POL permit 20
```

### 12. Prefer RPKI-valid routes with local-pref

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18364`, BIRD `18308`, FRR `18314`. [Differences](#observed-default-and-language-differences): 1, 2, 3.
- **Note:** Requires an active RTR cache on all three daemons (FRR started with `-M rpki`).

**rustbgpd (`.rpol`)**

```rpol
policy in-rpki-lp-preference {
    term drop-invalid { if route.rpki == invalid { reject } }
    term prefer-valid {
        if route.rpki == valid {
            set local-pref 150;
            accept
        }
    }
    term not-found-default {
        set local-pref 100;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_rpki_lp_preference {
    if net.type = NET_IP4 then {
        case roa_check(r4, net, bgp_path.last_nonaggregated) {
            ROA_INVALID: reject;
            ROA_VALID: bgp_local_pref = 150; accept;
            ROA_UNKNOWN: bgp_local_pref = 100; accept;
        }
    }
    if net.type = NET_IP6 then {
        case roa_check(r6, net, bgp_path.last_nonaggregated) {
            ROA_INVALID: reject;
            ROA_VALID: bgp_local_pref = 150; accept;
            ROA_UNKNOWN: bgp_local_pref = 100; accept;
        }
    }
    accept;
}
```

**FRR 10.7.1**

```text
route-map POL deny 10
 match rpki invalid
route-map POL permit 20
 match rpki valid
 set local-preference 150
route-map POL permit 30
 match rpki notfound
 set local-preference 100
```

### 13. Tag RPKI validation state with communities

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18364`, BIRD `18308`, FRR `18314`. [Differences](#observed-default-and-language-differences): 1, 2, 3.
- **Note:** Requires an active RTR cache on all three daemons (FRR started with `-M rpki`).

**rustbgpd (`.rpol`)**

```rpol
policy in-rpki-tag-state {
    term drop-invalid { if route.rpki == invalid { reject } }
    term tag-valid {
        if route.rpki == valid {
            add community 64100:1001;
            accept
        }
    }
    term tag-not-found {
        add community 64100:1002;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_rpki_tag_state {
    if net.type = NET_IP4 then {
        case roa_check(r4, net, bgp_path.last_nonaggregated) {
            ROA_INVALID: reject;
            ROA_VALID: bgp_community.add((64100, 1001)); accept;
            ROA_UNKNOWN: bgp_community.add((64100, 1002)); accept;
        }
    }
    if net.type = NET_IP6 then {
        case roa_check(r6, net, bgp_path.last_nonaggregated) {
            ROA_INVALID: reject;
            ROA_VALID: bgp_community.add((64100, 1001)); accept;
            ROA_UNKNOWN: bgp_community.add((64100, 1002)); accept;
        }
    }
    accept;
}
```

**FRR 10.7.1**

```text
route-map POL deny 10
 match rpki invalid
route-map POL permit 20
 match rpki valid
 set community 64100:1001 additive
route-map POL permit 30
 match rpki notfound
 set community 64100:1002 additive
```

### 14. Tag ingress routes and set local-pref

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
policy in-tag-ingress {
    term tag {
        add community 64100:100;
        add community 64100:200;
        set local-pref 120;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_tag_ingress {
    bgp_community.add((64100, 100));
    bgp_community.add((64100, 200));
    bgp_local_pref = 120;
    accept;
}
```

**FRR 10.7.1**

```text
route-map POL permit 10
 set community 64100:100 64100:200 additive
 set local-preference 120
```

### 15. Strip internal communities on ingress

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
community-set internal-tags { 64100:* }

policy in-scrub-internal-comm {
    term scrub {
        remove community in internal-tags;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_scrub_internal_comm {
    bgp_community.delete([(64100, *)]);
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list expanded INTERNAL-TAGS seq 10 permit 64100:[0-9]+
route-map POL permit 10
 set comm-list INTERNAL-TAGS delete
```

### 16. Replace standard communities while keeping well-known

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3, 5.

**rustbgpd (`.rpol`)**

```rpol
policy in-replace-comm {
    term replace {
        remove community *;
        add community 64100:500;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_replace_comm {
    bgp_community.delete([(0..65534, *)]);
    bgp_community.add((64100, 500));
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list expanded NON-WELLKNOWN seq 10 permit ^(0|[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-4]):[0-9]+$
route-map POL permit 10
 set comm-list NON-WELLKNOWN delete
 set community 64100:500 additive
```

### 17. Attach NO_EXPORT on export by community

- **eBGP export** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18596`, BIRD `18544`, FRR `17989`. [Differences](#observed-default-and-language-differences): 1, 3, 4.

**rustbgpd (`.rpol`)**

```rpol
policy out-no-export-by-comm {
    term tag-no-export {
        if route.communities has 64100:900 {
            add community NO_EXPORT;
            accept
        }
    }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
filter out_no_export_by_comm {
    if (64100, 900) ~ bgp_community then {
        bgp_community.add((65535, 65281));
    }
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list standard TAG-900 seq 10 permit 64100:900
route-map POL permit 10
 match community TAG-900
 set community no-export additive
route-map POL permit 20
```

### 18. Strip internal communities on eBGP export

- **eBGP export** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18596`, BIRD `18544`, FRR `17989`. [Differences](#observed-default-and-language-differences): 1, 3, 4.

**rustbgpd (`.rpol`)**

```rpol
community-set internal-tags { 64100:* }

policy out-strip-internal-comm {
    term scrub {
        remove community in internal-tags;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter out_strip_internal_comm {
    bgp_community.delete([(64100, *)]);
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list expanded INTERNAL-TAGS seq 10 permit 64100:[0-9]+
route-map POL permit 10
 set comm-list INTERNAL-TAGS delete
```

### 19. Accept customer /32 and /128 blackhole routes

- **eBGP import** · chain member, accepts all prefixes of normal length
- **20,000-route run:** rustbgpd `18039`, BIRD `18035`, FRR `18039`. [Differences](#observed-default-and-language-differences): 1, 2, 3.
- **Note:** A prefix filter such as #7 or a length limit such as #3 in the same chain would reject the /32 and /128 routes again. Extend `customer-rtbh` per customer.

**rustbgpd (`.rpol`)**

```rpol
prefix-set customer-rtbh { 45.10.0.0/16 ge 32 le 32, 2a00:1000::/32 ge 128 le 128 }
prefix-set normal-len { 0.0.0.0/0 ge 8 le 24, ::/0 ge 19 le 48 }

policy in-blackhole-rtbh {
    default-action reject
    term rtbh-host {
        if route.prefix in customer-rtbh && (route.communities has 64100:666 || route.communities has BLACKHOLE) {
            add community BLACKHOLE;
            add community NO_EXPORT;
            set local-pref 200;
            accept
        }
    }
    term normal-routes { if route.prefix in normal-len { accept } }
}
```

**BIRD 2.20.1**

```text
define CUST_RTBH_V4 = [ 45.10.0.0/16{32,32} ];
define CUST_RTBH_V6 = [ 2a00:1000::/32{128,128} ];
define NORM_V4 = [ 0.0.0.0/0{8,24} ];
define NORM_V6 = [ ::/0{19,48} ];

filter in_blackhole_rtbh {
    if ((net.type = NET_IP4 && net ~ CUST_RTBH_V4) || (net.type = NET_IP6 && net ~ CUST_RTBH_V6)) && ((64100, 666) ~ bgp_community || (65535, 666) ~ bgp_community) then {
        bgp_community.add((65535, 666));
        bgp_community.add((65535, 65281));
        bgp_local_pref = 200;
        accept;
    }
    if (net.type = NET_IP4 && net ~ NORM_V4) || (net.type = NET_IP6 && net ~ NORM_V6) then accept;
    reject;
}
```

**FRR 10.7.1**

```text
ip prefix-list CUST-RTBH-V4 seq 10 permit 45.10.0.0/16 ge 32 le 32
ipv6 prefix-list CUST-RTBH-V6 seq 10 permit 2a00:1000::/32 ge 128 le 128
ip prefix-list NORM-V4 seq 10 permit 0.0.0.0/0 ge 8 le 24
ipv6 prefix-list NORM-V6 seq 10 permit ::/0 ge 19 le 48
bgp community-list standard RTBH-TRIGGER seq 10 permit 64100:666
bgp community-list standard RTBH-TRIGGER seq 20 permit 65535:666
route-map POL permit 10
 match ip address prefix-list CUST-RTBH-V4
 match community RTBH-TRIGGER
 set community 65535:666 no-export additive
 set local-preference 200
route-map POL permit 15
 match ipv6 address prefix-list CUST-RTBH-V6
 match community RTBH-TRIGGER
 set community 65535:666 no-export additive
 set local-preference 200
route-map POL permit 20
 match ip address prefix-list NORM-V4
route-map POL permit 25
 match ipv6 address prefix-list NORM-V6
```

### 20. Rewrite next-hop on BLACKHOLE routes

- **eBGP export** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18596`, BIRD `18544`, FRR `17989`. [Differences](#observed-default-and-language-differences): 1, 3, 4.
- **Note:** All 560 `BLACKHOLE` routes matched `192.0.2.66` / `2001:db8::66` between `rustbgpd` and BIRD; FRR withheld them due to difference 3.

**rustbgpd (`.rpol`)**

```rpol
policy out-blackhole-nexthop {
    term bh-v4 {
        if route.family == ipv4-unicast && route.communities has BLACKHOLE {
            set next-hop 192.0.2.66;
            add community NO_EXPORT;
            accept
        }
    }
    term bh-v6 {
        if route.family == ipv6-unicast && route.communities has BLACKHOLE {
            set next-hop 2001:db8::66;
            add community NO_EXPORT;
            accept
        }
    }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
filter out_blackhole_nexthop {
    if (65535, 666) ~ bgp_community then {
        if net.type = NET_IP4 then bgp_next_hop = 192.0.2.66;
        if net.type = NET_IP6 then bgp_next_hop = 2001:db8::66;
        bgp_community.add((65535, 65281));
        accept;
    }
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list standard BH-COMM seq 10 permit 65535:666
ip prefix-list ANY-V4 seq 10 permit 0.0.0.0/0 le 32
ipv6 prefix-list ANY-V6 seq 10 permit ::/0 le 128
route-map POL permit 10
 match ip address prefix-list ANY-V4
 match community BH-COMM
 set ip next-hop 192.0.2.66
 set community no-export additive
route-map POL permit 20
 match ipv6 address prefix-list ANY-V6
 match community BH-COMM
 set ipv6 next-hop global 2001:db8::66
 set community no-export additive
route-map POL permit 30
```

### 21. Prepend local ASN twice on export

- **eBGP export** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18596`, BIRD `18544`, FRR `17989`. [Differences](#observed-default-and-language-differences): 1, 3, 4.

**rustbgpd (`.rpol`)**

```rpol
policy out-prepend-2x {
    term add-prepend {
        prepend as self 2;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter out_prepend_2x {
    bgp_path.prepend(64100);
    bgp_path.prepend(64100);
    accept;
}
```

**FRR 10.7.1**

```text
route-map POL permit 10
 set as-path prepend 64100 64100
```

### 22. Prepend 1x, 2x, or 3x by community

- **eBGP export** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18596`, BIRD `18544`, FRR `17989`. [Differences](#observed-default-and-language-differences): 1, 3, 4.

**rustbgpd (`.rpol`)**

```rpol
policy out-prepend-by-comm {
    term prepend-3x {
        if route.communities has 64100:13 {
            prepend as self 3;
            accept
        }
    }
    term prepend-2x {
        if route.communities has 64100:12 {
            prepend as self 2;
            accept
        }
    }
    term prepend-1x {
        if route.communities has 64100:11 {
            prepend as self 1;
            accept
        }
    }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
filter out_prepend_by_comm {
    if (64100, 13) ~ bgp_community then {
        bgp_path.prepend(64100);
        bgp_path.prepend(64100);
        bgp_path.prepend(64100);
        accept;
    }
    if (64100, 12) ~ bgp_community then {
        bgp_path.prepend(64100);
        bgp_path.prepend(64100);
        accept;
    }
    if (64100, 11) ~ bgp_community then {
        bgp_path.prepend(64100);
        accept;
    }
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list standard PREP-1 seq 10 permit 64100:11
bgp community-list standard PREP-2 seq 10 permit 64100:12
bgp community-list standard PREP-3 seq 10 permit 64100:13
route-map POL permit 10
 match community PREP-3
 set as-path prepend 64100 64100 64100
route-map POL permit 20
 match community PREP-2
 set as-path prepend 64100 64100
route-map POL permit 30
 match community PREP-1
 set as-path prepend 64100
route-map POL permit 40
```

### 23. Prepend peer ASN on import by community

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
policy in-prepend-peer-as {
    term prepend-peer {
        if route.communities has 64100:71 {
            prepend as peer 1;
            accept
        }
    }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
filter in_prepend_peer_as {
    if (64100, 71) ~ bgp_community then {
        bgp_path.prepend(bgp_path.first);
        accept;
    }
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list standard IN-PREP seq 10 permit 64100:71
route-map POL permit 10
 match community IN-PREP
 set as-path prepend last-as 1
route-map POL permit 20
```

### 24. Set local-pref by standard community

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
policy in-lp-by-comm {
    term lp-70 {
        if route.communities has 64100:70 {
            set local-pref 70;
            accept
        }
    }
    term lp-80 {
        if route.communities has 64100:80 {
            set local-pref 80;
            accept
        }
    }
    term lp-90 {
        if route.communities has 64100:90 {
            set local-pref 90;
            accept
        }
    }
    term lp-default {
        set local-pref 150;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_lp_by_comm {
    if (64100, 70) ~ bgp_community then {
        bgp_local_pref = 70;
        accept;
    }
    if (64100, 80) ~ bgp_community then {
        bgp_local_pref = 80;
        accept;
    }
    if (64100, 90) ~ bgp_community then {
        bgp_local_pref = 90;
        accept;
    }
    bgp_local_pref = 150;
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list standard LP-70 seq 10 permit 64100:70
bgp community-list standard LP-80 seq 10 permit 64100:80
bgp community-list standard LP-90 seq 10 permit 64100:90
route-map POL permit 10
 match community LP-70
 set local-preference 70
route-map POL permit 20
 match community LP-80
 set local-preference 80
route-map POL permit 30
 match community LP-90
 set local-preference 90
route-map POL permit 40
 set local-preference 150
```

### 25. Set local-pref by large community

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
policy in-lp-by-large-comm {
    term lp-70 {
        if route.large-communities has 64100:100:70 {
            set local-pref 70;
            accept
        }
    }
    term lp-80 {
        if route.large-communities has 64100:100:80 {
            set local-pref 80;
            accept
        }
    }
    term lp-120 {
        if route.large-communities has 64100:100:120 {
            set local-pref 120;
            accept
        }
    }
    term lp-default {
        set local-pref 100;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_lp_by_large_comm {
    if (64100, 100, 70) ~ bgp_large_community then {
        bgp_local_pref = 70;
        accept;
    }
    if (64100, 100, 80) ~ bgp_large_community then {
        bgp_local_pref = 80;
        accept;
    }
    if (64100, 100, 120) ~ bgp_large_community then {
        bgp_local_pref = 120;
        accept;
    }
    bgp_local_pref = 100;
    accept;
}
```

**FRR 10.7.1**

```text
bgp large-community-list standard LC-LP-70 seq 10 permit 64100:100:70
bgp large-community-list standard LC-LP-80 seq 10 permit 64100:100:80
bgp large-community-list standard LC-LP-120 seq 10 permit 64100:100:120
route-map POL permit 10
 match large-community LC-LP-70
 set local-preference 70
route-map POL permit 20
 match large-community LC-LP-80
 set local-preference 80
route-map POL permit 30
 match large-community LC-LP-120
 set local-preference 120
route-map POL permit 40
 set local-preference 100
```

### 26. Reset inbound MED to 0

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
policy in-reset-med {
    term reset {
        set med 0;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_reset_med {
    bgp_med = 0;
    accept;
}
```

**FRR 10.7.1**

```text
route-map POL permit 10
 set metric 0
```

### 27. Depreference routes with MED 500 or higher

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3, 6.

**rustbgpd (`.rpol`)**

```rpol
policy in-med-threshold-lp {
    term high-med {
        if route.med >= 500 {
            set local-pref 80;
            add community 64100:500;
            accept
        }
    }
    term normal {
        set med 100;
        set local-pref 120;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_med_threshold_lp {
    if defined(bgp_med) && bgp_med >= 500 then {
        bgp_local_pref = 80;
        bgp_community.add((64100, 500));
        accept;
    }
    bgp_med = 100;
    bgp_local_pref = 120;
    accept;
}
```

**FRR 10.7.1**

```text
route-map POL permit 10
 match metric 500
 set local-preference 80
 set community 64100:500 additive
route-map POL permit 15
 match metric 1000
 set local-preference 80
 set community 64100:500 additive
route-map POL permit 20
 set metric 100
 set local-preference 120
```

### 28. Set outbound MED by region community

- **eBGP export** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18596`, BIRD `18544`, FRR `17989`. [Differences](#observed-default-and-language-differences): 1, 3, 4.

**rustbgpd (`.rpol`)**

```rpol
policy out-med-by-comm {
    term region-a {
        if route.communities has 64100:201 {
            set med 10;
            accept
        }
    }
    term region-b {
        if route.communities has 64100:202 {
            set med 50;
            accept
        }
    }
    term default-med {
        set med 100;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter out_med_by_comm {
    if (64100, 201) ~ bgp_community then {
        bgp_med = 10;
        accept;
    }
    if (64100, 202) ~ bgp_community then {
        bgp_med = 50;
        accept;
    }
    bgp_med = 100;
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list standard REG-A seq 10 permit 64100:201
bgp community-list standard REG-B seq 10 permit 64100:202
route-map POL permit 10
 match community REG-A
 set metric 10
route-map POL permit 20
 match community REG-B
 set metric 50
route-map POL permit 30
 set metric 100
```

### 29. Apply single-hop GTSM eBGP edge hygiene

- **eBGP import** · chain member, accepts everything that passes the checks
- **20,000-route run:** rustbgpd `13650`, BIRD `13650`, FRR `13650`. [Differences](#observed-default-and-language-differences): 2, 3.
- **Note:** Pair with neighbor GTSM (`ttl_security = true` in rustbgpd, `ttl security on;` in BIRD, `neighbor <peer> ttl-security hops 1` in FRR).
- **Note:** It does not check which prefixes the neighbor may announce. Add #7 or #9 for a customer.

**rustbgpd (`.rpol`)**

```rpol
prefix-set bogons-v4 {
    0.0.0.0/8 le 32,
    10.0.0.0/8 le 32,
    100.64.0.0/10 le 32,
    127.0.0.0/8 le 32,
    169.254.0.0/16 le 32,
    172.16.0.0/12 le 32,
    192.0.2.0/24 le 32,
    192.168.0.0/16 le 32,
    198.18.0.0/15 le 32,
    198.51.100.0/24 le 32,
    203.0.113.0/24 le 32,
    224.0.0.0/3 le 32
}
prefix-set bogons-v6 {
    ::/128,
    ::1/128,
    ::ffff:0:0/96 le 128,
    100::/64 le 128,
    2001:db8::/32 le 128,
    fc00::/7 le 128,
    fe80::/10 le 128,
    ff00::/8 le 128
}
asn-set private-asns { 0, 23456, 64496..64511, PRIVATE_AS, 65535..65551, 4294967295 }
prefix-set valid-edge-len { 0.0.0.0/0 ge 8 le 24, ::/0 ge 19 le 48 }

policy in-gtsm-edge-hygiene {
    term drop-bogons { if route.prefix in bogons-v4 || route.prefix in bogons-v6 { reject } }
    term drop-bad-len { if !(route.prefix in valid-edge-len) { reject } }
    term enforce-first-as { if route.as-path.first != 64101 { reject } }
    term drop-private-asn {
        for asn in route.as-path {
            if asn in private-asns { reject }
        }
    }
    term normalize {
        set med 0;
        set local-pref 100;
        accept
    }
}
```

**BIRD 2.20.1**

```text
define BOGONS_V4 = [
    0.0.0.0/8+,
    10.0.0.0/8+,
    100.64.0.0/10+,
    127.0.0.0/8+,
    169.254.0.0/16+,
    172.16.0.0/12+,
    192.0.2.0/24+,
    192.168.0.0/16+,
    198.18.0.0/15+,
    198.51.100.0/24+,
    203.0.113.0/24+,
    224.0.0.0/3+
];
define BOGONS_V6 = [
    ::/128,
    ::1/128,
    ::ffff:0:0/96+,
    100::/64+,
    2001:db8::/32+,
    fc00::/7+,
    fe80::/10+,
    ff00::/8+
];
define PRIVATE_ASNS = [
    0,
    23456,
    64496..64511,
    64512..65534,
    65535..65551,
    4200000000..4294967294,
    4294967295
];
define VALID_EDGE_V4 = [ 0.0.0.0/0{8,24} ];
define VALID_EDGE_V6 = [ ::/0{19,48} ];

filter in_gtsm_edge_hygiene {
    if net.type = NET_IP4 && (net ~ BOGONS_V4 || !(net ~ VALID_EDGE_V4)) then reject;
    if net.type = NET_IP6 && (net ~ BOGONS_V6 || !(net ~ VALID_EDGE_V6)) then reject;
    if bgp_path.first != 64101 then reject;
    if bgp_path ~ PRIVATE_ASNS then reject;
    bgp_med = 0;
    bgp_local_pref = 100;
    accept;
}
```

**FRR 10.7.1**

```text
ip prefix-list BOGONS-V4 seq 10 permit 0.0.0.0/8 le 32
ip prefix-list BOGONS-V4 seq 20 permit 10.0.0.0/8 le 32
ip prefix-list BOGONS-V4 seq 30 permit 100.64.0.0/10 le 32
ip prefix-list BOGONS-V4 seq 40 permit 127.0.0.0/8 le 32
ip prefix-list BOGONS-V4 seq 50 permit 169.254.0.0/16 le 32
ip prefix-list BOGONS-V4 seq 60 permit 172.16.0.0/12 le 32
ip prefix-list BOGONS-V4 seq 70 permit 192.0.2.0/24 le 32
ip prefix-list BOGONS-V4 seq 80 permit 192.168.0.0/16 le 32
ip prefix-list BOGONS-V4 seq 90 permit 198.18.0.0/15 le 32
ip prefix-list BOGONS-V4 seq 100 permit 198.51.100.0/24 le 32
ip prefix-list BOGONS-V4 seq 110 permit 203.0.113.0/24 le 32
ip prefix-list BOGONS-V4 seq 120 permit 224.0.0.0/3 le 32
ipv6 prefix-list BOGONS-V6 seq 10 permit ::/128
ipv6 prefix-list BOGONS-V6 seq 20 permit ::1/128
ipv6 prefix-list BOGONS-V6 seq 30 permit ::ffff:0:0/96 le 128
ipv6 prefix-list BOGONS-V6 seq 40 permit 100::/64 le 128
ipv6 prefix-list BOGONS-V6 seq 50 permit 2001:db8::/32 le 128
ipv6 prefix-list BOGONS-V6 seq 60 permit fc00::/7 le 128
ipv6 prefix-list BOGONS-V6 seq 70 permit fe80::/10 le 128
ipv6 prefix-list BOGONS-V6 seq 80 permit ff00::/8 le 128
bgp as-path access-list PRIVATE-ASNS seq 10 permit _(0|23456)_
bgp as-path access-list PRIVATE-ASNS seq 20 permit _(6449[6-9]|6450[0-9]|6451[0-9]|645[2-9][0-9]|64[6-9][0-9][0-9]|65[0-4][0-9][0-9]|655[0-4][0-9]|6555[0-1])_
bgp as-path access-list PRIVATE-ASNS seq 30 permit _42[0-8][0-9]{7}_
bgp as-path access-list PRIVATE-ASNS seq 40 permit _429[0-3][0-9]{6}_
bgp as-path access-list PRIVATE-ASNS seq 50 permit _4294[0-8][0-9]{5}_
bgp as-path access-list PRIVATE-ASNS seq 60 permit _42949[0-5][0-9]{4}_
bgp as-path access-list PRIVATE-ASNS seq 70 permit _429496[0-6][0-9]{3}_
bgp as-path access-list PRIVATE-ASNS seq 80 permit _4294967[0-1][0-9]{2}_
bgp as-path access-list PRIVATE-ASNS seq 90 permit _42949672[0-8][0-9]_
bgp as-path access-list PRIVATE-ASNS seq 100 permit _429496729[0-5]_
ip prefix-list VALID-EDGE-V4 seq 10 permit 0.0.0.0/0 ge 8 le 24
ipv6 prefix-list VALID-EDGE-V6 seq 10 permit ::/0 ge 19 le 48
bgp as-path access-list FIRST-AS-OK seq 10 permit ^64101(_|$)
route-map POL deny 10
 match ip address prefix-list BOGONS-V4
route-map POL deny 15
 match ipv6 address prefix-list BOGONS-V6
route-map POL deny 20
 match as-path PRIVATE-ASNS
route-map POL permit 30
 match ip address prefix-list VALID-EDGE-V4
 match as-path FIRST-AS-OK
 set metric 0
 set local-preference 100
route-map POL permit 40
 match ipv6 address prefix-list VALID-EDGE-V6
 match as-path FIRST-AS-OK
 set metric 0
 set local-preference 100
```

### 30. Strip communities when a route carries 30 or more

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3, 5.

**rustbgpd (`.rpol`)**

```rpol
policy in-strip-many-comm {
    term too-many { if route.communities.len >= 30 { remove community *; } }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
filter in_strip_many_comm {
    if bgp_community.len >= 30 then {
        bgp_community.empty;
    }
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list expanded NON-WELLKNOWN seq 10 permit ^(0|[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-4]):[0-9]+$
route-map POL permit 10
 match community-limit 29
route-map POL permit 20
 set comm-list NON-WELLKNOWN delete
```

### 31. Set next-hop self and tag on iBGP export

- **iBGP export** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3.
- **Note:** BIRD sets `next hop self;` and FRR sets `neighbor <peer> next-hop-self` on the iBGP neighbor; `.rpol` sets it inside the policy.

**rustbgpd (`.rpol`)**

```rpol
policy out-ibgp-nhs-tag {
    term tag-and-nhs {
        set next-hop self;
        add community 64100:300;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter out_ibgp_nhs_tag {
    bgp_community.add((64100, 300));
    accept;
}
```

**FRR 10.7.1**

```text
route-map POL permit 10
 set community 64100:300 additive
```

### 32. Match a large community and tag

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
policy in-lc-tag-match {
    term matched {
        if route.large-communities has 64100:1:100 {
            set local-pref 180;
            add large-community 64100:2:1;
            accept
        }
    }
    term unmatched {
        add large-community 64100:2:0;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_lc_tag_match {
    if (64100, 1, 100) ~ bgp_large_community then {
        bgp_local_pref = 180;
        bgp_large_community.add((64100, 2, 1));
        accept;
    }
    bgp_large_community.add((64100, 2, 0));
    accept;
}
```

**FRR 10.7.1**

```text
bgp large-community-list standard LC-MATCH seq 10 permit 64100:1:100
route-map POL permit 10
 match large-community LC-MATCH
 set local-preference 180
 set large-community 64100:2:1 additive
route-map POL permit 20
 set large-community 64100:2:0 additive
```

### 33. Scrub own large-community namespace on ingress

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
policy in-lc-scrub-ga {
    term scrub {
        remove large-community 64100:*:*;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter in_lc_scrub_ga {
    bgp_large_community.delete([(64100, *, *)]);
    accept;
}
```

**FRR 10.7.1**

```text
bgp large-community-list expanded OWN-LC seq 10 permit ^64100:[0-9]+:[0-9]+$
route-map POL permit 10
 set large-comm-list OWN-LC delete
```

### 34. Control export and prepends with large communities

- **eBGP export** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `17618`, BIRD `17568`, FRR `17015`. [Differences](#observed-default-and-language-differences): 1, 3, 4.

**rustbgpd (`.rpol`)**

```rpol
policy out-lc-rs-control {
    term deny-peer { if route.large-communities has 64100:0:64102 { reject } }
    term deny-all-unless-override {
        if route.large-communities has 64100:0:0 && !(route.large-communities has 64100:1:64102) {
            reject
        }
    }
    term prepend-2x {
        if route.large-communities has 64100:3:64102 {
            prepend as self 2;
            accept
        }
    }
    term prepend-1x {
        if route.large-communities has 64100:2:64102 {
            prepend as self 1;
            accept
        }
    }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
filter out_lc_rs_control {
    if (64100, 0, 64102) ~ bgp_large_community then reject;
    if (64100, 0, 0) ~ bgp_large_community && !((64100, 1, 64102) ~ bgp_large_community) then reject;
    if (64100, 3, 64102) ~ bgp_large_community then {
        bgp_path.prepend(64100);
        bgp_path.prepend(64100);
        accept;
    }
    if (64100, 2, 64102) ~ bgp_large_community then {
        bgp_path.prepend(64100);
        accept;
    }
    accept;
}
```

**FRR 10.7.1**

```text
bgp large-community-list standard LC-DENY-PEER seq 10 permit 64100:0:64102
bgp large-community-list standard LC-DENY-ALL seq 10 permit 64100:0:0
bgp large-community-list standard LC-ALLOW-PEER seq 10 permit 64100:1:64102
bgp large-community-list standard LC-PREP-1 seq 10 permit 64100:2:64102
bgp large-community-list standard LC-PREP-2 seq 10 permit 64100:3:64102
route-map POL deny 10
 match large-community LC-DENY-PEER
route-map POL permit 15
 match large-community LC-ALLOW-PEER
 on-match goto 30
route-map POL deny 20
 match large-community LC-DENY-ALL
route-map POL permit 30
 match large-community LC-PREP-2
 set as-path prepend 64100 64100
route-map POL permit 40
 match large-community LC-PREP-1
 set as-path prepend 64100
route-map POL permit 50
```

### 35. Reject private and reserved ASNs in AS_PATH

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `15961`, BIRD `15917`, FRR `15922`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
asn-set private-asns { 0, 23456, 64496..64511, PRIVATE_AS, 65535..65551, 4294967295 }

policy in-reject-private-asn {
    term drop-private {
        for asn in route.as-path {
            if asn in private-asns { reject }
        }
    }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
define PRIVATE_ASNS = [
    0,
    23456,
    64496..64511,
    64512..65534,
    65535..65551,
    4200000000..4294967294,
    4294967295
];

filter in_reject_private_asn {
    if bgp_path ~ PRIVATE_ASNS then reject;
    accept;
}
```

**FRR 10.7.1**

```text
bgp as-path access-list PRIVATE-ASNS seq 10 permit _(0|23456)_
bgp as-path access-list PRIVATE-ASNS seq 20 permit _(6449[6-9]|6450[0-9]|6451[0-9]|645[2-9][0-9]|64[6-9][0-9][0-9]|65[0-4][0-9][0-9]|655[0-4][0-9]|6555[0-1])_
bgp as-path access-list PRIVATE-ASNS seq 30 permit _42[0-8][0-9]{7}_
bgp as-path access-list PRIVATE-ASNS seq 40 permit _429[0-3][0-9]{6}_
bgp as-path access-list PRIVATE-ASNS seq 50 permit _4294[0-8][0-9]{5}_
bgp as-path access-list PRIVATE-ASNS seq 60 permit _42949[0-5][0-9]{4}_
bgp as-path access-list PRIVATE-ASNS seq 70 permit _429496[0-6][0-9]{3}_
bgp as-path access-list PRIVATE-ASNS seq 80 permit _4294967[0-1][0-9]{2}_
bgp as-path access-list PRIVATE-ASNS seq 90 permit _42949672[0-8][0-9]_
bgp as-path access-list PRIVATE-ASNS seq 100 permit _429496729[0-5]_
route-map POL deny 10
 match as-path PRIVATE-ASNS
route-map POL permit 20
```

### 36. Block a transit AS and boost a direct partner

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18255`, BIRD `18206`, FRR `18209`. [Differences](#observed-default-and-language-differences): 1, 2, 3.

**rustbgpd (`.rpol`)**

```rpol
policy in-aspath-patterns {
    term drop-transit { if route.as-path contains 64200 { reject } }
    term boost-partner {
        if route.as-path matches "^64101_64150$" {
            set local-pref 180;
            accept
        }
    }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
filter in_aspath_patterns {
    if bgp_path ~ [ 64200 ] then reject;
    if bgp_path ~ [= 64101 64150 =] then {
        bgp_local_pref = 180;
        accept;
    }
    accept;
}
```

**FRR 10.7.1**

```text
bgp as-path access-list BLOCK-TRANSIT seq 10 permit _64200_
bgp as-path access-list DIRECT-PARTNER seq 10 permit ^64101_64150$
route-map POL deny 10
 match as-path BLOCK-TRANSIT
route-map POL permit 20
 match as-path DIRECT-PARTNER
 set local-preference 180
route-map POL permit 30
```

### 37. Peer-lock against Tier-1 transit ASNs

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18807`, BIRD `18754`, FRR `18759`. [Differences](#observed-default-and-language-differences): 1, 2, 3.
- **Note:** For sessions with customers and peers. On a session with one of these networks, or with a transit provider, it rejects the routes you want.

**rustbgpd (`.rpol`)**

```rpol
asn-set tier1-asns {
    174,
    209,
    286,
    701,
    1239,
    1299,
    2828,
    2914,
    3257,
    3320,
    3356,
    3491,
    5511,
    6453,
    6461,
    6762,
    6830,
    7018,
    12956
}

policy in-peer-lock-tier1 {
    term peer-lock {
        for asn in route.as-path {
            if asn in tier1-asns { reject }
        }
    }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
define TIER1_ASNS = [
    174, 209, 286, 701, 1239, 1299, 2828, 2914, 3257, 3320,
    3356, 3491, 5511, 6453, 6461, 6762, 6830, 7018, 12956
];

filter in_peer_lock_tier1 {
    if bgp_path ~ TIER1_ASNS then reject;
    accept;
}
```

**FRR 10.7.1**

```text
bgp as-path access-list TIER1 seq 10 permit _(174|209|286|701|1239|1299|2828|2914|3257|3320|3356|3491|5511|6453|6461|6762|6830|7018|12956)_
route-map POL deny 10
 match as-path TIER1
route-map POL permit 20
```

### 38. Accept default routes only

- **eBGP import** · stands alone, rejects the rest
- **20,000-route run:** rustbgpd `2`, BIRD `2`, FRR `2`. Exact match across all three daemons.

**rustbgpd (`.rpol`)**

```rpol
prefix-set defaults { 0.0.0.0/0, ::/0 }

policy in-default-only {
    default-action reject
    term default-only { if route.prefix in defaults { accept } }
}
```

**BIRD 2.20.1**

```text
define DEFAULT_V4 = [ 0.0.0.0/0 ];
define DEFAULT_V6 = [ ::/0 ];

filter in_default_only {
    if net.type = NET_IP4 && net ~ DEFAULT_V4 then accept;
    if net.type = NET_IP6 && net ~ DEFAULT_V6 then accept;
    reject;
}
```

**FRR 10.7.1**

```text
ip prefix-list DEFAULT-V4 seq 10 permit 0.0.0.0/0
ipv6 prefix-list DEFAULT-V6 seq 10 permit ::/0
route-map POL permit 10
 match ip address prefix-list DEFAULT-V4
route-map POL permit 20
 match ipv6 address prefix-list DEFAULT-V6
```

### 39. Lower local-pref on graceful shutdown

- **eBGP import** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `19953`, BIRD `19897`, FRR `19903`. [Differences](#observed-default-and-language-differences): 1, 3.

**rustbgpd (`.rpol`)**

```rpol
policy in-graceful-shutdown {
    term gshut {
        if route.communities has GRACEFUL_SHUTDOWN {
            set local-pref 0;
            accept
        }
    }
    term accept-rest { accept }
}
```

**BIRD 2.20.1**

```text
filter in_graceful_shutdown {
    if (65535, 0) ~ bgp_community then {
        bgp_local_pref = 0;
        accept;
    }
    accept;
}
```

**FRR 10.7.1**

```text
bgp community-list standard GSHUT seq 10 permit graceful-shutdown
route-map POL permit 10
 match community GSHUT
 set local-preference 0
route-map POL permit 20
```

### 40. Tag outbound graceful shutdown

- **eBGP export** · chain member, accepts the rest
- **20,000-route run:** rustbgpd `18596`, BIRD `18544`, FRR `17989`. [Differences](#observed-default-and-language-differences): 1, 3, 4.
- **Note:** It marks every route. Attach it only while you drain the neighbor, or use `rbgp gshut`, which needs no policy change.

**rustbgpd (`.rpol`)**

```rpol
policy out-graceful-shutdown {
    term tag-gshut {
        add community GRACEFUL_SHUTDOWN;
        accept
    }
}
```

**BIRD 2.20.1**

```text
filter out_graceful_shutdown {
    bgp_community.add((65535, 0));
    accept;
}
```

**FRR 10.7.1**

```text
route-map POL permit 10
 set community graceful-shutdown additive
```

## Observed default and language differences

Every route-count and attribute difference across the 40 policies (2,400,000 live route evaluations across 14,000 IPv4 and 6,000 IPv6 routes) comes from six daemon defaults or language boundaries:

1. **Pre-policy Martian prefix handling.** All three daemons drop wholly multicast unicast destinations (`224.0.0.0/4` and `ff00::/8`, 47 routes) before import policy. BIRD 2.20.1 and FRR 10.7.1 also drop IPv6 link-local prefixes (`fe80::/10`, 50 routes) before policy, while `rustbgpd` passes them to import policy. BIRD 2.20.1 also rejects `0.1.0.0/16`, `0.2.3.0/24`, `127.0.0.0/8`, `127.1.0.0/24`, `::1/128`, and `::ffff:0:0/96` (6 routes) before filters run, while `rustbgpd` and FRR 10.7.1 leave them to policy. Policies with bogon or allowlist checks (#7, #9, #29, #38) match on route counts across all three.
2. **Default RFC 8326 `GRACEFUL_SHUTDOWN` (`65535:0`).** FRR 10.7.1 lowers `LOCAL_PREF` to `0` on eBGP routes carrying `65535:0` by default (up to 995 routes), including routes where an import route-map sets a higher `LOCAL_PREF`. `rustbgpd` (`[global] honor_graceful_shutdown`, default `false`) and BIRD 2.20.1 leave `GRACEFUL_SHUTDOWN` to explicit policy unless enabled. Policy #39 aligns `LOCAL_PREF` across all three.
3. **Default RFC 7999 `BLACKHOLE` (`65535:666`).** FRR 10.7.1 attaches `NO_EXPORT` (`65535:65281`) to eBGP routes carrying `65535:666` by default (up to 560 routes), which also withholds them from eBGP export under RFC 1997. `rustbgpd` (`[global] honor_blackhole`, default `false`, attaches `NO_ADVERTISE` when enabled) and BIRD 2.20.1 leave `BLACKHOLE` tagging to explicit policy.
4. **Shared-subnet third-party `NEXT_HOP` on eBGP export (RFC 4271 §5.1.3).** When incoming and outgoing eBGP peers share one subnet, BIRD 2.20.1 and FRR 10.7.1 preserve the incoming peer's `NEXT_HOP` unless export policy rewrites it. `rustbgpd` rewrites `NEXT_HOP` to its own address on ordinary eBGP sessions (and preserves third-party next hops when `route_server_client = true`, or rewrites to an explicit IP via `set next-hop <ip>` as in #20).
5. **Wildcard community removal and well-known communities.** In `.rpol`, `remove community *` keeps RFC 1997 well-known communities (`65535:0`–`65535:65535`). BIRD's `bgp_community.empty` removes all standard communities including well-known ones (seen on 377 routes carrying `NO_EXPORT` in #30), and FRR's `set community none` does the same. Scope removal to `0..65534:*` to keep them (#16, #30).
6. **Language-surface boundaries.** Community-count matching (#30) works in `.rpol` (`route.communities.len >= 30`), BIRD (`bgp_community.len >= 30`), and FRR 10.7.1 (`match community-limit 29`, which matches counts up to 29 inclusively; a later permit entry strips the remaining routes with #16's scoped deletion). MED inequalities (#27) work directly in `.rpol` (`route.med >= 500`, implicit 0 when absent) and BIRD (`defined(bgp_med) && bgp_med >= 500`), while FRR 10.7.1 `match metric` matches exact integers only (`500` and `1000` enumerated in #27).

On RFC 1997 `NO_EXPORT`, all three daemons behaved identically: all 1,357 routes arriving with `NO_EXPORT` were withheld from eBGP export, and export policy (#17) could attach `NO_EXPORT` to outbound eBGP routes.
