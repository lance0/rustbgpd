# Byte and mask proofs

Run `just check-kani` from the repository root to check the Rust functions below on every input within the stated bounds. The weekly formal workflow also runs this check. Ordinary builds and tests need neither Kani nor a new crate dependency.

Use Python 3, Cargo, rustup and [Kani](https://model-checking.github.io/kani/install-guide.html) 0.69.0. To keep an existing Kani installation, put the pinned launcher first on `PATH` in this shell:

```sh
cargo install --locked --root "$HOME/.local/kani-0.69.0" kani-verifier --version '=0.69.0'
export PATH="$HOME/.local/kani-0.69.0/bin:$PATH"
cargo kani setup
just check-kani
```

Kani installs its own compiler alongside the workspace toolchain. The [runner](check.py) uses up to four verification jobs and a 90-second timeout per harness. The first run also builds the crates. On a good run Kani prints one failure for each negative control: the runner checks their exact causes, then reports each proof and rejected control. A missing harness, an unreachable `kani::cover!` witness or any other failure fails the recipe.

## What is checked

Each harness checks for panics, arithmetic overflow and out-of-bounds access as well as the properties below. The harnesses live beside the functions under `#[cfg(kani)]`.

| Rust functions | Input bound | Property |
|---|---|---|
| [SRv6 restoration](../../crates/rib/src/srv6.rs) `restore_component` | Any 128-bit SID, six structure octets and optional `u32` label. No transposition, Function width 0/20/24 or Argument width 0/24. | On success only the transposed range changes, and those bits come from the high end of the 24-bit label field. |
| `compose_argument` | Primary and optional companion SID, each with 0, 1 or 2 structures. Arbitrary behavior, flags and optional `u32` labels. PMSI width 20 or 24 when present. | Composition is safe and returns a SID exactly for the composed and locator/function-only outcomes. |
| [BGP header](../../crates/wire/src/header.rs) `peek_message_length`, `BgpHeader::decode`, `encode` | Exactly 19 arbitrary octets and any `u16` limit | Both readers accept exactly the all-ones marker and known type with a length within the supplied limit: OPEN 29–4096, UPDATE ≥23, NOTIFICATION ≥21, KEEPALIVE 19, ROUTE-REFRESH ≥19 (body checked later). The decoded type and length match the input, and decoding and encoding consume and reproduce all 19 octets. |
| [Attribute framing](../../crates/wire/src/attribute.rs) `split_next_attribute` | Any buffer of 0–8 octets | Accepts exactly flags, type and a one- or two-octet length whose value fits in the buffer. On success it returns the matching value and consumes the framed bytes; on error the buffer is unchanged. |
| [FlowSpec](../../crates/wire/src/flowspec.rs) IPv6 prefix component | Exactly 18 arbitrary octets: length, offset and room for 128 pattern bits | Accepts 0/0 or offset < length ≤ 128. Encoding and decoding preserve the accepted value and consumed length, not unused padding bits. |
| FlowSpec NLRI length | 0 through 4,095 inclusive | Round trip with one octet below 240, two otherwise. |
| [RT-Constrain](../../crates/wire/src/rtc.rs) `RtcNlri::matches` | Any public fields and any 64-bit extended community, including values the wire decoder rejects | Lengths above 96 never match. |
| [RT-Constrain](../../crates/wire/src/rtc.rs) `decode_rtc_nlri` | One field, 1–6 octets, including truncations | Checks all length octets. Only the default and /32–40 fit; masks trailing padding bits and checks decoded length and value. |
| [IPv4 and IPv6](../../crates/wire/src/nlri.rs) prefix constructors | Every address and length octet | Clamp length to the address width, preserve each network bit and clear each host bit. |
| [IPv4 NLRI](../../crates/wire/src/nlri.rs) `decode_nlri` | One field, 1–5 octets, including truncations | Accepts exactly complete prefixes with length ≤ 32; decoded length and network address match the input with host bits cleared. |
| [IPv6 NLRI](../../crates/wire/src/nlri.rs) `decode_ipv6_nlri` | One field, 1–17 octets, including truncations | The same length and masking contract at width 128. |
| [VPN Add-Path NLRI](../../crates/wire/src/vpn.rs) `split_vpn_nlri_value` | Any 1–17 octet buffer after the path ID and either VPN family | Checks framing, not label or route semantics. The bits must fit. The value and remainder borrow exactly the right slices, including a partial last octet. |
| [RTR](../../crates/rpki/src/rtr_codec.rs) `RtrPdu::decode` | One IPv4 Prefix (20 octets), IPv6 Prefix (32), End of Data (24) or two-provider ASPA (20). Only type and length fixed. | Successful decoding consumes the whole frame and produces the expected variant. Prefix length ≤ maximum length ≤ address width. ASPA has two provider ASNs. |
| RTR `prefix_host_bits_are_zero` | Every IPv4 or IPv6 address, length 0–32 or 0–128 respectively, as checked by the caller | The octet test agrees with a mask on the whole address. |
| [BFD](../../crates/bfd/src/packet.rs) `ControlPacket::decode` | Every datagram of 0–32 octets | Accepted headers satisfy the structural discard rules in [RFC 5880 §6.8.6](https://www.rfc-editor.org/rfc/rfc5880#section-6.8.6), including length within the datagram. |
| BFD `encode` and `decode` | All canonical diagnostics and states, nonzero Detect Mult and My Discriminator, authentication and multipoint clear, remaining fields arbitrary | Round trip through the 24-octet mandatory section. |
| [BFD](../../crates/bfd/src/session.rs) `detect_time_us` | Both peer-seen states, any two `u32` intervals and peer multiplier 1–255 | No timer before the first packet. Afterwards the interval is positive. Only the multiplier times the local receive requirement can take it above five minutes. |

## Where the rules come from

Safety and round trips check internal consistency. Only our documentation specifies [SRv6 label alignment and SID presence by status](../../docs/reference/api.md), [host-bit clearing](../../docs/reference/rfc-notes.md) and [the five-minute cap on the peer's BFD contribution](../../docs/reference/configuration.md).

| Rule | Source |
|---|---|
| SRv6 restoration and composition | RFC 9252 §3.2.1 and §4 for the transposed bits; the composition check does not prove RFC 9819 §3.3 Argument placement |
| BGP header | RFC 4271 §§4.1–4.5 and §6.1, RFC 8654 §4 for extended lengths, RFC 2918 §3 and RFC 7313 §5 for ROUTE-REFRESH |
| Attribute framing | RFC 4271 §4.3: flags, type code and one- or two-octet length |
| FlowSpec prefix component and NLRI length | RFC 8956 §3.1 and RFC 8955 §4.1 |
| RT-Constrain matching | RFC 4684 §4: a prefix has 0 to 96 bits |
| RT-Constrain decoding | RFC 4684 §4: length 0 or 32–96 and canonical value bits |
| Prefix constructors | RFC 4271 §4.3: the bits after the prefix have no meaning. Clamping an excessive length checks the constructor, not wire acceptance |
| IPv4 and IPv6 NLRI lengths | RFC 4271 §4.3 and RFC 4760 §4: length ≤ 32 or ≤ 128 and ceil(length/8) value octets |
| VPN NLRI length splitter | RFC 8277 §2: one-octet bit length and ceil(length/8) value octets |
| RTR PDUs | RFC 8210 §5.1 and §5.6 to §5.8. draft-ietf-sidrops-8210bis-31 §5.12 for ASPA, §5.9 and §5.10 for the host bits |
| BFD packets | RFC 5880 §4.1 and §6.8.6 |
| BFD detection time | RFC 5880 §6.8.4; the proof checks bounds, not the exact timer equation |

## Negative controls and limits

- The header control lets both readers accept a 20-octet KEEPALIVE. Reader agreement still holds, but the independent framing rule must fail.
- The attribute control ignores the extended-length flag; its one-octet copy accepts a truncated value, while the current splitter rejects it.
- The IPv4 and IPv6 NLRI controls reject a full /32 or /128 prefix; the current decoders accept those lengths.
- The old RTC matcher omitted the upper length guard. Its copy must fail at the subtraction from 96. The RTC decode control omits the 32-bit origin-AS lower bound and accepts a /1 entry. The old DSCP arm allowed a two-octet operand. Its copy must fail the single-octet rule on a terminal equality, while the current decoder rejects it.
- The VPN control rounds a one-bit length down to zero value octets; the current splitter rounds up.
- The FlowSpec prefix and DSCP harnesses replace error-message formatting with an empty string. They check the codec decisions, not diagnostic text. They do not check arbitrary operator lists, full UPDATE messages or truncated IPv6 prefix buffers.
- The attribute, NLRI, RTC and VPN proofs omit diagnostic formatting. The unicast and RTC proofs cover one length octet and up to the declared payload within the bounds above. They do not check lists. The VPN proof checks the length splitter, not the label stack, RD or prefix.
- The SRv6 proofs cover component arithmetic, not route selection. Two structures exercise the multiple-entry branch; longer lists are not checked. The RTR proofs do not vary framing or provider count. The BFD proofs do not validate authentication data or session transitions.
- These checks do not model scheduling, concurrency or aliasing. They complement the [wire models](../wire/README.md), protocol tests and fuzz targets.
