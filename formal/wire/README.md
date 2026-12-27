# Wire rule contracts

Run `just check-wire` from the repository root to check the [Lean contracts](Contracts.lean) and compare `rustbgpd-wire` with their models. The weekly formal workflow also runs this check. The ordinary `cargo test` ignores the comparison and needs neither Lean nor a network.

Use Bash, GNU coreutils, the workspace Rust toolchain and Lean 4 through [elan](https://github.com/leanprover/elan), which downloads the version in [lean-toolchain](lean-toolchain) on first use. The files use only the library that ships with Lean.

## What is checked

`Contracts.lean` states each rule from the RFC text, with the RFC's bit numbering, and quotes the clause beside it. It then defines an executable model with the shifts, masks and loops of a decoder, and proves that the model meets the contract. The proofs are about the models, not the Rust source. The [Rust test](../../crates/wire/tests/lean_contracts.rs) connects the two: [Vectors.lean](Vectors.lean) runs the models on about 73,000 fixed-seed inputs, and the public codecs must return the same result for each.

| Rule | Contract | Proved for the model | Compared in Rust |
|---|---|---|---|
| Prefix length and trailing bits | [RFC 4271 §4.3](https://www.rfc-editor.org/rfc/rfc4271#section-4.3), [RFC 4760 §5](https://www.rfc-editor.org/rfc/rfc4760#section-5), [RFC 7606 §5.3](https://www.rfc-editor.org/rfc/rfc7606#section-5.3) | The decoder accepts exactly the valid fields and returns their prefixes; encoding is valid | `decode_nlri`, `encode_nlri`, `decode_ipv6_nlri`, `encode_ipv6_nlri`: every length octet with short, exact and long fields, plus random sequences |
| FlowSpec operators | [RFC 8955 §4.2](https://www.rfc-editor.org/rfc/rfc8955#section-4.2), [RFC 8956 §3.6 and §3.7](https://www.rfc-editor.org/rfc/rfc8956#section-3.6) | The decoder accepts exactly the valid operator lists of each component type and returns their terms; encoding is valid and clears the bits that must be 0 | `decode_flowspec_nlri`, `try_encode_flowspec_nlri`: every operator octet in first and later position for each type and family, truncated operands, random lists |
| AS4_PATH and AS4_AGGREGATOR | [RFC 6793 §4.2.3](https://www.rfc-editor.org/rfc/rfc6793#section-4.2.3) and [§6](https://www.rfc-editor.org/rfc/rfc6793#section-6) | Reconstruction keeps the leading AS_PATH hops and every non-confederation AS4_PATH hop in order, or ignores AS4_PATH; the aggregator follows the AS_TRANS rule | `decode_path_attributes`, `decode_path_attributes_revised`: random paths and aggregators from two-octet and four-octet peers |

The recipe also breaks copies of the models and one contract, and requires each proof to fail in the expected theorem. It rejects `sorry` and any axiom beyond Lean's standard three (`propext`, `Classical.choice`, `Quot.sound`).

## Where the rules come from

Our documentation, not RFC requirements, fixes [host-bit clearing, DSCP masking and minimal Flow Label width](../../docs/reference/rfc-notes.md) and [retention of a lone AS4_AGGREGATOR](../../docs/adr/0114-as4-path-migration.md#aggregator-decision-matrix).

## Limits

- FlowSpec inputs hold one component in one NLRI below 240 octets. Component order, the extended length form and prefix components are not modeled.
- The RFC gives most operand lengths with SHOULD. The contract allows every length there and restricts only the MUST cases: TCP flags, DSCP and fragment.
- The proof covers both confederation segment types as one case. AS4_PATH vectors contain only AS_SEQUENCE and AS_CONFED_SEQUENCE. Only an OLD peer's AS_PATH gets AS_SET; the replay compares the revised decoder only when the result has no set and does not check RFC 9774 withdrawal decisions.
- Malformed attributes are not modeled. The lone AS4_AGGREGATOR case is replayed but has no aggregator clause in the contract.
- Error codes, NOTIFICATION data and Add-Path identifiers are not compared.

## Known failure

Before `rustbgpd-wire` 0.29.0 the decoder accepted DSCP and IPv4 fragment operands of more than one octet. To see the comparison find it, change the type 11 and 12 arms of `decode_component` in a scratch copy of [flowspec.rs](../../crates/wire/src/flowspec.rs) to `decode_numeric_ops(rest, false, u64::MAX)` and `decode_bitmask_ops(rest, false, u16::MAX)`. The recipe then reports lines such as `flow4 040b91ffff reject`, where the codec returned the value 65535. The recipe applies the same change to the model, where `format_agrees` no longer holds.
