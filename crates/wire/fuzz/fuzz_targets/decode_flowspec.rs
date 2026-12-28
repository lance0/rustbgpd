#![no_main]
use libfuzzer_sys::fuzz_target;
use rustbgpd_wire::capability::Afi;
use rustbgpd_wire::flowspec::{
    decode_flowspec_nlri, decode_vpn_flowspec_nlri_for_afi, try_encode_flowspec_nlri,
    try_encode_vpn_flowspec_nlri_for_afi,
};

fuzz_target!(|data: &[u8]| {
    // Plain FlowSpec (SAFI 133): a decoded rule list passes the encoder's
    // length check, re-encodes canonically, and decodes back to the same rules.
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        if let Ok(rules) = decode_flowspec_nlri(data, afi) {
            for rule in &rules {
                rule.validate_encoded_len(afi)
                    .expect("a decoded FlowSpec rule fits the length field");
            }
            let mut wire = Vec::new();
            try_encode_flowspec_nlri(&rules, &mut wire, afi)
                .expect("a decoded FlowSpec NLRI fits the length field");
            assert_eq!(decode_flowspec_nlri(&wire, afi).as_ref(), Ok(&rules));
        }
    }
    // VPN FlowSpec (SAFI 134): a decoded NLRI list re-encodes canonically
    // and decodes back to the same rules.
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        if let Ok(rules) = decode_vpn_flowspec_nlri_for_afi(data, afi) {
            let mut wire = Vec::new();
            try_encode_vpn_flowspec_nlri_for_afi(&rules, &mut wire, afi)
                .expect("a decoded VPN FlowSpec NLRI fits the length field");
            assert_eq!(
                decode_vpn_flowspec_nlri_for_afi(&wire, afi).as_ref(),
                Ok(&rules)
            );
        }
    }
});
