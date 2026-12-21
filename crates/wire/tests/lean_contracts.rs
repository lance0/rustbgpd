//! Compares the public codecs with the models in formal/wire/Contracts.lean.
//! `just check-wire` generates the vectors. Each line is
//! `<rule> <input hex> <expected>`.

use std::fmt::Write as _;

use rustbgpd_wire::attribute::{decode_path_attributes, decode_path_attributes_revised};
use rustbgpd_wire::flowspec::{decode_flowspec_nlri, try_encode_flowspec_nlri};
use rustbgpd_wire::nlri::{decode_ipv6_nlri, decode_nlri, encode_ipv6_nlri, encode_nlri};
use rustbgpd_wire::{
    Afi, AsPathSegment, BitmaskMatch, FlowSpecComponent, FlowSpecRule, NumericMatch, PathAttribute,
};

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.trim_matches('-').as_bytes();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    if text.is_empty() { "-".into() } else { text }
}

fn join<T: ToString>(items: impl IntoIterator<Item = T>, separator: &str) -> String {
    let items: Vec<_> = items.into_iter().map(|item| item.to_string()).collect();
    if items.is_empty() {
        "-".into()
    } else {
        items.join(separator)
    }
}

fn nlri4(input: &[u8]) -> Option<String> {
    let prefixes = decode_nlri(input).ok()?;
    let mut encoded = Vec::new();
    encode_nlri(&prefixes, &mut encoded);
    let shown = prefixes
        .iter()
        .map(|p| format!("{}:{:08x}", p.len, p.addr.to_bits()));
    Some(format!("{} {}", join(shown, ","), hex(&encoded)))
}

fn nlri6(input: &[u8]) -> Option<String> {
    let prefixes = decode_ipv6_nlri(input).ok()?;
    let mut encoded = Vec::new();
    encode_ipv6_nlri(&prefixes, &mut encoded);
    let shown = prefixes
        .iter()
        .map(|p| format!("{}:{:032x}", p.len, p.addr.to_bits()));
    Some(format!("{} {}", join(shown, ","), hex(&encoded)))
}

fn show_numeric(terms: &[NumericMatch]) -> String {
    let shown = terms.iter().enumerate().map(|(i, t)| {
        assert_eq!(t.end_of_list, i + 1 == terms.len(), "end-of-list position");
        let [and, lt, gt, eq] = [t.and_bit, t.lt, t.gt, t.eq].map(u8::from);
        format!("{and}{lt}{gt}{eq}:{}", t.value)
    });
    join(shown, ",")
}

fn show_bitmask(terms: &[BitmaskMatch]) -> String {
    let shown = terms.iter().enumerate().map(|(i, t)| {
        assert_eq!(t.end_of_list, i + 1 == terms.len(), "end-of-list position");
        let [and, not, all] = [t.and_bit, t.not_bit, t.match_bit].map(u8::from);
        format!("{and}{not}{all}:{}", t.value)
    });
    join(shown, ",")
}

/// The pairs of a one-component rule, without its length and type octets.
fn encode_component(component: FlowSpecComponent, afi: Afi) -> String {
    let rule = FlowSpecRule {
        components: vec![component],
    };
    let mut encoded = Vec::new();
    try_encode_flowspec_nlri(&[rule], &mut encoded, afi).unwrap();
    hex(&encoded[2..])
}

fn decode_component(input: &[u8], afi: Afi) -> Option<FlowSpecComponent> {
    let mut rules = decode_flowspec_nlri(input, afi).ok()?;
    assert_eq!((rules.len(), rules[0].components.len()), (1, 1));
    rules.pop()?.components.pop()
}

fn flow(input: &[u8], afi: Afi) -> Option<String> {
    use FlowSpecComponent as C;
    let component = decode_component(input, afi)?;
    assert_eq!(component.type_code(), input[1]);
    let shown = match &component {
        C::IpProtocol(t)
        | C::Port(t)
        | C::DestinationPort(t)
        | C::SourcePort(t)
        | C::IcmpType(t)
        | C::IcmpCode(t)
        | C::PacketLength(t)
        | C::Dscp(t)
        | C::FlowLabel(t) => show_numeric(t),
        C::TcpFlags(t) | C::Fragment(t) => show_bitmask(t),
        other => panic!("not an operator component: {other:?}"),
    };
    Some(format!("{shown} {}", encode_component(component, afi)))
}

/// Read the terms as Packet Length or TCP Flags, which keep every operand bit,
/// then encode them as the requested type. The first AND bit is set because the
/// encoder must drop it.
fn flow_encode(input: &[u8], afi: Afi) -> String {
    use FlowSpecComponent as C;
    let carrier = if matches!(input[0], 9 | 12) { 9 } else { 10 };
    let mut nlri = vec![u8::try_from(input.len()).unwrap(), carrier];
    nlri.extend_from_slice(&input[1..]);
    let component = match decode_component(&nlri, afi).unwrap() {
        C::PacketLength(mut t) => {
            t[0].and_bit = true;
            match input[0] {
                3 => C::IpProtocol(t),
                4 => C::Port(t),
                5 => C::DestinationPort(t),
                6 => C::SourcePort(t),
                7 => C::IcmpType(t),
                8 => C::IcmpCode(t),
                10 => C::PacketLength(t),
                11 => C::Dscp(t),
                13 => C::FlowLabel(t),
                other => panic!("not a numeric type: {other}"),
            }
        }
        C::TcpFlags(mut t) => {
            t[0].and_bit = true;
            if input[0] == 9 {
                C::TcpFlags(t)
            } else {
                C::Fragment(t)
            }
        }
        other => panic!("unexpected carrier: {other:?}"),
    };
    encode_component(component, afi)
}

fn show_path(attributes: &[PathAttribute]) -> String {
    let path = attributes.iter().find_map(|a| match a {
        PathAttribute::AsPath(path) => Some(path),
        _ => None,
    });
    let segments = path.unwrap().segments.iter().map(|segment| match segment {
        AsPathSegment::AsSequence(asns) => join(asns, ","),
        AsPathSegment::AsSet(asns) => format!("{{{}}}", join(asns, ",")),
    });
    let aggregator = attributes.iter().find_map(|a| match a {
        PathAttribute::Aggregator(a) => Some(format!("{}:{}", a.asn, a.router_id.to_bits())),
        _ => None,
    });
    let aggregator = aggregator.unwrap_or_else(|| "-".into());
    format!("{} {aggregator}", join(segments, "/"))
}

fn reconcile(input: &[u8], four_octet_as: bool) -> String {
    let shown = show_path(&decode_path_attributes(input, four_octet_as, &[]).unwrap());
    // The live-session decoder shares the rule but withdraws routes with an
    // AS_SET (RFC 9774), so compare it only without one.
    if !shown.contains('{') {
        let live = decode_path_attributes_revised(input, four_octet_as, false, &[]).unwrap();
        assert_eq!(show_path(&live.attributes), shown, "decoders disagree");
    }
    shown
}

#[test]
#[ignore = "needs vectors from formal/wire/check.sh"]
fn codecs_match_lean_models() {
    let path = std::env::var("WIRE_VECTORS").expect("WIRE_VECTORS");
    let vectors = std::fs::read_to_string(path).unwrap();
    let mut mismatches = Vec::new();
    for line in vectors.lines() {
        let mut fields = line.splitn(3, ' ');
        let mut field = || fields.next().expect(line);
        let (rule, input, expected) = (field(), unhex(field()), field());
        let actual = match rule {
            "nlri32" => nlri4(&input),
            "nlri128" => nlri6(&input),
            "flow4" => flow(&input, Afi::Ipv4),
            "flow6" => flow(&input, Afi::Ipv6),
            "encode4" => Some(flow_encode(&input, Afi::Ipv4)),
            "encode6" => Some(flow_encode(&input, Afi::Ipv6)),
            "old" => Some(reconcile(&input, false)),
            "new" => Some(reconcile(&input, true)),
            other => panic!("unknown rule: {other}"),
        };
        let actual = actual.as_deref().unwrap_or("reject");
        if actual != expected {
            mismatches.push(format!("{line}\n  got {actual}"));
        }
    }
    let shown = mismatches.len().min(8);
    assert!(
        mismatches.is_empty(),
        "{} mismatches, first {shown}:\n{}",
        mismatches.len(),
        mismatches[..shown].join("\n")
    );
}
