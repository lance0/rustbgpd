//! Compare actual reflector output, including withdrawals after the initial dump.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Seek, Write};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use prost::bytes::Bytes;
use rustbgpd_wire::attribute::PathAttribute;
use rustbgpd_wire::evpn::{EvpnRouteKey, encode_evpn_nlri};
use rustbgpd_wire::{
    AddPathMode, Afi, Capability, EXTENDED_MAX_MESSAGE_LEN, MAX_MESSAGE_LEN, Message, OpenMessage,
    Safi, UpdateMessage, VpnRouteKey, decode_message, encode_vpn_nlri, peek_message_length,
};
use serde_json::json;

use super::{
    InputBudget, Limits, UpdateValidationOptions, attr_type, convert_attribute, ignored_attributes,
    validate_decoded_attributes, validation_options,
};
use crate::ribdiff_snapshot::{Capture, CaptureFamily, SESSION_SCHEMA, parse_hex};
use crate::ribsnap::{EXIT_REFUSED, SnapRoute, hex, route_fields, trailer_line, write_streamed};

/// Convert one ordered TCP capture, publishing only a complete snapshot.
#[must_use]
pub fn from_bgp(file: &Path, peer: IpAddr, family: CaptureFamily, generation: u64) -> i32 {
    let prepared = std::fs::File::open(file)
        .map_err(|e| e.to_string())
        .and_then(|input| prepare(input, peer, family, generation));
    match prepared {
        Ok(mut spool) => write_streamed(&mut std::io::stdout().lock(), "BGP snapshot", |out| {
            std::io::copy(&mut spool, out).map(|_| ())
        }),
        Err(e) => {
            crate::report_err!("incomparable: {}: {e}", file.display());
            EXIT_REFUSED
        }
    }
}

/// Convert an in-memory capture into the snapshot text: everything `from-bgp`
/// does after opening the file. Entry point for the `session_capture` fuzz
/// target.
///
/// # Errors
///
/// Returns the refusal message for any TCP, BGP, completeness or bound failure.
pub fn convert_session(
    data: &[u8],
    peer: IpAddr,
    family: CaptureFamily,
    generation: u64,
) -> Result<String, String> {
    let mut text = String::new();
    prepare(data, peer, family, generation)?
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    Ok(text)
}

// Accept repeated bytes only when they are identical, and never guess over a
// gap. Returns the reflector address and the sent and received streams.
fn streams(input: impl Read, peer: IpAddr, limit: u64) -> Result<(IpAddr, [Bytes; 2]), String> {
    let input = InputBudget {
        inner: input,
        remaining: limit,
        limit,
    };
    let mut reader = BufReader::new(input);
    let mut line = String::new();
    let mut session = None;
    let mut data = [Vec::new(), Vec::new()];
    loop {
        line.clear();
        if reader
            .by_ref()
            .take(1 << 20)
            .read_line(&mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            break;
        }
        let mut fields = line
            .strip_suffix('\n')
            .ok_or("truncated or oversized TCP row")?
            .split('\t');
        let mut field = || fields.next().ok_or("missing TCP field");
        let stream = field()?
            .parse::<u32>()
            .map_err(|_| "invalid stream number")?;
        let src = field()?
            .parse::<IpAddr>()
            .map_err(|_| "invalid source address")?;
        let dst = field()?
            .parse::<IpAddr>()
            .map_err(|_| "invalid destination address")?;
        let seq = field()?
            .parse::<usize>()
            .map_err(|_| "invalid TCP sequence")?;
        let payload = field()?;
        if fields.next().is_some()
            || payload.is_empty()
            || src == dst
            || (dst != peer && src != peer)
        {
            return Err("expected one TCP session with the selected neighbor".into());
        }
        let id = (stream, if dst == peer { src } else { dst });
        if *session.get_or_insert(id) != id {
            return Err("multiple TCP sessions".into());
        }
        let bytes = &mut data[usize::from(src == peer)];
        let payload = parse_hex(payload)?;
        let start = seq
            .checked_sub(1)
            .filter(|&start| start <= bytes.len())
            .ok_or_else(|| format!("TCP gap from {src} at sequence {seq}"))?;
        let (repeated, new) = payload.split_at(payload.len().min(bytes.len() - start));
        if !bytes[start..].starts_with(repeated) {
            return Err(format!("conflicting TCP data from {src} at sequence {seq}"));
        }
        bytes.extend(new);
    }
    let (_, reflector) = session.ok_or("no TCP payload")?;
    Ok((reflector, data.map(Bytes::from)))
}

fn message(stream: &mut Bytes, limit: u16) -> Result<Message, String> {
    let len = peek_message_length(stream, limit)
        .map_err(|e| e.to_string())?
        .map(usize::from)
        .filter(|&n| n <= stream.len())
        .ok_or("truncated BGP message")?;
    decode_message(&mut stream.split_to(len), limit).map_err(|e| e.to_string())
}

fn handshake(stream: &mut Bytes, family: CaptureFamily) -> Result<OpenMessage, String> {
    let Message::Open(open) = message(stream, MAX_MESSAGE_LEN)? else {
        return Err("missing OPEN".into());
    };
    let (afi, safi) = family.wire();
    if open.version != 4
        || !open
            .capabilities
            .contains(&Capability::MultiProtocol { afi, safi })
    {
        return Err(format!("{family} not negotiated"));
    }
    if !matches!(message(stream, MAX_MESSAGE_LEN)?, Message::Keepalive) {
        return Err("missing initial KEEPALIVE".into());
    }
    Ok(open)
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Vpn(VpnRouteKey, u32),
    Evpn(EvpnRouteKey),
}

impl Key {
    fn evpn(route: &rustbgpd_wire::evpn::EvpnRoute) -> Result<Self, String> {
        if route.route_type() > 5 {
            return Err("only EVPN types 1–5 are comparable".into());
        }
        Ok(Self::Evpn(route.key()))
    }
}

struct Table {
    family: (Afi, Safi),
    addpath: bool,
    four_octet: bool,
    validation: UpdateValidationOptions,
    routes: BTreeMap<Key, (Vec<u8>, Arc<SnapRoute>)>,
    eor: bool,
}

fn modes(open: &OpenMessage, mode: AddPathMode) -> impl Iterator<Item = (Afi, Safi)> {
    open.capabilities
        .iter()
        .filter_map(|cap| match cap {
            Capability::AddPath(entries) => Some(entries),
            _ => None,
        })
        .flatten()
        .filter(move |f| f.send_receive == mode || f.send_receive == AddPathMode::Both)
        .map(|f| (f.afi, f.safi))
}

impl Table {
    fn fold(
        &mut self,
        update: &UpdateMessage,
        addpath: &[(Afi, Safi)],
        outbound: bool,
        limit: usize,
    ) -> Result<(), String> {
        let (parsed, skipped) = update
            .parse_revised_observed(
                self.four_octet,
                true,
                addpath.contains(&(Afi::Ipv4, Safi::Unicast)),
                addpath,
            )
            .map_err(|e| e.to_string())?;
        if let Some(bad) = parsed.malformed.first() {
            return Err(bad.error.to_string());
        }
        if !skipped.is_empty() {
            return Err(format!("unsupported EVPN NLRI: {skipped:?}"));
        }
        let attrs = &parsed.update.attributes;
        // The wire predicate uses the received bytes: an ignored withdrawal
        // or malformed attribute never turns into a marker, while attributes
        // the decoder skips (optional non-transitive) do not hide one.
        if parsed.update.end_of_rib_family() == Some(self.family) {
            self.eor |= outbound;
            return Ok(());
        }
        validate_decoded_attributes(attrs, !parsed.update.announced.is_empty(), self.validation)?;
        // Both streams must decode, but only the reflector supplies routes.
        if !outbound {
            return Ok(());
        }
        for attr in attrs {
            if let PathAttribute::MpUnreachNlri(mp) = attr
                && (mp.afi, mp.safi) == self.family
            {
                for entry in &mp.vpn_withdrawn {
                    self.routes
                        .remove(&Key::Vpn(entry.nlri.key(), entry.path_id));
                }
                for route in &mp.evpn_withdrawn {
                    self.routes.remove(&Key::evpn(route)?);
                }
            }
        }
        let Some(mp) = attrs.iter().find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) if (mp.afi, mp.safi) == self.family => Some(mp),
            _ => None,
        }) else {
            return Ok(());
        };
        if mp.link_local_next_hop.is_some() {
            return Err("dual next hops cannot be represented".into());
        }
        let mut base = SnapRoute::default();
        for attr in attrs {
            if let PathAttribute::PmsiTunnel(p) | PathAttribute::PmsiTunnelPartial(p) = attr {
                let mut value = Vec::new();
                p.encode(&mut value);
                base.unknown_attrs
                    .push((attr.flags(), attr.type_code(), value));
            } else {
                convert_attribute(attr, &mut base, &mut None, &mut None)?;
            }
        }
        base.unknown_attrs
            .extend(ignored_attributes(&update.path_attributes, attrs));
        let has_path = attrs.iter().any(|a| matches!(a, PathAttribute::AsPath(_)));
        if base.origin.is_none() || !has_path || base.local_pref.is_none() {
            return Err("missing ORIGIN, AS_PATH or LOCAL_PREF on reflected route".into());
        }
        base.next_hop = Some(mp.next_hop);
        let base = Arc::new(base);
        for entry in &mp.vpn_announced {
            let mut bytes = Vec::new();
            encode_vpn_nlri(
                std::slice::from_ref(&entry.nlri),
                entry.nlri.prefix.family(),
                &mut bytes,
            )
            .map_err(|e| e.to_string())?;
            self.routes.insert(
                Key::Vpn(entry.nlri.key(), entry.path_id),
                (bytes, Arc::clone(&base)),
            );
        }
        for route in &mp.evpn_announced {
            let key = Key::evpn(route)?;
            let mut bytes = Vec::new();
            encode_evpn_nlri(std::slice::from_ref(route), &mut bytes).map_err(|e| e.to_string())?;
            self.routes.insert(key, (bytes, Arc::clone(&base)));
        }
        if self.routes.len() > limit {
            return Err("route limit exceeded".into());
        }
        Ok(())
    }
}

fn prepare(
    input: impl Read,
    peer: IpAddr,
    family: CaptureFamily,
    generation: u64,
) -> Result<std::fs::File, String> {
    let limits = Limits::default();
    let (reflector, [mut sent, mut received]) = streams(input, peer, limits.input_bytes)?;
    let rr = handshake(&mut sent, family)?;
    let client = handshake(&mut received, family)?;
    let peer_asn = client.four_byte_as();
    if rr.four_byte_as() != peer_asn {
        return Err("expected an iBGP reflector session".into());
    }
    // RFC 8654 section 4: the receiver's OPEN alone permits long messages.
    let limit = |receiver: &OpenMessage| {
        if receiver.capabilities.contains(&Capability::ExtendedMessage) {
            EXTENDED_MAX_MESSAGE_LEN
        } else {
            MAX_MESSAGE_LEN
        }
    };
    let mut table = Table {
        family: family.wire(),
        addpath: false,
        four_octet: [&rr, &client].iter().all(|open| {
            open.capabilities
                .iter()
                .any(|cap| matches!(cap, Capability::FourOctetAs { .. }))
        }),
        validation: validation_options(&rr, &client),
        routes: BTreeMap::new(),
        eor: false,
    };
    for (stream, sender, receiver, outbound) in [
        (&mut sent, &rr, &client, true),
        (&mut received, &client, &rr, false),
    ] {
        let max = limit(receiver);
        let addpath: Vec<_> = modes(sender, AddPathMode::Send)
            .filter(|f| modes(receiver, AddPathMode::Receive).any(|r| r == *f))
            .collect();
        if addpath.contains(&(Afi::L2Vpn, Safi::Evpn)) {
            return Err("EVPN Add-Path is not supported".into());
        }
        if outbound {
            table.addpath = addpath.contains(&table.family);
        }
        while !stream.is_empty() {
            match message(stream, max)? {
                Message::Update(update) => {
                    table.fold(&update, &addpath, outbound, limits.routes)?;
                }
                Message::Keepalive => {}
                other => return Err(format!("unexpected {other} during initial capture")),
            }
        }
    }
    if !table.eor {
        return Err(format!("missing {family} End-of-RIB from the reflector"));
    }
    let capture = Capture {
        peer,
        peer_asn,
        family,
        eor: true,
    };
    let source = format!(
        "from-bgp/1 family={family} reflector={reflector} router_id={} client={peer} routes={}",
        rr.bgp_identifier,
        table.routes.len()
    );
    spool(
        capture,
        source,
        client.bgp_identifier,
        generation,
        &table,
        limits.output_bytes,
    )
    .map_err(|e| e.to_string())
}

fn spool(
    capture: Capture,
    mut source: String,
    client_id: std::net::Ipv4Addr,
    generation: u64,
    table: &Table,
    limit: u64,
) -> std::io::Result<std::fs::File> {
    let mut file = std::io::BufWriter::new(tempfile::tempfile()?);
    // Keep real self-reflections visible, unlike unsent paths in a vendor RIB.
    if table.routes.values().any(|(_, attrs)| {
        attrs.unknown_attrs.iter().any(|(_, code, value)| {
            *code == attr_type::ORIGINATOR_ID && *value == client_id.octets()
        })
    }) {
        let _ = write!(
            source,
            " (includes routes with the client's own ORIGINATOR_ID {client_id})"
        );
    }
    let header = json!({"record":"header", "schema":SESSION_SCHEMA, "source":source, "generation":generation, "capture":capture});
    writeln!(file, "{header}")?;
    let trailer = trailer_line(table.routes.len());
    let mut size = file.stream_position()? + trailer.len() as u64;
    for (key, (bytes, attrs)) in &table.routes {
        let path_id = match key {
            Key::Vpn(_, id) if table.addpath => Some(*id),
            _ => None,
        };
        let mut route = route_fields(
            capture.peer,
            capture.peer_asn,
            attrs,
            attrs.next_hop,
            path_id,
        );
        route["nlri"] = hex(bytes).into();
        let line = route.to_string();
        size += line.len() as u64 + 1;
        if size > limit {
            return Err(std::io::Error::other("snapshot output limit exceeded"));
        }
        writeln!(file, "{line}")?;
    }
    file.write_all(trailer.as_bytes())?;
    file.rewind()?;
    file.into_inner()
        .map_err(std::io::IntoInnerError::into_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: &str = include_str!("../../tests/fixtures/ribsnap/reflector.tsv");
    const VPNV4_WITHDRAWAL: &str =
        "ffffffffffffffffffffffffffffffff002c0200000015800f12000180708000000000fde8000000010a0100";
    const VPNV4_ADD_PATH_WITHDRAWAL: &str = "ffffffffffffffffffffffffffffffff00300200000019800f1600018000000007708000000000fde8000000010a0100";

    fn convert(session: &str) -> Result<String, String> {
        convert_session(
            session.as_bytes(),
            "192.0.2.30".parse().unwrap(),
            CaptureFamily::Vpnv4,
            1,
        )
    }

    fn with_add_path(
        session: &str,
        reflector_mode: u8,
        client_mode: u8,
        route_add_path: bool,
    ) -> String {
        let lines = session.lines().map(|line| {
            let client_open = line.starts_with("0\t192.0.2.30\t192.0.2.1\t1\t");
            let reflector_open = line.starts_with("0\t192.0.2.1\t192.0.2.30\t1\t");
            if client_open || reflector_open {
                let mode = if client_open {
                    client_mode
                } else {
                    reflector_mode
                };
                line.replace("00370104", "003d0104")
                    .replace("1a0218", "20021e")
                    .replace("41040000fde9", &format!("41040000fde94504000180{mode:02x}"))
            } else {
                line.replace("\t56\t", "\t62\t")
            }
        });
        let mut session = lines.collect::<Vec<_>>().join("\n") + "\n";
        if route_add_path {
            session = session
                .replacen("0084020000006d", "00880200000071", 1)
                .replacen("800e200001800c", "800e240001800c", 1)
                .replacen("00700006410000fde8", "0000000007700006410000fde8", 1);
        }
        session
    }

    fn client_withdrawal(session: &str, withdrawal: &str) -> String {
        let client = session.lines().nth(2).unwrap();
        session.replace(client, &format!("{client}{withdrawal}"))
    }

    #[test]
    fn client_withdrawals_follow_the_direction_add_path_was_negotiated() {
        for (reflector_mode, client_mode, route_add_path, withdrawal) in [
            // Reflector sends Add-Path; the client's withdrawal has no path ID.
            (2, 1, true, VPNV4_WITHDRAWAL),
            // Client sends Add-Path; its withdrawal carries a path ID.
            (1, 2, false, VPNV4_ADD_PATH_WITHDRAWAL),
        ] {
            let session = with_add_path(SESSION, reflector_mode, client_mode, route_add_path);
            let baseline = convert(&session).expect("baseline converts");
            let withdrawn = convert(&client_withdrawal(&session, withdrawal))
                .expect("client withdrawal converts");
            assert_eq!(withdrawn, baseline);
        }
    }
}
