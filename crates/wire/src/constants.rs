/// The 16-byte marker field (all 0xFF) that begins every BGP message.
pub const MARKER: [u8; 16] = [0xFF; 16];

/// Length of the BGP message header in bytes.
pub const HEADER_LEN: usize = 19;

/// Minimum valid BGP message length (header only, used by KEEPALIVE).
pub const MIN_MESSAGE_LEN: u16 = 19;

/// Maximum valid BGP message length per RFC 4271 §4.1.
pub const MAX_MESSAGE_LEN: u16 = 4096;

/// Maximum BGP message length with Extended Messages (RFC 8654).
pub const EXTENDED_MAX_MESSAGE_LEN: u16 = 65535;

/// Size of the marker field in the header.
pub const MARKER_LEN: usize = 16;

/// BGP protocol version.
pub const BGP_VERSION: u8 = 4;

/// `AS_TRANS` value for 4-byte ASN backward compatibility (RFC 6793).
pub const AS_TRANS: u16 = 23456;

/// Default BGP TCP port.
pub const BGP_PORT: u16 = 179;

/// Minimum non-zero hold time in seconds (RFC 4271 §4.2).
pub const MIN_HOLD_TIME: u16 = 3;

/// Minimum OPEN message length (header + version + AS + hold + ID + opt len).
pub const MIN_OPEN_LEN: u16 = 29;

/// Minimum UPDATE message length (header + withdrawn len + attrs len).
pub const MIN_UPDATE_LEN: u16 = 23;

/// Minimum NOTIFICATION message length (header + code + subcode).
pub const MIN_NOTIFICATION_LEN: u16 = 21;

/// Message type codes.
pub mod message_type {
    /// OPEN message (type 1).
    pub const OPEN: u8 = 1;
    /// UPDATE message (type 2).
    pub const UPDATE: u8 = 2;
    /// NOTIFICATION message (type 3).
    pub const NOTIFICATION: u8 = 3;
    /// KEEPALIVE message (type 4).
    pub const KEEPALIVE: u8 = 4;
    /// ROUTE-REFRESH message (type 5, RFC 2918).
    pub const ROUTE_REFRESH: u8 = 5;
}

/// OPEN optional parameter type codes (RFC 5492).
pub mod param_type {
    /// Capabilities Optional Parameter (RFC 5492).
    pub const CAPABILITIES: u8 = 2;
    /// RFC 9072 extended Optional Parameters Length marker.
    pub const EXTENDED_LENGTH: u8 = 255;
}

/// Capability codes (IANA BGP Capability Codes registry).
pub mod capability_code {
    /// RFC 4760: Multi-Protocol Extensions.
    pub const MULTI_PROTOCOL: u8 = 1;
    /// RFC 2918: Route Refresh.
    pub const ROUTE_REFRESH: u8 = 2;
    /// RFC 8950: Extended Next Hop Encoding.
    pub const EXTENDED_NEXT_HOP: u8 = 5;
    /// RFC 4724: Graceful Restart.
    pub const GRACEFUL_RESTART: u8 = 64;
    /// RFC 8654: Extended Messages.
    pub const EXTENDED_MESSAGE: u8 = 6;
    /// RFC 7911: Add-Path.
    pub const ADD_PATH: u8 = 69;
    /// Experimental Paths-Limit capability (draft-ietf-idr-addpath-paths-limit-01).
    pub const PATHS_LIMIT: u8 = 76;
    /// draft-ietf-idr-linklocal-capability-06: Link-Local Next Hop.
    pub const LINK_LOCAL_NEXT_HOP: u8 = 77;
    /// RFC 7313: Enhanced Route Refresh.
    pub const ENHANCED_ROUTE_REFRESH: u8 = 70;
    /// RFC 9494: Long-Lived Graceful Restart.
    pub const LONG_LIVED_GRACEFUL_RESTART: u8 = 71;
    /// RFC 6793: 4-Byte AS Number.
    pub const FOUR_OCTET_AS: u8 = 65;
    /// RFC 9234: BGP Role.
    pub const BGP_ROLE: u8 = 9;
    /// RFC 5291: Outbound Route Filtering (ORF).
    pub const OUTBOUND_ROUTE_FILTERING: u8 = 3;
}

/// Outbound Route Filtering (ORF) wire constants (RFC 5291 + RFC 5292).
pub mod orf {
    /// Address-Prefix ORF-Type (RFC 5292, IANA-assigned). The standard value
    /// advertised and applied by rustbgpd.
    pub const TYPE_ADDRESS_PREFIX: u8 = 64;
    /// Legacy (pre-standard Cisco) Address-Prefix ORF-Type. Decoded for
    /// interoperability; never advertised. Applied only if negotiated.
    pub const TYPE_ADDRESS_PREFIX_LEGACY: u8 = 128;

    /// Capability Send/Receive (RFC 5291 §5): willing to receive ORF entries.
    pub const SEND_RECEIVE_RECEIVE: u8 = 1;
    /// Capability Send/Receive: willing to send ORF entries.
    pub const SEND_RECEIVE_SEND: u8 = 2;
    /// Capability Send/Receive: willing to both send and receive.
    pub const SEND_RECEIVE_BOTH: u8 = 3;

    /// ROUTE-REFRESH When-to-refresh (RFC 5291 §4): refresh immediately.
    pub const WHEN_IMMEDIATE: u8 = 1;
    /// ROUTE-REFRESH When-to-refresh: defer the re-advertisement sweep.
    pub const WHEN_DEFER: u8 = 2;

    /// Common ORF entry header — Action field mask (top 2 bits, RFC 5291 §4).
    pub const ACTION_MASK: u8 = 0xC0;
    /// Common ORF entry Action: ADD (value 0 in bits 7..=6).
    pub const ACTION_ADD: u8 = 0x00;
    /// Common ORF entry Action: REMOVE (value 1 in bits 7..=6).
    pub const ACTION_REMOVE: u8 = 0x40;
    /// Common ORF entry Action: REMOVE-ALL (value 2 in bits 7..=6; entry carries only the header byte).
    pub const ACTION_REMOVE_ALL: u8 = 0x80;
    /// Common ORF entry header — Match field mask (bit 5, RFC 5291 §4).
    pub const MATCH_MASK: u8 = 0x20;
    /// Common ORF entry Match: DENY (PERMIT is the mask cleared).
    pub const MATCH_DENY: u8 = 0x20;
}

/// Path attribute type codes (RFC 4271 §5).
pub mod attr_type {
    /// `ORIGIN` (type 1).
    pub const ORIGIN: u8 = 1;
    /// `AS_PATH` (type 2).
    pub const AS_PATH: u8 = 2;
    /// `NEXT_HOP` (type 3).
    pub const NEXT_HOP: u8 = 3;
    /// `MULTI_EXIT_DISC` (type 4).
    pub const MULTI_EXIT_DISC: u8 = 4;
    /// `LOCAL_PREF` (type 5).
    pub const LOCAL_PREF: u8 = 5;
    /// `ATOMIC_AGGREGATE` (type 6).
    pub const ATOMIC_AGGREGATE: u8 = 6;
    /// `AGGREGATOR` (type 7).
    pub const AGGREGATOR: u8 = 7;
    /// `COMMUNITIES` (type 8, RFC 1997).
    pub const COMMUNITIES: u8 = 8;
    /// RFC 4456: `ORIGINATOR_ID`.
    pub const ORIGINATOR_ID: u8 = 9;
    /// RFC 4456: `CLUSTER_LIST`.
    pub const CLUSTER_LIST: u8 = 10;
    /// RFC 4360: Extended Communities.
    pub const EXTENDED_COMMUNITIES: u8 = 16;
    /// RFC 6793: `AS4_PATH` compatibility attribute.
    pub const AS4_PATH: u8 = 17;
    /// RFC 6793: `AS4_AGGREGATOR` compatibility attribute.
    pub const AS4_AGGREGATOR: u8 = 18;
    /// RFC 8092: Large Communities.
    pub const LARGE_COMMUNITIES: u8 = 32;
    /// RFC 4760: `MP_REACH_NLRI`.
    pub const MP_REACH_NLRI: u8 = 14;
    /// RFC 4760: `MP_UNREACH_NLRI`.
    pub const MP_UNREACH_NLRI: u8 = 15;
    /// RFC 6514 §5: PMSI Tunnel attribute (used by EVPN Type 3 IMET
    /// for ingress-replication BUM).
    pub const PMSI_TUNNEL: u8 = 22;
    /// RFC 9012: Tunnel Encapsulation attribute.
    pub const TUNNEL_ENCAPSULATION: u8 = 23;
    /// RFC 5543: Traffic Engineering attribute.
    pub const TRAFFIC_ENGINEERING: u8 = 24;
    /// RFC 5701: IPv6 Address Specific Extended Community attribute.
    pub const IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITY: u8 = 25;
    /// RFC 7311: Accumulated IGP Metric attribute.
    pub const AIGP: u8 = 26;
    /// RFC 6514: PE Distinguisher Labels attribute.
    pub const PE_DISTINGUISHER_LABELS: u8 = 27;
    /// RFC 9552 §5.3: BGP-LS Attribute.
    pub const BGP_LS: u8 = 29;
    /// RFC 8205: `BGPsec_PATH` attribute.
    pub const BGPSEC_PATH: u8 = 33;
    /// BGP Community Container Attribute (IANA temporary assignment,
    /// registered 2017-07-28, extension registered 2024-08-22, expired
    /// 2025-07-28; draft-ietf-idr-wide-bgp-communities-11).
    pub const COMMUNITY_CONTAINER: u8 = 34;
    /// RFC 9234 §5: Only-to-Customer (OTC).
    pub const ONLY_TO_CUSTOMER: u8 = 35;
    /// RFC 10039 §4: BGP Domain Path (D-PATH) attribute.
    pub const DOMAIN_PATH: u8 = 36;
    /// RFC 9015: Service Function Path attribute.
    pub const SFP: u8 = 37;
    /// RFC 9026: BFD Discriminator attribute.
    pub const BFD_DISCRIMINATOR: u8 = 38;
    /// RFC 10093: Next Hop-Dependent Characteristic (NHC) attribute.
    pub const NHC: u8 = 39;
    /// RFC 8669: BGP Prefix-SID attribute.
    pub const PREFIX_SID: u8 = 40;
    /// RFC 9793: BIER attribute.
    pub const BIER: u8 = 41;
    /// Edge Metadata Path Attribute.
    pub const EDGE_METADATA: u8 = 42;
    /// RFC 6368: `ATTR_SET` attribute.
    pub const ATTR_SET: u8 = 128;
}

/// Path attribute flag bits (RFC 4271 §4.3).
pub mod attr_flags {
    /// High-order bit (RFC 4271 bit 0, `0x80`): attribute is optional
    /// (vs. well-known).
    pub const OPTIONAL: u8 = 0x80;
    /// Second high-order bit (RFC 4271 bit 1, `0x40`): attribute is transitive.
    pub const TRANSITIVE: u8 = 0x40;
    /// Third high-order bit (RFC 4271 bit 2, `0x20`): attribute is partial
    /// (incomplete transitive).
    pub const PARTIAL: u8 = 0x20;
    /// Fourth high-order bit (RFC 4271 bit 3, `0x10`): attribute length is
    /// 2 bytes (vs. 1 byte).
    pub const EXTENDED_LENGTH: u8 = 0x10;
}

/// `AS_PATH` segment types (RFC 4271 §4.3).
pub mod as_path_segment {
    /// `AS_SET` segment type.
    pub const AS_SET: u8 = 1;
    /// `AS_SEQUENCE` segment type.
    pub const AS_SEQUENCE: u8 = 2;
}
