use crate::attribute::PathAttribute;
use crate::constants::{HEADER_LEN, MAX_MESSAGE_LEN};
use crate::error::{DecodeError, EncodeError};
use crate::header::{BgpHeader, MessageType};
use crate::nlri::Ipv4NlriEntry;
use crate::{Afi, Safi};
use bytes::{Buf, BufMut, Bytes};
/// How IPv4 unicast NLRI should be encoded in an outbound UPDATE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv4UnicastMode {
    /// Encode IPv4 announcements/withdrawals in the base UPDATE body NLRI fields.
    Body,
    /// Leave the body withdrawn-routes and NLRI fields empty.
    ///
    /// IPv4 announcements and withdrawals must already be carried in
    /// `MP_REACH_NLRI` / `MP_UNREACH_NLRI` attributes among the supplied
    /// attributes; passing non-empty `announced` or `withdrawn` slices returns
    /// [`EncodeError::ValueOutOfRange`] (and [`UpdateMessage::build`] panics).
    MpReach,
}
/// A decoded BGP UPDATE message (RFC 4271 §4.3).
///
/// Stores the three variable-length sections as raw `Bytes`.
/// Call [`parse()`](Self::parse) for strict decoding or
/// [`parse_revised()`](Self::parse_revised) for RFC 7606 error handling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateMessage {
    /// Raw withdrawn routes (NLRI encoding).
    pub withdrawn_routes: Bytes,
    /// Raw path attributes.
    pub path_attributes: Bytes,
    /// Raw Network Layer Reachability Information.
    pub nlri: Bytes,
}
/// A fully parsed UPDATE message with decoded prefixes and attributes.
///
/// Uses [`Ipv4NlriEntry`] to carry Add-Path path IDs alongside each prefix.
/// For non-Add-Path peers, `path_id` is always 0.
///
/// To build one by hand, start from [`ParsedUpdate::default`] and set the
/// public fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParsedUpdate {
    /// Withdrawn IPv4 NLRI entries.
    pub withdrawn: Vec<Ipv4NlriEntry>,
    /// Decoded path attributes.
    pub attributes: Vec<PathAttribute>,
    /// Announced IPv4 NLRI entries.
    pub announced: Vec<Ipv4NlriEntry>,
    /// Count of known BGP-LS NLRIs discarded during decode for noncanonical
    /// descriptors (RFC 9552 fault management): the affected NLRI is
    /// isolated, the session survives. Fatal framing errors are not counted
    /// here — they abort the decode. Lets the session observe the otherwise
    /// silent drop with peer context.
    pub bgpls_nlri_discarded: u32,
    /// The family of the End-of-RIB marker this UPDATE was on the wire.
    end_of_rib: Option<(Afi, Safi)>,
}

impl ParsedUpdate {
    /// The family whose End-of-RIB marker (RFC 4724 §2) this UPDATE is, or
    /// `None` for every other UPDATE.
    ///
    /// - IPv4 unicast: an UPDATE without withdrawn routes, path attributes
    ///   or NLRI.
    /// - Every other family: an UPDATE whose only decoded attribute is an
    ///   `MP_UNREACH_NLRI` that holds nothing after its AFI and SAFI.
    ///
    /// This describes the bytes that were received. An UPDATE that only
    /// decodes to nothing, because an attribute was malformed or unknown or
    /// because a withdrawal is of an unsupported type, is not a marker, and
    /// neither is a value that you built or changed yourself. The marker can
    /// name a family that the session did not negotiate: ignore it then.
    #[must_use]
    pub const fn end_of_rib_family(&self) -> Option<(Afi, Safi)> {
        self.end_of_rib
    }
}
/// A parsed UPDATE from [`UpdateMessage::parse_revised`]: the cleanly decoded
/// parts plus the malformed attributes recovered per RFC 7606.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RevisedParsedUpdate {
    /// The parsed UPDATE. A successfully decoded attribute that fails
    /// validation may be retained in `update.attributes` for observation
    /// alongside its treat-as-withdraw disposition.
    pub update: ParsedUpdate,
    /// Malformed attributes recovered without aborting the parse, each with
    /// its RFC 7606 disposition. Empty means the UPDATE decoded cleanly.
    pub malformed: Vec<crate::attribute::MalformedAttribute>,
    /// See [`crate::attribute::RevisedAttributeDecode::coalesced_duplicates`].
    pub coalesced_duplicates: u32,
}

impl RevisedParsedUpdate {
    /// Construct a `RevisedParsedUpdate` from its components (for tests and
    /// local replay).
    #[must_use]
    pub const fn new(
        update: ParsedUpdate,
        malformed: Vec<crate::attribute::MalformedAttribute>,
        coalesced_duplicates: u32,
    ) -> Self {
        Self {
            update,
            malformed,
            coalesced_duplicates,
        }
    }
}
impl UpdateMessage {
    /// Decode an UPDATE message body from a buffer.
    /// The header must already be consumed; `body_len` is
    /// `header.length - HEADER_LEN`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::UpdateLengthMismatch`] if the body is too short
    /// or length fields are inconsistent, or [`DecodeError::Incomplete`] if
    /// the buffer has fewer bytes than `body_len`.
    pub fn decode(buf: &mut impl Buf, body_len: usize) -> Result<Self, DecodeError> {
        // Minimum body: withdrawn_len(2) + attrs_len(2) = 4
        if body_len < 4 {
            return Err(DecodeError::UpdateLengthMismatch {
                detail: format!("body too short: {body_len} bytes (need at least 4)"),
            });
        }
        if buf.remaining() < body_len {
            return Err(DecodeError::Incomplete {
                needed: body_len,
                available: buf.remaining(),
            });
        }
        let withdrawn_routes_len = buf.get_u16();
        // Validate withdrawn routes fit in remaining body
        // body_len = 2 (withdrawn_len) + withdrawn_routes + 2 (attrs_len) + attrs + nlri
        let after_withdrawn = body_len
            .checked_sub(2)
            .and_then(|v| v.checked_sub(usize::from(withdrawn_routes_len)))
            .ok_or_else(|| DecodeError::UpdateLengthMismatch {
                detail: format!("withdrawn routes length {withdrawn_routes_len} exceeds body"),
            })?;
        if after_withdrawn < 2 {
            return Err(DecodeError::UpdateLengthMismatch {
                detail: format!(
                    "no room for path attributes length after {withdrawn_routes_len} \
                     bytes of withdrawn routes"
                ),
            });
        }
        let withdrawn_routes = buf.copy_to_bytes(usize::from(withdrawn_routes_len));
        let path_attributes_len = buf.get_u16();
        let nlri_len = after_withdrawn
            .checked_sub(2)
            .and_then(|v| v.checked_sub(usize::from(path_attributes_len)))
            .ok_or_else(|| DecodeError::UpdateLengthMismatch {
                detail: format!(
                    "path attributes length {path_attributes_len} exceeds remaining body"
                ),
            })?;
        let path_attributes = buf.copy_to_bytes(usize::from(path_attributes_len));
        let nlri = buf.copy_to_bytes(nlri_len);
        Ok(Self {
            withdrawn_routes,
            path_attributes,
            nlri,
        })
    }
    /// Parse the raw UPDATE into decoded prefixes and path attributes.
    ///
    /// `four_octet_as` controls whether AS numbers in `AS_PATH` are 2 or 4 bytes
    /// wide (determined by capability negotiation).
    ///
    /// `add_path_ipv4` indicates whether the peer is sending Add-Path path IDs
    /// for IPv4 body NLRI (RFC 7911). When false, decoded entries have `path_id = 0`.
    ///
    /// `add_path_families` lists the `(AFI, SAFI)` families whose MP NLRI carry
    /// 4-byte Add-Path path IDs (RFC 7911).
    ///
    /// This strict decoder returns an error on the first malformed attribute;
    /// use [`Self::parse_revised`] for RFC 7606 recovery.
    ///
    /// # Errors
    ///
    /// Returns `DecodeError` if NLRI or attribute data is malformed.
    pub fn parse(
        &self,
        four_octet_as: bool,
        add_path_ipv4: bool,
        add_path_families: &[(Afi, Safi)],
    ) -> Result<ParsedUpdate, DecodeError> {
        let withdrawn = if add_path_ipv4 {
            crate::nlri::decode_nlri_addpath(&self.withdrawn_routes)?
        } else {
            crate::nlri::decode_nlri_entries(&self.withdrawn_routes)?
        };
        let (attributes, bgpls_nlri_discarded) = crate::attribute::decode_path_attributes_counted(
            &self.path_attributes,
            four_octet_as,
            add_path_families,
        )?;
        let announced = if add_path_ipv4 {
            crate::nlri::decode_nlri_addpath(&self.nlri)?
        } else {
            crate::nlri::decode_nlri_entries(&self.nlri)?
        };
        let end_of_rib = self.end_of_rib(&attributes);
        Ok(ParsedUpdate {
            withdrawn,
            attributes,
            announced,
            bgpls_nlri_discarded,
            end_of_rib,
        })
    }
    /// The End-of-RIB marker (RFC 4724 §2) that this UPDATE is, given what its
    /// path attributes decoded to.
    fn end_of_rib(&self, attributes: &[PathAttribute]) -> Option<(Afi, Safi)> {
        const IPV4_UNICAST: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
        if !self.withdrawn_routes.is_empty() || !self.nlri.is_empty() {
            return None;
        }
        match attributes {
            // The decoder skips an unknown optional non-transitive attribute.
            [] => self.path_attributes.is_empty().then_some(IPV4_UNICAST),
            [PathAttribute::MpUnreachNlri(mp)] => {
                let family = (mp.afi, mp.safi);
                (family != IPV4_UNICAST
                    && crate::attribute::mp_unreach_has_no_nlri(&self.path_attributes))
                .then_some(family)
            }
            _ => None,
        }
    }
    /// Parse the raw UPDATE with RFC 7606 revised error handling.
    ///
    /// Like [`parse()`](Self::parse), but a malformed path attribute does not
    /// abort the parse: it is recorded in `malformed` with its RFC 7606
    /// disposition and, if decoding succeeded before validation failed, may
    /// also be retained in `update.attributes` for observation (see
    /// [`crate::attribute::decode_path_attributes_revised`]). The caller
    /// applies the strongest recorded disposition (§3 (h)).
    ///
    /// `is_ibgp` selects the internal-neighbor disposition branch for
    /// `LOCAL_PREF` / `ORIGINATOR_ID` / `CLUSTER_LIST` (§7.5, §7.9, §7.10).
    /// `four_octet_as`, `add_path_ipv4`, and `add_path_families` have the same
    /// meaning as in [`parse()`](Self::parse).
    ///
    /// # Errors
    ///
    /// Returns `DecodeError` only for session-reset-class problems: malformed
    /// or duplicated `MP_REACH_NLRI`/`MP_UNREACH_NLRI` (§3 (g), §7.11), or
    /// syntactically incorrect body NLRI / Withdrawn Routes fields (§5.3 —
    /// treat-as-withdraw is impossible when the NLRI itself cannot be parsed,
    /// §3 (j)).
    ///
    /// # Examples
    ///
    /// Combine `parse_revised` with [`crate::validate::validate_update_attributes`]
    /// to get the effective RFC 7606 disposition. The last step is §5.2: an
    /// UPDATE that encodes no reachable NLRI has nothing to treat as withdrawn,
    /// so any error stronger than attribute-discard resets the session.
    ///
    /// ```rust
    /// use bytes::Bytes;
    /// use rustbgpd_wire::validate::{ErrorDisposition, validate_update_attributes};
    /// use rustbgpd_wire::{PathAttribute, UpdateMessage};
    ///
    /// fn classify_update(update: &UpdateMessage, is_ibgp: bool) -> Option<ErrorDisposition> {
    ///     let revised = match update.parse_revised(true, is_ibgp, false, &[]) {
    ///         Ok(r) => r,
    ///         Err(_) => return Some(ErrorDisposition::SessionReset),
    ///     };
    ///     let mut disposition = revised.malformed.iter().map(|m| m.disposition).max();
    ///     let attributes = &revised.update.attributes;
    ///     let has_body_nlri = !revised.update.announced.is_empty();
    ///     let has_nlri = has_body_nlri
    ///         || attributes
    ///             .iter()
    ///             .any(|a| matches!(a, PathAttribute::MpReachNlri(_)));
    ///     if let Err(err) = validate_update_attributes(attributes, has_nlri, has_body_nlri) {
    ///         disposition = disposition.max(Some(err.disposition));
    ///     }
    ///     if disposition >= Some(ErrorDisposition::TreatAsWithdraw)
    ///         && !has_body_nlri
    ///         && !update.mp_reach_encodes_nlri()
    ///     {
    ///         disposition = Some(ErrorDisposition::SessionReset);
    ///     }
    ///     disposition
    /// }
    ///
    /// // ORIGIN, AS_PATH, NEXT_HOP and 198.51.100.0/24.
    /// let attributes = [
    ///     0x40, 1, 1, 0, 0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xe9, 0x40, 3, 4, 192, 0, 2, 1,
    /// ];
    /// let mut update = UpdateMessage {
    ///     withdrawn_routes: Bytes::new(),
    ///     path_attributes: Bytes::copy_from_slice(&attributes),
    ///     nlri: Bytes::from_static(&[24, 198, 51, 100]),
    /// };
    /// assert_eq!(classify_update(&update, false), None);
    ///
    /// // A MULTI_EXIT_DISC of three bytes instead of four withdraws the route.
    /// let with_bad_med = [&attributes[..], &[0x80, 4, 3, 0, 0, 0]].concat();
    /// update.path_attributes = Bytes::from(with_bad_med.clone());
    /// assert_eq!(
    ///     classify_update(&update, false),
    ///     Some(ErrorDisposition::TreatAsWithdraw)
    /// );
    ///
    /// // The same error without an announced route resets the session.
    /// update.nlri = Bytes::new();
    /// assert_eq!(
    ///     classify_update(&update, false),
    ///     Some(ErrorDisposition::SessionReset)
    /// );
    ///
    /// // So does an MP_REACH_NLRI attribute that is present but holds no NLRI.
    /// let empty_mp_reach = [0x80, 14, 9, 0, 1, 1, 4, 192, 0, 2, 1, 0];
    /// update.path_attributes = Bytes::from([&with_bad_med[..], &empty_mp_reach].concat());
    /// assert_eq!(
    ///     classify_update(&update, false),
    ///     Some(ErrorDisposition::SessionReset)
    /// );
    /// ```
    pub fn parse_revised(
        &self,
        four_octet_as: bool,
        is_ibgp: bool,
        add_path_ipv4: bool,
        add_path_families: &[(Afi, Safi)],
    ) -> Result<RevisedParsedUpdate, DecodeError> {
        self.parse_revised_observed(four_octet_as, is_ibgp, add_path_ipv4, add_path_families)
            .map(|(parsed, _observations)| parsed)
    }

    /// Parse with RFC 7606 revised error handling and report EVPN typed-NLRI
    /// discards without changing [`RevisedParsedUpdate`]'s public shape.
    ///
    /// The observation vector is sparse, sorted by route type, and aggregates
    /// discards across `MP_REACH_NLRI` and `MP_UNREACH_NLRI`. Existing callers
    /// that do not need this diagnostic should keep using [`Self::parse_revised`].
    ///
    /// # Errors
    ///
    /// Returns the same session-reset-class errors as [`Self::parse_revised`].
    pub fn parse_revised_observed(
        &self,
        four_octet_as: bool,
        is_ibgp: bool,
        add_path_ipv4: bool,
        add_path_families: &[(Afi, Safi)],
    ) -> Result<
        (
            RevisedParsedUpdate,
            crate::evpn::EvpnNlriDiscardObservations,
        ),
        DecodeError,
    > {
        self.parse_revised_observed_with_error_context(
            four_octet_as,
            is_ibgp,
            add_path_ipv4,
            add_path_families,
        )
        .map_err(|context| context.error)
    }

    /// Decode with the same recovery and observations as [`Self::parse_revised_observed`],
    /// retaining the offending attribute type for fatal errors when known.
    ///
    /// # Errors
    ///
    /// Returns [`crate::UpdateDecodeError`] carrying the fatal decode error and,
    /// when known, the offending attribute type. Body NLRI errors have no
    /// attribute type.
    pub fn parse_revised_observed_with_error_context(
        &self,
        four_octet_as: bool,
        is_ibgp: bool,
        add_path_ipv4: bool,
        add_path_families: &[(Afi, Safi)],
    ) -> Result<
        (
            RevisedParsedUpdate,
            crate::evpn::EvpnNlriDiscardObservations,
        ),
        crate::UpdateDecodeError,
    > {
        let withdrawn = if add_path_ipv4 {
            crate::nlri::decode_nlri_addpath(&self.withdrawn_routes)?
        } else {
            crate::nlri::decode_nlri_entries(&self.withdrawn_routes)?
        };
        let (decoded, evpn_discarded) = crate::attribute::decode_path_attributes_revised_observed(
            &self.path_attributes,
            four_octet_as,
            is_ibgp,
            add_path_families,
        )?;
        let announced = if add_path_ipv4 {
            crate::nlri::decode_nlri_addpath(&self.nlri)?
        } else {
            crate::nlri::decode_nlri_entries(&self.nlri)?
        };
        // A malformed attribute that was discarded leaves junk, not a marker.
        let end_of_rib = decoded
            .malformed
            .is_empty()
            .then(|| self.end_of_rib(&decoded.attributes))
            .flatten();
        Ok((
            RevisedParsedUpdate {
                update: ParsedUpdate {
                    withdrawn,
                    attributes: decoded.attributes,
                    announced,
                    bgpls_nlri_discarded: decoded.bgpls_nlri_discarded,
                    end_of_rib,
                },
                malformed: decoded.malformed,
                coalesced_duplicates: decoded.coalesced_duplicates,
            },
            evpn_discarded,
        ))
    }
    /// Encode a complete UPDATE message (header + body) into a buffer.
    ///
    /// `max_message_len` is the negotiated maximum: 4096 normally, or 65535
    /// when Extended Messages (RFC 8654) has been negotiated.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::MessageTooLong`] if the encoded message exceeds
    /// the negotiated maximum message size.
    pub fn encode_with_limit(
        &self,
        buf: &mut impl BufMut,
        max_message_len: u16,
    ) -> Result<(), EncodeError> {
        let body_len =
            2 + self.withdrawn_routes.len() + 2 + self.path_attributes.len() + self.nlri.len();
        let total_len = HEADER_LEN + body_len;
        if total_len > usize::from(max_message_len) {
            return Err(EncodeError::MessageTooLong { size: total_len });
        }
        let header = BgpHeader {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "codec bounds or masks the value before narrowing to the protocol field width"
            )]
            length: total_len as u16,
            message_type: MessageType::Update,
        };
        header.encode(buf);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "codec bounds or masks the value before narrowing to the protocol field width"
        )]
        buf.put_u16(self.withdrawn_routes.len() as u16);
        buf.put_slice(&self.withdrawn_routes);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "codec bounds or masks the value before narrowing to the protocol field width"
        )]
        buf.put_u16(self.path_attributes.len() as u16);
        buf.put_slice(&self.path_attributes);
        buf.put_slice(&self.nlri);
        Ok(())
    }
    /// Encode using the standard 4096-byte limit.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::MessageTooLong`] if the encoded message exceeds
    /// the standard 4096-byte maximum.
    pub fn encode(&self, buf: &mut impl BufMut) -> Result<(), EncodeError> {
        self.encode_with_limit(buf, MAX_MESSAGE_LEN)
    }
    /// Build an `UpdateMessage` from structured data.
    ///
    /// Encodes NLRI, withdrawn routes, and path attributes into the raw
    /// `Bytes` fields that `encode()` expects.
    ///
    /// `four_octet_as` selects 2- or 4-octet AS encoding for `AS_PATH` and
    /// `AGGREGATOR` (deriving `AS4_PATH` / `AS4_AGGREGATOR` when needed). When
    /// `add_path` is true, 4-byte path IDs are included for body NLRI and for
    /// unicast, labeled-unicast and VPN NLRI in MP attributes; when false, only
    /// the prefix is encoded (path IDs are ignored). `FlowSpec`, EVPN, BGP-LS
    /// and RT-Constrain NLRI are always encoded without a path ID.
    ///
    /// With [`Ipv4UnicastMode::Body`], `announced` and `withdrawn` are encoded
    /// into the UPDATE body NLRI fields. With [`Ipv4UnicastMode::MpReach`],
    /// those two slices must be empty and the caller must already include the
    /// MP attributes.
    ///
    /// # Panics
    ///
    /// Panics if an attribute or NLRI value cannot be encoded. Use
    /// [`Self::try_build`] when the inputs come from an untrusted or
    /// unchecked source.
    #[must_use]
    pub fn build(
        announced: &[Ipv4NlriEntry],
        withdrawn: &[Ipv4NlriEntry],
        attributes: &[PathAttribute],
        four_octet_as: bool,
        add_path: bool,
        ipv4_unicast_mode: Ipv4UnicastMode,
    ) -> Self {
        Self::try_build(
            announced,
            withdrawn,
            attributes,
            four_octet_as,
            add_path,
            ipv4_unicast_mode,
        )
        .expect("structured UPDATE attributes must be validated before build")
    }
    /// Fallible form of [`Self::build`].
    ///
    /// Pre-existing `AS4_PATH` / `AS4_AGGREGATOR` attributes and unknown
    /// optional non-transitive attributes are not encoded; AS4 compatibility
    /// attributes are derived from `AS_PATH` / `AGGREGATOR` when needed.
    ///
    /// `try_build` encodes all supplied prefixes into one `UpdateMessage`
    /// without enforcing the session's `max_message_len`; check
    /// [`Self::encoded_len`] and split large prefix lists across multiple
    /// messages before calling [`Self::encode_with_limit`]. With
    /// [`Ipv4UnicastMode::MpReach`], non-empty `announced` or `withdrawn`
    /// slices return [`EncodeError::ValueOutOfRange`].
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError`] if any structured path attribute or NLRI prefix
    /// contains a value that cannot be represented on the wire.
    pub fn try_build(
        announced: &[Ipv4NlriEntry],
        withdrawn: &[Ipv4NlriEntry],
        attributes: &[PathAttribute],
        four_octet_as: bool,
        add_path: bool,
        ipv4_unicast_mode: Ipv4UnicastMode,
    ) -> Result<Self, EncodeError> {
        Self::try_build_from_attribute_iter(
            announced,
            withdrawn,
            attributes.iter(),
            four_octet_as,
            add_path,
            ipv4_unicast_mode,
        )
    }

    /// Build an `UpdateMessage` from a single-pass iterator of borrowed path
    /// attributes without first materializing a temporary attribute vector.
    ///
    /// Attribute order, filtering, and AS4 derivation match
    /// [`Self::try_build`], including that method's handling of the
    /// `announced` and `withdrawn` slices in [`Ipv4UnicastMode::MpReach`].
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError`] under the same conditions as [`Self::try_build`].
    pub fn try_build_from_attribute_iter<'a>(
        announced: &[Ipv4NlriEntry],
        withdrawn: &[Ipv4NlriEntry],
        attributes: impl IntoIterator<Item = &'a PathAttribute>,
        four_octet_as: bool,
        add_path: bool,
        ipv4_unicast_mode: Ipv4UnicastMode,
    ) -> Result<Self, EncodeError> {
        Self::build_with_usage(
            announced,
            withdrawn,
            attributes,
            four_octet_as,
            add_path,
            ipv4_unicast_mode,
            crate::attribute::AttributeUse::Advertise,
        )
    }

    /// Build a monitoring announcement without setting Partial on unknown
    /// transitive attributes. Never use this to advertise routes to a peer.
    /// IPv4 body NLRI go in `announced`; MP NLRI go in the attributes.
    ///
    /// # Errors
    /// Returns the same encoding errors as [`Self::try_build`].
    pub fn try_build_monitoring_announcement<'a>(
        announced: &[Ipv4NlriEntry],
        attributes: impl IntoIterator<Item = &'a PathAttribute>,
        four_octet_as: bool,
        add_path: bool,
    ) -> Result<Self, EncodeError> {
        Self::build_with_usage(
            announced,
            &[],
            attributes,
            four_octet_as,
            add_path,
            Ipv4UnicastMode::Body,
            crate::attribute::AttributeUse::Monitor,
        )
    }

    fn build_with_usage<'a>(
        announced: &[Ipv4NlriEntry],
        withdrawn: &[Ipv4NlriEntry],
        attributes: impl IntoIterator<Item = &'a PathAttribute>,
        four_octet_as: bool,
        add_path: bool,
        ipv4_unicast_mode: Ipv4UnicastMode,
        usage: crate::attribute::AttributeUse,
    ) -> Result<Self, EncodeError> {
        if matches!(ipv4_unicast_mode, Ipv4UnicastMode::MpReach)
            && (!announced.is_empty() || !withdrawn.is_empty())
        {
            return Err(EncodeError::ValueOutOfRange {
                field: "Ipv4UnicastMode::MpReach body NLRI",
                value: (announced.len() + withdrawn.len()).to_string(),
            });
        }
        let mut withdrawn_buf = Vec::new();
        if matches!(ipv4_unicast_mode, Ipv4UnicastMode::Body) {
            crate::nlri::try_encode_ipv4_entries(withdrawn, add_path, &mut withdrawn_buf)?;
        }
        let mut attrs_buf = Vec::new();
        crate::attribute::encode_path_attributes_iter(
            attributes,
            &mut attrs_buf,
            four_octet_as,
            add_path,
            usage,
        )?;
        let mut nlri_buf = Vec::new();
        if matches!(ipv4_unicast_mode, Ipv4UnicastMode::Body) {
            crate::nlri::try_encode_ipv4_entries(announced, add_path, &mut nlri_buf)?;
        }
        Ok(Self {
            withdrawn_routes: Bytes::from(withdrawn_buf),
            path_attributes: Bytes::from(attrs_buf),
            nlri: Bytes::from(nlri_buf),
        })
    }
    /// Whether the `MP_REACH_NLRI` attribute encodes any NLRI. `false` without
    /// that attribute.
    ///
    /// This looks at the encoded bytes, because an `MP_REACH_NLRI` attribute can
    /// hold no NLRI, and the decoder can drop NLRI it does not support. With an
    /// empty NLRI field, `false` means that the UPDATE encodes no reachable NLRI
    /// (RFC 7606 §5.2).
    #[must_use]
    pub fn mp_reach_encodes_nlri(&self) -> bool {
        crate::attribute::mp_reach_has_nlri(&self.path_attributes)
    }
    /// Total encoded size in bytes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        HEADER_LEN
            + 2
            + self.withdrawn_routes.len()
            + 2
            + self.path_attributes.len()
            + self.nlri.len()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::MAX_MESSAGE_LEN;
    use crate::{Ipv4Prefix, NlriEntry, Prefix};
    use bytes::BytesMut;
    #[test]
    fn decode_minimal_update() {
        // withdrawn_len=0, attrs_len=0, no NLRI
        let body: &[u8] = &[0, 0, 0, 0];
        let mut buf = Bytes::copy_from_slice(body);
        let msg = UpdateMessage::decode(&mut buf, 4).unwrap();
        assert!(msg.withdrawn_routes.is_empty());
        assert!(msg.path_attributes.is_empty());
        assert!(msg.nlri.is_empty());
    }
    #[test]
    fn decode_with_withdrawn_routes() {
        // withdrawn_len=3, withdrawn=[0x18, 0x0A, 0x00] (10.0.0.0/24), attrs_len=0
        let body: &[u8] = &[0, 3, 0x18, 0x0A, 0x00, 0, 0];
        let mut buf = Bytes::copy_from_slice(body);
        let msg = UpdateMessage::decode(&mut buf, 7).unwrap();
        assert_eq!(msg.withdrawn_routes.as_ref(), &[0x18, 0x0A, 0x00]);
        assert!(msg.path_attributes.is_empty());
        assert!(msg.nlri.is_empty());
    }
    #[test]
    fn decode_with_all_sections() {
        let mut body = BytesMut::new();
        body.put_u16(2); // withdrawn_len
        body.put_slice(&[0x10, 0x0A]); // withdrawn
        body.put_u16(3); // attrs_len
        body.put_slice(&[0x40, 0x01, 0x00]); // attrs (fake)
        body.put_slice(&[0x18, 0xC0, 0xA8]); // NLRI (fake)
        let total = body.len();
        let mut buf = body.freeze();
        let msg = UpdateMessage::decode(&mut buf, total).unwrap();
        assert_eq!(msg.withdrawn_routes.len(), 2);
        assert_eq!(msg.path_attributes.len(), 3);
        assert_eq!(msg.nlri.len(), 3);
    }
    #[test]
    fn rfc_rule_invalid_withdrawal_is_fatal_even_with_valid_announcement() {
        for bad in [&[33, 192, 0, 2, 1, 0][..], &[24, 192, 0]] {
            let mut body = BytesMut::new();
            body.put_u16(u16::try_from(bad.len()).unwrap());
            body.put_slice(bad);
            body.put_u16(20);
            body.put_slice(&[0x40, 1, 1, 0, 0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xea]);
            body.put_slice(&[0x40, 3, 4, 10, 0, 0, 2]);
            body.put_slice(&[24, 203, 0, 113]);
            let len = body.len();
            let msg = UpdateMessage::decode(&mut body, len).unwrap();
            let error = msg.parse_revised(true, false, false, &[]).unwrap_err();
            let (code, subcode, _) = error.to_notification();
            assert_eq!((code.as_u8(), subcode), (3, 10));
        }
    }

    #[test]
    fn rfc_rule_ignore_unused_prefix_bits_in_both_ipv4_sections() {
        for tail in [112, 119] {
            let msg = UpdateMessage {
                withdrawn_routes: Bytes::from(vec![21, 192, 0, tail]),
                path_attributes: Bytes::new(),
                nlri: Bytes::from(vec![21, 203, 0, tail]),
            };
            let parsed = msg.parse_revised(true, false, false, &[]).unwrap().update;
            let key = |first| Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(std::net::Ipv4Addr::new(first, 0, 112, 0), 21),
            };
            assert_eq!(parsed.withdrawn, [key(192)]);
            assert_eq!(parsed.announced, [key(203)]);
        }
    }

    #[test]
    fn rfc_rule_malformed_origin_and_as_segments_are_treat_as_withdraw() {
        const MALFORMED: [&[u8]; 3] = [
            &[0x40, 1, 2, 0, 0],
            &[0x40, 2, 6, 5, 1, 0, 0, 0xfd, 0xea],
            &[0x40, 2, 7, 2, 1, 0, 0, 0xfd, 0xea, 2],
        ];
        for attr in MALFORMED {
            let msg = UpdateMessage {
                withdrawn_routes: Bytes::new(),
                path_attributes: Bytes::from_static(attr),
                nlri: Bytes::from_static(&[24, 203, 0, 113]),
            };
            let parsed = msg.parse_revised(true, false, false, &[]).unwrap();
            let [error] = parsed.malformed.as_slice() else {
                panic!("expected one malformation for {attr:?}");
            };
            assert_eq!(error.type_code, attr[1]);
            assert_eq!(error.disposition, crate::ErrorDisposition::TreatAsWithdraw);
        }
    }

    #[test]
    fn rfc_rule_legacy_aggregator_discard_preserves_announcement() {
        let msg = UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from_static(&[
                0x40, 1, 1, 0, 0x40, 2, 4, 2, 1, 0xfd, 0xea, 0x40, 3, 4, 10, 0, 0, 2, 0xc0, 7, 8,
                0, 0, 0xfd, 0xea, 10, 0, 0, 2,
            ]),
            nlri: Bytes::from_static(&[24, 203, 0, 113]),
        };
        let parsed = msg.parse_revised(false, false, false, &[]).unwrap();
        let [error] = parsed.malformed.as_slice() else {
            panic!("only the eight-byte AGGREGATOR is malformed");
        };
        assert_eq!(error.type_code, 7);
        assert_eq!(error.disposition, crate::ErrorDisposition::AttributeDiscard);
        let update = parsed.update;
        assert!(!update.attributes.iter().any(|a| a.type_code() == 7));
        crate::validate::validate_update_attributes(&update.attributes, true, true).unwrap();
        assert_eq!(
            update.announced,
            [Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(std::net::Ipv4Addr::new(203, 0, 113, 0), 24),
            }]
        );
    }

    #[test]
    fn rfc_rule_unknown_extended_community_is_preserved() {
        let msg = UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from_static(&[0xc0, 16, 8, 0x37, 0xad, 1, 2, 3, 4, 5, 6]),
            nlri: Bytes::new(),
        };
        let parsed = msg.parse_revised(true, false, false, &[]).unwrap();
        assert_eq!(parsed.malformed, []);
        assert_eq!(
            parsed.update.attributes,
            [PathAttribute::ExtendedCommunities(vec![
                crate::ExtendedCommunity::new(0x37ad_0102_0304_0506)
            ])]
        );
    }

    #[test]
    fn reject_withdrawn_overflow() {
        // withdrawn_len=100, but body is only 6 bytes
        let body: &[u8] = &[0, 100, 0, 0, 0, 0];
        let mut buf = Bytes::copy_from_slice(body);
        assert!(matches!(
            UpdateMessage::decode(&mut buf, 6),
            Err(DecodeError::UpdateLengthMismatch { .. })
        ));
    }
    #[test]
    fn reject_attrs_overflow() {
        // withdrawn_len=0, attrs_len=100, but body is only 4 bytes
        let body: &[u8] = &[0, 0, 0, 100];
        let mut buf = Bytes::copy_from_slice(body);
        assert!(matches!(
            UpdateMessage::decode(&mut buf, 4),
            Err(DecodeError::UpdateLengthMismatch { .. })
        ));
    }
    #[test]
    fn decode_rejects_short_body_and_missing_attr_length_room() {
        let mut short = Bytes::copy_from_slice(&[0, 0, 0]);
        let err = UpdateMessage::decode(&mut short, 3).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateLengthMismatch { ref detail }
                if detail == "body too short: 3 bytes (need at least 4)"
        ));

        // withdrawn_len=4 fills the 6-byte body, leaving no room for attrs_len.
        let mut no_attr_len = Bytes::copy_from_slice(&[0, 4, 1, 2, 3, 4]);
        let err = UpdateMessage::decode(&mut no_attr_len, 6).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateLengthMismatch { ref detail }
                if detail
                    == "no room for path attributes length after 4 bytes of withdrawn routes"
        ));
    }
    #[test]
    fn encode_decode_roundtrip() {
        let original = UpdateMessage {
            withdrawn_routes: Bytes::from_static(&[0x18, 0x0A, 0x00]),
            path_attributes: Bytes::from_static(&[0x40, 0x01, 0x00]),
            nlri: Bytes::from_static(&[0x18, 0xC0, 0xA8]),
        };
        let mut encoded = BytesMut::with_capacity(original.encoded_len());
        original.encode(&mut encoded).unwrap();
        let mut bytes = encoded.freeze();
        let header = BgpHeader::decode(&mut bytes, MAX_MESSAGE_LEN).unwrap();
        assert_eq!(header.message_type, MessageType::Update);
        let body_len = usize::from(header.length) - HEADER_LEN;
        let decoded = UpdateMessage::decode(&mut bytes, body_len).unwrap();
        assert_eq!(original, decoded);
    }
    /// Helper to create an `Ipv4NlriEntry` with `path_id=0`.
    fn entry(prefix: Ipv4Prefix) -> Ipv4NlriEntry {
        Ipv4NlriEntry { path_id: 0, prefix }
    }
    #[test]
    fn build_roundtrip() {
        use crate::attribute::{AsPath, AsPathSegment, Origin};
        let announced = vec![
            entry(Ipv4Prefix::new(std::net::Ipv4Addr::new(10, 0, 0, 0), 24)),
            entry(Ipv4Prefix::new(std::net::Ipv4Addr::new(192, 168, 1, 0), 24)),
        ];
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::NextHop(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        ];
        let msg = UpdateMessage::build(&announced, &[], &attrs, true, false, Ipv4UnicastMode::Body);
        let parsed = msg.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced, announced);
        assert_eq!(parsed.withdrawn.len(), 0);
        assert_eq!(parsed.attributes, attrs);
    }
    #[test]
    fn ipv4_mp_reach_round_trips_with_an_ipv6_next_hop() {
        use crate::attribute::{AsPath, AsPathSegment, MpReachNlri, Origin};
        use std::net::{IpAddr, Ipv6Addr};
        let announced = [entry(Ipv4Prefix::new(
            std::net::Ipv4Addr::new(10, 0, 0, 0),
            24,
        ))];
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
                Afi::Ipv4,
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                vec![NlriEntry {
                    path_id: 0,
                    prefix: Prefix::V4(announced[0].prefix),
                }],
            ))),
        ];
        let msg = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach);
        assert!(msg.withdrawn_routes.is_empty());
        assert!(msg.nlri.is_empty());
        let parsed = msg.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced.len(), 0);
        let mp = parsed
            .attributes
            .iter()
            .find_map(|attr| match attr {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .unwrap();
        assert_eq!(mp.afi, Afi::Ipv4);
        assert_eq!(mp.safi, Safi::Unicast);
        assert_eq!(mp.announced.len(), 1);
        assert_eq!(mp.announced[0].prefix, Prefix::V4(announced[0].prefix));
        assert_eq!(mp.next_hop, IpAddr::V6(Ipv6Addr::LOCALHOST));
    }

    #[test]
    fn mp_reach_rejects_non_empty_body_nlri() {
        let entry = entry(Ipv4Prefix::new(
            std::net::Ipv4Addr::new(198, 51, 100, 0),
            24,
        ));
        let err_ann =
            UpdateMessage::try_build(&[entry], &[], &[], true, false, Ipv4UnicastMode::MpReach)
                .unwrap_err();
        assert_eq!(
            err_ann,
            EncodeError::ValueOutOfRange {
                field: "Ipv4UnicastMode::MpReach body NLRI",
                value: "1".to_string(),
            }
        );

        let err_wd =
            UpdateMessage::try_build(&[], &[entry], &[], true, false, Ipv4UnicastMode::MpReach)
                .unwrap_err();
        assert_eq!(
            err_wd,
            EncodeError::ValueOutOfRange {
                field: "Ipv4UnicastMode::MpReach body NLRI",
                value: "1".to_string(),
            }
        );
    }

    #[test]
    fn end_of_rib_family_detects_ipv4_and_mp_markers() {
        // 1. Empty wire UPDATE -> IPv4 unicast EoR
        let empty = UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::new(),
            nlri: Bytes::new(),
        };
        assert_eq!(
            empty.parse(true, false, &[]).unwrap().end_of_rib_family(),
            Some((Afi::Ipv4, Safi::Unicast))
        );
        assert_eq!(
            empty
                .parse_revised(true, false, false, &[])
                .unwrap()
                .update
                .end_of_rib_family(),
            Some((Afi::Ipv4, Safi::Unicast))
        );

        // 2. MP End-of-RIB for IPv6, FlowSpec, VPN FlowSpec, EVPN, RTC, BGP-LS, BGP-LS-VPN, VPNv4, Labeled
        for (afi, safi) in [
            (Afi::Ipv6, Safi::Unicast),
            (Afi::Ipv4, Safi::FlowSpec),
            (Afi::Ipv6, Safi::FlowSpec),
            (Afi::Ipv4, Safi::FlowSpecVpn),
            (Afi::L2Vpn, Safi::Evpn),
            (Afi::Ipv4, Safi::RtConstrain),
            (Afi::BgpLs, Safi::BgpLs),
            (Afi::BgpLs, Safi::BgpLsVpn),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
        ] {
            let afi_be = (afi as u16).to_be_bytes();
            let wire = UpdateMessage {
                withdrawn_routes: Bytes::new(),
                path_attributes: Bytes::copy_from_slice(&[
                    0x80, 15, 3, afi_be[0], afi_be[1], safi as u8,
                ]),
                nlri: Bytes::new(),
            };
            assert_eq!(
                wire.parse(true, false, &[]).unwrap().end_of_rib_family(),
                Some((afi, safi)),
                "parse EoR for ({afi:?}, {safi:?})"
            );
            assert_eq!(
                wire.parse_revised(true, false, false, &[])
                    .unwrap()
                    .update
                    .end_of_rib_family(),
                Some((afi, safi)),
                "parse_revised EoR for ({afi:?}, {safi:?})"
            );
        }

        // 3. MP EoR with ignored unknown optional non-transitive attr + extended-length MP_UNREACH
        let mp_with_unknown = UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from_static(&[
                0x80, 254, 2, 0xaa, 0xbb, 0x90, 15, 0, 3, 0, 2, 1,
            ]),
            nlri: Bytes::new(),
        };
        assert_eq!(
            mp_with_unknown
                .parse_revised(true, false, false, &[])
                .unwrap()
                .update
                .end_of_rib_family(),
            Some((Afi::Ipv6, Safi::Unicast))
        );
    }

    #[test]
    fn end_of_rib_family_is_none_unless_the_received_bytes_are_a_marker() {
        // Name, withdrawn routes, path attributes, and how many attributes
        // and withdrawn VPN FlowSpec rules they decode to.
        type Case<'a> = (&'a str, &'a [u8], &'a [u8], usize, usize);
        let cases: &[Case] = &[
            (
                "ignored optional non-transitive attribute",
                &[],
                &[0x80, 254, 2, 0xaa, 0xbb],
                0,
                0,
            ),
            (
                "discarded AGGREGATOR",
                &[],
                &[0xc0, 7, 5, 1, 2, 3, 4, 5],
                0,
                0,
            ),
            (
                "discarded AGGREGATOR before an empty MP_UNREACH_NLRI",
                &[],
                &[0xc0, 7, 5, 1, 2, 3, 4, 5, 0x80, 15, 3, 0, 2, 1],
                1,
                0,
            ),
            (
                "body withdrawal with an empty MP_UNREACH_NLRI",
                &[8, 10],
                &[0x80, 15, 3, 0, 2, 1],
                1,
                0,
            ),
            (
                "MP_UNREACH_NLRI for IPv4 unicast",
                &[],
                &[0x80, 15, 3, 0, 1, 1],
                1,
                0,
            ),
            (
                "ORIGIN before an empty MP_UNREACH_NLRI",
                &[],
                &[0x40, 1, 1, 0, 0x80, 15, 3, 0, 2, 1],
                2,
                0,
            ),
            (
                "EVPN withdrawal of unsupported type 99",
                &[],
                &[0x80, 15, 7, 0, 25, 70, 99, 2, 0, 0],
                1,
                0,
            ),
            (
                // A Node NLRI whose descriptor repeats the AS sub-TLV.
                "BGP-LS withdrawal with a noncanonical descriptor",
                &[],
                &[
                    0x80, 15, 36, 0x40, 0x04, 71, 0, 1, 0, 29, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                    16, 2, 0, 0, 4, 0, 0, 0, 1, 2, 0, 0, 4, 0, 0, 0, 2,
                ],
                1,
                0,
            ),
            (
                // RD 0:0:1, destination prefix 10.0.0.0/8.
                "VPN FlowSpec withdrawal",
                &[],
                &[
                    0x80, 15, 15, 0, 1, 134, 11, 0, 0, 0, 0, 0, 0, 0, 1, 1, 8, 10,
                ],
                1,
                1,
            ),
        ];
        for &(name, withdrawn, attributes, decoded, vpn_flowspec) in cases {
            let wire = UpdateMessage {
                withdrawn_routes: Bytes::copy_from_slice(withdrawn),
                path_attributes: Bytes::copy_from_slice(attributes),
                nlri: Bytes::new(),
            };
            let mut parsed = wire.parse_revised(true, false, false, &[]).unwrap().update;
            assert_eq!(parsed.attributes.len(), decoded, "{name}");
            let rules = parsed.attributes.iter().map(|attr| match attr {
                PathAttribute::MpUnreachNlri(mp) => mp.vpn_flowspec_withdrawn.len(),
                _ => 0,
            });
            assert_eq!(rules.sum::<usize>(), vpn_flowspec, "{name}");
            assert_eq!(parsed.end_of_rib_family(), None, "{name}");
            if let Ok(parsed) = wire.parse(true, false, &[]) {
                assert_eq!(parsed.end_of_rib_family(), None, "{name}");
            }
            // Removing what was decoded does not make a marker.
            parsed.attributes.clear();
            parsed.withdrawn.clear();
            assert_eq!(parsed.end_of_rib_family(), None, "{name}");
        }
        assert_eq!(ParsedUpdate::default().end_of_rib_family(), None);
    }

    #[test]
    fn mp_unicast_constructors_round_trip() {
        use std::net::{IpAddr, Ipv6Addr};
        let nh = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        let pfx = NlriEntry {
            path_id: 0,
            prefix: Prefix::V6(crate::Ipv6Prefix::new(
                "2001:db8:1::".parse::<Ipv6Addr>().unwrap(),
                48,
            )),
        };
        let reach = crate::MpReachNlri::unicast(Afi::Ipv6, nh, vec![pfx]);
        let unreach = crate::MpUnreachNlri::unicast(Afi::Ipv6, vec![pfx]);

        let msg = UpdateMessage::try_build(
            &[],
            &[],
            &[
                PathAttribute::Origin(crate::Origin::Igp),
                PathAttribute::AsPath(crate::AsPath { segments: vec![] }),
                PathAttribute::MpReachNlri(Box::new(reach.clone())),
                PathAttribute::MpUnreachNlri(Box::new(unreach.clone())),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        )
        .unwrap();
        let parsed = msg.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.end_of_rib_family(), None);
        assert!(
            parsed
                .attributes
                .contains(&PathAttribute::MpReachNlri(Box::new(reach)))
        );
        assert!(
            parsed
                .attributes
                .contains(&PathAttribute::MpUnreachNlri(Box::new(unreach)))
        );
    }
    #[test]
    fn build_withdrawal_only() {
        let withdrawn = vec![entry(Ipv4Prefix::new(
            std::net::Ipv4Addr::new(10, 0, 0, 0),
            24,
        ))];
        let msg = UpdateMessage::build(&[], &withdrawn, &[], true, false, Ipv4UnicastMode::Body);
        let parsed = msg.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced.len(), 0);
        assert_eq!(parsed.withdrawn, withdrawn);
        assert_eq!(parsed.attributes.len(), 0);
    }
    #[test]
    fn build_announce_only() {
        use crate::attribute::Origin;
        let announced = vec![entry(Ipv4Prefix::new(
            std::net::Ipv4Addr::new(10, 1, 0, 0),
            16,
        ))];
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::NextHop(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        ];
        let msg = UpdateMessage::build(&announced, &[], &attrs, true, false, Ipv4UnicastMode::Body);
        // Verify it encodes and decodes properly
        let mut encoded = BytesMut::with_capacity(msg.encoded_len());
        msg.encode(&mut encoded).unwrap();
        let mut bytes = encoded.freeze();
        let header = BgpHeader::decode(&mut bytes, MAX_MESSAGE_LEN).unwrap();
        let body_len = usize::from(header.length) - HEADER_LEN;
        let decoded = UpdateMessage::decode(&mut bytes, body_len).unwrap();
        let parsed = decoded.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced, announced);
        assert_eq!(parsed.attributes, attrs);
    }
    #[test]
    fn build_mixed() {
        use crate::attribute::Origin;
        let announced = [entry(Ipv4Prefix::new(
            std::net::Ipv4Addr::new(10, 0, 0, 0),
            24,
        ))];
        let withdrawn = vec![entry(Ipv4Prefix::new(
            std::net::Ipv4Addr::new(172, 16, 0, 0),
            16,
        ))];
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::NextHop(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        ];
        let msg = UpdateMessage::build(
            &announced,
            &withdrawn,
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        );
        let parsed = msg.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced, announced);
        assert_eq!(parsed.withdrawn, withdrawn);
        assert_eq!(parsed.attributes, attrs);
    }
    #[test]
    fn build_roundtrip_with_add_path() {
        use crate::attribute::{AsPath, AsPathSegment, Origin};
        let announced = vec![
            Ipv4NlriEntry {
                path_id: 1,
                prefix: Ipv4Prefix::new(std::net::Ipv4Addr::new(10, 0, 0, 0), 24),
            },
            Ipv4NlriEntry {
                path_id: 2,
                prefix: Ipv4Prefix::new(std::net::Ipv4Addr::new(10, 0, 0, 0), 24),
            },
        ];
        let withdrawn = vec![Ipv4NlriEntry {
            path_id: 3,
            prefix: Ipv4Prefix::new(std::net::Ipv4Addr::new(192, 168, 0, 0), 16),
        }];
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::NextHop(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        ];
        let msg = UpdateMessage::build(
            &announced,
            &withdrawn,
            &attrs,
            true,
            true,
            Ipv4UnicastMode::Body,
        );
        let parsed = msg.parse(true, true, &[]).unwrap();
        assert_eq!(parsed.announced, announced);
        assert_eq!(parsed.withdrawn, withdrawn);
        assert_eq!(parsed.attributes, attrs);
    }

    fn assert_slice_iterator_build_equivalent(
        announced: &[Ipv4NlriEntry],
        withdrawn: &[Ipv4NlriEntry],
        attributes: &[PathAttribute],
        four_octet_as: bool,
        add_path: bool,
        mode: Ipv4UnicastMode,
    ) {
        let slice = UpdateMessage::try_build(
            announced,
            withdrawn,
            attributes,
            four_octet_as,
            add_path,
            mode,
        );
        let iter = UpdateMessage::try_build_from_attribute_iter(
            announced,
            withdrawn,
            attributes.iter(),
            four_octet_as,
            add_path,
            mode,
        );
        assert_eq!(iter, slice);
        if let (Ok(slice), Ok(iter)) = (&slice, &iter) {
            assert_eq!(iter.withdrawn_routes, slice.withdrawn_routes);
            assert_eq!(iter.path_attributes, slice.path_attributes);
            assert_eq!(iter.nlri, slice.nlri);
            assert_eq!(iter.encoded_len(), slice.encoded_len());
            let mut slice_wire = BytesMut::new();
            let mut iter_wire = BytesMut::new();
            slice.encode_with_limit(&mut slice_wire, 65_535).unwrap();
            iter.encode_with_limit(&mut iter_wire, 65_535).unwrap();
            assert_eq!(iter_wire, slice_wire);
        }
    }

    fn update_digest(message: &UpdateMessage) -> u64 {
        let mut wire = BytesMut::new();
        message.encode_with_limit(&mut wire, 65_535).unwrap();
        wire.iter().fold(0xcbf2_9ce4_8422_2325_u64, |digest, byte| {
            (digest ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
        })
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one matrix pins rich bytes, decoding, sidecars, Add-Path, and both ASN widths"
    )]
    fn attribute_iterator_build_matches_slice_bytes_order_and_filtering() {
        use crate::attribute::{
            Aggregator, AsPath, AsPathSegment, ExtendedCommunity, LargeCommunity, Origin,
            RawAttribute,
        };
        let announced = [Ipv4NlriEntry {
            path_id: 0x0102_0304,
            prefix: Ipv4Prefix::new(std::net::Ipv4Addr::new(203, 0, 113, 0), 24),
        }];
        let withdrawn = [Ipv4NlriEntry {
            path_id: 0x0506_0708,
            prefix: Ipv4Prefix::new(std::net::Ipv4Addr::new(198, 51, 100, 0), 24),
        }];
        let rich = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65_000, 70_000])],
            }),
            PathAttribute::NextHop(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            PathAttribute::Aggregator(Aggregator {
                asn: 70_000,
                router_id: std::net::Ipv4Addr::new(192, 0, 2, 2),
                partial: false,
            }),
            PathAttribute::Communities(vec![0xFDE8_0001, 0xFDE8_0002]),
            PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(7)]),
            PathAttribute::LargeCommunities(vec![LargeCommunity::new(65_000, 1, 2)]),
            PathAttribute::ClusterList(vec![std::net::Ipv4Addr::new(192, 0, 2, 3)]),
            PathAttribute::Unknown(RawAttribute {
                flags: 0xC0,
                type_code: 99,
                data: Bytes::from_static(&[1, 2, 3, 4]),
            }),
            // Derived compatibility sidecars must be filtered identically.
            PathAttribute::Unknown(RawAttribute {
                flags: 0xC0,
                type_code: crate::constants::attr_type::AS4_PATH,
                data: Bytes::from_static(&[9, 9]),
            }),
        ];
        for four_octet_as in [true, false] {
            for add_path in [true, false] {
                assert_slice_iterator_build_equivalent(
                    &announced,
                    &withdrawn,
                    &rich,
                    four_octet_as,
                    add_path,
                    Ipv4UnicastMode::Body,
                );
            }
        }
        let mut golden_digests = Vec::new();
        let mut golden_lengths = Vec::new();
        for four_octet_as in [true, false] {
            for add_path in [true, false] {
                let message = UpdateMessage::try_build_from_attribute_iter(
                    &announced,
                    &withdrawn,
                    rich.iter(),
                    four_octet_as,
                    add_path,
                    Ipv4UnicastMode::Body,
                )
                .unwrap();
                golden_digests.push(update_digest(&message));
                golden_lengths.push(message.encoded_len());
            }
        }
        assert_eq!(
            golden_digests,
            [
                0x08ab_9317_1bca_ea81,
                0x55b2_88d2_e7b8_b161,
                0x6b55_d07f_52e8_7e83,
                0x1f42_d453_dc4e_1353,
            ],
            "rich 4/2-octet and Add-Path wire bytes must match the pre-change oracle"
        );
        assert_eq!(
            golden_lengths,
            [125, 117, 143, 135],
            "rich 4/2-octet and Add-Path lengths must match the pre-change oracle"
        );
        let parsed = UpdateMessage::try_build_from_attribute_iter(
            &announced,
            &withdrawn,
            rich.iter(),
            true,
            true,
            Ipv4UnicastMode::Body,
        )
        .unwrap()
        .parse(true, true, &[])
        .unwrap();
        assert_eq!(parsed.announced, announced);
        assert_eq!(parsed.withdrawn, withdrawn);
        assert_eq!(
            parsed
                .attributes
                .iter()
                .map(PathAttribute::type_code)
                .collect::<Vec<_>>(),
            rich[..9]
                .iter()
                .map(PathAttribute::type_code)
                .collect::<Vec<_>>(),
            "golden decode must preserve semantic attribute order while filtering the sidecar"
        );
        assert_slice_iterator_build_equivalent(
            &announced,
            &withdrawn,
            &[],
            true,
            true,
            Ipv4UnicastMode::Body,
        );
    }

    #[test]
    fn attribute_iterator_build_preserves_as_set_error() {
        use crate::attribute::{AsPath, AsPathSegment};
        let attributes = [PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSet(vec![65_000, 65_001])],
        })];
        assert_slice_iterator_build_equivalent(
            &[],
            &[],
            &attributes,
            true,
            false,
            Ipv4UnicastMode::Body,
        );
    }

    #[test]
    fn attribute_iterator_build_preserves_oversized_flowspec_error() {
        use crate::flowspec::{FlowSpecComponent, FlowSpecRule, NumericMatch};
        use std::net::{IpAddr, Ipv4Addr};
        let mut operations = (0..2_200)
            .map(|value| NumericMatch {
                end_of_list: false,
                and_bit: value != 0,
                lt: false,
                gt: false,
                eq: true,
                value,
            })
            .collect::<Vec<_>>();
        operations.last_mut().unwrap().end_of_list = true;
        let rule = FlowSpecRule {
            components: vec![FlowSpecComponent::Port(operations)],
        };
        let attributes = [PathAttribute::MpReachNlri(Box::new(crate::MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::FlowSpec,
            next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![rule.clone()],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        }))];
        let error = UpdateMessage::try_build_from_attribute_iter(
            &[],
            &[],
            attributes.iter(),
            true,
            false,
            Ipv4UnicastMode::MpReach,
        )
        .unwrap_err();
        assert_eq!(
            error,
            EncodeError::ValueOutOfRange {
                field: "FlowSpec NLRI rule length",
                value: rule.encoded_len(Afi::Ipv4).to_string(),
            }
        );
    }
    #[test]
    fn reject_message_too_long() {
        let msg = UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from(vec![0u8; 4096]),
            nlri: Bytes::new(),
        };
        let mut buf = BytesMut::with_capacity(5000);
        assert!(matches!(
            msg.encode(&mut buf),
            Err(EncodeError::MessageTooLong { .. })
        ));
    }

    #[test]
    fn oversized_extended_update_reports_size_without_assuming_the_standard_limit() {
        let msg = UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from(vec![0; 65_515]),
            nlri: Bytes::new(),
        };
        let error = msg
            .encode_with_limit(&mut BytesMut::new(), crate::EXTENDED_MAX_MESSAGE_LEN)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "message exceeds maximum size: 65538 bytes"
        );
    }

    #[test]
    fn parse_revised_recovers_malformed_attribute_and_keeps_nlri() {
        // ORIGIN + AS_PATH + NEXT_HOP + malformed MED (length 3), one
        // announced prefix. RFC 7606: the malformed attribute is reported
        // with its disposition; the NLRI still parses.
        let mut attrs = vec![0x40, 1, 1, 0]; // ORIGIN
        attrs.extend([0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xE9]); // AS_PATH (65001)
        attrs.extend([0x40, 3, 4, 10, 0, 0, 2]); // NEXT_HOP
        attrs.extend([0x80, 4, 3, 0, 0, 1]); // MED, bad length
        let msg = UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from(attrs),
            nlri: Bytes::from_static(&[24, 203, 0, 113]),
        };
        // The strict `parse` still aborts on the same bytes.
        assert!(msg.parse(true, false, &[]).is_err());
        let revised = msg.parse_revised(true, false, false, &[]).unwrap();
        assert_eq!(revised.update.attributes.len(), 3);
        assert_eq!(revised.update.announced.len(), 1);
        assert_eq!(revised.malformed.len(), 1);
        assert_eq!(revised.malformed[0].type_code, 4);
    }
    #[test]
    fn parse_revised_still_rejects_unparseable_nlri() {
        // RFC 7606 §5.3 / §3 (j): treat-as-withdraw is impossible when the
        // NLRI field itself cannot be parsed — hard error (session reset).
        let msg = UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::new(),
            nlri: Bytes::from_static(&[33, 10, 0, 0, 0]), // prefix length 33
        };
        assert!(msg.parse_revised(true, false, false, &[]).is_err());
    }

    #[test]
    fn parse_revised_observed_aggregates_evpn_reach_and_unreach_discards() {
        let reach_value = [
            0, 25, 70, // L2VPN / EVPN
            4, 10, 0, 0, 2, // IPv4 next hop
            0, // reserved
            99, 1, 0xaa, // unsupported type 99
            42, 0, // unsupported type 42
        ];
        let unreach_value = [
            0, 25, 70, // L2VPN / EVPN
            99, 0, // second type 99 observation
            42, 1, 0xbb, // second type 42 observation
            255, 0, // one type 255 observation
        ];
        let mut attributes = Vec::new();
        attributes.extend([0x80, 14, u8::try_from(reach_value.len()).unwrap()]);
        attributes.extend(reach_value);
        attributes.extend([0x80, 15, u8::try_from(unreach_value.len()).unwrap()]);
        attributes.extend(unreach_value);
        let msg = UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from(attributes),
            nlri: Bytes::new(),
        };

        let plain = msg.parse_revised(true, false, false, &[]).unwrap();
        let (observed, observations) = msg.parse_revised_observed(true, false, false, &[]).unwrap();
        assert_eq!(observed, plain);
        assert_eq!(observations, vec![(42, 2), (99, 2), (255, 1)]);
    }

    /// Raw EVPN UPDATE carrying `nlri` in `MP_REACH_NLRI` or `MP_UNREACH_NLRI`.
    fn evpn_update(reach: bool, nlri: &[u8]) -> UpdateMessage {
        let mut value = vec![0, 25, 70]; // L2VPN / EVPN
        if reach {
            value.extend([4, 192, 0, 2, 7, 0]); // IPv4 next hop, reserved
        }
        value.extend(nlri);
        let mut attributes = vec![0x80, if reach { 14 } else { 15 }];
        attributes.push(u8::try_from(value.len()).unwrap());
        attributes.extend(value);
        UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from(attributes),
            nlri: Bytes::new(),
        }
    }

    const EVPN_RD: [u8; 8] = [0, 0, 0xfd, 0xe8, 0, 0, 0, 100]; // 65000:100

    /// Type 1 with an all-zero ESI and the given Ethernet Tag and label.
    fn zero_esi_type1(tag: [u8; 4], label: [u8; 3]) -> Vec<u8> {
        let mut nlri = vec![1, 25];
        nlri.extend(EVPN_RD);
        nlri.extend([0; 10]);
        nlri.extend(tag);
        nlri.extend(label);
        nlri
    }

    /// Type 4 with an all-zero ESI and originator 192.0.2.1.
    fn zero_esi_type4() -> Vec<u8> {
        let mut nlri = vec![4, 23];
        nlri.extend(EVPN_RD);
        nlri.extend([0; 10]);
        nlri.extend([32, 192, 0, 2, 1]);
        nlri
    }

    /// RFC 8214 §4: a single-homed VPWS per-EVI Ethernet A-D route carries
    /// ESI 0 (RFC 7432 §5). RFC 7432 §8.2.1 says only that a per-ES A-D
    /// route "is not needed" for ESI 0. Both are well-formed NLRI, so
    /// announcement and withdrawal decode without error.
    #[test]
    fn parse_revised_accepts_zero_esi_type1_announce_and_withdraw() {
        for nlri in [
            zero_esi_type1([0, 0, 0, 100], [0, 0x06, 0x41]), // per-EVI, VPWS id 100
            zero_esi_type1([0xff; 4], [0; 3]),               // per-ES (MAX-ET)
        ] {
            for reach in [true, false] {
                let msg = evpn_update(reach, &nlri);
                let parsed = msg
                    .parse_revised_observed_with_error_context(true, false, false, &[])
                    .unwrap_or_else(|context| {
                        panic!("zero-ESI Type 1 (reach={reach}) must not reset: {context:?}")
                    })
                    .0;
                assert!(parsed.malformed.is_empty(), "{:?}", parsed.malformed);
                let mp = &parsed.update.attributes[0];
                let routes = match (reach, mp) {
                    (true, PathAttribute::MpReachNlri(mp)) => &mp.evpn_announced,
                    (false, PathAttribute::MpUnreachNlri(mp)) => &mp.evpn_withdrawn,
                    other => panic!("unexpected attribute {other:?}"),
                };
                assert_eq!(routes.len(), 1);
                let mut encoded = Vec::new();
                crate::evpn::encode_evpn_nlri(routes, &mut encoded).unwrap();
                assert_eq!(encoded, nlri, "byte-identical re-encoding");
            }
        }
    }

    /// RFC 7432 §§5, 8.1.1: an Ethernet Segment route exists only for a
    /// multihomed segment, which has a non-zero ESI. The NLRI still parses
    /// (RFC 7606 §5.3), so an announcement is treat-as-withdraw for the whole
    /// UPDATE (RFC 7606 §2, §3 (j)), never a session reset. A withdrawal of
    /// the same key is accepted.
    #[test]
    fn parse_revised_zero_esi_type4_is_treat_as_withdraw() {
        let sibling = zero_esi_type1([0, 0, 0, 100], [0, 0x06, 0x41]);
        let nlri = [zero_esi_type4(), sibling].concat();
        let parsed = evpn_update(true, &nlri)
            .parse_revised(true, false, false, &[])
            .expect("zero-ESI Type 4 must not be session-reset");
        assert_eq!(parsed.malformed.len(), 1);
        assert_eq!(parsed.malformed[0].type_code, 14);
        assert_eq!(
            parsed.malformed[0].disposition,
            crate::ErrorDisposition::TreatAsWithdraw
        );
        // Both keys stay extractable for UPDATE-wide withdrawal.
        let PathAttribute::MpReachNlri(mp) = &parsed.update.attributes[0] else {
            panic!("MP_REACH retained");
        };
        assert_eq!(mp.evpn_announced.len(), 2);

        let parsed = evpn_update(false, &zero_esi_type4())
            .parse_revised(true, false, false, &[])
            .expect("zero-ESI Type 4 withdrawal must decode");
        assert_eq!(parsed.malformed, Vec::new());
        let PathAttribute::MpUnreachNlri(mp) = &parsed.update.attributes[0] else {
            panic!("MP_UNREACH retained");
        };
        assert_eq!(mp.evpn_withdrawn.len(), 1);
    }

    /// Type 2 for MAC 00:11:22:33:44:55, tag 100, no IP, with the given MAC
    /// Address Length.
    fn type2(mac_len: u8) -> Vec<u8> {
        let mut nlri = vec![2, 33];
        nlri.extend(EVPN_RD);
        nlri.extend([0; 10]);
        nlri.extend([0, 0, 0, 100, mac_len, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        nlri.extend([0, 0, 0x06, 0x41]); // IP length 0, label1
        nlri
    }

    /// RFC 9135 §9.1.1: a Type 2 with MAC Address Length 0 is
    /// treat-as-withdraw. RFC 7432 §7.2 includes the MAC Address Length in
    /// the route key, so the route is dropped rather than keyed as the
    /// 48-bit route for the same MAC: an announcement withdraws only its
    /// well-formed siblings, and a withdrawal removes only its siblings.
    /// Neither is session-reset. The strict `parse` decoder still rejects
    /// it.
    #[test]
    fn parse_revised_zero_length_mac_type2_never_aliases_the_48_bit_key() {
        let sibling = zero_esi_type1([0, 0, 0, 100], [0, 0x06, 0x41]);
        let nlri = [type2(0), sibling.clone()].concat();
        let expected = crate::evpn::decode_evpn_nlri(&sibling).unwrap();

        let msg = evpn_update(true, &nlri);
        assert!(msg.parse(true, false, &[]).is_err());
        let parsed = msg
            .parse_revised(true, false, false, &[])
            .expect("zero-length MAC must not be session-reset");
        assert_eq!(parsed.malformed.len(), 1);
        assert_eq!(parsed.malformed[0].type_code, 14);
        assert_eq!(
            parsed.malformed[0].disposition,
            crate::ErrorDisposition::TreatAsWithdraw
        );
        let PathAttribute::MpReachNlri(mp) = &parsed.update.attributes[0] else {
            panic!("MP_REACH retained");
        };
        assert_eq!(mp.evpn_announced, expected);

        let parsed = evpn_update(false, &nlri)
            .parse_revised(true, false, false, &[])
            .expect("zero-length MAC withdrawal must not be session-reset");
        assert_eq!(parsed.malformed, Vec::new());
        let PathAttribute::MpUnreachNlri(mp) = &parsed.update.attributes[0] else {
            panic!("MP_UNREACH retained");
        };
        assert_eq!(mp.evpn_withdrawn, expected);

        // The same route with MAC Address Length 48 is accepted.
        let parsed = evpn_update(true, &type2(48))
            .parse_revised(true, false, false, &[])
            .unwrap();
        assert_eq!(parsed.malformed, Vec::new());
    }

    /// RFC 9136 §3.2: a Type 5 with a non-zero ESI and a non-zero GW IP
    /// "SHOULD be treat as withdraw". The route stays extractable for the
    /// UPDATE-wide withdrawal; its withdrawal decodes normally.
    #[test]
    fn parse_revised_type5_esi_and_gateway_is_treat_as_withdraw() {
        let mut type5 = vec![5, 34];
        type5.extend(EVPN_RD);
        type5.extend([1, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // ESI
        type5.extend([0, 0, 0, 0, 24, 10, 0, 0, 0]); // tag 0, 10.0.0.0/24
        type5.extend([192, 0, 2, 1, 0, 0x06, 0x41]); // GW IP, label
        let parsed = evpn_update(true, &type5)
            .parse_revised(true, false, false, &[])
            .expect("ESI + gateway Type 5 must not be session-reset");
        assert_eq!(parsed.malformed.len(), 1);
        assert_eq!(
            parsed.malformed[0].disposition,
            crate::ErrorDisposition::TreatAsWithdraw
        );
        let PathAttribute::MpReachNlri(mp) = &parsed.update.attributes[0] else {
            panic!("MP_REACH retained");
        };
        assert_eq!(mp.evpn_announced.len(), 1);

        let parsed = evpn_update(false, &type5)
            .parse_revised(true, false, false, &[])
            .unwrap();
        assert_eq!(parsed.malformed, Vec::new());

        // Either Overlay Index alone is valid.
        for (offset, len) in [(10, 10), (29, 4)] {
            let mut one = type5.clone();
            one[offset..offset + len].fill(0);
            let parsed = evpn_update(true, &one)
                .parse_revised(true, false, false, &[])
                .unwrap();
            assert_eq!(parsed.malformed, Vec::new());
        }
    }

    /// RFC 9136 §3.2: "A route where ESI, GW IP, MAC, and Label are all zero
    /// at the same time SHOULD be treat as withdraw", where MAC is the EVPN
    /// Router's MAC Extended Community (type 0x06, subtype 0x03). Absent, or
    /// present with an all-zero MAC (as FRR reads it), counts as zero; the
    /// community may precede or follow `MP_REACH_NLRI`. A non-zero Router's
    /// MAC or any non-zero label octet (a VNI per RFC 8365) is accepted, and
    /// a withdrawal decodes normally. Both address families.
    ///
    /// RFC 9136 Table 1 note: "The route MUST be treat as withdraw in case of
    /// an invalid MAC address", such as a broadcast or multicast Router's
    /// MAC. That applies to every Type 5 announcement, whatever its ESI, GW
    /// IP and label; a unicast MAC, globally or locally administered, is
    /// accepted. Only the first Router's MAC counts (RFC 9135 §8.1), and the
    /// note does not reach a Type 2.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one byte-level matrix pins both Router's MAC rules across families, \
                  overlay indexes, labels and attribute order"
    )]
    fn parse_revised_type5_zero_or_invalid_router_mac_is_treat_as_withdraw() {
        const RMAC: [u8; 2] = [0x06, 0x03];
        const ROUTE_TARGET: [u8; 8] = [0x00, 0x02, 0xfd, 0xe8, 0, 0, 0, 100];
        let mut v4 = vec![5, 34];
        v4.extend(EVPN_RD);
        v4.extend([0; 10]); // ESI 0
        v4.extend([0, 0, 0, 0, 24, 10, 0, 0, 0]); // tag 0, 10.0.0.0/24
        v4.extend([0; 4 + 3]); // GW IP 0, label 0
        let mut v6 = vec![5, 58];
        v6.extend(EVPN_RD);
        v6.extend([0; 10]); // ESI 0
        v6.extend([0, 0, 0, 0, 64, 0x20, 0x01, 0x0d, 0xb8]); // tag 0, 2001:db8::/64
        v6.extend([0; 12 + 16 + 3]); // rest of prefix, GW IP 0, label 0
        let ext = |communities: &[[u8; 8]]| {
            let mut attr = vec![0xc0, 16, u8::try_from(communities.len() * 8).unwrap()];
            attr.extend(communities.concat());
            attr
        };
        let rmac = |mac: [u8; 6]| -> [u8; 8] {
            [RMAC.as_slice(), mac.as_slice()]
                .concat()
                .try_into()
                .unwrap()
        };
        let with = |msg: UpdateMessage, attr: &[u8], before: bool| {
            let mp = msg.path_attributes.to_vec();
            let attrs = if before {
                [attr, mp.as_slice()].concat()
            } else {
                [mp.as_slice(), attr].concat()
            };
            UpdateMessage {
                path_attributes: Bytes::from(attrs),
                ..msg
            }
        };
        let assert_withdraw = |msg: &UpdateMessage| {
            let parsed = msg
                .parse_revised(true, false, false, &[])
                .expect("Type 5 Router's MAC rules must not be session-reset");
            assert_eq!(parsed.malformed.len(), 1, "{:?}", parsed.malformed);
            assert_eq!(parsed.malformed[0].type_code, 14);
            assert_eq!(
                parsed.malformed[0].disposition,
                crate::ErrorDisposition::TreatAsWithdraw
            );
            let mp = parsed
                .update
                .attributes
                .iter()
                .find_map(|attr| match attr {
                    PathAttribute::MpReachNlri(mp) => Some(mp),
                    _ => None,
                })
                .expect("MP_REACH retained");
            assert_eq!(mp.evpn_announced.len(), 1);
        };
        let assert_clean = |msg: &UpdateMessage| {
            let parsed = msg.parse_revised(true, false, false, &[]).unwrap();
            assert_eq!(parsed.malformed, Vec::new());
        };
        let broadcast = ext(&[ROUTE_TARGET, rmac([0xff; 6])]);
        for type5 in [v4.clone(), v6] {
            let label_at = type5.len() - 3;
            assert_withdraw(&evpn_update(true, &type5));
            for before in [true, false] {
                let zero_rmac = ext(&[ROUTE_TARGET, rmac([0; 6])]);
                assert_withdraw(&with(evpn_update(true, &type5), &zero_rmac, before));
                let rt_only = ext(&[ROUTE_TARGET]);
                assert_withdraw(&with(evpn_update(true, &type5), &rt_only, before));
                let rmac_set = ext(&[ROUTE_TARGET, rmac([0x02, 0, 0, 0, 0, 1])]);
                assert_clean(&with(evpn_update(true, &type5), &rmac_set, before));
            }
            for label in [[0, 0, 1], [0, 0x06, 0x40], [1, 0, 0]] {
                let mut labelled = type5.clone();
                labelled[label_at..].copy_from_slice(&label);
                assert_clean(&evpn_update(true, &labelled));
            }
            assert_clean(&evpn_update(false, &type5));

            let mut labelled = type5.clone();
            labelled[label_at..].copy_from_slice(&[0, 0x06, 0x40]);
            let mut esi = labelled.clone();
            esi[19] = 1; // ESI type 0, non-zero value
            for route in [&type5, &labelled, &esi] {
                for before in [true, false] {
                    for mac in [
                        [0xff; 6],
                        [0x01, 0x00, 0x5e, 0, 0, 1],
                        [0x33, 0x33, 0, 0, 0, 1],
                        [0x03, 0, 0, 0, 0, 1], // locally administered multicast
                    ] {
                        let invalid = ext(&[ROUTE_TARGET, rmac(mac)]);
                        assert_withdraw(&with(evpn_update(true, route), &invalid, before));
                    }
                    for mac in [
                        [0x02, 0, 0, 0, 0, 1], // locally administered unicast
                        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    ] {
                        let unicast = ext(&[ROUTE_TARGET, rmac(mac)]);
                        assert_clean(&with(evpn_update(true, route), &unicast, before));
                    }
                }
            }
            let first_unicast = ext(&[rmac([0x02, 0, 0, 0, 0, 1]), rmac([0xff; 6])]);
            assert_clean(&with(evpn_update(true, &labelled), &first_unicast, false));
            assert_clean(&with(evpn_update(false, &labelled), &broadcast, false));
        }
        assert_clean(&with(evpn_update(true, &type2(48)), &broadcast, false));

        // Router's MAC rules still run beside another malformed attribute,
        // and do not add a second MP_REACH report when one already exists.
        let bad_med = [0x80, 4, 3, 0, 0, 1];
        let both = with(
            with(evpn_update(true, &v4), &bad_med, false),
            &broadcast,
            false,
        );
        let parsed = both
            .parse_revised(true, false, false, &[])
            .expect("Type 5 Router's MAC rules must not be session-reset");
        assert_eq!(
            parsed
                .malformed
                .iter()
                .map(|m| (m.type_code, m.disposition))
                .collect::<Vec<_>>(),
            [
                (4, crate::ErrorDisposition::TreatAsWithdraw),
                (14, crate::ErrorDisposition::TreatAsWithdraw),
            ]
        );

        let mut esi_gw = v4.clone();
        esi_gw[19] = 1;
        esi_gw[29..33].copy_from_slice(&[192, 0, 2, 1]);
        assert_withdraw(&with(evpn_update(true, &esi_gw), &broadcast, false));
    }

    #[test]
    fn revised_fatal_context_preserves_type_and_notification_data() {
        for (attributes, nlri, type_code) in [
            (
                vec![0x80, 14, 9, 0, 1, 1, 4, 10, 0, 0, 2, 0, 0x80, 14, 0],
                vec![],
                Some(14),
            ),
            (vec![0x80, 15, 3, 0, 1, 1, 0x80, 15, 0], vec![], Some(15)),
            (vec![], vec![33], None),
        ] {
            let msg = UpdateMessage {
                withdrawn_routes: Bytes::new(),
                path_attributes: Bytes::from(attributes),
                nlri: Bytes::from(nlri),
            };
            let plain = msg
                .parse_revised_observed(true, false, false, &[])
                .unwrap_err();
            let context = msg
                .parse_revised_observed_with_error_context(true, false, false, &[])
                .unwrap_err();
            assert_eq!(context.type_code, type_code);
            assert_eq!(context.error, plain);
            assert_eq!(context.error.to_notification(), plain.to_notification());
            if type_code.is_some() {
                assert!(
                    context.error.to_notification().2.is_empty(),
                    "duplicate MP data remains empty"
                );
            }
        }
    }

    #[test]
    fn parse_revised_observed_rejects_duplicate_mp_before_reparsing_it() {
        let value = [0, 25, 70, 4, 10, 0, 0, 2, 0, 99, 0];
        let mut attributes = Vec::new();
        for _ in 0..2 {
            attributes.extend([0x80, 14, u8::try_from(value.len()).unwrap()]);
            attributes.extend(value);
        }
        let msg = UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from(attributes),
            nlri: Bytes::new(),
        };
        assert!(msg.parse_revised_observed(true, false, false, &[]).is_err());
    }
}
