//! Shared signed keyset pagination helpers for additive list RPCs
//! (`ListNeighbors`, `ListDynamicNeighbors`, `ListPeerGroups`,
//! `ListRejectedRoutes`): `page_size == 0` preserves the whole-view response
//! (requiring an empty `page_token`), and `page_size > 0` clamps to
//! `1..=ROUTE_QUERY_MAX_PAGE_SIZE` (1000) and ~3 MiB encoded payload size
//! (always including at least one row) with opaque process-local signed
//! continuation tokens.

use std::fmt::Write as _;

use prost::Message;
use sha2::{Digest, Sha256};
use tonic::Status;

use crate::rib_service::{sign_page_token, verified_page_token_payload};
use rustbgpd_rib::manager::ROUTE_QUERY_MAX_PAGE_SIZE;

pub(crate) const LIST_PAGE_TOKEN_MAX_LEN: usize = 4096;
/// Target encoded-byte ceiling per paged list response (~3 MiB), leaving
/// headroom below tonic's 4 MiB default message limit while always admitting
/// at least one row so wide entries still make progress.
pub(crate) const LIST_PAGE_MAX_BYTES: usize = 3 * 1024 * 1024;
const MAX_INLINE_STRING_KEY_BYTES: usize = 1024;

pub(crate) fn repeated_message_encoded_len<T: Message>(item: &T) -> usize {
    let body = item.encoded_len();
    1 + prost::length_delimiter_len(body) + body
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

pub(crate) fn decode_string_key(value: &str) -> Result<String, Status> {
    let bytes = hex_decode(value).ok_or_else(|| Status::invalid_argument("invalid page_token"))?;
    String::from_utf8(bytes).map_err(|_| Status::invalid_argument("invalid page_token"))
}

/// Bounded continuation cursor for arbitrarily long string keys (such as
/// peer-group names). Keys up to [`MAX_INLINE_STRING_KEY_BYTES`] carry the
/// exact key for strict keyset ordering; longer keys carry a SHA-256 digest
/// plus the 1-based next index so emitted tokens always stay well below
/// [`LIST_PAGE_TOKEN_MAX_LEN`].
pub(crate) enum StringPageCursor {
    Exact(String),
    Hashed { digest: [u8; 32], next_index: usize },
}

pub(crate) fn encode_string_cursor(value: &str, next_index: usize) -> String {
    if value.len() <= MAX_INLINE_STRING_KEY_BYTES {
        format!("e:{}", hex_encode(value.as_bytes()))
    } else {
        let digest = Sha256::digest(value.as_bytes());
        format!("h:{next_index}:{}", hex_encode(&digest))
    }
}

pub(crate) fn decode_string_cursor(value: &str) -> Result<StringPageCursor, Status> {
    let invalid = || Status::invalid_argument("invalid page_token");
    if let Some(hex) = value.strip_prefix("e:") {
        return Ok(StringPageCursor::Exact(decode_string_key(hex)?));
    }
    if let Some(rest) = value.strip_prefix("h:") {
        let (index_part, digest_hex) = rest.split_once(':').ok_or_else(invalid)?;
        let next_index: usize = index_part.parse().map_err(|_| invalid())?;
        let bytes = hex_decode(digest_hex).ok_or_else(invalid)?;
        let digest: [u8; 32] = bytes.try_into().map_err(|_| invalid())?;
        return Ok(StringPageCursor::Hashed { digest, next_index });
    }
    Err(invalid())
}

/// Validate `page_size` and `page_token` for an additive paged list RPC.
///
/// Returns `Ok(None)` for legacy whole-view calls (`page_size == 0` with empty
/// `page_token`) and `Ok(Some((limit, after)))` for paged calls (`page_size > 0`).
pub(crate) fn parse_list_page_params<K>(
    page_size: u32,
    page_token: &str,
    kind: &str,
    scope: &str,
    parse_key: impl FnOnce(&str) -> Result<K, Status>,
) -> Result<Option<(usize, Option<K>)>, Status> {
    if page_size == 0 {
        if !page_token.is_empty() {
            return Err(Status::invalid_argument("page_token requires page_size"));
        }
        return Ok(None);
    }
    let limit = (page_size as usize).min(ROUTE_QUERY_MAX_PAGE_SIZE);
    if page_token.is_empty() {
        return Ok(Some((limit, None)));
    }
    let invalid = || Status::invalid_argument("invalid page_token");
    if page_token.len() > LIST_PAGE_TOKEN_MAX_LEN {
        return Err(invalid());
    }
    let payload = verified_page_token_payload(page_token).ok_or_else(invalid)?;
    let parts: Vec<_> = payload.split('|').collect();
    let ["lp1", token_kind, token_scope_hex, key_part] = parts.as_slice() else {
        return Err(invalid());
    };
    let expected_scope_hex = hex_encode(scope.as_bytes());
    if *token_kind != kind || *token_scope_hex != expected_scope_hex {
        return Err(Status::invalid_argument(
            "page_token belongs to a different list or scope",
        ));
    }
    Ok(Some((limit, Some(parse_key(key_part)?))))
}

pub(crate) fn encode_list_page_token(kind: &str, scope: &str, key_part: &str) -> String {
    sign_page_token(&format!(
        "lp1|{kind}|{}|{key_part}",
        hex_encode(scope.as_bytes())
    ))
}

/// Slice a canonically sorted item list strictly after `after`, returning at
/// most `limit` items and at most [`LIST_PAGE_MAX_BYTES`] encoded bytes (always
/// at least one item when any remain), an opaque signed `next_page_token`
/// (empty when complete), and the full `total_count`.
#[allow(
    clippy::too_many_arguments,
    reason = "shared pagination helper keeps key extraction, encoding, and byte budgeting inline without wrapper structs"
)]
pub(crate) fn paginate_sorted<T, K: Ord>(
    items: Vec<T>,
    limit: usize,
    after: Option<&K>,
    key_of: impl Fn(&T) -> K,
    encode_key: impl Fn(&K) -> String,
    encoded_bytes: impl Fn(&T) -> usize,
    kind: &str,
    scope: &str,
) -> (Vec<T>, String, u64) {
    let total_count = u64::try_from(items.len()).unwrap_or(u64::MAX);
    let mut page = Vec::new();
    let mut page_bytes = 0usize;
    let mut has_more = false;
    for item in items
        .into_iter()
        .filter(|item| after.is_none_or(|bound| key_of(item) > *bound))
    {
        let item_bytes = encoded_bytes(&item);
        if page.len() >= limit
            || (!page.is_empty() && page_bytes.saturating_add(item_bytes) > LIST_PAGE_MAX_BYTES)
        {
            has_more = true;
            break;
        }
        page_bytes = page_bytes.saturating_add(item_bytes);
        page.push(item);
    }
    let next_page_token = match page.last() {
        Some(last) if has_more => {
            let key = key_of(last);
            encode_list_page_token(kind, scope, &encode_key(&key))
        }
        _ => String::new(),
    };
    (page, next_page_token, total_count)
}

/// Slice a canonically sorted string-keyed list with bounded cursors
/// ([`StringPageCursor`]) and the [`LIST_PAGE_MAX_BYTES`] byte ceiling.
pub(crate) fn paginate_sorted_strings<T: Message>(
    items: Vec<T>,
    limit: usize,
    after: Option<&StringPageCursor>,
    key_of: impl Fn(&T) -> &str,
    kind: &str,
    scope: &str,
) -> (Vec<T>, String, u64) {
    let total_count = u64::try_from(items.len()).unwrap_or(u64::MAX);
    let start = match after {
        None => 0,
        Some(StringPageCursor::Exact(bound)) => {
            items.partition_point(|item| key_of(item) <= bound.as_str())
        }
        Some(StringPageCursor::Hashed { digest, next_index }) => items
            .iter()
            .position(|item| {
                let key = key_of(item);
                key.len() > MAX_INLINE_STRING_KEY_BYTES
                    && Sha256::digest(key.as_bytes()).as_slice() == digest.as_slice()
            })
            .map_or_else(|| (*next_index).min(items.len()), |idx| idx + 1),
    };
    let mut page = Vec::new();
    let mut page_bytes = 0usize;
    let mut has_more = false;
    for item in items.into_iter().skip(start) {
        let item_bytes = repeated_message_encoded_len(&item);
        if page.len() >= limit
            || (!page.is_empty() && page_bytes.saturating_add(item_bytes) > LIST_PAGE_MAX_BYTES)
        {
            has_more = true;
            break;
        }
        page_bytes = page_bytes.saturating_add(item_bytes);
        page.push(item);
    }
    let next_page_token = match page.last() {
        Some(last) if has_more => {
            let next_index = start + page.len();
            encode_list_page_token(kind, scope, &encode_string_cursor(key_of(last), next_index))
        }
        _ => String::new(),
    };
    (page, next_page_token, total_count)
}
