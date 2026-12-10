//! Shared signed keyset pagination helpers for additive list RPCs
//! (`ListNeighbors`, `ListDynamicNeighbors`, `ListPeerGroups`,
//! `ListRejectedRoutes`), matching the `ListFlowSpecRoutes` contract:
//! `page_size == 0` preserves the whole-view response (requiring an empty
//! `page_token`), and `page_size > 0` clamps to `1..=ROUTE_QUERY_MAX_PAGE_SIZE`
//! (1000) with opaque process-local signed continuation tokens.

use std::fmt::Write as _;

use tonic::Status;

use crate::rib_service::{sign_page_token, verified_page_token_payload};
use rustbgpd_rib::manager::ROUTE_QUERY_MAX_PAGE_SIZE;

const LIST_PAGE_TOKEN_MAX_LEN: usize = 4096;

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

pub(crate) fn encode_string_key(value: &str) -> String {
    hex_encode(value.as_bytes())
}

pub(crate) fn decode_string_key(value: &str) -> Result<String, Status> {
    let bytes = hex_decode(value).ok_or_else(|| Status::invalid_argument("invalid page_token"))?;
    String::from_utf8(bytes).map_err(|_| Status::invalid_argument("invalid page_token"))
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
/// most `limit` items, an opaque signed `next_page_token` (empty when complete),
/// and the full `total_count`.
pub(crate) fn paginate_sorted<T, K: Ord>(
    items: Vec<T>,
    limit: usize,
    after: Option<&K>,
    key_of: impl Fn(&T) -> K,
    encode_key: impl Fn(&K) -> String,
    kind: &str,
    scope: &str,
) -> (Vec<T>, String, u64) {
    let total_count = u64::try_from(items.len()).unwrap_or(u64::MAX);
    let mut iter = items
        .into_iter()
        .filter(|item| after.is_none_or(|bound| key_of(item) > *bound));
    let page: Vec<T> = iter.by_ref().take(limit).collect();
    let has_more = iter.next().is_some();
    let next_page_token = match page.last() {
        Some(last) if has_more => {
            let key = key_of(last);
            encode_list_page_token(kind, scope, &encode_key(&key))
        }
        _ => String::new(),
    };
    (page, next_page_token, total_count)
}
