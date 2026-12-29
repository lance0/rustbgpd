//! Shared by `rbgp` and the MCP client. Tonic uses the same `OutOfRange` status
//! for a request refused by the server and a reply the client cannot decode.

use tonic::codegen::http::Response;
use tonic::{Code, Status};
use tower::util::MapResponse;

pub(crate) type Checked<S, B> = MapResponse<S, fn(Response<B>) -> Response<B>>;

const REQUEST_REFUSED: &str = "rustbgpd-request-too-large";

/// A unary request decode error arrives in the initial response headers,
/// before the handler runs. Mark it here: after tonic merges the headers
/// into a local decode error, the two statuses look identical.
pub(crate) fn checked<S, B>(service: S) -> Checked<S, B> {
    MapResponse::new(service, |mut response: Response<B>| {
        if response
            .headers()
            .get("grpc-status")
            .is_some_and(|v| v == "11")
            && let Some(status) = Status::from_header_map(response.headers())
            && decode_limit(&status).is_some()
        {
            response.headers_mut().insert(
                REQUEST_REFUSED,
                tonic::codegen::http::HeaderValue::from_static("1"),
            );
        }
        response
    })
}

fn decode_limit(status: &Status) -> Option<usize> {
    if status.code() != Code::OutOfRange {
        return None;
    }
    let (_, limit) = status
        .message()
        .strip_prefix("Error, decoded message length too large: found ")?
        .split_once(" bytes, the limit is: ")?;
    limit.strip_suffix(" bytes")?.parse().ok()
}

pub(crate) fn request_refused(status: &Status) -> bool {
    status.metadata().contains_key(REQUEST_REFUSED) && decode_limit(status).is_some()
}

pub(crate) fn reply_limit(status: &Status) -> Option<usize> {
    if status.metadata().contains_key(REQUEST_REFUSED) {
        return None;
    }
    decode_limit(status)
}
