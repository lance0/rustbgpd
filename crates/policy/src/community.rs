//! The one text form for RFC 1997 communities in `rbgp` JSON and the MCP tools:
//! the well-known name, or `ASN:value`.

/// Format a standard community (u32), using RFC aliases for well-known values.
#[must_use]
pub fn format(c: u32) -> String {
    match c {
        rustbgpd_wire::COMMUNITY_NO_EXPORT => return "NO_EXPORT".to_string(),
        rustbgpd_wire::COMMUNITY_NO_ADVERTISE => return "NO_ADVERTISE".to_string(),
        rustbgpd_wire::COMMUNITY_NO_EXPORT_SUBCONFED => return "NO_EXPORT_SUBCONFED".to_string(),
        rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN => return "GRACEFUL_SHUTDOWN".to_string(),
        rustbgpd_wire::COMMUNITY_BLACKHOLE => return "BLACKHOLE".to_string(),
        rustbgpd_wire::COMMUNITY_LLGR_STALE => return "LLGR_STALE".to_string(),
        rustbgpd_wire::COMMUNITY_NO_LLGR => return "NO_LLGR".to_string(),
        _ => {}
    }

    let high = c >> 16;
    let low = c & 0xFFFF;
    format!("{high}:{low}")
}
