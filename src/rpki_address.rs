use std::net::SocketAddr;

/// A validated `[[rpki.cache_servers]] address`: numeric `SocketAddr` keeps
/// canonical duplicate detection, while a DNS hostname keeps its configured
/// text as identity and is resolved only when the RTR client dials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum RpkiCacheAddress<'a> {
    Numeric(SocketAddr),
    Named(&'a str),
}

/// Parse and validate a cache address without any DNS lookup. Numeric IPv4
/// and bracketed IPv6 addresses keep the existing `SocketAddr` syntax; DNS
/// hostnames must be `host:port` with valid RFC 1123 labels (an optional
/// trailing dot is accepted as an absolute name).
pub(super) fn parse_rpki_cache_address(address: &str) -> Result<RpkiCacheAddress<'_>, String> {
    if address.is_empty() {
        return Err("missing address; expected host:port".to_string());
    }
    if address.chars().any(char::is_whitespace) {
        return Err("must be host:port without whitespace".to_string());
    }

    let numeric_error = match address.parse::<SocketAddr>() {
        Ok(socket) => {
            if socket.port() == 0 {
                return Err("port must be > 0".to_string());
            }
            return Ok(RpkiCacheAddress::Numeric(socket));
        }
        Err(error) => error,
    };
    if address.starts_with('[') || address.contains(']') {
        return Err(numeric_error.to_string());
    }

    let Some((host, port_text)) = address.rsplit_once(':') else {
        return Err(
            "missing port; expected host:port (bracket IPv6 as [address]:port)".to_string(),
        );
    };
    if host.is_empty() {
        return Err("missing host; expected host:port".to_string());
    }
    if host.contains(':') || host.contains('[') || host.contains(']') {
        return Err(format!(
            "invalid host {host:?}; bracket IPv6 addresses as [address]:port"
        ));
    }
    if port_text.is_empty() || !port_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "invalid port {port_text:?}; expected a decimal number 1..=65535"
        ));
    }
    let port = port_text
        .parse::<u16>()
        .map_err(|_| format!("invalid port {port_text:?}; expected a decimal number 1..=65535"))?;
    if port == 0 {
        return Err("port must be > 0".to_string());
    }
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        // A malformed dotted quad is an IPv4 typo, not a DNS name to look up.
        return Err(format!(
            "invalid IPv4 address {host:?}; use a DNS hostname or a numeric address"
        ));
    }
    validate_dns_hostname(host)?;
    Ok(RpkiCacheAddress::Named(address))
}

fn validate_dns_hostname(host: &str) -> Result<(), String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return Err("invalid DNS hostname: empty name".to_string());
    }
    if host.len() > 253 {
        return Err(format!(
            "invalid DNS hostname {host:?}: name is {} bytes; maximum is 253",
            host.len()
        ));
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err(format!("invalid DNS hostname {host:?}: empty label"));
        }
        if label.len() > 63 {
            return Err(format!(
                "invalid DNS hostname {host:?}: label {label:?} is {} bytes; maximum is 63",
                label.len()
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "invalid DNS hostname {host:?}: label {label:?} must not start or end with '-'"
            ));
        }
        if let Some(ch) = label
            .chars()
            .find(|ch| !(ch.is_ascii_alphanumeric() || *ch == '-'))
        {
            return Err(format!(
                "invalid DNS hostname {host:?}: label {label:?} contains invalid character {ch:?}"
            ));
        }
    }
    Ok(())
}
