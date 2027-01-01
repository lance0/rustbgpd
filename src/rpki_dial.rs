//! Name resolution belongs to a connection attempt, not to the cache inventory.
use std::io;
use std::net::{Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_api::rpki_service::CacheEndpoint;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, oneshot};
use tokio::time::timeout;

/// The published manager keys caches by socket address. Port zero is invalid
/// in configuration, so these keys cannot collide with a literal or each
/// other. They are never dialed; even aliases own independent RTR state.
pub(super) fn key(address: &str, ordinal: usize) -> SocketAddr {
    address
        .parse()
        .unwrap_or_else(|_| SocketAddr::from((Ipv6Addr::from(ordinal as u128 + 1), 0)))
}

/// The inventory entry of one configured cache. A numeric address is shown in
/// canonical form, a name as configured.
pub(super) fn endpoint(address: &str, ordinal: usize) -> (SocketAddr, CacheEndpoint) {
    let key = key(address, ordinal);
    let address = if key.port() == 0 {
        address.to_owned()
    } else {
        key.to_string()
    };
    let last_error = std::sync::Mutex::new(None);
    (
        key,
        CacheEndpoint {
            address,
            last_error,
            connected_address: std::sync::Mutex::new(None),
        },
    )
}

/// Bound on one attempt: the lookup and every address.
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

// System lookups cannot be interrupted. Tokio waits for its blocking pool on
// shutdown, so detach the resolver and allow only one outstanding per cache,
// even across timeouts. Dropping the receiver discards a late answer.
async fn resolve(
    address: String,
    slot: Arc<Semaphore>,
) -> io::Result<impl Iterator<Item = SocketAddr>> {
    let permit = slot
        .try_acquire_owned()
        .map_err(|_| io::Error::other("previous lookup still running"))?;
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new()
        .name("rtr-resolver".into())
        .spawn(move || {
            let result = address.to_socket_addrs();
            drop(permit);
            let _ = tx.send(result);
        })?;
    rx.await.map_err(|_| io::Error::other("resolver stopped"))?
}

/// Publishes how an attempt ended when it is dropped. The RTR client drops an
/// attempt still in progress when its held data expires; that one failed too.
struct Outcome<'a> {
    endpoint: &'a CacheEndpoint,
    error: Option<String>,
}

impl Drop for Outcome<'_> {
    fn drop(&mut self) {
        *self
            .endpoint
            .last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = self.error.take();
    }
}

pub(super) async fn connect(
    endpoint: &CacheEndpoint,
    slot: Arc<Semaphore>,
) -> io::Result<TcpStream> {
    dial(
        endpoint,
        resolve(endpoint.address.clone(), slot),
        TcpStream::connect,
    )
    .await
}

pub(super) async fn dial<
    I: Iterator<Item = SocketAddr>,
    F: Future<Output = io::Result<TcpStream>>,
>(
    endpoint: &CacheEndpoint,
    lookup: impl Future<Output = io::Result<I>>,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<TcpStream> {
    let mut outcome = Outcome {
        endpoint,
        error: Some("DNS lookup canceled before it finished".into()),
    };
    let mut resolving = true;
    let deadline = tokio::time::Instant::now() + DIAL_TIMEOUT;
    let attempt = async {
        let addresses: Vec<_> = lookup
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("DNS lookup failed: {e}")))?
            .collect();
        resolving = false;
        outcome.error = Some("RTR connection attempt canceled before it finished".into());
        let mut last = io::Error::other("DNS lookup returned no addresses");
        for (tried, &address) in addresses.iter().enumerate() {
            // Share what is left: the resolver sorts the same way each time,
            // so an address past the deadline would never be tried.
            let left = u32::try_from(addresses.len() - tried).unwrap_or(u32::MAX);
            let share = deadline.saturating_duration_since(tokio::time::Instant::now()) / left;
            last = match timeout(share.min(super::RTR_HANDSHAKE_TIMEOUT), connect(address)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => io::Error::new(e.kind(), format!("connect to {address}: {e}")),
                Err(_) => io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect to {address} timed out"),
                ),
            };
        }
        Err(last)
    };
    let result = tokio::time::timeout_at(deadline, attempt)
        .await
        .unwrap_or_else(|_| {
            let reason = if resolving {
                "DNS lookup timed out"
            } else {
                "RTR connection attempt timed out"
            };
            Err(io::Error::new(io::ErrorKind::TimedOut, reason))
        });
    if let Ok(stream) = &result
        && let Ok(peer) = stream.peer_addr()
    {
        *endpoint
            .connected_address
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(peer);
    }
    if let Err(error) = &result {
        tracing::warn!(cache = %endpoint.address, %error, "named RTR cache dial failed");
    }
    outcome.error = result.as_ref().err().map(ToString::to_string);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    fn endpoint() -> CacheEndpoint {
        super::endpoint("cache.invalid:3323", 0).1
    }

    #[test]
    fn numeric_labels_stay_canonical_and_names_stay_as_configured() {
        for (address, key, label) in [
            ("192.0.2.1:323", "192.0.2.1:323", "192.0.2.1:323"),
            (
                "[2001:0DB8:0::1]:323",
                "[2001:db8::1]:323",
                "[2001:db8::1]:323",
            ),
            ("RTR.example.net.:323", "[::2]:0", "RTR.example.net.:323"),
        ] {
            let (found, endpoint) = super::endpoint(address, 1);
            assert_eq!(found, key.parse().unwrap());
            assert_eq!(endpoint.address, label);
        }
    }

    /// A resolver that never answers costs one thread per cache, however
    /// many attempts give up on it, and the next lookup after it ends works.
    #[tokio::test]
    async fn a_hung_lookup_blocks_only_further_lookups_of_its_cache() {
        let slot = Arc::new(Semaphore::new(1));
        let held = Arc::clone(&slot).try_acquire_owned().unwrap();
        for _ in 0..3 {
            let error = connect(&endpoint(), Arc::clone(&slot)).await.unwrap_err();
            assert!(error.to_string().contains("previous lookup still running"));
        }
        drop(held);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let named = super::endpoint(&format!("localhost:{port}"), 0).1;
        connect(&named, Arc::clone(&slot)).await.unwrap();
        assert_eq!(slot.available_permits(), 1);
    }

    #[tokio::test]
    async fn retry_uses_new_answer_and_clears_failure() {
        let endpoint = endpoint();
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = first.local_addr().unwrap();
        let b = second.local_addr().unwrap();
        let mut answers = [
            Ok(vec![a]),
            Err(io::Error::other("no such host")),
            Ok(vec![a, b]),
        ]
        .into_iter();
        let mut attempt = || {
            dial(
                &endpoint,
                std::future::ready(answers.next().unwrap().map(Vec::into_iter)),
                TcpStream::connect,
            )
        };
        assert_eq!(attempt().await.unwrap().peer_addr().unwrap(), a);
        drop(first);
        assert!(
            attempt()
                .await
                .unwrap_err()
                .to_string()
                .contains("no such host")
        );
        assert!(
            endpoint
                .last_error
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains("DNS lookup failed")
        );
        assert_eq!(attempt().await.unwrap().peer_addr().unwrap(), b);
        assert!(endpoint.last_error.lock().unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn ordered_attempts_have_individual_and_total_deadlines() {
        let endpoint = endpoint();
        let addresses: [SocketAddr; 4] = [1, 2, 3, 4].map(|port| ([127, 0, 0, 1], port).into());
        let tried = Mutex::new(Vec::new());
        let start = tokio::time::Instant::now();
        let err = dial(
            &endpoint,
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(addresses.into_iter())
            },
            |address| {
                tried.lock().unwrap().push(address);
                std::future::pending()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::from_secs(30));
        assert_eq!(*tried.lock().unwrap(), addresses);

        // Up to three addresses each get the whole connect limit.
        let start = tokio::time::Instant::now();
        dial(
            &endpoint,
            std::future::ready(Ok(addresses[..2].iter().copied())),
            |_| std::future::pending(),
        )
        .await
        .unwrap_err();
        assert_eq!(start.elapsed(), Duration::from_secs(20));
    }

    #[tokio::test(start_paused = true)]
    async fn slow_and_empty_answers_fail_without_connecting() {
        let endpoint = endpoint();
        let err = dial(
            &endpoint,
            std::future::pending::<io::Result<std::iter::Empty<SocketAddr>>>(),
            TcpStream::connect,
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "DNS lookup timed out");
        let err = dial(
            &endpoint,
            std::future::ready(Ok(std::iter::empty())),
            TcpStream::connect,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no addresses"));
    }

    /// The RTR client ends an attempt when its held data expires.
    #[tokio::test(start_paused = true)]
    async fn an_attempt_ended_by_its_caller_replaces_the_last_error() {
        let endpoint = endpoint();
        let address = SocketAddr::from(([127, 0, 0, 1], 1));
        for (resolved, error) in [
            (false, "DNS lookup canceled before it finished"),
            (true, "RTR connection attempt canceled before it finished"),
        ] {
            *endpoint.last_error.lock().unwrap() = Some("older".into());
            let lookup = async {
                if !resolved {
                    std::future::pending::<()>().await;
                }
                Ok(std::iter::once(address))
            };
            timeout(
                Duration::from_secs(1),
                dial(&endpoint, lookup, |_| std::future::pending()),
            )
            .await
            .unwrap_err();
            assert_eq!(endpoint.last_error.lock().unwrap().as_deref(), Some(error));
        }
    }
}
