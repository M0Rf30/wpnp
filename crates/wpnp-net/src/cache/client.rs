//! Cache client (02-peer-cache §3, §8.4).

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use rand::seq::SliceRandom;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{Instant, timeout, timeout_at};
use wpnp_cipher::{CACHE_ANSWER_ID, ChainDecoder, KeyBlock};
use wpnp_proto::cache::NodeRecord;

use super::{CACHE_PORTS, CACHE_TIMEOUT, NodePool, PRIMARY_CACHE_HOST, fallback_hosts};
use crate::conn::read_exact;
use crate::error::{Error, Result};

/// Default total time of one [`CacheClient::fetch_nodes`].
const FETCH_DEADLINE: Duration = Duration::from_secs(30);

/// Upper bound on the bytes read after the IV; live caches send 120, a WinMX primary 240.
const MAX_LIST_BYTES: usize = 12 * 1024;

/// Decode the node list that follows the `0x54` block: a 12-byte IV, then encoded 12-byte
/// records until the peer closes the connection or `budget` has passed since the call. The
/// budget is one overall deadline, not a per-read timer, so a peer that trickles bytes cannot
/// hold the caller. Records that arrived by then are the list; when the budget passes without a
/// whole record, the call fails with
/// [`Error::Timeout`]. A trailing partial record is ignored. The result is not filtered; see
/// [`rank_nodes`](super::rank_nodes).
pub async fn read_node_list<R>(stream: &mut R, budget: Duration) -> Result<Vec<NodeRecord>>
where
    R: AsyncRead + Unpin,
{
    read_node_list_until(stream, Instant::now() + budget).await
}

async fn read_node_list_until<R>(stream: &mut R, deadline: Instant) -> Result<Vec<NodeRecord>>
where
    R: AsyncRead + Unpin,
{
    let mut iv = [0u8; 12];
    timeout_at(deadline, read_exact(stream, &mut iv))
        .await
        .map_err(|_| Error::Timeout("cache IV"))??;

    let mut raw: Vec<u8> = Vec::with_capacity(132);
    let mut chunk = [0u8; 256];
    let mut expired = false;
    while raw.len() < MAX_LIST_BYTES {
        match timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&chunk[..n]),
            // Closed, out of time, or reset after some records: the list is what has arrived.
            Ok(Ok(_)) => break,
            Err(_) => {
                expired = true;
                break;
            }
            Ok(Err(_)) if !raw.is_empty() => break,
            Ok(Err(e)) => return Err(e.into()),
        }
    }

    if expired && raw.len() < NodeRecord::LEN {
        return Err(Error::Timeout("cache nodes"));
    }
    let mut decoder = ChainDecoder::new(iv);
    Ok(raw
        .as_chunks::<{ NodeRecord::LEN }>()
        .0
        .iter()
        .map(|e| NodeRecord::from_bytes(&decoder.decode_record(e)))
        .collect())
}

/// One cache session against `addr`: connect (limited to `step_timeout`), then read the digit,
/// the `0x54` block and the node list, all together within one further `step_timeout`.
pub async fn query_cache(addr: SocketAddrV4, step_timeout: Duration) -> Result<Vec<NodeRecord>> {
    let mut stream = timeout(step_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout("cache connect"))??;
    let deadline = Instant::now() + step_timeout;
    let mut digit = [0u8; 1];
    timeout_at(deadline, read_exact(&mut stream, &mut digit))
        .await
        .map_err(|_| Error::Timeout("cache greeting"))??;
    if !digit[0].is_ascii_digit() {
        return Err(Error::BadGreeting(digit[0]));
    }
    let mut block = [0u8; 16];
    timeout_at(deadline, read_exact(&mut stream, &mut block))
        .await
        .map_err(|_| Error::Timeout("cache block"))??;
    match KeyBlock(block).id() {
        Some(CACHE_ANSWER_ID) => {}
        Some(id) => return Err(Error::UnexpectedBlockId(id)),
        None => return Err(Error::MalformedBlock),
    }
    read_node_list_until(&mut stream, deadline).await
}

/// Client for the community peer caches.
///
/// Hosts are tried in order: [`PRIMARY_CACHE_HOST`] first, then the 60 fallback names in random
/// order. Each host name is resolved to its IPv4 addresses (random order); each address is asked
/// on the configured ports, moving to the next port only after a failure that is not a timeout.
#[derive(Clone, Debug)]
pub struct CacheClient {
    hosts: Vec<String>,
    ports: Vec<u16>,
    timeout: Duration,
    deadline: Duration,
    min_nodes: usize,
    max_attempts: usize,
}

impl Default for CacheClient {
    fn default() -> Self {
        Self::community()
    }
}

impl CacheClient {
    /// The community configuration: spec host order, ports 7950–7952, 5 s timeouts, stop at 10
    /// distinct nodes, give up after 12 lookup or connection attempts, 30 s in all.
    #[must_use]
    pub fn community() -> Self {
        let mut fallback = fallback_hosts();
        fallback.shuffle(&mut rand::rng());
        let mut hosts = vec![PRIMARY_CACHE_HOST.to_owned()];
        hosts.extend(fallback);
        Self::with_hosts(hosts, CACHE_PORTS.to_vec())
    }

    /// A client for specific hosts (names or IP literals) and ports, tried in the given order.
    #[must_use]
    pub fn with_hosts(hosts: Vec<String>, ports: Vec<u16>) -> Self {
        Self {
            hosts,
            ports,
            timeout: CACHE_TIMEOUT,
            deadline: FETCH_DEADLINE,
            min_nodes: 10,
            max_attempts: 12,
        }
    }

    /// Connect and per-read timeout (default 5 s).
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Total time [`fetch_nodes`](Self::fetch_nodes) may take, lookups included (default 30 s).
    /// Whatever arrived by then is returned.
    #[must_use]
    pub fn deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// Stop querying once this many distinct usable nodes are known (default 10).
    #[must_use]
    pub fn min_nodes(mut self, n: usize) -> Self {
        self.min_nodes = n;
        self
    }

    /// Give up after this many host lookups plus connection attempts (default 12).
    #[must_use]
    pub fn max_attempts(mut self, n: usize) -> Self {
        self.max_attempts = n;
        self
    }

    /// The configured hosts, in the order they are tried.
    #[must_use]
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }

    pub(super) fn rotate_hosts(&mut self) {
        if !self.hosts.is_empty() {
            self.hosts.rotate_left(1);
        }
    }

    pub(super) fn step_timeout(&self) -> Duration {
        self.timeout
    }

    pub(super) fn total_deadline(&self) -> Duration {
        self.deadline
    }

    pub(super) fn attempts(&self) -> usize {
        self.max_attempts
    }

    /// IPv4 addresses of `host`, in random order.
    pub(super) async fn resolve(&self, host: &str) -> Result<Vec<Ipv4Addr>> {
        let addrs = timeout(self.timeout, lookup_host((host, 0)))
            .await
            .map_err(|_| Error::Timeout("cache host lookup"))??;
        let mut ips: Vec<Ipv4Addr> = Vec::new();
        for a in addrs {
            if let IpAddr::V4(ip) = a.ip()
                && !ips.contains(&ip)
            {
                ips.push(ip);
            }
        }
        ips.shuffle(&mut rand::rng());
        Ok(ips)
    }

    /// Ask caches for nodes until [`min_nodes`](Self::min_nodes) distinct usable ones are known
    /// or the attempts are used up. Returns the merged candidates, best first
    /// ([`rank_nodes`](super::rank_nodes)); fails when no cache delivered a usable node.
    ///
    /// The whole call is bounded by [`deadline`](Self::deadline); a host lookup counts as one of
    /// the [`max_attempts`](Self::max_attempts), so a list of dead names ends quickly.
    pub async fn fetch_nodes(&self) -> Result<Vec<NodeRecord>> {
        let end = Instant::now() + self.deadline;
        let mut pool = NodePool::default();
        let mut attempts = 0;
        let mut last: Option<Error> = None;
        'hosts: for host in &self.hosts {
            if attempts >= self.max_attempts {
                break;
            }
            attempts += 1;
            let ips = match timeout_at(end, self.resolve(host)).await {
                Ok(Ok(ips)) => ips,
                Ok(Err(e)) => {
                    tracing::debug!(%host, error = %e, "cache host lookup failed");
                    last = Some(e);
                    continue;
                }
                Err(_) => {
                    last = Some(Error::Timeout("cache fetch"));
                    break;
                }
            };
            for ip in ips {
                for &port in &self.ports {
                    if attempts >= self.max_attempts {
                        break 'hosts;
                    }
                    attempts += 1;
                    let addr = SocketAddrV4::new(ip, port);
                    let Ok(answer) = timeout_at(end, query_cache(addr, self.timeout)).await else {
                        last = Some(Error::Timeout("cache fetch"));
                        break 'hosts;
                    };
                    match answer {
                        Ok(records) => {
                            tracing::debug!(%addr, records = records.len(), "cache answered");
                            pool.extend(records);
                            if pool.len() >= self.min_nodes {
                                break 'hosts;
                            }
                            // The ports of one cache behave identically.
                            break;
                        }
                        Err(e) => {
                            tracing::debug!(%addr, error = %e, "cache query failed");
                            let timed_out = matches!(e, Error::Timeout(_));
                            last = Some(e);
                            if timed_out {
                                break;
                            }
                        }
                    }
                }
            }
        }
        if pool.is_empty() {
            return Err(last.unwrap_or(Error::NoNodes));
        }
        Ok(pool.into_ranked())
    }
}
