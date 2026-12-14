//! Community blocklist service (02-peer-cache §8.3).

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout, timeout_at};
use wpnp_proto::cache::Blocklist;

use super::CacheClient;
use crate::conn::read_exact;
use crate::error::{Error, Result};

/// TCP port of the blocklist service.
pub const BLOCKLIST_PORT: u16 = 7930;
/// Wait after a failed download.
pub const BLOCKLIST_RETRY: Duration = Duration::from_secs(60);
/// Wait after a successful download.
pub const BLOCKLIST_REFRESH: Duration = Duration::from_secs(7200);

/// Largest announced text accepted (live lists are about 1 KiB).
const MAX_BLOCKLIST_BYTES: usize = 4 << 20;

/// Download the blocklist from `addr`: a `u32le` byte count, then that many bytes of text. The
/// connect is limited to `step_timeout`; the whole transfer after it shares one further
/// `step_timeout` (see [`read_blocklist`]).
pub async fn query_blocklist(addr: SocketAddrV4, step_timeout: Duration) -> Result<Blocklist> {
    let mut stream = timeout(step_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout("blocklist connect"))??;
    read_blocklist(&mut stream, step_timeout).await
}

/// Read a blocklist (`u32le` byte count, then text) from `stream` within one overall `budget`.
pub async fn read_blocklist<R>(stream: &mut R, budget: Duration) -> Result<Blocklist>
where
    R: AsyncRead + Unpin,
{
    let deadline = Instant::now() + budget;
    let mut len = [0u8; 4];
    timeout_at(deadline, read_exact(stream, &mut len))
        .await
        .map_err(|_| Error::Timeout("blocklist length"))??;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_BLOCKLIST_BYTES {
        return Err(Error::TooLarge {
            len,
            max: MAX_BLOCKLIST_BYTES,
        });
    }
    let mut text = vec![0u8; len];
    let mut got = 0;
    while got < len {
        let n = timeout_at(deadline, stream.read(&mut text[got..]))
            .await
            .map_err(|_| Error::Timeout("blocklist text"))??;
        if n == 0 {
            return Err(Error::Closed);
        }
        got += n;
    }
    Ok(Blocklist::parse(&text))
}

/// Serve the blocklist `text` (the lines of 02-peer-cache §8.3) on one connection: the `u32le`
/// byte count, then the text, then close.
pub async fn serve_blocklist<W>(stream: &mut W, text: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let len = u32::try_from(text.len()).map_err(|_| Error::TooLarge {
        len: text.len(),
        max: u32::MAX as usize,
    })?;
    stream.write_all(&len.to_le_bytes()).await?;
    stream.write_all(text).await?;
    stream.shutdown().await?;
    Ok(())
}

impl CacheClient {
    /// Download the blocklist from the first cache host that serves it ([`BLOCKLIST_PORT`]).
    pub async fn fetch_blocklist(&self) -> Result<Blocklist> {
        self.fetch_blocklist_on(BLOCKLIST_PORT).await
    }

    /// Like [`fetch_blocklist`](Self::fetch_blocklist) on another port.
    ///
    /// Bounded like [`fetch_nodes`](Self::fetch_nodes): by the client's
    /// [`deadline`](Self::deadline) and by its attempt count, lookups included.
    pub async fn fetch_blocklist_on(&self, port: u16) -> Result<Blocklist> {
        let end = Instant::now() + self.total_deadline();
        let mut attempts = 0;
        let mut last: Option<Error> = None;
        for host in self.hosts() {
            if attempts >= self.attempts() {
                break;
            }
            attempts += 1;
            let ips = match timeout_at(end, self.resolve(host)).await {
                Ok(Ok(ips)) => ips,
                Ok(Err(e)) => {
                    last = Some(e);
                    continue;
                }
                Err(_) => return Err(Error::Timeout("blocklist fetch")),
            };
            for ip in ips {
                if attempts >= self.attempts() {
                    return Err(last.unwrap_or(Error::NoNodes));
                }
                attempts += 1;
                let addr = SocketAddrV4::new(ip, port);
                let found = timeout_at(end, query_blocklist(addr, self.step_timeout()))
                    .await
                    .map_err(|_| Error::Timeout("blocklist fetch"))?;
                match found {
                    Ok(found) => return Ok(found),
                    Err(e) => {
                        tracing::debug!(%addr, error = %e, "blocklist download failed");
                        last = Some(e);
                    }
                }
            }
        }
        Err(last.unwrap_or(Error::NoNodes))
    }
}

/// Keep a blocklist current: download it, publish it on the returned channel, refresh every
/// [`BLOCKLIST_REFRESH`] and retry after [`BLOCKLIST_RETRY`] on failure. The channel starts
/// with an empty list. The task ends when every receiver is dropped.
#[must_use]
pub fn spawn_blocklist_updater(
    client: CacheClient,
    port: u16,
) -> (watch::Receiver<Arc<Blocklist>>, JoinHandle<()>) {
    let (tx, rx) = watch::channel(Arc::new(Blocklist::default()));
    let task = tokio::spawn(async move {
        let mut client = client;
        loop {
            let wait = match client.fetch_blocklist_on(port).await {
                Ok(list) => {
                    if tx.send(Arc::new(list)).is_err() {
                        return;
                    }
                    BLOCKLIST_REFRESH
                }
                Err(e) => {
                    tracing::warn!(error = %e, "blocklist download failed");
                    BLOCKLIST_RETRY
                }
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = tx.closed() => return,
            }
            // The patch moves the host it used to the back of its list.
            client.rotate_hosts();
        }
    });
    (rx, task)
}
