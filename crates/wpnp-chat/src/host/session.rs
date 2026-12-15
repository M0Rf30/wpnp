//! One client connection on the host (06-chat §3, §4, §6, §9).

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, interval_at, sleep, timeout};
use wpnp_net::conn::{Connection, FrameReader};
use wpnp_proto::chat::{ClientMessage, HostMessage, Login};

use super::state::{Registered, Rejection};
use super::{Host, PendingGuard, RejectReason};
use crate::error::{Error, Result};

/// Time one frame may take to be written before the peer counts as stalled.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

struct Hello {
    login: Login,
    legacy: bool,
    redirected: bool,
}

/// Read `0x13ED`, `0x13EE` and `0x64` (06-chat §3). Without the marker before the login the
/// client is a legacy client. `None`: the client closed before logging in.
async fn read_hello<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut FrameReader<S>,
) -> Result<Option<Result<Hello, RejectReason>>> {
    let (mut marker, mut redirected) = (false, false);
    loop {
        let Some(frame) = reader.next().await.transpose()? else {
            return Ok(None);
        };
        match ClientMessage::from_frame(&frame) {
            Ok(ClientMessage::NewClient) => marker = true,
            Ok(ClientMessage::RedirectNotice(_)) => redirected = true,
            Ok(ClientMessage::Login(login)) => {
                return Ok(Some(Ok(Hello {
                    login,
                    legacy: !marker,
                    redirected,
                })));
            }
            Ok(ClientMessage::Keepalive | ClientMessage::Unknown(_)) => {}
            // Chat before the login, or a malformed login: the host drops the client.
            Ok(_) | Err(_) => return Ok(Some(Err(RejectReason::Malformed))),
        }
    }
}

/// Run the session of an admitted connection. `pending` is released once the login is settled.
pub(super) async fn run<S>(
    host: Host,
    conn: Connection<S>,
    peer: SocketAddr,
    pending: PendingGuard,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (login_timeout, idle_timeout, keepalive) = host.with(|s| {
        (
            s.cfg.login_timeout,
            s.cfg.idle_timeout,
            s.cfg.keepalive_interval,
        )
    });
    let (_, mut reader, mut writer) = conn.into_split();

    let hello = timeout(login_timeout, read_hello(&mut reader))
        .await
        .map_err(|_| Error::Timeout("login"))??;
    let hello = match hello {
        None => return Ok(()),
        Some(Err(reason)) => {
            host.reject(peer, reason);
            return Ok(());
        }
        Some(Ok(h)) => h,
    };

    let registered = host.with(|s| s.register(&hello.login, peer, hello.legacy, hello.redirected));
    let Registered {
        id,
        mut rx,
        initial,
    } = match registered {
        Ok(r) => r,
        Err(Rejection::Close(reason)) => {
            host.reject(peer, reason);
            return Ok(());
        }
        Err(Rejection::Redirect(to)) => {
            host.reject(peer, RejectReason::Redirected);
            let f = HostMessage::Redirect(to).to_frame()?;
            let _ = timeout(WRITE_TIMEOUT, writer.send(f)).await;
            let _ = writer.close().await;
            return Ok(());
        }
    };
    drop(pending);

    for f in initial {
        if !matches!(timeout(WRITE_TIMEOUT, writer.send(f)).await, Ok(Ok(()))) {
            host.with(|s| s.remove(id));
            return Ok(());
        }
    }

    // The writer drains the user's queue; it ends when the user is removed from the channel
    // (the queue's sender is dropped) or the peer stops reading.
    let mut writer_task = tokio::spawn(async move {
        while let Some(f) = rx.recv().await {
            if !matches!(timeout(WRITE_TIMEOUT, writer.send(f)).await, Ok(Ok(()))) {
                break;
            }
        }
        let _ = writer.close().await;
    });

    let mut ticker = interval_at(Instant::now() + keepalive, keepalive);
    let idle = sleep(idle_timeout);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            frame = reader.next() => {
                let Some(Ok(frame)) = frame else { break };
                idle.as_mut().reset(Instant::now() + idle_timeout);
                if !handle(&host, id, &frame).await {
                    break;
                }
            }
            _ = ticker.tick() => {
                host.with(|s| s.send_to(id, &HostMessage::Keepalive));
            }
            () = &mut idle => {
                tracing::debug!(%peer, "chat connection timed out");
                break;
            }
            _ = &mut writer_task => break,
        }
    }
    host.with(|s| s.remove(id));
    Ok(())
}

/// Process one frame; false closes the connection.
async fn handle(host: &Host, id: u64, frame: &wpnp_proto::frame::Frame) -> bool {
    // Only a malformed info update fails to decode: the host drops the client (06-chat §6).
    let Ok(msg) = ClientMessage::from_frame(frame) else {
        return false;
    };
    let mut login = None;
    let keep = host.with(|s| match msg {
        ClientMessage::Text(t) | ClientMessage::Line(t) => {
            s.on_chat(id, t.as_bytes());
            login = s.pending_login.take();
            true
        }
        ClientMessage::Action(t) => {
            s.on_action(id, t.as_bytes());
            true
        }
        ClientMessage::InfoUpdate(u) => s.info_update(id, &u),
        // Keepalive, the client-id and redirect notices, a second login, frames of other
        // families: nothing to do, the connection stays.
        _ => true,
    });
    if let Some(job) = login {
        // The comparison of a digest is slow: it runs on a blocking thread, not under the lock
        // every user of the channel needs. A panicking check is a failed login.
        let (id, peer) = (job.id, job.peer);
        let level = tokio::task::spawn_blocking(move || job.run())
            .await
            .unwrap_or(None);
        host.with(|s| s.login_done(id, peer, level));
    }
    keep
}
