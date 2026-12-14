//! A file moves from one manager to another over loopback.
//!
//! The two managers normally talk through a primary; here a few lines of glue stand in for it
//! (05-transfer §2): the downloader's request becomes an upload request at the uploader, and the
//! uploader's "ready" becomes a "start download" at the downloader. The data connection is a real
//! TCP connection.
//!
//! `cargo run -p wpnp-transfer --example download`

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::mpsc;
use wpnp_proto::frame::Frame;
use wpnp_proto::secondary::IndexAddFile;
use wpnp_proto::session::{FromPrimary, ToPrimary};
use wpnp_proto::transfer::{StartTransfer, UploadRequest};
use wpnp_proto::types::{LineType, QueueStatus};
use wpnp_share::share::{ShareConfig, ShareRoot};
use wpnp_transfer::{
    DownloadRequest, PeerId, RawString, Result, ShareIndex, Signal, TransferConfig, TransferEvent,
    TransferManager, UserName,
};

/// The manager's side of a primary session: the frames it sends are handed to the glue.
struct Wire(mpsc::UnboundedSender<Frame>);

impl Signal for Wire {
    fn send_frame(&self, frame: Frame) -> Result<()> {
        let _ = self.0.send(frame);
        Ok(())
    }
    fn index_add(&self, _: &IndexAddFile) -> Result<()> {
        Ok(())
    }
    fn index_remove(&self, _: RawString) -> Result<()> {
        Ok(())
    }
    fn set_queue_status(&self, _: QueueStatus) -> Result<()> {
        Ok(())
    }
}

fn user(name: &str) -> Result<UserName, wpnp_proto::Error> {
    Ok(UserName(RawString::new(name)?))
}

#[tokio::main]
#[allow(clippy::too_many_lines)] // a linear walk-through reads better whole
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A folder with one file to share, and an empty folder to download into.
    let dir = std::env::temp_dir().join(format!("wpnp-transfer-example-{}", std::process::id()));
    let shared = dir.join("shared");
    let incoming = dir.join("incoming");
    std::fs::create_dir_all(&shared)?;
    std::fs::create_dir_all(&incoming)?;
    let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(shared.join("song.bin"), &data)?;

    // The uploader shares the folder as "Music".
    let share = ShareIndex::new(ShareConfig::new(vec![ShareRoot::new("Music", &shared)]))?;
    share.rescan().await?;
    let file = share
        .snapshot()
        .get(b"Music\\song.bin")
        .cloned()
        .expect("the file is shared");

    let up_name = user("alice123_10001")?;
    let dn_name = user("bobby123_10002")?;
    let up_node = PeerId::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7001));
    let dn_node = PeerId::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7002));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let (up_tx, mut up_rx) = mpsc::unbounded_channel();
    let mut config = TransferConfig::default();
    config.port = port;
    let (uploader, mut up_events) =
        TransferManager::new(config, Arc::new(Wire(up_tx)), up_name.clone(), share);
    // Connections that are not transfers (key blocks of a shared port) would go to this queue.
    let (other, _other_rx) = mpsc::channel(8);
    uploader.serve(listener, other);

    let (dn_tx, mut dn_rx) = mpsc::unbounded_channel();
    let (downloader, mut dn_events) = TransferManager::new(
        TransferConfig::default(),
        Arc::new(Wire(dn_tx)),
        dn_name.clone(),
        ShareIndex::from_files([]),
    );

    // The glue between the two sessions.
    {
        let uploader = uploader.clone();
        let (up_name, dn_name, dn_node) = (up_name.clone(), dn_name.clone(), dn_node.clone());
        tokio::spawn(async move {
            while let Some(frame) = dn_rx.recv().await {
                if let Ok(ToPrimary::RequestFile(r)) = ToPrimary::from_frame(&frame) {
                    let request = FromPrimary::UploadRequest(UploadRequest {
                        node: dn_node.clone(),
                        user: dn_name.clone(),
                        path: r.path,
                        line_type: LineType::Dsl,
                        queue: r.queue,
                    });
                    if let Ok(f) = request.to_frame() {
                        let _ = uploader.handle_frame(&f);
                    }
                }
            }
            drop(up_name);
        });
    }
    {
        let downloader = downloader.clone();
        let (up_name, up_node) = (up_name.clone(), up_node.clone());
        tokio::spawn(async move {
            while let Some(frame) = up_rx.recv().await {
                match ToPrimary::from_frame(&frame) {
                    Ok(ToPrimary::UploadReady(r)) => {
                        let start = FromPrimary::StartDownload(StartTransfer {
                            local: r.user,
                            node: up_node.clone(),
                            user: up_name.clone(),
                            path: r.path,
                            ip: Ipv4Addr::LOCALHOST,
                            port,
                        });
                        if let Ok(f) = start.to_frame() {
                            let _ = downloader.handle_frame(&f);
                        }
                    }
                    Ok(other) => println!("the uploader answered: {other:?}"),
                    Err(e) => println!("bad frame: {e}"),
                }
            }
        });
    }

    // Ask for the file and wait for it.
    let dest = incoming.join("song.bin");
    let request =
        DownloadRequest::new(up_node, up_name, file.path.clone(), file.hash, dest.clone());
    let handle = downloader.download(request)?;
    let saved = handle.wait().await?;
    println!(
        "saved {} ({} bytes)",
        saved.display(),
        std::fs::metadata(&saved)?.len()
    );
    assert_eq!(std::fs::read(&saved)?, data);

    // What the managers reported on the way (the queues are bounded: a slow reader would see
    // `TransferEvent::Lagged` instead of the events it missed).
    for (who, events) in [("uploader", &mut up_events), ("downloader", &mut dn_events)] {
        while let Some(event) = events.try_recv() {
            if let TransferEvent::Upload { event, .. } = &event {
                println!("{who}: {event:?}");
            } else if let TransferEvent::Download { event, .. } = &event {
                println!("{who}: {event:?}");
            }
        }
    }
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
