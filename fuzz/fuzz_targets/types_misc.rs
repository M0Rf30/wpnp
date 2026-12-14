//! The small parsers on the shared types and the chat channel names: no panic, and the
//! constructors invert the parsers.
#![no_main]

use std::net::SocketAddrV4;

use libfuzzer_sys::fuzz_target;
use wpnp_proto::chat::{ChannelName, ListEntry};
use wpnp_proto::transfer::TransferFailure;
use wpnp_proto::types::{FileHash, PeerId, QueueStatus, RawString, UserName};

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = RawString::new(data) else {
        return;
    };

    // Channel names: a parsed name rebuilds to a name that parses to the same channel.
    if let Ok(chan) = ChannelName::parse(data) {
        assert_eq!(ChannelName::parse(chan.to_raw().as_bytes()).unwrap(), chan);
    }
    let entry = ListEntry {
        users: 0,
        max: 0,
        name: raw.clone(),
        topic: RawString::EMPTY,
    };
    let _ = entry.channel();

    // Peer IDs: an address that parses formats back to an ID with the same address.
    let peer = PeerId(raw.clone());
    if let Some(addr) = peer.addr() {
        assert_eq!(PeerId::new(addr).addr(), Some(addr));
    }
    if let Some(addr) = data.first_chunk::<6>() {
        let addr = SocketAddrV4::new(
            [addr[0], addr[1], addr[2], addr[3]].into(),
            u16::from_le_bytes([addr[4], addr[5]]),
        );
        assert_eq!(PeerId::new(addr).addr(), Some(addr));
    }

    let _ = QueueStatus(raw.clone()).slots();
    let _ = QueueStatus(raw.clone()).is_valid();

    // User names: the client ID of an assigned name is the one assigned.
    let user = UserName(raw.clone());
    let _ = user.client_id();
    if let Some((id, base)) = data.split_first_chunk::<2>() {
        let id = u16::from_le_bytes(*id);
        if let Ok(base) = RawString::new(base) {
            let mut n = 0u32;
            let name = UserName::assign(&base, id, |lo, hi| {
                n = n.wrapping_add(1);
                lo + n % (hi - lo + 1)
            });
            assert_eq!(name.client_id(), Some(id));
        }
    }

    // File hashes: text form and wire form are inverse.
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(hash) = text.parse::<FileHash>()
    {
        assert_eq!(hash.to_string().parse::<FileHash>().unwrap(), hash);
        assert!(text.eq_ignore_ascii_case(&hash.to_string()));
    }
    if let Some(bytes) = data.first_chunk::<{ FileHash::LEN }>() {
        let hash = FileHash::from_bytes(bytes);
        assert_eq!(&hash.to_bytes(), bytes);
        assert_eq!(hash.to_string().parse::<FileHash>().unwrap(), hash);
    }

    let failure = TransferFailure {
        node: peer,
        user,
        path: RawString::EMPTY,
        status: raw,
    };
    let _ = failure.kind();
});
