//! Browsing a user's files (03-secondary §11).

use bytes::{Bytes, BytesMut};

use super::check_peer_user;
use crate::Payload;
use crate::error::Result;
use crate::types::{PeerId, SharedFile, UserName};
use crate::wire::{Reader, put_cstr};

macro_rules! peer_user_message {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Debug)]
        pub struct $name {
            /// The browsed user's primary.
            pub peer: PeerId,
            /// The browsed user's full user name.
            pub user: UserName,
        }

        impl Payload for $name {
            fn decode_bytes(payload: &Bytes) -> Result<Self> {
                let mut r = Reader::new(stringify!($name), payload);
                let peer = PeerId(r.cstr("peer ID")?);
                let user = UserName(r.cstr("user name")?);
                check_peer_user(stringify!($name), &peer, &user)?;
                Ok(Self { peer, user })
            }

            fn encode(&self, dst: &mut BytesMut) -> Result<()> {
                check_peer_user(stringify!($name), &self.peer, &self.user)?;
                put_cstr(dst, &self.peer.0);
                put_cstr(dst, &self.user.0);
                Ok(())
            }
        }
    };
}

peer_user_message! {
    /// `0x1B59` browse request, S→P (03-secondary §11.1).
    BrowseRequest
}

peer_user_message! {
    /// `0x1B5A` browse end, S→P (03-secondary §11.4).
    BrowseEnd
}

/// `0x1BBC` browse entry, P→S: one packet per file (03-secondary §11.2, **UNVERIFIED** live).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BrowseEntry {
    /// The browsed user's primary (at most 63 bytes).
    pub peer: PeerId,
    /// The browsed user's full user name (at most 61 bytes).
    pub user: UserName,
    /// The listed file.
    pub file: SharedFile,
}

impl Payload for BrowseEntry {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("BrowseEntry", payload);
        let peer = PeerId(r.cstr("peer ID")?);
        let user = UserName(r.cstr("user name")?);
        let file = SharedFile::read(&mut r)?;
        Ok(Self { peer, user, file })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_cstr(dst, &self.peer.0);
        put_cstr(dst, &self.user.0);
        self.file.write(dst);
        Ok(())
    }
}

/// Body of `0x1BC6` / `0x1BD0` browse finished, P→S (03-secondary §11.3). Both IDs mean "no more
/// entries" (see `BrowseFinished` / `BrowseFinishedAlt` in [`FromPrimary`](crate::session::FromPrimary)).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BrowseDone {
    /// The browsed user's primary.
    pub peer: PeerId,
    /// The browsed user's full user name.
    pub user: UserName,
    /// Bytes after the user name; ignored by receivers (7 opaque bytes were seen with `0x1BD0`).
    pub trailer: Bytes,
}

impl Payload for BrowseDone {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("BrowseDone", payload);
        let peer = PeerId(r.cstr("peer ID")?);
        let user = UserName(r.cstr("user name")?);
        let trailer = r.rest_shared();
        Ok(Self {
            peer,
            user,
            trailer,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_cstr(dst, &self.peer.0);
        put_cstr(dst, &self.user.0);
        dst.extend_from_slice(&self.trailer);
        Ok(())
    }
}
