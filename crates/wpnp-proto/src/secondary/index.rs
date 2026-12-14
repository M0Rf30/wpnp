//! Shared-file index upload, S→P (03-secondary §12). All of these travel in the primary's
//! low-priority class.

use bytes::{Bytes, BytesMut};

use super::limits;
use crate::Payload;
use crate::error::Result;
use crate::types::{FileInfo, RawString};
use crate::wire::{Reader, check_len, put_cstr};

/// `0x0FA1` add one file (03-secondary §12.1). Payload length is `n + 35`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IndexAddFile {
    /// Virtual path (`\` separated), at most 1024 bytes.
    pub path: RawString,
    /// Hash, size and media fields; [`MediaInfo::NONE`](crate::types::MediaInfo::NONE) for files
    /// without metadata.
    pub info: FileInfo,
}

impl IndexAddFile {
    fn validate(&self) -> Result<()> {
        check_len("IndexAddFile", "path", self.path.len(), limits::INDEX_PATH)
    }
}

impl Payload for IndexAddFile {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("IndexAddFile", payload);
        let path = r.cstr("path")?;
        let info = FileInfo::read(&mut r)?;
        r.finish()?;
        let m = Self { path, info };
        m.validate()?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.validate()?;
        put_cstr(dst, &self.path);
        self.info.write(dst);
        Ok(())
    }
}

/// `0x0FA2` remove one file (03-secondary §12.2).
///
/// The payload is the path as used in `0x0FA1`, with or without a terminating NUL; decoding stops
/// at the first NUL, encoding writes the NUL.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IndexRemoveFile {
    /// The path to remove.
    pub path: RawString,
}

/// `0x0FA4` remove a folder's entries (03-secondary §12.4). The original client never sends it;
/// details are **UNVERIFIED**. Same payload shape as [`IndexRemoveFile`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IndexRemoveFolder {
    /// The folder path.
    pub path: RawString,
}

fn read_path_to_nul(payload: &[u8]) -> Result<RawString> {
    let end = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    RawString::new(&payload[..end])
}

impl Payload for IndexRemoveFile {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        Ok(Self {
            path: read_path_to_nul(payload)?,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_cstr(dst, &self.path);
        Ok(())
    }
}

impl Payload for IndexRemoveFolder {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        Ok(Self {
            path: read_path_to_nul(payload)?,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_cstr(dst, &self.path);
        Ok(())
    }
}

/// One file of an [`IndexAddFolder`] batch.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IndexFolderFile {
    /// File name (at most 500 bytes); stored as `folder + "\" + name`.
    pub name: RawString,
    /// Hash, size and media fields.
    pub info: FileInfo,
}

/// `0x0FA3` add a folder in one batch (03-secondary §12.3). The original client does not send it
/// (**UNVERIFIED** live); senders should use `0x0FA1`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IndexAddFolder {
    /// Folder path (at most 500 bytes).
    pub folder: RawString,
    /// Records up to the end of the payload.
    pub files: Vec<IndexFolderFile>,
}

impl IndexAddFolder {
    fn validate(&self) -> Result<()> {
        check_len(
            "IndexAddFolder",
            "folder",
            self.folder.len(),
            limits::INDEX_FOLDER_NAME,
        )?;
        for f in &self.files {
            check_len(
                "IndexAddFolder",
                "file name",
                f.name.len(),
                limits::INDEX_FOLDER_NAME,
            )?;
        }
        Ok(())
    }
}

impl Payload for IndexAddFolder {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("IndexAddFolder", payload);
        let folder = r.cstr("folder")?;
        let mut files = Vec::new();
        while r.remaining() > 0 {
            let name = r.cstr("file name")?;
            let info = FileInfo::read(&mut r)?;
            files.push(IndexFolderFile { name, info });
        }
        let m = Self { folder, files };
        m.validate()?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.validate()?;
        dst.reserve(self.folder.len() + 1 + self.files.len() * (FileInfo::LEN + 8));
        put_cstr(dst, &self.folder);
        for f in &self.files {
            put_cstr(dst, &f.name);
            f.info.write(dst);
        }
        Ok(())
    }
}
