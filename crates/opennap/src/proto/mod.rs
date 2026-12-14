//! OpenNap wire protocol, written from `docs/spec/07-opennap.md`: framing, the payload syntax,
//! and every message of both directions and of the server link as Rust types. No I/O.
//!
//! | Item | Spec |
//! |---|---|
//! | [`NapFrame`], [`NapCodec`] | §1 |
//! | [`Args`] (reader), [`Out`] (writer) | §1.1 |
//! | [`LinkSpeed`], [`Level`], [`ip_to_u32`] / [`u32_to_ip`] | §1.1–§1.3 |
//! | [`ClientMsg`] | C→S messages |
//! | [`ServerMsg`] | S→C messages |
//! | [`LinkMsg`], [`link_digest`] | §12 |
//! | [`SearchRequest`], [`NapShareFile`], [`index_words`], [`quantize_bitrate`] | §3, §4, §11.4 |
//! | [`ty`] | all message numbers |

mod args;
mod client_msg;
mod data;
mod frame;
mod link;
mod rd;
mod server_msg;
mod text;
pub mod ty;
mod types;

pub use args::{Args, Out, is_word_byte, parse_u64};
pub use client_msg::{
    ChannelUserOp, ClientMsg, Login, NewUser, NickPath, PingMsg, ShareDir, ShareTyped,
};
pub use data::{MAX_SIZE_DIGITS, SizeReply, parse_size_reply};
pub use frame::{DEFAULT_MAX_RECV_PAYLOAD, HEADER_LEN, MAX_SEND_PAYLOAD, NapCodec, NapFrame};
pub use link::{LinkMsg, UserLogin};
pub use server_msg::{
    BanEntry, ChannelInfo, ChannelInfoExt, ChannelMember, FileOffer, NapWhois, ResumeHit,
    SearchHit, ServerMsg, Stats, WhoisMod,
};
pub use text::{NapSecret, NapText, strip_controls};
pub use types::{
    AudioInfo, BITRATE_TABLE, Cmp, Constraint, DirFile, FREQ_TABLE, Level, LinkSpeed, MediaType,
    NapShareFile, SearchRequest, index_words, ip_to_u32, link_digest, quantize_bitrate,
    quantize_freq, u32_to_ip, winmx_hash_field,
};
