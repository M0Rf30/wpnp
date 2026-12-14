//! One dependency for the `wpnp` crates: the WinMX Peer Network (WPN) protocol stack and OpenNap,
//! each crate re-exported as a module behind a feature of the same name.
//!
//! The crates are written from a public specification and are not affiliated with WinMX or its
//! authors. See the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) for the
//! protocols.
//!
//! # Features
//!
//! | Feature | Module | Crate | Enables |
//! |---|---|---|---|
//! | `cipher` | `wpnp::cipher` | `wpnp-cipher` | |
//! | `proto` | `wpnp::proto` | `wpnp-proto` | |
//! | `share` | `wpnp::share` | `wpnp-share` | `proto` |
//! | `net` (default) | `wpnp::net` | `wpnp-net` | `cipher`, `proto` |
//! | `transfer` (default) | `wpnp::transfer` | `wpnp-transfer` | `net`, `share` |
//! | `chat` (default) | `wpnp::chat` | `wpnp-chat` | `net` |
//! | `primary` | `wpnp::primary` | `wpnp-primary` | `net` |
//! | `opennap` | `wpnp::opennap` | `opennap` (client and server) | `share` |
//! | `full` | all of the above | | everything |
//!
//! ```
//! # #[cfg(feature = "net")] {
//! // A firewalled secondary client named `mynick123` (`net` and `proto` features).
//! use wpnp::net::secondary::SecondaryConfig;
//! use wpnp::proto::types::RawString;
//!
//! let cfg = SecondaryConfig::new(RawString::try_from("mynick123").unwrap());
//! assert_eq!(cfg.port, 0);
//! # }
//! ```

#[cfg(feature = "opennap")]
pub use opennap;
#[cfg(feature = "chat")]
pub use wpnp_chat as chat;
#[cfg(feature = "cipher")]
pub use wpnp_cipher as cipher;
#[cfg(feature = "net")]
pub use wpnp_net as net;
#[cfg(feature = "primary")]
pub use wpnp_primary as primary;
#[cfg(feature = "proto")]
pub use wpnp_proto as proto;
#[cfg(feature = "share")]
pub use wpnp_share as share;
#[cfg(feature = "transfer")]
pub use wpnp_transfer as transfer;
