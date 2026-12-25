//! WhatsApp Web's protocol, written from scratch. Only the encryption primitives come from libraries.
pub mod client;
pub mod codec;
pub mod devices;
pub mod jid;
pub mod keys;
pub mod message;
pub mod node;
pub mod noise;
pub mod pairing;
pub mod session;
pub mod socket;

/// Generated from `proto/whatsapp.proto`.
#[allow(clippy::all)]
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/whatsapp.rs"));
}

/// The server's own address, used as the target of most requests.
pub const SERVER: &str = "@s.whatsapp.net";
/// The WhatsApp Web version we present ourselves as.
pub const WEB_VERSION: [u32; 3] = [2, 3000, 1_060_042_243];
