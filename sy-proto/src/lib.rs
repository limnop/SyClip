//! sy-proto: wire protocol + end-to-end crypto shared by sy clients and server.
//!
//! Trust model: the server only sees `auth_key` (to authenticate devices) and
//! ciphertext. `enc_key` never leaves clients.

pub mod crypto;
pub mod frame;
pub mod totp;

pub use crypto::{Keys, StreamDecryptor, StreamEncryptor, CHUNK_SIZE};
pub use frame::{ClipMeta, DeviceEntry, Frame, ProbeEntry, Representation, PROTOCOL_VERSION, validate_username};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("key derivation failed")]
    Kdf,
    #[error("decryption failed (bad key or tampered data)")]
    Decrypt,
    #[error("stream already finished")]
    StreamFinished,
    #[error("stream exhausted (too many chunks)")]
    StreamExhausted,
    #[error("chunk too large")]
    ChunkTooLarge,
    #[error("codec: {0}")]
    Codec(#[from] postcard::Error),
    #[error("rng failure")]
    Rng,
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| Error::Rng)?;
    Ok(b)
}
