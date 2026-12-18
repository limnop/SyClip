//! Wire frames (postcard-encoded, one per WebSocket binary message).
//!
//! Login:  C->S Hello  ;  S->C Challenge{salt,nonce}  ;  C->S Auth  ;  S->C AuthOk/AuthFail
//! Clip:   ClipStart -> ClipChunk* (last=true terminates).  Server relays verbatim
//!         to other online devices and stores nothing ("丢弃不补").

use crate::crypto::{PREFIX_SIZE, SALT_SIZE};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Frame {
    Hello { version: u16, device_id: [u8; 16] },
    Challenge { salt: [u8; SALT_SIZE], nonce: [u8; 32] },
    Auth { mac: [u8; 32] },
    AuthOk,
    AuthFail,
    /// Start of an item. `meta` is an encrypted `ClipMeta` (first stream chunk);
    /// everything the server sees is `id`, `from`, sizes of ciphertext.
    ClipStart { id: [u8; 16], from: [u8; 16], prefix: [u8; PREFIX_SIZE] },
    /// Encrypted stream chunk. Chunk 0 is the serialized `ClipMeta`;
    /// following chunks are representation bodies concatenated in meta order.
    ClipChunk { id: [u8; 16], last: bool, data: Vec<u8> },
    /// Sender aborts an in-flight item.
    ClipAbort { id: [u8; 16] },
    Ping,
    Pong,
}

impl Frame {
    pub fn encode(&self) -> crate::Result<Vec<u8>> {
        Ok(postcard::to_allocvec(self)?)
    }
    pub fn decode(b: &[u8]) -> crate::Result<Self> {
        Ok(postcard::from_bytes(b)?)
    }
}

/// Plaintext metadata (travels encrypted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipMeta {
    pub created_unix_ms: u64,
    pub reps: Vec<Representation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Representation {
    pub mime: String,
    pub len: u64,
    /// Original file name for file payloads (text/uri-list sources).
    pub file_name: Option<String>,
}

impl ClipMeta {
    pub fn encode(&self) -> crate::Result<Vec<u8>> {
        Ok(postcard::to_allocvec(self)?)
    }
    pub fn decode(b: &[u8]) -> crate::Result<Self> {
        Ok(postcard::from_bytes(b)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let frames = [
            Frame::Hello { version: PROTOCOL_VERSION, device_id: [1; 16] },
            Frame::Challenge { salt: [2; 16], nonce: [3; 32] },
            Frame::ClipStart { id: [4; 16], from: [5; 16], prefix: [6; 19] },
            Frame::ClipChunk { id: [4; 16], last: true, data: vec![9; 100] },
            Frame::Ping,
        ];
        for f in frames {
            assert_eq!(Frame::decode(&f.encode().unwrap()).unwrap(), f);
        }
        let m = ClipMeta {
            created_unix_ms: 1,
            reps: vec![Representation { mime: "image/png".into(), len: 10, file_name: None }],
        };
        assert_eq!(ClipMeta::decode(&m.encode().unwrap()).unwrap(), m);
    }
}
