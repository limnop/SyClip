//! Wire frames (postcard-encoded, one per WebSocket binary message).
//!
//! Protocol v3 (multi-circle + Aegis TOTP):
//!   Register: C->S Hello ; S->C Challenge{nonce} ; C->S Register{username, device_name} ; S->C RegisterOk / AuthFail
//!   Join:     C->S Hello ; S->C Challenge{nonce} ; C->S Join{username, totp_code, device_name} ; S->C JoinOk / AuthFail
//!   Login:    C->S Hello ; S->C Challenge{nonce} ; C->S Auth{username, mac} ; S->C AuthOk / AuthFail
//!   Clip:     ClipStart -> encrypted metadata chunk -> ClipDecision per receiver -> payload chunks.
//!             A final metadata chunk needs no decision. Digests stay inside encrypted metadata.

use crate::crypto::PREFIX_SIZE;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u16 = 3;

pub fn validate_username(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err("用户名长度需在 1~32 个字符之间");
    }
    if !trimmed.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
        return Err("用户名仅支持字母、数字、下划线、连字符和点");
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Frame {
    /// 0
    Hello { version: u16, device_id: [u8; 16] },
    /// 1
    Challenge { nonce: [u8; 32] },
    /// 2: Existing device login with per-device token MAC.
    Auth { username: String, mac: [u8; 32] },
    /// 3: Register a new sync circle (username must be unique).
    Register { username: String, device_name: String },
    /// 4: Registration succeeded; returns device_token, circle enc_key, and Aegis TOTP setup info.
    RegisterOk {
        device_token: [u8; 32],
        enc_key: [u8; 32],
        totp_secret: String,
        otpauth_uri: String,
    },
    /// 5: Join an existing circle using username + 6-digit Aegis TOTP code.
    Join { username: String, totp_code: String, device_name: String },
    /// 6: Join succeeded; returns device_token and circle enc_key.
    JoinOk {
        device_token: [u8; 32],
        enc_key: [u8; 32],
    },
    /// 7
    AuthOk,
    /// 8
    AuthFail { reason: String },
    /// 9: Start of an item.
    ClipStart { id: [u8; 16], from: [u8; 16], prefix: [u8; PREFIX_SIZE] },
    /// 10: Encrypted stream chunk.
    ClipChunk { id: [u8; 16], last: bool, data: Vec<u8> },
    /// 11: Sender aborts an in-flight item.
    ClipAbort { id: [u8; 16] },
    /// 12
    Ping,
    /// 13
    Pong,
    ClipDecision { id: [u8; 16], receive: bool },
    /// 15. Dedicated connection after Challenge. 0 query, 1 schedule, 2 cancel.
    /// Proof is a device MAC over "circle/{action}/{username}" or six TOTP digits.
    CircleControl { username: String, action: u8, proof: String, confirmation: String },
    /// 16. Server time remaining, zero when no deletion is pending.
    CircleStatus { remaining: u64 },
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
    /// Human-readable sender device name (e.g. "archlinux", "Pixel-9").
    pub source: String,
    pub digest: String,
    /// Bytes of the binary representation materialized by single-item receivers.
    pub primary_digest: String,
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
        if let Ok(m) = postcard::from_bytes::<Self>(b) {
            return Ok(m);
        }
        #[derive(Deserialize)]
        struct LegacyClipMeta {
            created_unix_ms: u64,
            reps: Vec<Representation>,
        }
        let legacy: LegacyClipMeta = postcard::from_bytes(b)?;
        Ok(Self {
            created_unix_ms: legacy.created_unix_ms,
            reps: legacy.reps,
            source: String::new(), digest: String::new(), primary_digest: String::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circle_android_wire() {
        let request = Frame::CircleControl {
            username: "a".into(), action: 1, proof: "123456".into(), confirmation: "a".into()
        };
        assert_eq!(request.encode().unwrap(), b"\x0f\x01a\x01\x06123456\x01a");
        assert_eq!(Frame::CircleStatus { remaining: 900 }.encode().unwrap(), [16, 132, 7]);
    }

    #[test]
    fn frame_roundtrip() {
        let frames = [
            Frame::Hello { version: PROTOCOL_VERSION, device_id: [1; 16] },
            Frame::Challenge { nonce: [3; 32] },
            Frame::Auth { username: "alice".into(), mac: [2; 32] },
            Frame::Register { username: "alice".into(), device_name: "k70".into() },
            Frame::RegisterOk {
                device_token: [4; 32],
                enc_key: [5; 32],
                totp_secret: "GEZDGNBVGY3TQOJQ".into(),
                otpauth_uri: "otpauth://totp/SyClip:alice?secret=GEZDGNBVGY3TQOJQ".into(),
            },
            Frame::Join { username: "alice".into(), totp_code: "123456".into(), device_name: "arch".into() },
            Frame::JoinOk { device_token: [6; 32], enc_key: [7; 32] },
            Frame::AuthOk,
            Frame::AuthFail { reason: "invalid totp".into() },
            Frame::ClipStart { id: [4; 16], from: [5; 16], prefix: [6; 19] },
            Frame::ClipChunk { id: [4; 16], last: true, data: vec![9; 100] },
            Frame::ClipAbort { id: [4; 16] },
            Frame::Ping,
            Frame::Pong,
            Frame::ClipDecision { id: [4;16], receive: false },
            Frame::CircleControl { username: "alice".into(), action: 1, proof: "123456".into(), confirmation: "alice".into() },
            Frame::CircleStatus { remaining: 900 },
        ];
        for f in frames {
            assert_eq!(Frame::decode(&f.encode().unwrap()).unwrap(), f);
        }
        let m = ClipMeta {
            created_unix_ms: 1,
            reps: vec![Representation { mime: "image/png".into(), len: 10, file_name: None }],
            source: "linux".into(), digest: "abc".into(), primary_digest: String::new(),
        };
        assert_eq!(ClipMeta::decode(&m.encode().unwrap()).unwrap(), m);
    }
}
