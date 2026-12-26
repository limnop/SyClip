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
        return Err("圈子名长度需在 1~32 个字符之间");
    }
    if !trimmed.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
        return Err("圈子名仅支持字母、数字、下划线、连字符和点");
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
    /// 17. C->S after login: declare device type/os (also marks the peer probe-capable).
    DeviceInfo { device_type: String, os: String },
    /// 18. C->S: request the roster of devices registered in my circle.
    DeviceListReq,
    /// 19. S->C: roster of devices in the requester's circle.
    DeviceListResp { devices: Vec<DeviceEntry> },
    /// 20. C->S: one-shot liveness probe. None = all other devices in the circle.
    ProbeReq { target: Option<[u8; 16]> },
    /// 21. S->C: probe outcome, sent only to the requester.
    ProbeResult { results: Vec<ProbeEntry> },
    /// 22. S->C: tell a target it is being probed (only probe-capable peers).
    ProbeNotice { requester: [u8; 16], requester_name: String },
    /// 23. C->S: start a targeted (single-device) file transfer that bypasses the
    /// receiver's auto-download size limit. Payload uses ClipChunk/ClipAbort.
    DirectStart { id: [u8; 16], from: [u8; 16], target: [u8; 16], prefix: [u8; PREFIX_SIZE] },
    /// 24. S->C: targeted transfer could not be delivered (e.g. target offline).
    DirectReject { id: [u8; 16], reason: String },
    /// 25. C->S: remove another device from the caller's circle and disconnect it.
    KickDevice { target: [u8; 16] },
    /// 26. S->C (core): advertise auxiliary data relays and a short-lived relay ticket.
    ClusterRelays { relays: Vec<RelayEndpoint>, ticket: Vec<u8>, expires_unix: u64 },
    /// 27. C->S (auxiliary relay): authenticate using a core-signed ticket after Challenge.
    RelayLogin { username: String, device_id: [u8; 16], ticket: Vec<u8>, expires_unix: u64 },
    /// 28. C<->S: indexed chunk for out-of-order multi-path transfer.
    ClipChunkSeq { id: [u8; 16], seq: u32, last: bool, data: Vec<u8> },
    /// 29. C->S (auxiliary relay): declare broadcast (None) or targeted routing for an item id.
    RelayRoute { id: [u8; 16], target: Option<[u8; 16]> },
    /// 30. C->S (core): request auxiliary relay endpoints and a fresh relay ticket.
    ClusterRelaysReq,
    /// 31. C<->S (core): real-time transfer data-flow completion notice.
    /// stage = 0: sender finished pushing all chunks to server (`peer` = sender device_id).
    /// stage = 1: receiver finished receiving all chunks from server (`peer` = receiver device_id).
    TransferDone { id: [u8; 16], peer: [u8; 16], stage: u8 },
}

/// Auxiliary relay endpoint advertised by the core server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEndpoint {
    pub addr: String,
    pub fingerprint: String,
}

/// One registered device in a circle (static metadata, no online state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEntry {
    pub device_id: [u8; 16],
    pub name: String,
    /// "phone" / "computer" / "" (unknown).
    pub device_type: String,
    /// e.g. "Android 16", "Arch Linux", "Windows 11"; "" when unknown.
    pub os: String,
    pub joined_unix: u64,
}

/// Outcome of probing one device. `unix_ms` is when the response was observed
/// (or the request time when there was no response).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeEntry {
    pub device_id: [u8; 16],
    pub responded: bool,
    pub unix_ms: u64,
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
    fn probe_wire_format() {
        // Option is a single 0/1 byte; Vec is a varint length prefix.
        assert_eq!(Frame::ProbeReq { target: None }.encode().unwrap(), [20, 0]);
        let mut some = vec![20, 1];
        some.extend([8u8; 16]);
        assert_eq!(Frame::ProbeReq { target: Some([8; 16]) }.encode().unwrap(), some);
        assert_eq!(Frame::DeviceListReq.encode().unwrap(), [18]);
        assert_eq!(Frame::DeviceInfo { device_type: "computer".into(), os: "Arch".into() }.encode().unwrap(),
            [17, 8, b'c', b'o', b'm', b'p', b'u', b't', b'e', b'r', 4, b'A', b'r', b'c', b'h']);
        let resp = Frame::DeviceListResp { devices: vec![DeviceEntry {
            device_id: [1; 16], name: "a".into(), device_type: "computer".into(), os: "Arch".into(), joined_unix: 300,
        }] };
        let mut want = vec![19, 1];
        want.extend([1u8; 16]);
        want.extend([1, b'a', 8, b'c', b'o', b'm', b'p', b'u', b't', b'e', b'r', 4, b'A', b'r', b'c', b'h']);
        want.extend(postcard::to_allocvec(&300u64).unwrap());
        assert_eq!(resp.encode().unwrap(), want);
        let res = Frame::ProbeResult { results: vec![ProbeEntry { device_id: [1; 16], responded: true, unix_ms: 300 }] };
        let mut want = vec![21, 1];
        want.extend([1u8; 16]);
        want.push(1);
        want.extend(postcard::to_allocvec(&300u64).unwrap());
        assert_eq!(res.encode().unwrap(), want);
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
            Frame::DeviceInfo { device_type: "computer".into(), os: "Arch Linux".into() },
            Frame::DeviceListReq,
            Frame::DeviceListResp { devices: vec![DeviceEntry {
                device_id: [8; 16], name: "arch".into(), device_type: "computer".into(),
                os: "Arch Linux".into(), joined_unix: 1_766_000_000,
            }] },
            Frame::ProbeReq { target: None },
            Frame::ProbeReq { target: Some([8; 16]) },
            Frame::ProbeResult { results: vec![ProbeEntry { device_id: [8; 16], responded: true, unix_ms: 1_766_000_000_000 }] },
            Frame::ProbeNotice { requester: [9; 16], requester_name: "Pixel-9".into() },
            Frame::DirectStart { id: [4; 16], from: [5; 16], target: [6; 16], prefix: [7; 19] },
            Frame::DirectReject { id: [4; 16], reason: "目标设备未连接".into() },
            Frame::KickDevice { target: [8; 16] },
            Frame::ClusterRelays {
                relays: vec![RelayEndpoint { addr: "sy.limnop.com:7788".into(), fingerprint: "abcd".into() }],
                ticket: vec![0xAA; 32],
                expires_unix: 1_800_000_000,
            },
            Frame::RelayLogin {
                username: "alice".into(),
                device_id: [9; 16],
                ticket: vec![0xBB; 32],
                expires_unix: 1_800_000_000,
            },
            Frame::ClipChunkSeq { id: [4; 16], seq: 7, last: false, data: vec![1, 2, 3, 4] },
            Frame::RelayRoute { id: [4; 16], target: None },
            Frame::RelayRoute { id: [4; 16], target: Some([6; 16]) },
            Frame::ClusterRelaysReq,
            Frame::TransferDone { id: [4; 16], peer: [8; 16], stage: 0 },
            Frame::TransferDone { id: [4; 16], peer: [9; 16], stage: 1 },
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

    #[test]
    fn federated_wire_format() {
        assert_eq!(Frame::ClusterRelaysReq.encode().unwrap(), [30]);
        let mut route_none = vec![29];
        route_none.extend([4u8; 16]);
        route_none.push(0);
        assert_eq!(Frame::RelayRoute { id: [4; 16], target: None }.encode().unwrap(), route_none);
        let mut route_some = vec![29];
        route_some.extend([4u8; 16]);
        route_some.push(1);
        route_some.extend([6u8; 16]);
        assert_eq!(Frame::RelayRoute { id: [4; 16], target: Some([6; 16]) }.encode().unwrap(), route_some);
        let mut chunk = vec![28];
        chunk.extend([4u8; 16]);
        chunk.push(5); // seq = 5
        chunk.push(1); // last = true
        chunk.push(2); // data len = 2
        chunk.extend([0x10, 0x20]);
        assert_eq!(
            Frame::ClipChunkSeq { id: [4; 16], seq: 5, last: true, data: vec![0x10, 0x20] }.encode().unwrap(),
            chunk
        );
    }
}
