//! Shared types: room events from the Bear Den firmware serial link and
//! the backend-facing message model.

use serde::{Deserialize, Serialize};

/// Bridge channel word: a user-provisioned channel name from the
/// room-server firmware. Legacy firmware sent a numeric index, which has
/// no meaning anymore and maps to "?" (unknown).
fn deserialize_ch<'de, D>(d: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = String;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("channel word or index")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
            Ok(v.to_string())
        }
        fn visit_i64<E: serde::de::Error>(self, _v: i64) -> Result<String, E> {
            Ok("?".into())
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<String, E> {
            self.visit_i64(v as i64)
        }
    }
    d.deserialize_any(V)
}

/// One `BRIDGE {...}` line emitted by the patched room server firmware.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeLine {
    pub evt: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub ts: u64,
    #[serde(default)]
    pub sys: u8,
    #[serde(default)]
    pub perm: u8,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub b64: String,
    #[serde(default)]
    pub snr: i32,
    /// Channel name (user-provisioned; "?" unknown/legacy numeric).
    #[serde(default, deserialize_with = "deserialize_ch")]
    pub ch: String,
}

impl BridgeLine {
    /// Raw channel name ("" or "?" means unknown).
    pub fn chan(&self) -> &str {
        &self.ch
    }
}

/// Mesh-side room event, after filtering (system echoes dropped).
#[derive(Debug, Clone, Serialize)]
pub struct RoomEvent {
    pub kind: RoomEventKind,
    /// 8-hex public key prefix of the mesh sender.
    pub key: String,
    pub ts: u64,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RoomEventKind {
    Message,
    Join,
    /// Completed voice clip; `text` carries JSON {sid, mode, dur_secs, wav_b64, chan}.
    Clip,
    /// Channel text on the shared room channel (not media announces);
    /// `key` carries the channel name.
    ChanText,
}

/// A message accepted from a backend, awaiting policy + RF egress.
#[derive(Debug, Clone)]
pub struct OutboundMessage {
    pub backend: String,
    pub backend_uid: String,
    pub display_name: String,
    pub text: String,
}

/// Core -> backend command (e.g. deliver a verification code DM).
#[derive(Debug, Clone)]
pub struct BridgeCmd {
    pub backend: String,
    pub backend_uid: String,
    pub text: String,
}
