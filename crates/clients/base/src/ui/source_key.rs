//! Typed identity for one source channel owned by one mounted view instance.
//!
//! The platform effect boundary still carries an opaque string. Encoding and
//! decoding live here so lifecycle code never parses tile, dialog, or section
//! suffixes independently.

use crate::ids::{PresentationId, RyeosViewInstanceKey, SurfaceInstanceId};

const PREFIX: &str = "rsk1";

/// A source authored on a Surface root, rather than on a mounted View.
/// The owning membership is explicit; a Config root is never its substitute.
/// Its prefix is disjoint from `RyeosSourceInstanceKey`, so a platform
/// `FetchSource.tile_id` remains one complete source coordinate across both
/// source families (including startup deduplication).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RyeosSurfaceSourceKey {
    pub presentation_id: PresentationId,
    pub surface_instance_id: SurfaceInstanceId,
    pub channel: String,
}

impl RyeosSurfaceSourceKey {
    pub fn encode(&self) -> String {
        format!(
            "surface-source/{}/{}/{}",
            self.presentation_id.as_str(),
            self.surface_instance_id.as_str(),
            self.channel
        )
    }

    pub fn decode(encoded: &str) -> Option<Self> {
        let mut parts = encoded.splitn(4, '/');
        if parts.next()? != "surface-source" {
            return None;
        }
        let key = Self {
            presentation_id: PresentationId::try_new(parts.next()?).ok()?,
            surface_instance_id: SurfaceInstanceId::try_new(parts.next()?).ok()?,
            channel: parts.next()?.to_owned(),
        };
        (!key.channel.is_empty() && key.encode() == encoded).then_some(key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RyeosSourceChannel {
    Named(String),
    Mention(String),
    Completion(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RyeosSourceInstanceKey {
    pub view_instance: RyeosViewInstanceKey,
    pub channel: RyeosSourceChannel,
}

impl RyeosSourceInstanceKey {
    pub fn new(view_instance: RyeosViewInstanceKey, channel: RyeosSourceChannel) -> Self {
        Self {
            view_instance,
            channel,
        }
    }

    pub fn named(view_instance: RyeosViewInstanceKey, channel: impl Into<String>) -> Self {
        Self::new(view_instance, RyeosSourceChannel::Named(channel.into()))
    }

    pub fn mention(view_instance: RyeosViewInstanceKey, input_id: impl Into<String>) -> Self {
        Self::new(view_instance, RyeosSourceChannel::Mention(input_id.into()))
    }

    pub fn completion(view_instance: RyeosViewInstanceKey, input_id: impl Into<String>) -> Self {
        Self::new(
            view_instance,
            RyeosSourceChannel::Completion(input_id.into()),
        )
    }

    pub fn encode(&self) -> String {
        let host = encode_component(self.view_instance.as_str());
        match &self.channel {
            RyeosSourceChannel::Named(channel) => {
                format!("{PREFIX}/{host}/source/{}", encode_component(channel))
            }
            RyeosSourceChannel::Mention(input_id) => {
                format!("{PREFIX}/{host}/mention/{}", encode_component(input_id))
            }
            RyeosSourceChannel::Completion(input_id) => {
                format!("{PREFIX}/{host}/completion/{}", encode_component(input_id))
            }
        }
    }

    pub fn decode(encoded: &str) -> Option<Self> {
        let parts = encoded.split('/').collect::<Vec<_>>();
        if parts.first().copied() != Some(PREFIX) {
            return None;
        }
        let host = decode_component(parts.get(1)?)?;
        let view_instance = RyeosViewInstanceKey::from_canonical(&host)?;
        let channel = match parts.as_slice() {
            [_, _, "source", channel] => RyeosSourceChannel::Named(decode_component(channel)?),
            [_, _, "mention", input_id] => RyeosSourceChannel::Mention(decode_component(input_id)?),
            [_, _, "completion", input_id] => {
                RyeosSourceChannel::Completion(decode_component(input_id)?)
            }
            _ => return None,
        };
        let key = Self::new(view_instance, channel);
        (key.encode() == encoded).then_some(key)
    }

    pub fn belongs_to(&self, instance: &RyeosViewInstanceKey) -> bool {
        &self.view_instance == instance
    }
}

fn encode_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn decode_component(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            decoded.push(bytes[index]);
            index += 1;
            continue;
        }
        let high = *bytes.get(index + 1)?;
        let low = *bytes.get(index + 2)?;
        decoded.push((hex(high)? << 4) | hex(low)?);
        index += 3;
    }
    String::from_utf8(decoded).ok()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::TileId;

    #[test]
    fn codec_round_trips_every_current_channel_without_collisions() {
        let presentation = PresentationId::try_new("presentation-one").unwrap();
        let surface = SurfaceInstanceId::try_new("surface-one").unwrap();
        let tile = RyeosViewInstanceKey::surface_tile(&presentation, &surface, TileId::new(7));
        let dialog = RyeosViewInstanceKey::shared_dialog(&presentation, "left").unwrap();
        let keys = [
            RyeosSourceInstanceKey::named(tile.clone(), "default"),
            RyeosSourceInstanceKey::named(tile.clone(), "project"),
            RyeosSourceInstanceKey::named(tile, "execution/selected"),
            RyeosSourceInstanceKey::mention(dialog.clone(), "line/with space"),
            RyeosSourceInstanceKey::completion(dialog, "line/with space"),
        ];
        let encoded = keys
            .iter()
            .map(RyeosSourceInstanceKey::encode)
            .collect::<Vec<_>>();
        assert_eq!(
            encoded
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            keys.len()
        );
        for (key, encoded) in keys.iter().zip(encoded) {
            assert_eq!(RyeosSourceInstanceKey::decode(&encoded).as_ref(), Some(key));
        }
    }

    #[test]
    fn decoder_rejects_noncanonical_or_unknown_hosts() {
        for value in [
            "7#section0",
            "rsk1/tile%3A7/default/extra",
            "rsk1/tile%3A07/default",
            "rsk1/dialog%3A/default",
            "rsk1/tile%3A7/mention/%2f",
        ] {
            assert!(RyeosSourceInstanceKey::decode(value).is_none(), "{value}");
        }
    }

    #[test]
    fn surface_channels_retain_exact_owner_and_channel_remainder() {
        let key = RyeosSurfaceSourceKey {
            presentation_id: PresentationId::try_new("presentation-one").unwrap(),
            surface_instance_id: SurfaceInstanceId::try_new("surface-one").unwrap(),
            channel: "execution/selected".into(),
        };
        let encoded = key.encode();
        assert_eq!(RyeosSurfaceSourceKey::decode(&encoded), Some(key.clone()));
        assert!(!encoded.starts_with("rsk1/"));
        assert_ne!(
            encoded,
            RyeosSourceInstanceKey::named(
                RyeosViewInstanceKey::shared_dialog(&key.presentation_id, "left").unwrap(),
                key.channel.clone(),
            )
            .encode()
        );
        let mut sibling = key;
        sibling.surface_instance_id = SurfaceInstanceId::try_new("surface-two").unwrap();
        assert_ne!(sibling.encode(), encoded);
        for value in [
            "surface-source/presentation-one/surface-one/",
            "surface-source//surface-one/channel",
            "surface-source/presentation-one//channel",
            "surface/channel",
        ] {
            assert!(RyeosSurfaceSourceKey::decode(value).is_none(), "{value}");
        }
    }
}
