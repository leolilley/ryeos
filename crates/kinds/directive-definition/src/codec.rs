//! Protocol families: the closed set of wire-shape codecs a provider record
//! may name.
//!
//! A provider record states its `family` explicitly and declares the
//! `capabilities` it relies on. Each family is one codec, named for the wire
//! shape it implements and never for a product. A codec states the record
//! invariants its wire shape needs and the capabilities it can encode; the
//! record is checked against both at load. The set is compiled in and closed:
//! a record chooses among codecs and no bundle registers or ships one.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::{ProtocolFamily, ProviderConfig, StreamingMode};

mod chat_completions;
mod content_blocks;
mod generate_content;

/// What a record declares its provider accepts in a request body. Required on
/// every record: the codec is not a second source of truth for it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecordCapabilities {
    pub seed: bool,
    pub temperature: bool,
}

/// One wire shape.
pub trait Codec: Sync {
    /// The family value a record names.
    fn family(&self) -> ProtocolFamily;

    /// The streaming mode this wire shape reads.
    fn streaming_mode(&self) -> StreamingMode;

    /// Everything this wire shape can encode into a request body. A record
    /// may declare less, never more.
    fn encodable(&self) -> RecordCapabilities;

    /// The record invariants this wire shape needs beyond the common ones.
    fn validate_record(&self, config: &ProviderConfig, context: &str) -> Result<()>;
}

static CHAT_COMPLETIONS: chat_completions::ChatCompletions = chat_completions::ChatCompletions;
static CONTENT_BLOCKS: content_blocks::ContentBlocks = content_blocks::ContentBlocks;
static GENERATE_CONTENT: generate_content::GenerateContent = generate_content::GenerateContent;

/// Every registered codec, in the order the documentation lists them.
pub fn registered() -> [&'static dyn Codec; 3] {
    [&CHAT_COMPLETIONS, &CONTENT_BLOCKS, &GENERATE_CONTENT]
}

impl ProtocolFamily {
    /// The codec this family names.
    pub fn codec(self) -> &'static dyn Codec {
        match self {
            Self::ChatCompletions => &CHAT_COMPLETIONS,
            Self::ContentBlocks => &CONTENT_BLOCKS,
            Self::GenerateContent => &GENERATE_CONTENT,
        }
    }
}

/// Check a record's family-specific shape and its declared capabilities
/// against the codec it names.
pub(crate) fn validate_against_codec(config: &ProviderConfig, context: &str) -> Result<()> {
    let codec = config.family.codec();
    let family = config.family.as_str();
    let mode = config
        .schemas
        .as_ref()
        .and_then(|schemas| schemas.streaming.as_ref())
        .and_then(|streaming| streaming.mode);
    if mode != Some(codec.streaming_mode()) {
        bail!(
            "provider config{context}: family {family} reads streaming mode {}",
            codec.streaming_mode().as_str()
        );
    }
    let encodable = codec.encodable();
    let declared = config.capabilities;
    for (name, claimed, can) in [
        ("seed", declared.seed, encodable.seed),
        ("temperature", declared.temperature, encodable.temperature),
    ] {
        if claimed && !can {
            bail!(
                "provider_capability_unencodable: provider config{context} declares capability {name}, which family {family} cannot encode"
            );
        }
    }
    codec.validate_record(config, context)
}

#[cfg(test)]
mod tests;
