//! Wire shape: a list of turns whose content is a `parts` array; the reply
//! streams as complete chunks, each a whole candidate that the reader reads
//! through the declared streaming paths.

use anyhow::{Result, bail};

use super::{Codec, RecordCapabilities};
use crate::{ProtocolFamily, ProviderConfig, StreamingMode};

pub(super) struct GenerateContent;

impl Codec for GenerateContent {
    fn family(&self) -> ProtocolFamily {
        ProtocolFamily::GenerateContent
    }

    fn streaming_mode(&self) -> StreamingMode {
        StreamingMode::CompleteChunks
    }

    fn encodable(&self) -> RecordCapabilities {
        RecordCapabilities {
            seed: false,
            temperature: true,
        }
    }

    fn validate_record(&self, config: &ProviderConfig, context: &str) -> Result<()> {
        let streaming = config
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.streaming.as_ref());
        if streaming.is_none_or(|streaming| streaming.paths.is_none()) {
            bail!(
                "provider config{context}: streaming mode complete_chunks requires streaming.paths"
            );
        }
        if let Some(messages) = config.schemas.as_ref().and_then(|s| s.messages.as_ref())
            && messages.content_key.as_deref() != Some("parts")
        {
            bail!("provider config{context}: generate_content requires messages.content_key=parts");
        }
        Ok(())
    }
}
