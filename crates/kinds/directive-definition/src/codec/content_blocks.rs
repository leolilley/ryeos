//! Wire shape: messages whose content is a list of typed blocks, with tool
//! calls as blocks inside the assistant message; the reply streams as typed
//! events that the reader folds block by block.

use anyhow::{Result, bail};

use super::{Codec, RecordCapabilities};
use crate::{AssistantToolCallsPlacement, ProtocolFamily, ProviderConfig, StreamingMode};

pub(super) struct ContentBlocks;

impl Codec for ContentBlocks {
    fn family(&self) -> ProtocolFamily {
        ProtocolFamily::ContentBlocks
    }

    fn streaming_mode(&self) -> StreamingMode {
        StreamingMode::EventTyped
    }

    fn encodable(&self) -> RecordCapabilities {
        RecordCapabilities {
            seed: false,
            temperature: true,
        }
    }

    fn validate_record(&self, config: &ProviderConfig, context: &str) -> Result<()> {
        if let Some(messages) = config.schemas.as_ref().and_then(|s| s.messages.as_ref())
            && messages.assistant_tool_calls_placement
                != Some(AssistantToolCallsPlacement::InlineBlocks)
        {
            bail!("provider config{context}: content_blocks requires inline_blocks tool calls");
        }
        Ok(())
    }
}
