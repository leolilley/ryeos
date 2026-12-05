//! Wire shape: a flat list of role-tagged messages, each carrying its text as
//! a string or a parts array; tool calls ride on the assistant message as a
//! top-level field; the reply streams as incremental deltas that the reader
//! merges into one message.

use anyhow::Result;

use super::{Codec, RecordCapabilities};
use crate::{ProtocolFamily, ProviderConfig, StreamingMode};

pub(super) struct ChatCompletions;

impl Codec for ChatCompletions {
    fn family(&self) -> ProtocolFamily {
        ProtocolFamily::ChatCompletions
    }

    fn streaming_mode(&self) -> StreamingMode {
        StreamingMode::DeltaMerge
    }

    fn encodable(&self) -> RecordCapabilities {
        RecordCapabilities {
            seed: true,
            temperature: true,
        }
    }

    fn validate_record(&self, _config: &ProviderConfig, _context: &str) -> Result<()> {
        Ok(())
    }
}
