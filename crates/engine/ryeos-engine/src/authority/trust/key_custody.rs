//! Where the private half of a key is held, as the act that adds the key
//! states it. The value is part of a signed body another party verifies, so
//! the set is fixed here; each value has its own handling where custody is
//! judged, and a new value is added here with that handling.

use serde::{Deserialize, Serialize};

/// The custody an add-key act states for the key it adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCustody {
    /// A key file on the holder's device.
    File,
    /// A hardware-backed key store on the holder's device.
    HardwareStore,
    /// A browser's non-extractable key store.
    BrowserNonExtractable,
    /// A key file held on this node's own volume.
    NodeVolumeFile,
    /// Any value this build does not know. It is read so the act can be
    /// refused typed (`principal_record_custody_unknown`), never applied.
    #[serde(other)]
    Unknown,
}
