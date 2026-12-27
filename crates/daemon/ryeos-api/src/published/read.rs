//! A publication read made with no HTTP request: the one function `serve`
//! answers a request with, behind the same live no-key role check. A keyless
//! UI source calls this, so what it returns is what `/published` returns.

use ryeos_app::state::AppState;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{PublishedRoute, gate, handle, route_capability};

/// The closed list of publication reads: list, describe and one named blob.
/// A read the list does not name is not a publication read. The index and the
/// node descriptor are not on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PublishedRead {
    List {},
    Describe { id: String },
    Blob { id: String, hash: String },
}

impl PublishedRead {
    /// The ops, as a source names them.
    pub const OPS: [&'static str; 3] = ["list", "describe", "blob"];

    fn route(&self) -> PublishedRoute {
        match self {
            Self::List {} => PublishedRoute::List,
            Self::Describe { .. } => PublishedRoute::Describe,
            Self::Blob { .. } => PublishedRoute::Blob,
        }
    }

    /// The capability the no-key role must hold for this read to serve.
    pub fn capability(&self) -> &'static str {
        route_capability(self.route())
    }

    fn captures(&self) -> std::collections::BTreeMap<&'static str, String> {
        let mut captures = std::collections::BTreeMap::new();
        match self {
            Self::List {} => {}
            Self::Describe { id } => {
                captures.insert("id", id.clone());
            }
            Self::Blob { id, hash } => {
                captures.insert("id", id.clone());
                captures.insert("hash", hash.clone());
            }
        }
        captures
    }
}

/// What a read returned: the bytes `/published` would serve.
#[derive(Debug)]
pub struct PublishedAnswer {
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

/// Why a read was refused: the status and typed code `/published` answers
/// with, and its extra fields.
#[derive(Debug)]
pub struct PublishedRefusal {
    pub status: u16,
    pub code: &'static str,
    pub extra: Value,
}

/// Read `read` as `/published` does: the live no-key role must hold its
/// capability, then the same handler answers.
pub fn read(app: &AppState, read: &PublishedRead) -> Result<PublishedAnswer, PublishedRefusal> {
    let refused = |refused: super::Refused| PublishedRefusal {
        status: refused.status.as_u16(),
        code: refused.code,
        extra: refused.extra,
    };
    gate::require(app, read.route()).map_err(refused)?;
    handle(app, read.route(), &read.captures())
        .map(|served| PublishedAnswer {
            content_type: served.content_type,
            bytes: served.bytes,
        })
        .map_err(refused)
}
