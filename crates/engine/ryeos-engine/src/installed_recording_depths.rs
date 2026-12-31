//! The recording depths installed items declare, computed on demand.
//!
//! A runtime or a worker states, in its own signed `recording_depths`, the
//! depth it records for each protocol it runs under. This module lists those
//! declarations across the installed bundles for display and for the report's `declared` entries: it is a list of
//! what installed items declare, never a measurement and never a guarantee,
//! and nothing admits a launch from it (admission judges the one executor
//! resolved for the launch, in the protocols module). The node capability
//! report carries one `declared` entry per listed depth, from this same
//! function, and no floor accepts that grade.
//!
//! Every declaration is read through [`crate::protocols::item_recording_depths`],
//! the one reader of an item's `recording_depths`, from an item the engine's
//! own resolution has verified as installed bundle content signed by a trusted
//! signer. An item that does not verify contributes nothing; an item whose
//! declaration names a protocol it does not run under is listed as refused,
//! typed, and contributes nothing.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::engine::{EffectiveItemRequest, Engine};
use crate::error::EngineError;
use crate::protocol_vocabulary::RecordingDepthDeclaration;
use crate::protocols::ProtocolError;

/// The kinds whose items declare the depth they record.
pub const DECLARING_KINDS: &[&str] = &["runtime", "worker"];

/// One depth declared for one protocol, with the installed items declaring it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeclaredDepth {
    pub protocol: String,
    pub depth: String,
    /// The declaring items' canonical refs, sorted.
    pub items: Vec<String>,
}

/// An installed item whose declaration was refused, with its typed code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefusedDeclaration {
    pub item: String,
    pub code: String,
    pub reason: String,
}

/// Everything installed items declare, as one listing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct InstalledRecordingDepths {
    /// Sorted by protocol, then depth.
    pub declared: Vec<DeclaredDepth>,
    pub refused: Vec<RefusedDeclaration>,
    /// Installed items that did not verify as trusted bundle content and so
    /// contribute nothing, each with why.
    pub unverified: Vec<UnverifiedItem>,
}

/// An installed item that did not verify, and the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnverifiedItem {
    pub item: String,
    pub reason: String,
}

/// What reading one installed item gave.
pub enum ItemDeclaration {
    /// The item did not verify as trusted installed content, with why.
    Unverified(String),
    /// The item verified; its declarations, or the typed refusal of them.
    Read(Result<Vec<RecordingDepthDeclaration>, ProtocolError>),
}

/// Group the items' declarations into the listing.
pub fn collect(
    items: impl IntoIterator<Item = (String, ItemDeclaration)>,
) -> InstalledRecordingDepths {
    let mut grouped: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut refused = Vec::new();
    let mut unverified = Vec::new();
    for (item, reading) in items {
        match reading {
            ItemDeclaration::Unverified(reason) => unverified.push(UnverifiedItem { item, reason }),
            ItemDeclaration::Read(Err(error)) => refused.push(RefusedDeclaration {
                item,
                code: error
                    .code()
                    .unwrap_or("recording_depth_unavailable")
                    .to_owned(),
                reason: error.to_string(),
            }),
            ItemDeclaration::Read(Ok(declarations)) => {
                for declaration in declarations {
                    let key = (declaration.protocol, declaration.depth.name().to_owned());
                    let declaring = grouped.entry(key).or_default();
                    if !declaring.contains(&item) {
                        declaring.push(item.clone());
                    }
                }
            }
        }
    }
    refused.sort_by(|a, b| a.item.cmp(&b.item));
    unverified.sort_by(|a, b| a.item.cmp(&b.item));
    InstalledRecordingDepths {
        declared: grouped
            .into_iter()
            .map(|((protocol, depth), mut items)| {
                items.sort();
                DeclaredDepth {
                    protocol,
                    depth,
                    items,
                }
            })
            .collect(),
        refused,
        unverified,
    }
}

impl Engine {
    /// The recording depths installed runtimes and workers declare. Items are
    /// enumerated from the installed bundle roots only (a project overlay is
    /// never consulted) and each is resolved and verified by the engine's own
    /// pipeline; one that does not verify as trusted bundle content is counted
    /// in `unverified` and contributes nothing.
    pub fn installed_recording_depths(&self) -> Result<InstalledRecordingDepths, EngineError> {
        let roots = self.resolution_roots(
            None,
            crate::contracts::LogicalProject::Absent(
                crate::contracts::LogicalProjectAbsence::Projectless,
            ),
        );
        let mut readings = Vec::new();
        for kind in DECLARING_KINDS {
            let Some(schema) = self.kinds.get(kind) else {
                continue;
            };
            let Some(execution) = schema.execution() else {
                continue;
            };
            for item_ref in crate::item_resolution::try_enumerate_kind_refs(&roots, schema, kind)? {
                let label = item_ref.to_string();
                let effective = self.effective_item(EffectiveItemRequest {
                    item_ref,
                    expected_kind: Some((*kind).to_owned()),
                    project_root: None,
                    logical_project: crate::contracts::LogicalProject::Absent(
                        crate::contracts::LogicalProjectAbsence::Projectless,
                    ),
                    subject_resolution_authority:
                        crate::contracts::SubjectResolutionAuthority::Projectless,
                });
                let reading = match effective {
                    Ok(item)
                        if item.trusted
                            && matches!(
                                item.trust_class,
                                crate::resolution::TrustClass::TrustedBundle
                            ) =>
                    {
                        ItemDeclaration::Read(crate::protocols::item_recording_depths(
                            execution,
                            &item.composed_value,
                        ))
                    }
                    Ok(item) => ItemDeclaration::Unverified(format!(
                        "not trusted installed content (trusted: {}, trust class: {:?})",
                        item.trusted, item.trust_class
                    )),
                    Err(error) => ItemDeclaration::Unverified(format!("{error:#}")),
                };
                readings.push((label, reading));
            }
        }
        Ok(collect(readings))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol_vocabulary::RecordingDepth;

    const SESSION: &str = "protocol:ryeos/core/structured_session";

    fn declares(depth: RecordingDepth) -> ItemDeclaration {
        ItemDeclaration::Read(Ok(vec![RecordingDepthDeclaration {
            protocol: SESSION.to_owned(),
            depth,
        }]))
    }

    #[test]
    fn items_declaring_one_depth_for_one_protocol_are_listed_together() {
        let listing = collect([
            (
                "worker:codex/hosted".to_owned(),
                declares(RecordingDepth::Structured),
            ),
            (
                "worker:claude-code/hosted".to_owned(),
                declares(RecordingDepth::Structured),
            ),
            (
                "worker:opencode/hosted".to_owned(),
                declares(RecordingDepth::Signalled),
            ),
        ]);
        assert_eq!(listing.declared.len(), 2);
        assert_eq!(listing.declared[0].depth, "signalled");
        assert_eq!(listing.declared[1].depth, "structured");
        assert_eq!(
            listing.declared[1].items,
            vec![
                "worker:claude-code/hosted".to_owned(),
                "worker:codex/hosted".to_owned()
            ]
        );
        assert!(listing.refused.is_empty());
        assert!(listing.unverified.is_empty());
    }

    #[test]
    fn an_unverified_item_contributes_nothing() {
        let listing = collect([
            (
                "worker:unsigned/x".to_owned(),
                ItemDeclaration::Unverified("unsigned".to_owned()),
            ),
            (
                "worker:codex/hosted".to_owned(),
                declares(RecordingDepth::Structured),
            ),
        ]);
        assert_eq!(listing.unverified.len(), 1);
        assert_eq!(listing.unverified[0].item, "worker:unsigned/x");
        assert_eq!(listing.declared.len(), 1);
        assert!(
            !listing.declared[0]
                .items
                .contains(&"worker:unsigned/x".to_owned())
        );
    }

    #[test]
    fn a_foreign_protocol_declaration_is_refused_typed_and_listed_for_nothing() {
        let foreign = ProtocolError::RecordingDepthForeignProtocol {
            entry: "protocol:ryeos/core/runtime".to_owned(),
            own: SESSION.to_owned(),
        };
        let listing = collect([
            (
                "worker:bad/hosted".to_owned(),
                ItemDeclaration::Read(Err(foreign)),
            ),
            (
                "worker:codex/hosted".to_owned(),
                declares(RecordingDepth::Structured),
            ),
        ]);
        assert_eq!(listing.refused.len(), 1);
        assert_eq!(listing.refused[0].code, "recording_depth_foreign_protocol");
        assert_eq!(listing.refused[0].item, "worker:bad/hosted");
        assert_eq!(listing.declared.len(), 1);
        assert!(
            !listing.declared[0]
                .items
                .contains(&"worker:bad/hosted".to_owned())
        );
    }

    #[test]
    fn no_installed_declaration_lists_nothing() {
        assert_eq!(collect([]), InstalledRecordingDepths::default());
    }
}
