//! Node-owned bounds on a run's request for input from a person.
//!
//! - `max_prompt_bytes`: the most bytes of prompt text one request may carry.
//! - `max_options`: the most options one request may offer.
//!
//! Each field is stated by the profile the node starts from and changed by the
//! node's owner as data. There is no code default: a body that omits a field is
//! refused with `input_request_field_missing` naming it, and a value that is
//! not a positive whole number is refused with `input_request_field_invalid`.

use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "input_request";

/// The only schema this section is read at.
pub const CURRENT_SCHEMA: u32 = 1;

/// The refusal code of a body that omits a field.
pub const FIELD_MISSING_CODE: &str = "input_request_field_missing";
/// The refusal code of a body whose field holds a value the field does not take.
pub const FIELD_INVALID_CODE: &str = "input_request_field_invalid";

const FIELDS: [&str; 2] = ["max_prompt_bytes", "max_options"];

/// The compiled section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct InputRequestPolicy {
    pub max_prompt_bytes: usize,
    pub max_options: usize,
}

impl InputRequestPolicy {
    /// Read a section body. Every field is required; an unknown key is refused.
    pub fn from_value(body: &Value) -> anyhow::Result<Self> {
        let map = body
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("input_request policy must be a mapping"))?;
        for key in map.keys() {
            if key != "schema" && !FIELDS.contains(&key.as_str()) {
                anyhow::bail!("{FIELD_INVALID_CODE}: {key}: no such field");
            }
        }
        let positive = |name: &str| -> anyhow::Result<usize> {
            let value = map
                .get(name)
                .ok_or_else(|| anyhow::anyhow!("{FIELD_MISSING_CODE}: {name}"))?;
            match value.as_u64() {
                Some(number) if number > 0 => Ok(usize::try_from(number)?),
                _ => {
                    anyhow::bail!("{FIELD_INVALID_CODE}: {name}: expected a positive whole number")
                }
            }
        };
        Ok(Self {
            max_prompt_bytes: positive("max_prompt_bytes")?,
            max_options: positive("max_options")?,
        })
    }

    /// The policy every shipped init profile carries. Builds exact test
    /// snapshots only; a node's policy always comes from its signed generation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn as_shipped() -> Self {
        Self {
            max_prompt_bytes: 4096,
            max_options: 16,
        }
    }
}

impl TypedNodePolicy for InputRequestPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct InputRequestPolicySection;

impl NodePolicySection for InputRequestPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[CURRENT_SCHEMA]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        Ok(Arc::new(InputRequestPolicy::from_value(body)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn body() -> Value {
        json!({"schema": 1, "max_prompt_bytes": 4096, "max_options": 16})
    }

    fn code(body: &Value) -> String {
        InputRequestPolicy::from_value(body)
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn a_complete_body_compiles() {
        let policy = InputRequestPolicy::from_value(&body()).unwrap();
        assert_eq!(policy.max_prompt_bytes, 4096);
        assert_eq!(policy.max_options, 16);
    }

    #[test]
    fn an_omitted_field_is_refused_naming_it() {
        for name in FIELDS {
            let mut partial = body();
            partial.as_object_mut().unwrap().remove(name);
            assert_eq!(code(&partial), format!("{FIELD_MISSING_CODE}: {name}"));
        }
    }

    #[test]
    fn a_zero_or_wrong_value_or_an_unknown_field_is_refused_typed() {
        for name in FIELDS {
            for bad in [json!(0), json!(-1), json!("many"), json!(1.5)] {
                let mut next = body();
                next[name] = bad;
                assert!(code(&next).starts_with(FIELD_INVALID_CODE), "{name}");
            }
        }
        let mut extra = body();
        extra["extra"] = json!(1);
        assert!(code(&extra).starts_with(FIELD_INVALID_CODE));
    }

    #[test]
    fn the_section_refuses_a_body_without_a_current_schema() {
        let table = crate::node_policy::NodePolicyTable::new();
        let section = table.get(SECTION_NAME).unwrap();
        let context = NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: "input_request.yaml".into(),
            signer_fingerprint: String::new(),
        };
        let mut no_schema = body();
        no_schema.as_object_mut().unwrap().remove("schema");
        assert!(section.parse_record(&context, &no_schema).is_err());
        assert!(section.parse_record(&context, &body()).is_ok());
    }
}
