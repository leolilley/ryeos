//! The project authority as a product-build reuse digest reads it: what the
//! project contains, not which generation of it the launch was given.
//!
//! A pinned execution is given a fresh snapshot generation on every launch, and
//! a generation's own hash covers its creation time and parents. Hashing the
//! generation would make an unchanged project a new subject each launch, so a
//! recorded build would never be found again. Each generation hash is replaced
//! by the content the generation stands for. Everything else the authority
//! says (project identity, signer project, environment, caps, realization
//! mode) stays exactly as admitted.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use super::ExecutionProjectAuthority;

/// The content a project snapshot generation stands for.
pub fn snapshot_content_identity(project_tree_hash: &str, effective_policy_hash: &str) -> Value {
    json!({
        "project_tree_hash": project_tree_hash,
        "effective_policy_hash": effective_policy_hash,
    })
}

/// The authority with each snapshot generation hash replaced by its content.
/// `content` reads one generation's content; when it cannot, this fails and
/// nothing else is hashed in its place.
pub fn reuse_project_authority(
    authority: &ExecutionProjectAuthority,
    content: &dyn Fn(&str) -> Result<Value>,
) -> Result<Value> {
    let mut value = serde_json::to_value(authority)?;
    let ExecutionProjectAuthority::PinnedGeneration { .. } = authority else {
        return Ok(value);
    };
    let object = value
        .as_object_mut()
        .context("a pinned project authority is an object")?;
    for (generation, projected) in [
        ("base_snapshot_hash", "base_snapshot_content"),
        ("snapshot_hash", "snapshot_content"),
    ] {
        let hash = match object.remove(generation) {
            Some(Value::String(hash)) => hash,
            _ => bail!("a pinned project authority names no `{generation}`"),
        };
        object.insert(projected.to_string(), content(&hash)?);
    }
    // A publication that advances a head writes beyond the build's result and
    // has no reusable identity: the callers refuse it before they get here, and
    // this refuses it too, so an expected head that no capsule edge keeps is
    // never read. A retained head's expected head is the admitted base
    // generation (its validation requires that), which the capsule keeps.
    if let Some(publication) = object
        .get_mut("realization")
        .and_then(|realization| realization.get_mut("terminal_publication"))
        .and_then(Value::as_object_mut)
    {
        if publication.get("kind").and_then(Value::as_str) == Some("advance_head") {
            bail!("a build that advances a head has no reusable identity");
        }
        if let Some(Value::String(expected)) = publication.remove("expected_hash") {
            publication.insert("expected_content".to_string(), content(&expected)?);
        }
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::{
        EnvironmentAuthority, PinnedProjectRealization, PinnedTerminalPublication,
    };

    fn pinned(
        project: &str,
        generation: &str,
        expected: Option<&str>,
    ) -> ExecutionProjectAuthority {
        let terminal_publication = match expected {
            Some(head) => PinnedTerminalPublication::AdvanceHead {
                head_ref: "head:main".into(),
                expected_hash: head.repeat(64),
            },
            None => PinnedTerminalPublication::Discard,
        };
        ExecutionProjectAuthority::pinned(
            project.to_string(),
            None,
            generation.repeat(64),
            PinnedProjectRealization::Cow {
                terminal_publication,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap()
    }

    /// Generation `a` and `b` hold one tree and policy, `c` another tree, and
    /// `d` the first tree under another policy.
    fn content(hash: &str) -> Result<Value> {
        let tree = if hash.starts_with('c') { "2" } else { "1" };
        let policy = if hash.starts_with('d') { "8" } else { "9" };
        Ok(snapshot_content_identity(
            &tree.repeat(64),
            &policy.repeat(64),
        ))
    }

    #[test]
    fn two_generations_of_one_project_with_equal_content_read_the_same() {
        let first = reuse_project_authority(&pinned("project-one", "a", None), &content).unwrap();
        let second = reuse_project_authority(&pinned("project-one", "b", None), &content).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn a_changed_tree_reads_differently() {
        let before = reuse_project_authority(&pinned("project-one", "a", None), &content).unwrap();
        let after = reuse_project_authority(&pinned("project-one", "c", None), &content).unwrap();
        assert_ne!(before, after);
    }

    #[test]
    fn a_changed_policy_reads_differently() {
        let before = reuse_project_authority(&pinned("project-one", "a", None), &content).unwrap();
        let after = reuse_project_authority(&pinned("project-one", "d", None), &content).unwrap();
        assert_ne!(before, after);
    }

    #[test]
    fn two_projects_with_equal_content_never_read_the_same() {
        let one = reuse_project_authority(&pinned("project-one", "a", None), &content).unwrap();
        let two = reuse_project_authority(&pinned("project-two", "a", None), &content).unwrap();
        assert_ne!(one, two);
    }

    #[test]
    fn a_publication_that_advances_a_head_has_no_reusable_identity() {
        let refused =
            reuse_project_authority(&pinned("project-one", "a", Some("a")), &content).unwrap_err();
        assert!(
            refused.to_string().contains("advances a head"),
            "{refused:#}"
        );
    }

    #[test]
    fn an_unreadable_generation_fails_and_nothing_takes_its_place() {
        let unreadable = |_: &str| -> Result<Value> { bail!("unreadable") };
        assert!(reuse_project_authority(&pinned("project-one", "a", None), &unreadable).is_err());
    }

    #[test]
    fn a_retained_head_keeps_its_project_name_hash_and_reads_its_expected_head_as_content() {
        let authority = |generation: &str| {
            let base = generation.repeat(64);
            ExecutionProjectAuthority::pinned(
                "remote-project".to_string(),
                None,
                base.clone(),
                PinnedProjectRealization::Cow {
                    terminal_publication: PinnedTerminalPublication::RetainCurrentHead {
                        owner_component: format!("pid-v1-{}", "b".repeat(64)),
                        // The hash of the head's name: it names the project, and
                        // is the same on every launch of it.
                        project_hash: "d".repeat(64),
                        expected_hash: base,
                    },
                },
                EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap()
        };
        let first = reuse_project_authority(&authority("a"), &content).unwrap();
        let second = reuse_project_authority(&authority("b"), &content).unwrap();
        assert_eq!(first, second);
        let publication = &first["realization"]["terminal_publication"];
        assert_eq!(publication["project_hash"], "d".repeat(64));
        assert!(publication.get("expected_hash").is_none());
        assert!(publication.get("expected_content").is_some());
    }
}
