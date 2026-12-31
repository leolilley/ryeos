//! The directives a signed handler route lets its tool run.
//!
//! A route's `source_config.authority.dispatch` names exact directive refs.
//! The refs travel with the handler's launch as their own field, never as
//! scopes of the route's principal, so the tool it launches may name those
//! directives in a callback and no others. The declaration only narrows what
//! the tool may ask for and gives no authority of its own.

use crate::route_error::RouteConfigError;

/// The declared directive refs, each checked exact, in declaration order.
pub(super) fn dispatch_refs(
    refs: &[String],
    route_id: &str,
) -> Result<Vec<String>, RouteConfigError> {
    refs.iter()
        .map(|item_ref| {
            let invalid = |reason: &str| RouteConfigError::InvalidSourceConfig {
                id: route_id.into(),
                src: item_ref.clone(),
                reason: format!("authority.dispatch: {reason}"),
            };
            let subject = item_ref
                .strip_prefix("directive:")
                .filter(|subject| !subject.is_empty())
                .ok_or_else(|| invalid("each entry must be an exact `directive:` ref"))?;
            if subject.contains('*') {
                return Err(invalid("a directive ref must be exact, not a pattern"));
            }
            Ok(item_ref.clone())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refs(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn each_exact_directive_ref_is_kept_in_order() {
        let kept = dispatch_refs(&refs(&["directive:mail/triage", "directive:a"]), "r").unwrap();
        assert_eq!(kept, refs(&["directive:mail/triage", "directive:a"]));
    }

    #[test]
    fn anything_but_an_exact_directive_ref_is_refused() {
        for bad in [
            "tool:x/y",
            "directive:",
            "directive:mail/*",
            "mail/triage",
            "*",
        ] {
            assert!(dispatch_refs(&refs(&[bad]), "r").is_err(), "{bad}");
        }
    }
}
