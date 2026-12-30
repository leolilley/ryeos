//! The directives a signed handler route lets its tool run.
//!
//! A route's `source_config.authority.dispatch` names exact directive refs.
//! Each becomes an execute scope on the route's fixed handler principal, so
//! the tool it launches may ask the daemon to run that directive through its
//! callback channel. The declaration only narrows what the tool may ask for:
//! the callback still judges the directive against the authority the run
//! acts under, so a ref the declaration lacks is refused and a ref it holds
//! gives no authority of its own.

use crate::route_error::RouteConfigError;

/// The execute scope for each declared directive ref, in declaration order.
pub(super) fn dispatch_scopes(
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
            Ok(ryeos_runtime::authorizer::canonical_cap(
                "directive",
                subject,
                "execute",
            ))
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
    fn each_exact_directive_ref_becomes_its_execute_scope() {
        let scopes =
            dispatch_scopes(&refs(&["directive:mail/triage", "directive:a"]), "r").unwrap();
        assert_eq!(
            scopes,
            vec![
                "ryeos.execute.directive.mail/triage".to_string(),
                "ryeos.execute.directive.a".to_string()
            ]
        );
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
            assert!(dispatch_scopes(&refs(&[bad]), "r").is_err(), "{bad}");
        }
    }
}
