use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

const SPEC_SOURCE: &str = include_str!("../../assets/onboarding/v2.yaml");
const SPEC_SCHEMA: &str = "ryeos/onboarding/v2";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OnboardingSpec {
    pub schema: String,
    pub pages: Vec<PageSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct PageSpec {
    pub id: String,
    pub kind: PageKind,
    #[serde(default)]
    pub art: Option<ArtVariant>,
    pub title: String,
    #[serde(default)]
    pub title_style: TitleStyle,
    pub body: String,
    #[serde(default)]
    pub fields: Vec<FieldId>,
    pub action: ActionId,
    #[serde(default)]
    pub next: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum PageKind {
    Introduction,
    Document,
    Form,
    Progress,
    Choice,
    Completion,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ArtVariant {
    /// The ryeos wordmark; the renderer picks the form that fits the terminal.
    Wordmark,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum TitleStyle {
    #[default]
    Plain,
    /// Each word's first letter in the accent, so the initials read as a word.
    Acronym,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum FieldId {
    DisplayName,
    IdentityStatement,
    EntropyContribution,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ActionId {
    Continue,
    InitializeOperator,
    InitializeCore,
    ConfigureProvider,
    Finish,
}

pub(crate) fn load() -> Result<OnboardingSpec> {
    let spec: OnboardingSpec =
        serde_yaml::from_str(SPEC_SOURCE).context("parse embedded onboarding spec")?;
    validate(&spec)?;
    Ok(spec)
}

fn validate(spec: &OnboardingSpec) -> Result<()> {
    if spec.schema != SPEC_SCHEMA {
        bail!("unsupported onboarding schema '{}'", spec.schema);
    }
    if spec.pages.is_empty() {
        bail!("onboarding spec has no pages");
    }
    let mut ids = BTreeSet::new();
    for page in &spec.pages {
        if page.id.trim().is_empty() || !ids.insert(page.id.as_str()) {
            bail!("onboarding page IDs must be non-empty and unique");
        }
        if page.title.trim().is_empty() || page.body.trim().is_empty() {
            bail!("onboarding page '{}' has empty copy", page.id);
        }
        if page.title_style == TitleStyle::Acronym && page.title.split_whitespace().count() < 2 {
            bail!(
                "onboarding page '{}' has an acronym title of one word",
                page.id
            );
        }
        if page.kind != PageKind::Form && !page.fields.is_empty() {
            bail!("non-form onboarding page '{}' declares fields", page.id);
        }
    }
    for page in &spec.pages {
        if let Some(next) = &page.next {
            if !ids.contains(next.as_str()) {
                bail!(
                    "onboarding page '{}' targets unknown page '{next}'",
                    page.id
                );
            }
        } else if page.action != ActionId::Finish {
            bail!(
                "non-terminal onboarding page '{}' has no next page",
                page.id
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_spec_is_strict_and_connected() {
        let spec = load().unwrap();
        assert_eq!(spec.pages.first().unwrap().id, "welcome");
        assert_eq!(spec.pages.last().unwrap().action, ActionId::Finish);
    }

    #[test]
    fn the_welcome_page_carries_the_wordmark_and_the_acronym_title() {
        let spec = load().unwrap();
        let welcome = &spec.pages[0];
        assert_eq!(welcome.art, Some(ArtVariant::Wordmark));
        assert_eq!(welcome.title_style, TitleStyle::Acronym);
        let initials: String = welcome
            .title
            .split_whitespace()
            .filter_map(|word| word.chars().next())
            .collect();
        assert_eq!(initials.to_uppercase(), "RYEOS");
    }

    #[test]
    fn a_previous_schema_is_refused() {
        let source = SPEC_SOURCE.replace(SPEC_SCHEMA, "ryeos/onboarding/v1");
        let spec: OnboardingSpec = serde_yaml::from_str(&source).unwrap();
        assert!(validate(&spec).is_err());
    }

    #[test]
    fn unknown_action_is_rejected() {
        let source = SPEC_SOURCE.replace("action: finish", "action: shell-command");
        assert!(serde_yaml::from_str::<OnboardingSpec>(&source).is_err());
    }
}
