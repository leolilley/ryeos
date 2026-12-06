//! The hero widget's terminal form: one record as a stacked text block, no
//! border. The eyebrow, the title, the line, the numerals on one row, the
//! actions as key chips (the primary first, marked), the quiet line and the
//! provenance line. Empty parts take no row.

use ryeos_client_base::ui::hero::{RyeosHeroNumeralState, RyeosHeroVm};

/// The lines the terminal draws for a hero, top to bottom.
pub fn hero_lines(hero: &RyeosHeroVm) -> Vec<String> {
    let mut lines = Vec::new();
    if !hero.eyebrow.is_empty() {
        lines.push(hero.eyebrow.clone());
    }
    lines.push(hero.title.clone());
    if !hero.line.is_empty() {
        lines.push(hero.line.clone());
    }
    if !hero.numerals.is_empty() {
        lines.push(String::new());
        lines.push(
            hero.numerals
                .iter()
                .map(|numeral| match &numeral.state {
                    RyeosHeroNumeralState::Unavailable { producer, .. } => {
                        format!("{} {} ({producer})", numeral.value, numeral.label)
                    }
                    _ => format!("{} {}", numeral.value, numeral.label),
                })
                .collect::<Vec<_>>()
                .join("  ·  "),
        );
    }
    if !hero.actions.is_empty() {
        lines.push(String::new());
        let mut actions: Vec<_> = hero.actions.iter().collect();
        actions.sort_by_key(|action| !action.primary);
        lines.push(
            actions
                .iter()
                .map(|action| {
                    let mark = if action.primary { "▸ " } else { "" };
                    let chip = action
                        .key
                        .as_deref()
                        .map(|key| format!("[{}] ", key_word(key)))
                        .unwrap_or_default();
                    let state = match (&action.enabled, &action.disabled_reason) {
                        (true, _) => String::new(),
                        (false, Some(reason)) => format!(" ({reason})"),
                        (false, None) => " (unavailable)".to_string(),
                    };
                    format!("{mark}{chip}{}{state}", action.label)
                })
                .collect::<Vec<_>>()
                .join("   "),
        );
    }
    if !hero.quiet.is_empty() {
        lines.push(hero.quiet.clone());
    }
    if let Some(provenance) = &hero.provenance {
        let signer = provenance
            .signer_name
            .clone()
            .unwrap_or_else(|| short_fingerprint(&provenance.signer_fingerprint));
        lines.push(if provenance.text.is_empty() {
            format!("signed by {signer}")
        } else {
            format!("signed by {signer} · {}", provenance.text)
        });
    }
    lines
}

fn key_word(key: &str) -> String {
    match key {
        "enter" => "Enter".to_string(),
        "esc" => "Esc".to_string(),
        other => other.to_string(),
    }
}

fn short_fingerprint(fingerprint: &str) -> String {
    let bare = fingerprint.strip_prefix("fp:").unwrap_or(fingerprint);
    bare.chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_client_base::ui::hero::{
        RyeosHeroActionVm, RyeosHeroNumeralVm, RyeosHeroProvenanceVm,
    };

    fn hero() -> RyeosHeroVm {
        RyeosHeroVm {
            eyebrow: "PROJECT · 01 / 05".into(),
            title: "ryeos".into(),
            line: "next · local and 1 remote".into(),
            numerals: vec![
                RyeosHeroNumeralVm {
                    label: "Running".into(),
                    value: "3".into(),
                    state: RyeosHeroNumeralState::Present,
                },
                RyeosHeroNumeralVm {
                    label: "Tokens today".into(),
                    value: "—".into(),
                    state: RyeosHeroNumeralState::Unavailable {
                        producer: "W-69".into(),
                        reason: "not produced yet".into(),
                    },
                },
            ],
            actions: vec![
                RyeosHeroActionVm {
                    affordance_id: "inspect".into(),
                    label: "Inspect".into(),
                    primary: false,
                    key: Some("i".into()),
                    enabled: false,
                    disabled_reason: Some("not registered".into()),
                },
                RyeosHeroActionVm {
                    affordance_id: "enter".into(),
                    label: "Enter".into(),
                    primary: true,
                    key: Some("enter".into()),
                    enabled: true,
                    disabled_reason: None,
                },
            ],
            quiet: String::new(),
            provenance: Some(RyeosHeroProvenanceVm {
                signer_fingerprint: "fp:0123456789abcdef".into(),
                signer_name: None,
                text: "8 directives answer here".into(),
            }),
            view_ref: "view:test/hero".into(),
            record: serde_json::Value::Null,
        }
    }

    #[test]
    fn a_hero_is_a_stacked_block_with_the_primary_action_first() {
        assert_eq!(
            hero_lines(&hero()),
            [
                "PROJECT · 01 / 05",
                "ryeos",
                "next · local and 1 remote",
                "",
                "3 Running  ·  — Tokens today (W-69)",
                "",
                "▸ [Enter] Enter   [i] Inspect (not registered)",
                "signed by 01234567 · 8 directives answer here",
            ]
        );
    }

    #[test]
    fn empty_parts_take_no_row() {
        let bare = RyeosHeroVm {
            eyebrow: String::new(),
            title: "x".into(),
            line: String::new(),
            numerals: Vec::new(),
            actions: Vec::new(),
            quiet: String::new(),
            provenance: None,
            view_ref: String::new(),
            record: serde_json::Value::Null,
        };
        assert_eq!(hero_lines(&bare), ["x"]);
    }
}
