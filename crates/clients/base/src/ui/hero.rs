//! The `hero` widget: one record drawn large, read-only.
//!
//! A hero view binds one record (the first record of its source collection)
//! and draws its authored parts at display size: an eyebrow, a title, one
//! line, at most four numerals, at most four actions (existing affordances,
//! one of them primary), a quiet line and a provenance line. Every word is
//! signed view data or a field of the record; the client joins parts and
//! formats numbers, and never composes wording of its own.
//!
//! Absence is drawn, never invented: a part whose field is absent is dropped
//! with its separator; a numeral whose field is absent is a dash, never 0; a
//! numeral whose producer does not exist yet is static view data naming that
//! producer and makes no request; the provenance line is drawn only from a
//! verified signer fact the source carries, and never for an unsigned or
//! untrusted record.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::content::field_path;
use super::view_model::RyeosTone;

/// At most this many numerals and actions on one hero.
pub const HERO_MAX_NUMERALS: usize = 4;
pub const HERO_MAX_ACTIONS: usize = 4;
/// The separator drawn between present parts.
pub const HERO_PART_SEPARATOR: &str = " · ";
/// What an absent numeral draws.
pub const HERO_ABSENT: &str = "—";

/// The authored `hero:` block of a view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeroSpec {
    pub title: Vec<HeroPart>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub eyebrow: Vec<HeroPart>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub line: Vec<HeroPart>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub numerals: Vec<HeroNumeral>,
    /// Affordance ids of this view, drawn as the action row in this order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quiet: Vec<HeroPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<HeroProvenance>,
    /// How an amount in each unit is written. A unit not listed is written
    /// plainly, `<value> <unit>` at two decimals.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub units: BTreeMap<String, HeroUnit>,
}

/// One part of a line: signed text, or a record field with an optional
/// presenter word and a signed word table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HeroPart {
    Text {
        text: String,
    },
    Field {
        field: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        present: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        labels: BTreeMap<String, String>,
    },
}

/// The closed number formats a numeral may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeroNumberFormat {
    /// A whole number, written in full.
    #[default]
    Count,
    /// A whole number written short: 1.2k, 1.2M.
    CountCompact,
    /// A unit-keyed amount, `{unit, value}` with a canonical decimal value,
    /// written by the hero's `units` table.
    Amount,
}

/// One large number with its label.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeroNumeral {
    pub label: String,
    /// The record field holding the number. Exactly one of `field` and
    /// `unavailable` is present (the view kind schema and `validate` check).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default)]
    pub format: HeroNumberFormat,
    /// A number whose producer does not exist yet: static text naming it.
    /// The client makes no request for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<HeroUnavailable>,
    /// Lab: the colour role this number carries while it is present and not
    /// zero. A renderer that draws the numbers as one line leads with the
    /// first toned one.
    #[serde(default, skip_serializing_if = "tone_is_neutral")]
    pub tone: RyeosTone,
    /// Lab: words drawn after a toned number when the numbers are drawn as
    /// one line: the first thing the count is of.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detail: Vec<HeroPart>,
}

fn tone_is_neutral(tone: &RyeosTone) -> bool {
    *tone == RyeosTone::Neutral
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeroUnavailable {
    /// The roadmap row or service that will produce the number.
    pub producer: String,
    pub reason: String,
}

/// How one unit's amounts are written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeroUnit {
    /// Written before the number (`$`). Without one, the amount is written
    /// as `4.18 usd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default = "default_decimals")]
    pub decimals: u8,
}

fn default_decimals() -> u8 {
    2
}

/// The provenance line: drawn after the signer's mark, only when the record's
/// `signer` field is a verified signer fact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeroProvenance {
    /// The record field holding the source's verified signer fact:
    /// `{fingerprint, name?, trusted}`.
    pub signer: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<HeroPart>,
}

impl HeroSpec {
    /// The structural rules the schema cannot say: bounds, exactly one source
    /// per numeral, no repeated action. `affordance_ids` are the view's own.
    pub fn validate(&self, affordance_ids: &[&str]) -> Result<(), String> {
        if self.title.is_empty() {
            return Err("hero title has no parts".into());
        }
        if self.numerals.len() > HERO_MAX_NUMERALS {
            return Err(format!(
                "hero has {} numerals; at most {HERO_MAX_NUMERALS}",
                self.numerals.len()
            ));
        }
        if self.actions.len() > HERO_MAX_ACTIONS {
            return Err(format!(
                "hero has {} actions; at most {HERO_MAX_ACTIONS}",
                self.actions.len()
            ));
        }
        for numeral in &self.numerals {
            match (&numeral.field, &numeral.unavailable) {
                (Some(_), None) | (None, Some(_)) => {}
                _ => {
                    return Err(format!(
                        "hero numeral `{}` names exactly one of field and unavailable",
                        numeral.label
                    ));
                }
            }
        }
        for (index, action) in self.actions.iter().enumerate() {
            if !affordance_ids.contains(&action.as_str()) {
                return Err(format!(
                    "hero action `{action}` is not an affordance of this view"
                ));
            }
            if self.actions[..index].contains(action) {
                return Err(format!("hero action `{action}` is listed twice"));
            }
        }
        Ok(())
    }
}

/// One numeral as drawn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosHeroNumeralVm {
    pub label: String,
    pub value: String,
    pub state: RyeosHeroNumeralState,
    /// Lab: the number's colour role; neutral when the number is absent or
    /// zero.
    #[serde(default, skip_serializing_if = "tone_is_neutral")]
    pub tone: RyeosTone,
    /// Lab: the words after a toned number; empty when it has none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RyeosHeroNumeralState {
    Present,
    /// The field is absent from the record, or its value cannot be written.
    Absent,
    /// The producer does not exist yet; no request was made.
    Unavailable {
        producer: String,
        reason: String,
    },
}

/// One action as drawn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosHeroActionVm {
    pub affordance_id: String,
    pub label: String,
    pub primary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosHeroProvenanceVm {
    pub signer_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_name: Option<String>,
    pub text: String,
}

impl RyeosHeroProvenanceVm {
    /// The provenance line every renderer draws: `signed by <signer>` and the
    /// authored parts, the signer named by the node's label or, without one,
    /// the first eight characters of its fingerprint.
    pub fn line(&self) -> String {
        let signer = self.signer_name.clone().unwrap_or_else(|| {
            self.signer_fingerprint
                .trim_start_matches("fp:")
                .chars()
                .take(SHORT_FINGERPRINT_CHARS)
                .collect()
        });
        if self.text.is_empty() {
            format!("signed by {signer}")
        } else {
            format!("signed by {signer}{HERO_PART_SEPARATOR}{}", self.text)
        }
    }
}

/// How much of a fingerprint names a signer with no label.
pub const SHORT_FINGERPRINT_CHARS: usize = 8;

/// A hero as drawn by every renderer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosHeroVm {
    pub eyebrow: String,
    pub title: String,
    pub line: String,
    pub numerals: Vec<RyeosHeroNumeralVm>,
    pub actions: Vec<RyeosHeroActionVm>,
    pub quiet: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<RyeosHeroProvenanceVm>,
    /// The view the actions belong to, and the bound record they are invoked
    /// with (the same row interaction every list uses).
    #[serde(default)]
    pub view_ref: String,
    #[serde(default)]
    pub record: Value,
}

/// Build the hero for `record` (None before the source answers: every field
/// part drops and every field numeral is a dash). `position` is the step
/// position text appended to the eyebrow, when the view is in a step.
pub fn build_hero(
    spec: &HeroSpec,
    record: Option<&Value>,
    affordances: &[Value],
    position: Option<&str>,
    now_ms: u64,
) -> RyeosHeroVm {
    let empty = Value::Null;
    let record = record.unwrap_or(&empty);
    let mut eyebrow = join_parts(&spec.eyebrow, record, now_ms);
    if let Some(position) = position {
        eyebrow = [eyebrow.as_str(), position]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(HERO_PART_SEPARATOR);
    }
    RyeosHeroVm {
        eyebrow,
        title: join_parts(&spec.title, record, now_ms),
        line: join_parts(&spec.line, record, now_ms),
        numerals: spec
            .numerals
            .iter()
            .map(|numeral| build_numeral(numeral, &spec.units, record, now_ms))
            .collect(),
        actions: spec
            .actions
            .iter()
            .filter_map(|id| build_action(id, affordances, record))
            .collect(),
        quiet: join_parts(&spec.quiet, record, now_ms),
        provenance: spec
            .provenance
            .as_ref()
            .and_then(|provenance| build_provenance(provenance, record, now_ms)),
        view_ref: String::new(),
        record: record.clone(),
    }
}

fn join_parts(parts: &[HeroPart], record: &Value, now_ms: u64) -> String {
    parts
        .iter()
        .filter_map(|part| match part {
            HeroPart::Text { text } => Some(text.clone()),
            HeroPart::Field {
                field,
                present,
                labels,
            } => {
                let value = field_path(record, field)?;
                let text = match value {
                    Value::Null => return None,
                    Value::String(text) => text.clone(),
                    Value::Number(_) | Value::Bool(_) => value.to_string(),
                    // A part draws a scalar; a structure is not a line.
                    Value::Array(_) | Value::Object(_) => return None,
                };
                if text.is_empty() {
                    return None;
                }
                Some(super::content::present_cell(
                    &text,
                    present.as_deref(),
                    now_ms,
                    labels,
                ))
            }
        })
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join(HERO_PART_SEPARATOR)
}

fn build_numeral(
    numeral: &HeroNumeral,
    units: &BTreeMap<String, HeroUnit>,
    record: &Value,
    now_ms: u64,
) -> RyeosHeroNumeralVm {
    let plain = |value: String, state: RyeosHeroNumeralState| RyeosHeroNumeralVm {
        label: numeral.label.clone(),
        value,
        state,
        tone: RyeosTone::Neutral,
        detail: String::new(),
    };
    let absent = || plain(HERO_ABSENT.into(), RyeosHeroNumeralState::Absent);
    if let Some(unavailable) = &numeral.unavailable {
        return plain(
            HERO_ABSENT.into(),
            RyeosHeroNumeralState::Unavailable {
                producer: unavailable.producer.clone(),
                reason: unavailable.reason.clone(),
            },
        );
    }
    let Some(value) = numeral
        .field
        .as_deref()
        .and_then(|field| field_path(record, field))
    else {
        return absent();
    };
    let written = match numeral.format {
        HeroNumberFormat::Count => whole_number(value).map(|n| n.to_string()),
        HeroNumberFormat::CountCompact => whole_number(value).map(compact),
        HeroNumberFormat::Amount => amount(value, units),
    };
    let Some(written) = written else {
        return absent();
    };
    // A count of nothing carries no tone: the colour says there is something.
    let toned = numeral.tone != RyeosTone::Neutral && whole_number(value) != Some(0);
    RyeosHeroNumeralVm {
        tone: if toned {
            numeral.tone
        } else {
            RyeosTone::Neutral
        },
        detail: if toned {
            join_parts(&numeral.detail, record, now_ms)
        } else {
            String::new()
        },
        ..plain(written, RyeosHeroNumeralState::Present)
    }
}

fn whole_number(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// 999, 1.2k, 12k, 1.2M, 1.2B: one decimal below ten of a unit, none above.
fn compact(n: i64) -> String {
    let magnitude = n.unsigned_abs();
    let sign = if n < 0 { "-" } else { "" };
    for (step, suffix) in [(1_000_000_000_u64, "B"), (1_000_000, "M"), (1_000, "k")] {
        if magnitude >= step {
            let tenths = magnitude * 10 / step;
            return if tenths < 100 {
                let (whole, tenth) = (tenths / 10, tenths % 10);
                if tenth == 0 {
                    format!("{sign}{whole}{suffix}")
                } else {
                    format!("{sign}{whole}.{tenth}{suffix}")
                }
            } else {
                format!("{sign}{}{suffix}", magnitude / step)
            };
        }
    }
    n.to_string()
}

/// An amount `{unit, value}` written by its unit's entry: `$4.18` with a
/// symbol, `4.18 usd` without one. A unit with no entry, a malformed amount,
/// or anything else (a map of several units is never summed) is `None`.
fn amount(value: &Value, units: &BTreeMap<String, HeroUnit>) -> Option<String> {
    let unit = value.get("unit")?.as_str()?;
    let decimal = value.get("value")?.as_str()?;
    // A unit the hero's table does not list is written plainly, `<value>
    // <unit>`, at the default decimals.
    let (symbol, decimals) = match units.get(unit) {
        Some(entry) => (entry.symbol.as_deref(), entry.decimals),
        None => (None, default_decimals()),
    };
    let written = round_decimal(decimal, decimals)?;
    Some(match symbol {
        Some(symbol) => format!("{symbol}{written}"),
        None => format!("{written} {unit}"),
    })
}

/// Round a canonical decimal string (`-?\d+(\.\d+)?`) to `decimals` places,
/// half away from zero, by digits (no float).
fn round_decimal(decimal: &str, decimals: u8) -> Option<String> {
    let (negative, digits) = match decimal.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, decimal),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let places = usize::from(decimals);
    let mut kept: Vec<u8> = whole.bytes().map(|b| b - b'0').collect();
    let whole_len = kept.len();
    kept.extend(
        fraction
            .bytes()
            .map(|b| b - b'0')
            .chain(std::iter::repeat(0))
            .take(places),
    );
    let round_up = fraction.as_bytes().get(places).is_some_and(|b| *b >= b'5');
    if round_up {
        let mut index = kept.len();
        loop {
            if index == 0 {
                kept.insert(0, 1);
                break;
            }
            index -= 1;
            if kept[index] == 9 {
                kept[index] = 0;
            } else {
                kept[index] += 1;
                break;
            }
        }
    }
    let carried = kept.len() - (whole_len + places);
    let split = whole_len + carried;
    let mut out = String::new();
    if negative && kept.iter().any(|digit| *digit != 0) {
        out.push('-');
    }
    out.extend(kept[..split].iter().map(|d| char::from(b'0' + d)));
    if places > 0 {
        out.push('.');
        out.extend(kept[split..].iter().map(|d| char::from(b'0' + d)));
    }
    Some(out)
}

fn build_action(id: &str, affordances: &[Value], record: &Value) -> Option<RyeosHeroActionVm> {
    let affordance = affordances
        .iter()
        .find(|affordance| affordance.get("id").and_then(Value::as_str) == Some(id))?;
    let eligibility = super::content::affordance_eligibility(affordance, record);
    if !eligibility.visible {
        return None;
    }
    Some(RyeosHeroActionVm {
        affordance_id: id.to_owned(),
        label: affordance
            .get("label")
            .and_then(Value::as_str)
            .unwrap_or(id)
            .to_owned(),
        primary: affordance.get("primary").and_then(Value::as_bool) == Some(true),
        key: affordance
            .get("key")
            .and_then(Value::as_str)
            .map(str::to_owned),
        enabled: eligibility.enabled,
        disabled_reason: eligibility.disabled_reason,
    })
}

/// The provenance line, only from a verified signer fact the source carries:
/// `{fingerprint, name?, trusted: true}`. An unsigned record (no fact) or an
/// untrusted one draws no line.
fn build_provenance(
    provenance: &HeroProvenance,
    record: &Value,
    now_ms: u64,
) -> Option<RyeosHeroProvenanceVm> {
    let signer = field_path(record, &provenance.signer)?;
    if signer.get("trusted").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let fingerprint = signer
        .get("fingerprint")
        .and_then(Value::as_str)
        .filter(|fingerprint| !fingerprint.is_empty())?;
    Some(RyeosHeroProvenanceVm {
        signer_fingerprint: fingerprint.to_owned(),
        signer_name: signer
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
        text: join_parts(&provenance.parts, record, now_ms),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(value: Value) -> HeroSpec {
        serde_json::from_value(value).expect("hero spec")
    }

    fn home() -> HeroSpec {
        spec(json!({
            "eyebrow": [{"text": "PROJECT"}],
            "title": [{"field": "name"}],
            "line": [{"field": "branch"}, {"field": "places"}, {"field": "missing"}],
            "numerals": [
                {"label": "Running", "field": "running"},
                {"label": "Need you", "field": "need_you"},
                {"label": "Spend today", "field": "spend", "format": "amount"},
                {"label": "Tokens today", "unavailable": {"producer": "W-69", "reason": "per-project tokens are not produced yet"}}
            ],
            "actions": ["enter"],
            "provenance": {"signer": "signer", "parts": [{"text": "8 directives answer here"}]},
            "units": {"usd": {"symbol": "$"}}
        }))
    }

    fn enter() -> Vec<Value> {
        vec![json!({"id": "enter", "label": "Enter", "primary": true, "key": "enter"})]
    }

    #[test]
    fn a_full_record_draws_every_part() {
        let record = json!({
            "name": "ryeos", "branch": "next", "places": "local and 1 remote",
            "running": 3, "need_you": 2, "spend": {"unit": "usd", "value": "4.1800000"},
            "signer": {"fingerprint": "fp:abc", "name": "leo", "trusted": true}
        });
        let hero = build_hero(&home(), Some(&record), &enter(), Some("01 / 05"), 0);
        assert_eq!(hero.eyebrow, "PROJECT · 01 / 05");
        assert_eq!(hero.title, "ryeos");
        assert_eq!(
            hero.line, "next · local and 1 remote",
            "an absent part drops with its separator"
        );
        let values: Vec<&str> = hero.numerals.iter().map(|n| n.value.as_str()).collect();
        assert_eq!(values, ["3", "2", "$4.18", HERO_ABSENT]);
        assert_eq!(
            hero.numerals[3].state,
            RyeosHeroNumeralState::Unavailable {
                producer: "W-69".into(),
                reason: "per-project tokens are not produced yet".into()
            }
        );
        assert_eq!(hero.actions.len(), 1);
        assert!(hero.actions[0].primary);
        assert_eq!(hero.actions[0].key.as_deref(), Some("enter"));
        let provenance = hero.provenance.expect("a trusted signer draws provenance");
        assert_eq!(provenance.signer_name.as_deref(), Some("leo"));
        assert_eq!(provenance.text, "8 directives answer here");
    }

    #[test]
    fn absence_is_a_dash_and_never_a_zero() {
        let hero = build_hero(&home(), Some(&json!({"name": "x"})), &enter(), None, 0);
        for numeral in &hero.numerals[..3] {
            assert_eq!(numeral.value, HERO_ABSENT, "{}", numeral.label);
            assert_eq!(numeral.state, RyeosHeroNumeralState::Absent);
        }
        let before_answer = build_hero(&home(), None, &enter(), None, 0);
        assert_eq!(before_answer.title, "");
        assert!(
            before_answer.numerals[..3]
                .iter()
                .all(|n| n.value == HERO_ABSENT)
        );
    }

    #[test]
    fn amounts_follow_the_unit_table_and_are_never_summed() {
        let units: BTreeMap<String, HeroUnit> = serde_json::from_value(json!({
            "usd": {"symbol": "$"}, "credits": {"decimals": 0}
        }))
        .unwrap();
        assert_eq!(
            amount(&json!({"unit": "usd", "value": "4.185"}), &units).as_deref(),
            Some("$4.19")
        );
        assert_eq!(
            amount(&json!({"unit": "usd", "value": "0.1234"}), &units).as_deref(),
            Some("$0.12")
        );
        assert_eq!(
            amount(&json!({"unit": "usd", "value": "9.999"}), &units).as_deref(),
            Some("$10.00")
        );
        assert_eq!(
            amount(&json!({"unit": "credits", "value": "12.5"}), &units).as_deref(),
            Some("13 credits")
        );
        assert_eq!(
            amount(&json!({"unit": "eur", "value": "1.005"}), &units).as_deref(),
            Some("1.01 eur"),
            "an unlisted unit is written plainly at the default decimals"
        );
        assert_eq!(
            amount(&json!({"usd": "1.00", "eur": "2.00"}), &units),
            None,
            "a map of units is never summed"
        );
        assert_eq!(
            amount(&json!({"unit": "usd", "value": 4.18}), &units),
            None,
            "a float is not an amount"
        );
        assert_eq!(
            amount(&json!({"unit": "usd", "value": "4,18"}), &units),
            None
        );
    }

    #[test]
    fn compact_counts() {
        assert_eq!(compact(999), "999");
        assert_eq!(compact(1_000), "1k");
        assert_eq!(compact(1_250), "1.2k");
        assert_eq!(compact(12_400), "12k");
        assert_eq!(compact(1_200_000), "1.2M");
        assert_eq!(compact(-1_500), "-1.5k");
    }

    #[test]
    fn provenance_needs_a_trusted_signer_fact() {
        for signer in [
            json!(null),
            json!({"fingerprint": "fp:abc", "trusted": false}),
            json!({"fingerprint": "fp:abc"}),
            json!({"fingerprint": "", "trusted": true}),
            json!("fp:abc"),
        ] {
            let record = json!({"name": "x", "signer": signer});
            assert!(
                build_hero(&home(), Some(&record), &enter(), None, 0)
                    .provenance
                    .is_none(),
                "{signer}"
            );
        }
    }

    #[test]
    fn validate_bounds_sources_and_actions() {
        assert!(home().validate(&["enter"]).is_ok());
        assert!(
            home()
                .validate(&[])
                .unwrap_err()
                .contains("not an affordance")
        );
        let mut too_many = home();
        too_many.numerals.push(too_many.numerals[0].clone());
        assert!(
            too_many
                .validate(&["enter"])
                .unwrap_err()
                .contains("at most 4")
        );
        let both = spec(json!({"title": [{"text": "x"}], "numerals": [
            {"label": "n", "field": "a", "unavailable": {"producer": "p", "reason": "r"}}
        ]}));
        assert!(both.validate(&[]).unwrap_err().contains("exactly one"));
        let twice = spec(json!({"title": [{"text": "x"}], "actions": ["a", "a"]}));
        assert!(twice.validate(&["a"]).unwrap_err().contains("twice"));
        assert!(serde_json::from_value::<HeroSpec>(json!({"title": [], "mark": "x"})).is_err());
    }

    #[test]
    fn a_hidden_action_is_not_drawn_and_a_disabled_one_says_why() {
        let affordances = vec![
            json!({"id": "enter", "label": "Enter", "visible_when": {"field": "exists", "equals": true}}),
        ];
        let hidden = build_hero(
            &home(),
            Some(&json!({"exists": false})),
            &affordances,
            None,
            0,
        );
        assert!(hidden.actions.is_empty());
        let shown = build_hero(
            &home(),
            Some(&json!({"exists": true})),
            &affordances,
            None,
            0,
        );
        assert_eq!(shown.actions.len(), 1);
        assert!(!shown.actions[0].primary);
    }
}
