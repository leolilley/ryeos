//! Money units and unit-carrying amounts.
//!
//! A unit is an opaque, lower-case ASCII label compared by byte equality
//! only. The substrate keeps no registry of units, no conversion and no
//! default: a missing or malformed unit is refused, never normalised.
//!
//! Wire shapes:
//! - one amount: `{ "unit": "usd", "value": "0.03" }`;
//! - a set of amounts: a map keyed by unit, `{ "eur": "3", "usd": "4" }`,
//!   written sorted by bytes; a unit that appears twice is refused at parse.

use std::collections::BTreeMap;

use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::money::{MoneyError, UsdNanos};

/// Longest unit, in bytes.
pub const MAX_UNIT_BYTES: usize = 16;
/// Longest unit text a refusal echoes back, in bytes.
pub const MAX_UNIT_ECHO_BYTES: usize = 32;

/// Typed refusal: the text is not a unit, or no unit was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmountUnitInvalid {
    /// The offending text truncated to [`MAX_UNIT_ECHO_BYTES`]; `None` when
    /// the unit was missing.
    pub unit: Option<String>,
    pub unit_truncated: bool,
}

impl AmountUnitInvalid {
    pub const CODE: &'static str = "amount_unit_invalid";

    pub fn new(unit: Option<&str>) -> Self {
        match unit {
            None => Self {
                unit: None,
                unit_truncated: false,
            },
            Some(text) => {
                let mut end = text.len().min(MAX_UNIT_ECHO_BYTES);
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                Self {
                    unit: Some(text[..end].to_string()),
                    unit_truncated: end < text.len(),
                }
            }
        }
    }

    pub fn code(&self) -> &'static str {
        Self::CODE
    }

    /// The structured fields the refusal carries on every error surface.
    pub fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "unit": self.unit,
            "unit_truncated": self.unit_truncated,
        })
    }

    /// The refusal in `error`'s cause chain, if any.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for AmountUnitInvalid {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.unit {
            None => write!(
                formatter,
                "{}: a unit is required and none was given",
                Self::CODE
            ),
            Some(unit) => write!(
                formatter,
                "{}: `{unit}`{} is not a unit; a unit is 1 to {MAX_UNIT_BYTES} bytes of lower-case \
                 ASCII letters and digits, starting with a letter, with single hyphens between \
                 parts",
                Self::CODE,
                if self.unit_truncated {
                    " (truncated)"
                } else {
                    ""
                }
            ),
        }
    }
}

impl std::error::Error for AmountUnitInvalid {}

/// Typed refusal: a sum, comparison or settlement across two units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmountUnitMismatch {
    pub left_unit: String,
    pub right_unit: String,
    /// Where the mismatch was found, e.g. `config` for a signed document
    /// checked at load.
    pub at: String,
    /// The reservation the mismatch belongs to, where one applies.
    pub reservation_id: Option<String>,
}

impl AmountUnitMismatch {
    pub const CODE: &'static str = "amount_unit_mismatch";

    pub fn code(&self) -> &'static str {
        Self::CODE
    }

    /// The structured fields the refusal carries on every error surface.
    pub fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "left_unit": self.left_unit,
            "right_unit": self.right_unit,
            "at": self.at,
            "reservation_id": self.reservation_id,
        })
    }

    /// The refusal in `error`'s cause chain, if any.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for AmountUnitMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: `{}` and `{}` are different units and are never summed, compared or converted \
             (at {})",
            Self::CODE,
            self.left_unit,
            self.right_unit,
            self.at
        )
    }
}

impl std::error::Error for AmountUnitMismatch {}

/// Refuse unless `left` and `right` are the same unit (byte equality).
pub fn require_same_unit(
    left: &str,
    right: &str,
    at: &str,
    reservation_id: Option<&str>,
) -> Result<(), AmountUnitMismatch> {
    if left == right {
        return Ok(());
    }
    Err(AmountUnitMismatch {
        left_unit: left.to_string(),
        right_unit: right.to_string(),
        at: at.to_string(),
        reservation_id: reservation_id.map(str::to_string),
    })
}

/// Check a unit against `^[a-z][a-z0-9]*(-[a-z0-9]+)*$`, 1 to 16 bytes.
/// Upper case and every other spelling is refused; nothing is normalised.
pub fn validate_unit(unit: &str) -> Result<(), AmountUnitInvalid> {
    let bytes = unit.as_bytes();
    let well_formed = !bytes.is_empty()
        && bytes.len() <= MAX_UNIT_BYTES
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1] != b'-'
        && {
            let mut previous_hyphen = false;
            bytes.iter().all(|byte| match *byte {
                b'a'..=b'z' | b'0'..=b'9' => {
                    previous_hyphen = false;
                    true
                }
                b'-' => {
                    let doubled = previous_hyphen;
                    previous_hyphen = true;
                    !doubled
                }
                _ => false,
            })
        };
    if well_formed {
        Ok(())
    } else {
        Err(AmountUnitInvalid::new(Some(unit)))
    }
}

/// An exact amount in one unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Amount {
    unit: String,
    nanos: UsdNanos,
}

impl Amount {
    pub fn new(unit: &str, nanos: UsdNanos) -> Result<Self, AmountUnitInvalid> {
        validate_unit(unit)?;
        Ok(Self {
            unit: unit.to_string(),
            nanos,
        })
    }

    pub fn unit(&self) -> &str {
        &self.unit
    }

    pub fn nanos(&self) -> UsdNanos {
        self.nanos
    }

    /// Sum two amounts of the same unit. Different units are refused with
    /// [`AmountUnitMismatch`]; arithmetic overflow is a typed money error.
    pub fn checked_add(&self, other: &Amount) -> Result<Amount, AmountArithmeticError> {
        require_same_unit(&self.unit, &other.unit, "amount_add", None)
            .map_err(AmountArithmeticError::Mismatch)?;
        let nanos = self
            .nanos
            .checked_add(other.nanos)
            .map_err(AmountArithmeticError::Money)?;
        Ok(Amount {
            unit: self.unit.clone(),
            nanos,
        })
    }
}

/// Why two amounts could not be combined.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AmountArithmeticError {
    #[error("{0}")]
    Mismatch(AmountUnitMismatch),
    #[error("{0}")]
    Money(MoneyError),
}

#[derive(Serialize)]
struct AmountWireOut<'a> {
    unit: &'a str,
    value: UsdNanos,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AmountWireIn {
    #[serde(default)]
    unit: Option<String>,
    value: UsdNanos,
}

impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        AmountWireOut {
            unit: &self.unit,
            value: self.nanos,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Amount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = AmountWireIn::deserialize(deserializer)?;
        let unit = wire
            .unit
            .ok_or_else(|| D::Error::custom(AmountUnitInvalid::new(None)))?;
        Amount::new(&unit, wire.value).map_err(D::Error::custom)
    }
}

/// A set of amounts keyed by unit: each unit appears once, written sorted
/// by bytes. Units are never summed with each other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AmountSet(BTreeMap<String, UsdNanos>);

impl AmountSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert an amount; a unit already present is refused.
    pub fn insert(&mut self, amount: Amount) -> Result<(), String> {
        if self.0.contains_key(amount.unit()) {
            return Err(format!("unit `{}` appears twice", amount.unit()));
        }
        self.0.insert(amount.unit, amount.nanos);
        Ok(())
    }

    pub fn get(&self, unit: &str) -> Option<UsdNanos> {
        self.0.get(unit).copied()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, UsdNanos)> {
        self.0.iter().map(|(unit, nanos)| (unit.as_str(), *nanos))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for AmountSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AmountSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SetVisitor;

        impl<'de> Visitor<'de> for SetVisitor {
            type Value = AmountSet;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a map from unit to canonical decimal string")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<AmountSet, A::Error> {
                let mut set = AmountSet::new();
                while let Some((unit, nanos)) = map.next_entry::<String, UsdNanos>()? {
                    validate_unit(&unit).map_err(A::Error::custom)?;
                    if set.0.insert(unit.clone(), nanos).is_some() {
                        return Err(A::Error::custom(format!(
                            "duplicate unit `{unit}` in an amount set"
                        )));
                    }
                }
                Ok(set)
            }
        }

        deserializer.deserialize_map(SetVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_unit_table() {
        for good in [
            "usd",
            "eur",
            "nzd",
            "a",
            "a1",
            "us-dollar",
            "a-b-c",
            "x9-y0",
            "abcdefghijklmnop",
            "token-2",
        ] {
            assert!(validate_unit(good).is_ok(), "{good} must be accepted");
        }
        for bad in [
            "",
            "USD",
            "Usd",
            "uSd",
            "1usd",
            "-usd",
            "usd-",
            "us--d",
            "us_d",
            "us.d",
            "us d",
            " usd",
            "usd ",
            "usd\n",
            "abcdefghijklmnopq",
            "dollar\u{e9}",
            "\u{20ac}",
            "us:d",
            "-",
        ] {
            assert!(validate_unit(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn invalid_unit_echo_is_truncated_on_a_char_boundary_and_missing_is_none() {
        let long = "\u{e9}".repeat(40);
        let refusal = validate_unit(&long).unwrap_err();
        assert!(refusal.unit_truncated);
        assert!(refusal.unit.as_ref().unwrap().len() <= MAX_UNIT_ECHO_BYTES);
        let short = validate_unit("US").unwrap_err();
        assert_eq!(short.unit.as_deref(), Some("US"));
        assert!(!short.unit_truncated);
        let missing = AmountUnitInvalid::new(None);
        assert_eq!(missing.unit, None);
        assert_eq!(missing.code(), "amount_unit_invalid");
        assert_eq!(
            missing.details(),
            serde_json::json!({"unit": null, "unit_truncated": false})
        );
    }

    #[test]
    fn money_error_carries_the_unit_refusal() {
        let error: MoneyError = validate_unit("USD").unwrap_err().into();
        assert!(matches!(error, MoneyError::UnitInvalid(_)));
    }

    #[test]
    fn amount_round_trips_in_the_wire_shape() {
        let amount = Amount::new("usd", UsdNanos::parse_canonical("0.03").unwrap()).unwrap();
        let json = serde_json::to_string(&amount).unwrap();
        assert_eq!(json, r#"{"unit":"usd","value":"0.03"}"#);
        let back: Amount = serde_json::from_str(&json).unwrap();
        assert_eq!(back, amount);
    }

    #[test]
    fn amount_refuses_json_numbers_bad_missing_and_extra_fields() {
        assert!(serde_json::from_str::<Amount>(r#"{"unit":"usd","value":0.03}"#).is_err());
        assert!(serde_json::from_str::<Amount>(r#"{"unit":"USD","value":"1"}"#).is_err());
        assert!(serde_json::from_str::<Amount>(r#"{"unit":"","value":"1"}"#).is_err());
        let missing = serde_json::from_str::<Amount>(r#"{"value":"1"}"#).unwrap_err();
        assert!(
            missing.to_string().contains("amount_unit_invalid"),
            "{missing}"
        );
        assert!(serde_json::from_str::<Amount>(r#"{"unit":null,"value":"1"}"#).is_err());
        assert!(serde_json::from_str::<Amount>(r#"{"unit":"usd","value":"1","x":1}"#).is_err());
    }

    #[test]
    fn amount_set_is_sorted_and_refuses_duplicate_and_bad_units() {
        let set: AmountSet = serde_json::from_str(r#"{"usd":"4","eur":"3"}"#).unwrap();
        assert_eq!(set.len(), 2);
        assert_eq!(set.get("eur").unwrap().to_canonical_string(), "3");
        assert_eq!(
            serde_json::to_string(&set).unwrap(),
            r#"{"eur":"3","usd":"4"}"#
        );
        assert!(serde_json::from_str::<AmountSet>(r#"{"usd":"4","usd":"5"}"#).is_err());
        assert!(serde_json::from_str::<AmountSet>(r#"{"USD":"4"}"#).is_err());
        assert!(serde_json::from_str::<AmountSet>(r#"{"usd":4}"#).is_err());
        let mut built = AmountSet::new();
        built
            .insert(Amount::new("usd", UsdNanos::ZERO).unwrap())
            .unwrap();
        assert!(
            built
                .insert(Amount::new("usd", UsdNanos::ZERO).unwrap())
                .is_err()
        );
    }

    #[test]
    fn different_units_are_never_summed() {
        let usd = Amount::new("usd", UsdNanos::parse_canonical("1").unwrap()).unwrap();
        let eur = Amount::new("eur", UsdNanos::parse_canonical("1").unwrap()).unwrap();
        match usd.checked_add(&eur) {
            Err(AmountArithmeticError::Mismatch(mismatch)) => {
                assert_eq!(mismatch.code(), "amount_unit_mismatch");
                assert_eq!(mismatch.left_unit, "usd");
                assert_eq!(mismatch.right_unit, "eur");
            }
            other => panic!("expected a mismatch, got {other:?}"),
        }
        let sum = usd.checked_add(&usd).unwrap();
        assert_eq!(sum.nanos().to_canonical_string(), "2");
    }

    #[test]
    fn mismatch_refusal_details_carry_every_field() {
        let refusal = require_same_unit("usd", "eur", "config", None).unwrap_err();
        assert_eq!(
            refusal.details(),
            serde_json::json!({
                "left_unit": "usd",
                "right_unit": "eur",
                "at": "config",
                "reservation_id": null,
            })
        );
        let error = anyhow::Error::new(refusal);
        assert!(AmountUnitMismatch::find(&error).is_some());
        assert!(require_same_unit("usd", "usd", "config", None).is_ok());
    }
}
