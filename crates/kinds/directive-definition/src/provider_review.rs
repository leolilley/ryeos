//! Whether a provider record's prices were checked against the provider's own
//! page, and for how long that check stands.
//!
//! A record says `reviewed: unreviewed` when nobody has checked its prices, or
//! carries a block naming the page, the day it was fetched, the day it was
//! reviewed, and how many days the review stands. The number of days is the
//! reviewer's, written in the signed record; nothing here fixes one. The
//! comparison with today is a pure function: the caller passes the date.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use url::Url;

/// The word a record uses when its prices were never reviewed.
pub const UNREVIEWED_WORD: &str = "unreviewed";

/// What a record says about the review of its prices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderReview {
    /// Nobody has checked the record's prices against the provider's page.
    Unreviewed,
    /// The prices were checked against a page.
    Reviewed(ReviewedPrices),
}

/// The block a reviewed record carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewedPrices {
    /// The provider's own page the prices were read from (`https`).
    pub pricing_page_url: String,
    /// The day the page was fetched, `YYYY-MM-DD` (UTC).
    pub fetched_on: String,
    /// The day the prices were checked against it, `YYYY-MM-DD` (UTC).
    pub reviewed_on: String,
    /// How many days the review stands; at least 1.
    pub valid_for_days: u32,
}

/// What setup tells the person about a record's review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewNotice {
    /// The record's prices were never reviewed.
    NotReviewed,
    /// The review is dated after today: the record's date cannot be right.
    ReviewedInTheFuture { reviewed_on: String },
    /// The review is older than the record says it stands.
    OlderThanReview {
        reviewed_on: String,
        valid_for_days: u32,
    },
}

impl ReviewNotice {
    /// The line setup shows beside the provider.
    pub fn line(&self) -> String {
        match self {
            Self::NotReviewed => "prices not reviewed".to_string(),
            Self::ReviewedInTheFuture { reviewed_on } => {
                format!("prices review dated {reviewed_on}, which is in the future")
            }
            Self::OlderThanReview {
                reviewed_on,
                valid_for_days,
            } => format!("prices reviewed {reviewed_on}, older than {valid_for_days} days"),
        }
    }
}

impl ProviderReview {
    /// The notice for this review on `today` (`YYYY-MM-DD`, UTC), or `None`
    /// when the review still stands. A review is older when more than
    /// `valid_for_days` days have passed since `reviewed_on`.
    pub fn notice(&self, today: &str) -> Result<Option<ReviewNotice>, String> {
        match self {
            Self::Unreviewed => Ok(Some(ReviewNotice::NotReviewed)),
            Self::Reviewed(block) => {
                let reviewed = days_from_date(&block.reviewed_on)?;
                let now = days_from_date(today)?;
                if reviewed > now {
                    return Ok(Some(ReviewNotice::ReviewedInTheFuture {
                        reviewed_on: block.reviewed_on.clone(),
                    }));
                }
                if now - reviewed > i64::from(block.valid_for_days) {
                    Ok(Some(ReviewNotice::OlderThanReview {
                        reviewed_on: block.reviewed_on.clone(),
                        valid_for_days: block.valid_for_days,
                    }))
                } else {
                    Ok(None)
                }
            }
        }
    }
}

/// Days since 1970-01-01 for a `YYYY-MM-DD` calendar date, refusing a date
/// that does not exist.
fn days_from_date(text: &str) -> Result<i64, String> {
    let bad = || format!("`{text}` is not a calendar date written YYYY-MM-DD");
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(bad());
    }
    let digits = |range: std::ops::Range<usize>| -> Result<i64, String> {
        let part = &text[range];
        if part.bytes().all(|byte| byte.is_ascii_digit()) {
            part.parse::<i64>().map_err(|_| bad())
        } else {
            Err(bad())
        }
    };
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(bad()),
    };
    if day < 1 || day > month_days {
        return Err(bad());
    }
    // Days from civil, valid for the proleptic Gregorian calendar.
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    Ok(era * 146_097 + day_of_era - 719_468)
}

/// The UTC calendar date, `YYYY-MM-DD`, of a Unix time in seconds.
pub fn utc_date(unix_seconds: u64) -> String {
    let days = (unix_seconds / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

impl ReviewedPrices {
    fn validate(&self) -> Result<(), String> {
        let url = Url::parse(&self.pricing_page_url).map_err(|error| {
            format!(
                "`pricing_page_url` `{}` is not a web address: {error}",
                self.pricing_page_url
            )
        })?;
        if url.scheme() != "https" || url.host_str().is_none_or(str::is_empty) {
            return Err(format!(
                "`pricing_page_url` `{}` must be an https address with a host",
                self.pricing_page_url
            ));
        }
        let fetched = days_from_date(&self.fetched_on).map_err(|e| format!("`fetched_on`: {e}"))?;
        let reviewed =
            days_from_date(&self.reviewed_on).map_err(|e| format!("`reviewed_on`: {e}"))?;
        if reviewed < fetched {
            return Err(format!(
                "`reviewed_on` {} is before `fetched_on` {}",
                self.reviewed_on, self.fetched_on
            ));
        }
        if self.valid_for_days < 1 {
            return Err("`valid_for_days` must be at least 1".to_string());
        }
        Ok(())
    }
}

const SHAPE: &str = "`reviewed` must be `unreviewed` or a block with pricing_page_url, \
fetched_on, reviewed_on and valid_for_days";

impl<'de> Deserialize<'de> for ProviderReview {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        match Value::deserialize(deserializer)? {
            Value::String(word) if word == UNREVIEWED_WORD => Ok(Self::Unreviewed),
            Value::Object(map) => {
                let block: ReviewedPrices =
                    serde_json::from_value(Value::Object(map)).map_err(Error::custom)?;
                block.validate().map_err(Error::custom)?;
                Ok(Self::Reviewed(block))
            }
            _ => Err(Error::custom(SHAPE)),
        }
    }
}

impl Serialize for ProviderReview {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unreviewed => serializer.serialize_str(UNREVIEWED_WORD),
            Self::Reviewed(block) => block.serialize(serializer),
        }
    }
}

/// Refuse a provider record that has no `reviewed` field, naming the record,
/// where it was read from, and the exact line to add. Run on the composed
/// value before it is read as a provider, so the person sees what to write
/// and not a bare schema error. `location` names the file or the space and
/// root of every source that contributed: a record's id can exist in the
/// node's config and in a project at once.
pub fn require_reviewed_field(record: &str, location: &str, value: &Value) -> Result<(), String> {
    if value.get("reviewed").is_some() {
        return Ok(());
    }
    Err(format!(
        "provider record {record} ({location}) has no `reviewed` field: add the line \
         `reviewed: {UNREVIEWED_WORD}` to it (or a reviewed block after checking its prices \
         against the provider's page), then sign it again"
    ))
}

#[cfg(test)]
#[path = "provider_review_tests.rs"]
mod tests;

// covers probe: touches only this crate, so the gate must select local_worker_route_e2e (never merge).
