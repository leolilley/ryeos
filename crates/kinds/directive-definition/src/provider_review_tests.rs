use super::*;
use serde_json::json;

fn block(valid_for_days: u32) -> ProviderReview {
    ProviderReview::Reviewed(ReviewedPrices {
        pricing_page_url: "https://example.com/pricing".to_string(),
        fetched_on: "2026-12-23".to_string(),
        reviewed_on: "2026-12-23".to_string(),
        valid_for_days,
    })
}

fn read(value: Value) -> Result<ProviderReview, String> {
    serde_json::from_value(value).map_err(|error| error.to_string())
}

#[test]
fn the_word_unreviewed_reads_and_round_trips() {
    let review = read(json!("unreviewed")).unwrap();
    assert_eq!(review, ProviderReview::Unreviewed);
    assert_eq!(serde_json::to_value(&review).unwrap(), json!("unreviewed"));
}

#[test]
fn a_reviewed_block_reads_and_round_trips() {
    let value = json!({
        "pricing_page_url": "https://example.com/pricing",
        "fetched_on": "2026-12-23",
        "reviewed_on": "2026-12-23",
        "valid_for_days": 30,
    });
    let review = read(value.clone()).unwrap();
    assert_eq!(review, block(30));
    assert_eq!(serde_json::to_value(&review).unwrap(), value);
}

#[test]
fn any_other_shape_is_refused_naming_the_shape() {
    for bad in [json!("reviewed"), json!(true), json!(30), json!(null)] {
        let error = read(bad).unwrap_err();
        assert!(error.contains("`reviewed` must be `unreviewed`"), "{error}");
    }
}

#[test]
fn a_block_missing_a_field_or_with_an_unknown_one_is_refused() {
    let full = json!({
        "pricing_page_url": "https://example.com/pricing",
        "fetched_on": "2026-12-23",
        "reviewed_on": "2026-12-23",
        "valid_for_days": 30,
    });
    for key in [
        "pricing_page_url",
        "fetched_on",
        "reviewed_on",
        "valid_for_days",
    ] {
        let mut value = full.clone();
        value.as_object_mut().unwrap().remove(key);
        let error = read(value).unwrap_err();
        assert!(error.contains(key), "{key}: {error}");
    }
    let mut value = full;
    value["note"] = json!("x");
    assert!(read(value).unwrap_err().contains("note"));
}

#[test]
fn the_dates_the_url_and_the_days_are_checked() {
    let with = |key: &str, new: Value| {
        let mut value = json!({
            "pricing_page_url": "https://example.com/pricing",
            "fetched_on": "2026-12-22",
            "reviewed_on": "2026-12-23",
            "valid_for_days": 30,
        });
        value[key] = new;
        read(value).unwrap_err()
    };
    assert!(with("pricing_page_url", json!("http://example.com/p")).contains("https"));
    assert!(with("pricing_page_url", json!("not a url")).contains("web address"));
    assert!(with("fetched_on", json!("2026-02-30")).contains("calendar date"));
    assert!(with("fetched_on", json!("23/12/2026")).contains("calendar date"));
    assert!(with("reviewed_on", json!("2026-12-21")).contains("before"));
    assert!(with("valid_for_days", json!(0)).contains("at least 1"));
    assert!(with("valid_for_days", json!(-3)).contains("-3"));
    // Leap days exist only in leap years.
    assert!(days_from_date("2028-02-29").is_ok());
    assert!(days_from_date("2027-02-29").is_err());
}

#[test]
fn an_unreviewed_record_always_gets_a_notice() {
    let notice = ProviderReview::Unreviewed.notice("2026-12-23").unwrap();
    assert_eq!(notice, Some(ReviewNotice::NotReviewed));
    assert_eq!(notice.unwrap().line(), "prices not reviewed");
}

#[test]
fn a_review_is_older_only_after_more_than_its_days() {
    let review = block(30);
    // Reviewed 2026-12-23: day 30 is 2027-01-22, still standing; day 31 is not.
    assert_eq!(review.notice("2026-12-23").unwrap(), None);
    assert_eq!(review.notice("2027-01-22").unwrap(), None);
    let older = review.notice("2027-01-23").unwrap().unwrap();
    assert_eq!(
        older,
        ReviewNotice::OlderThanReview {
            reviewed_on: "2026-12-23".to_string(),
            valid_for_days: 30
        }
    );
    assert_eq!(
        older.line(),
        "prices reviewed 2026-12-23, older than 30 days"
    );
}

#[test]
fn the_notice_names_a_bad_today() {
    assert!(block(30).notice("yesterday").is_err());
}

#[test]
fn a_missing_reviewed_field_names_the_record_and_the_line_to_add() {
    let error = require_reviewed_field(
        "ryeos-runtime/model-providers/mine",
        "node space, root node-config",
        &json!({"family": "x"}),
    )
    .unwrap_err();
    assert!(
        error.contains("ryeos-runtime/model-providers/mine"),
        "{error}"
    );
    assert!(error.contains("node space, root node-config"), "{error}");
    assert!(error.contains("`reviewed: unreviewed`"), "{error}");
    assert!(require_reviewed_field("x", "y", &json!({"reviewed": "unreviewed"})).is_ok());
}

#[test]
fn a_unix_time_becomes_its_utc_date_and_back() {
    assert_eq!(utc_date(0), "1970-01-01");
    assert_eq!(utc_date(951_782_400), "2000-02-29");
    assert_eq!(utc_date(1_798_000_000), "2026-12-23");
    for seconds in [
        0_u64,
        86_399,
        86_400,
        1_000_000_000,
        1_798_000_000,
        4_102_444_800,
    ] {
        let date = utc_date(seconds);
        assert_eq!(
            days_from_date(&date).unwrap(),
            (seconds / 86_400) as i64,
            "{date}"
        );
    }
}

#[test]
fn a_review_dated_after_today_gets_a_notice() {
    let notice = block(30).notice("2026-12-22").unwrap().unwrap();
    assert_eq!(
        notice,
        ReviewNotice::ReviewedInTheFuture {
            reviewed_on: "2026-12-23".to_string()
        }
    );
    assert_eq!(
        notice.line(),
        "prices review dated 2026-12-23, which is in the future"
    );
}
