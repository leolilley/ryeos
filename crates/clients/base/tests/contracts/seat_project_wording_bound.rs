//! The shipped signed sentences for a seat's absent project fit the chip's
//! sentence bound, so neither client ever draws one cut: a cut sentence can
//! drop the word that carries its meaning.

use ryeos_client_base::ui::dto::{COVERAGE_WORDING_CONTRACT, RyeosCoverageWordingDto};
use ryeos_client_base::ui::seat_project::{
    SEAT_PROJECT_CUT_MARK, SEAT_PROJECT_SENTENCE_DISPLAY_MAX, UiSeatAbsence, UiSeatProject,
    project_chip,
};
use serde_json::{Value, json};

const SHIPPED: &str =
    include_str!("../../../../../bundles/ryeos-ui/.ryeos/config/ryeos/ui/coverage-wording.yaml");

/// The shipped wording as the daemon serves it: the config body without its
/// envelope fields, under the wording contract.
fn shipped_wording() -> RyeosCoverageWordingDto {
    let mut body: Value = serde_yaml::from_str(SHIPPED).expect("coverage wording parses");
    let object = body.as_object_mut().expect("coverage wording is a mapping");
    for envelope in ["category", "version", "description"] {
        object.remove(envelope);
    }
    object.insert("schema_version".into(), json!(COVERAGE_WORDING_CONTRACT));
    RyeosCoverageWordingDto::from_response(&body).expect("coverage wording reads")
}

#[test]
fn every_shipped_seat_project_sentence_fits_the_chip_uncut() {
    let wording = shipped_wording();
    let sentences: Vec<_> = wording
        .reasons
        .iter()
        .filter(|(key, _)| key.starts_with("seat_project_"))
        .collect();
    // The closed four absence codes each have a shipped sentence.
    assert_eq!(sentences.len(), 4, "{sentences:?}");
    for (key, entry) in sentences {
        let length = entry.label.chars().count();
        assert!(
            length <= SEAT_PROJECT_SENTENCE_DISPLAY_MAX,
            "{key} is {length} characters, over the chip's {SEAT_PROJECT_SENTENCE_DISPLAY_MAX}"
        );
    }
    for code in [
        "unregistered",
        "owner_key_not_active",
        "no_project_name",
        "checkout_name_changed",
    ] {
        let absent = UiSeatProject::Absent {
            absence: UiSeatAbsence::from_code(code),
        };
        let chip = project_chip(&absent, Some(&wording)).expect("an absence draws a chip");
        assert_eq!(
            chip.text,
            wording.reasons[&format!("seat_project_{code}")].label,
            "{code} draws its shipped sentence whole"
        );
        assert!(!chip.text.ends_with(SEAT_PROJECT_CUT_MARK));
    }
}
