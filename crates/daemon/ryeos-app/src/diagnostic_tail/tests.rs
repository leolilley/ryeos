use super::{DIAGNOSTIC_TAIL_BYTES, tail_of};

#[test]
fn a_short_text_is_kept_whole() {
    assert_eq!(tail_of("bridge: failed"), "bridge: failed");
    assert_eq!(tail_of(""), "");
}

#[test]
fn a_long_text_keeps_its_end_at_the_bound() {
    let text = format!("{}cause", "x".repeat(5_000));
    let tail = tail_of(&text);
    assert_eq!(tail.len(), DIAGNOSTIC_TAIL_BYTES);
    assert!(tail.ends_with("cause"));
}

#[test]
fn the_cut_never_splits_a_character() {
    // Each "é" is two bytes, so the byte at the bound falls inside one.
    let text = format!("a{}", "é".repeat(DIAGNOSTIC_TAIL_BYTES));
    let tail = tail_of(&text);
    assert!(tail.len() <= DIAGNOSTIC_TAIL_BYTES);
    assert!(tail.chars().all(|character| character == 'é'));
}
