use super::super::tests::node;
use super::super::{AuthorityLog, authority_log_dir};
use super::*;

/// The log's lines as stored.
fn lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn write_lines(path: &Path, lines: &[String]) {
    let mut text = lines.join("\n");
    text.push('\n');
    std::fs::write(path, text).unwrap();
}

/// A planted log of six entries with line `index` (0-based) replaced by
/// what `change` makes of it.
fn broken_at(index: usize, change: impl Fn(&mut serde_json::Value)) -> (Scan, Vec<String>) {
    let node = node();
    node.plant(&[10, 20, 30, 40, 50, 60]);
    let mut stored = lines(&node.log_path());
    let mut entry: serde_json::Value = serde_json::from_str(&stored[index]).unwrap();
    change(&mut entry);
    stored[index] = serde_json::to_string(&entry).unwrap();
    write_lines(&node.log_path(), &stored);
    let scan = scan(&authority_log_dir(&node.root)).unwrap();
    // The open refuses the same break the scan names.
    let refused = AuthorityLog::open_read(&node.root, &node.vk()).unwrap_err();
    let broken = scan.broken.clone().expect("a break");
    assert_eq!(
        refused.downcast_ref::<LogError>(),
        Some(&broken.error()),
        "{refused:#}"
    );
    (scan, stored)
}

fn assert_cut_at(scan: &Scan, stored: &[String], seq: u64) {
    let broken = scan.broken.as_ref().unwrap();
    assert_eq!(broken.seq, seq, "{}", broken.reason);
    let kept: Vec<u64> = scan.kept.iter().map(|entry| entry.envelope.seq).collect();
    assert_eq!(kept, (1..seq).collect::<Vec<_>>());
    // The dropped bytes are the break line's first byte to the end.
    let offset: usize = stored[..(seq - 1) as usize]
        .iter()
        .map(|line| line.len() + 1)
        .sum();
    let total: usize = stored.iter().map(|line| line.len() + 1).sum();
    assert_eq!(
        scan.dropped_range(),
        Some((offset as u64, (total - offset) as u64))
    );
    assert_eq!(
        scan.dropped_digest().unwrap(),
        lillux::cas::sha256_hex(
            &stored.join("\n").into_bytes()[offset..]
                .iter()
                .copied()
                .chain(std::iter::once(b'\n'))
                .collect::<Vec<_>>()
        )
    );
    assert_eq!(scan.dropped.len(), stored.len() - (seq - 1) as usize);
}

#[test]
fn an_altered_link_breaks_the_chain_at_its_entry() {
    let (scan, stored) = broken_at(3, |entry| {
        entry["envelope"]["prev"] = serde_json::json!("0".repeat(64));
    });
    assert_cut_at(&scan, &stored, 4);
    assert_eq!(
        scan.broken.unwrap().reason,
        "the link to the previous envelope differs"
    );
}

#[test]
fn a_body_its_envelope_does_not_name_breaks_the_chain_at_its_entry() {
    let (scan, stored) = broken_at(2, |entry| {
        entry["body"]["act"]["n"] = serde_json::json!(99);
    });
    assert_cut_at(&scan, &stored, 3);
    assert_eq!(
        scan.broken.unwrap().reason,
        "the body is not the one its envelope names"
    );
}

#[test]
fn a_skipped_sequence_breaks_the_chain_at_its_entry() {
    let (scan, stored) = broken_at(4, |entry| {
        entry["envelope"]["seq"] = serde_json::json!(9);
    });
    assert_cut_at(&scan, &stored, 5);
    assert_eq!(
        scan.broken.unwrap().reason,
        "a sequence number is skipped or repeated"
    );
}

#[test]
fn a_line_that_does_not_parse_breaks_the_chain_after_the_last_sound_entry() {
    let node = node();
    node.plant(&[10, 20, 30, 40, 50, 60]);
    let mut stored = lines(&node.log_path());
    stored[2] = "{not an entry".to_owned();
    write_lines(&node.log_path(), &stored);
    let scan = scan(&authority_log_dir(&node.root)).unwrap();
    assert_cut_at(&scan, &stored, 3);
    assert!(
        scan.broken
            .as_ref()
            .unwrap()
            .reason
            .starts_with("an entry does not parse")
    );
    assert!(scan.dropped[0].entry.is_none());
    assert!(scan.dropped[1].entry.is_some());
}

#[test]
fn a_sound_log_has_no_break_and_drops_nothing() {
    let node = node();
    node.plant(&[10, 20, 30]);
    let scan = scan(&authority_log_dir(&node.root)).unwrap();
    assert!(scan.broken.is_none());
    assert_eq!(scan.kept.len(), 3);
    assert!(scan.dropped.is_empty());
    assert_eq!(scan.dropped_digest(), None);
    assert_eq!(scan.head.unwrap().unwrap().body.seq, 3);
}

#[test]
fn a_cut_short_last_line_is_a_partial_tail_not_a_break() {
    let node = node();
    node.plant(&[10, 20, 30]);
    let mut text = std::fs::read(node.log_path()).unwrap();
    text.extend_from_slice(b"{\"envelope\":");
    std::fs::write(node.log_path(), text).unwrap();
    let scan = scan(&authority_log_dir(&node.root)).unwrap();
    assert!(scan.broken.is_none());
    assert_eq!(scan.partial_tail, 12);
}
