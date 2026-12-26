use super::super::tests::node;
use super::*;

fn break_link(path: &Path, index: usize) -> Vec<String> {
    let mut stored: Vec<String> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut entry: serde_json::Value = serde_json::from_str(&stored[index]).unwrap();
    entry["envelope"]["prev"] = serde_json::json!("0".repeat(64));
    stored[index] = serde_json::to_string(&entry).unwrap();
    std::fs::write(path, format!("{}\n", stored.join("\n"))).unwrap();
    stored
}

#[test]
fn a_sound_log_examines_sound() {
    let node = node();
    node.plant(&[10, 20, 30]);
    let examined = examine(&node.root, &node.vk()).unwrap();
    assert_eq!(examined.code(), "authority_log_sound");
    assert_eq!(examined.verifies_through, Some(3));
    assert!(examined.broken.is_none());
    let head = examined.head.unwrap();
    assert!(head.verifies && !head.covers_dropped);
}

#[test]
fn a_break_names_its_position_what_is_kept_and_what_a_repair_drops() {
    let node = node();
    let log = node.plant(&[10, 20, 30, 40, 50]);
    let kept_hash = log.entries()[2].envelope.hash().unwrap();
    let stored = break_link(&node.log_path(), 3);
    let examined = examine(&node.root, &node.vk()).unwrap();
    assert_eq!(examined.code(), "authority_log_chain_broken");
    assert_eq!(examined.verifies_through, Some(3));
    let broken = examined.broken.unwrap();
    assert_eq!(broken.truncate_at, 4);
    assert_eq!(broken.kept_through, Some(3));
    assert_eq!(broken.kept_hash, Some(kept_hash));
    let offset: usize = stored[..3].iter().map(|line| line.len() + 1).sum();
    let text = std::fs::read(node.log_path()).unwrap();
    assert_eq!(broken.dropped.offset, offset as u64);
    assert_eq!(broken.dropped.length, (text.len() - offset) as u64);
    assert_eq!(
        broken.dropped.digest,
        lillux::cas::sha256_hex(&text[offset..])
    );
    assert_eq!(broken.dropped.lines, 2);
    let seqs: Vec<Option<u64>> = broken.acts.iter().map(|act| act.seq).collect();
    assert_eq!(seqs, [Some(4), Some(5)]);
    assert!(broken.no_repair.is_empty(), "{:?}", broken.no_repair);
    // The head the node signed stood at 5: it covered what is dropped.
    assert!(examined.head.unwrap().covers_dropped);
    assert!(
        broken.notes[0].contains("authority_log_rollback"),
        "{:?}",
        broken.notes
    );
}
