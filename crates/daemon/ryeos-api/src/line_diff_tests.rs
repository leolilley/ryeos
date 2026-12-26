use super::*;

fn d(a: &str, b: &str, context: usize) -> Diff {
    diff(&split_lines(a), &split_lines(b), context, 10_000, 100)
}

fn ops(hunk: &Hunk) -> String {
    hunk.lines
        .iter()
        .map(|l| match l.op {
            Op::Context => format!(" {}", l.text),
            Op::Add => format!("+{}", l.text),
            Op::Remove => format!("-{}", l.text),
        })
        .collect::<Vec<_>>()
        .join("|")
}

#[test]
fn identical_texts_have_no_hunks() {
    let diff = d("a\nb\n", "a\nb\n", 3);
    assert!(diff.hunks.is_empty());
    assert!(!diff.truncated);
}

#[test]
fn a_change_in_the_middle_has_context_on_both_sides() {
    let a = "1\n2\n3\n4\n5\n6\n7\n8\n9\n";
    let b = "1\n2\n3\n4\nFIVE\n6\n7\n8\n9\n";
    let diff = d(a, b, 2);
    assert_eq!(diff.hunks.len(), 1);
    let hunk = &diff.hunks[0];
    assert_eq!(ops(hunk), " 3| 4|-5|+FIVE| 6| 7");
    assert_eq!((hunk.from_start, hunk.from_lines), (3, 5));
    assert_eq!((hunk.to_start, hunk.to_lines), (3, 5));
}

#[test]
fn a_leading_and_a_trailing_change_are_two_hunks_when_far_apart() {
    let a = (1..=20).map(|i| format!("{i}\n")).collect::<String>();
    let mut lines: Vec<String> = (1..=20).map(|i| format!("{i}\n")).collect();
    lines[0] = "first\n".into();
    lines[19] = "last\n".into();
    let diff = d(&a, &lines.concat(), 2);
    assert_eq!(diff.hunks.len(), 2);
    assert_eq!(ops(&diff.hunks[0]), "-1|+first| 2| 3");
    assert_eq!(ops(&diff.hunks[1]), " 18| 19|-20|+last");
    assert_eq!(diff.hunks[0].from_start, 1);
    assert_eq!(diff.hunks[1].from_start, 18);
}

#[test]
fn near_changes_share_a_hunk() {
    let diff = d("a\nb\nc\nd\ne\n", "A\nb\nc\nd\nE\n", 3);
    assert_eq!(diff.hunks.len(), 1);
}

#[test]
fn a_whole_file_add_and_a_whole_file_remove() {
    let added = d("", "x\ny\n", 3);
    assert_eq!(ops(&added.hunks[0]), "+x|+y");
    assert_eq!(
        (added.hunks[0].from_start, added.hunks[0].from_lines),
        (0, 0)
    );
    assert_eq!((added.hunks[0].to_start, added.hunks[0].to_lines), (1, 2));
    let removed = d("x\ny\n", "", 3);
    assert_eq!(ops(&removed.hunks[0]), "-x|-y");
    assert_eq!(
        (removed.hunks[0].to_start, removed.hunks[0].to_lines),
        (0, 0)
    );
}

#[test]
fn a_missing_final_newline_is_a_change_of_that_line() {
    let diff = d("a\nb", "a\nb\n", 1);
    assert_eq!(ops(&diff.hunks[0]), " a|-b|+b");
}

#[test]
fn replaying_the_hunks_rebuilds_the_new_text() {
    let a = "one\ntwo\nthree\nfour\nfive\nsix\nseven\n";
    let b = "one\n2\nthree\nfour\nfive\nSIX\nSEVEN\neight\n";
    let diff = d(a, b, 1);
    let mut rebuilt = Vec::new();
    let from: Vec<&str> = split_lines(a);
    let mut cursor = 0;
    for hunk in &diff.hunks {
        let start = if hunk.from_lines == 0 {
            hunk.from_start
        } else {
            hunk.from_start - 1
        };
        rebuilt.extend(from[cursor..start].iter().map(|l| l.to_string()));
        for line in &hunk.lines {
            if line.op != Op::Remove {
                rebuilt.push(format!("{}\n", line.text));
            }
        }
        cursor = start + hunk.from_lines;
    }
    rebuilt.extend(from[cursor..].iter().map(|l| l.to_string()));
    assert_eq!(rebuilt.concat(), b);
}

#[test]
fn the_edit_bound_cuts_the_search_and_says_so() {
    let a: Vec<String> = (0..400).map(|i| format!("a{i}\n")).collect();
    let b: Vec<String> = (0..400).map(|i| format!("b{i}\n")).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let b: Vec<&str> = b.iter().map(String::as_str).collect();
    let diff = diff(&a, &b, 3, 50, 100);
    assert!(diff.truncated);
    // The same texts with room enough are whole and not truncated.
    let whole = super::diff(&a, &b, 3, 1_000, 100);
    assert!(!whole.truncated);
    assert_eq!(whole.hunks.len(), 1);
}

#[test]
fn the_hunk_bound_keeps_the_first_hunks_and_says_so() {
    let a: String = (0..30).map(|i| format!("{i}\n")).collect();
    let b: String = (0..30)
        .map(|i| {
            if i % 10 == 5 {
                "x\n".to_owned()
            } else {
                format!("{i}\n")
            }
        })
        .collect();
    let diff = diff(&split_lines(&a), &split_lines(&b), 1, 1_000, 2);
    assert_eq!(diff.hunks.len(), 2);
    assert!(diff.truncated);
}
