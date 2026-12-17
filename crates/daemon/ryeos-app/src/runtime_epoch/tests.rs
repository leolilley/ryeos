use super::*;
use std::fs;
use std::path::PathBuf;

struct Tree(PathBuf);

impl Tree {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("ryeos-runtime-epoch-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("fragments")).unwrap();
        fs::create_dir_all(root.join("frozen")).unwrap();
        Self(root)
    }

    fn fragment(&self, slug: &str) -> &Self {
        self.raw_fragment(
            slug,
            "---\nrow: T-1\nsummary: a planted change\n---\nbody\n",
        )
    }

    fn raw_fragment(&self, slug: &str, text: &str) -> &Self {
        fs::write(self.0.join("fragments").join(format!("{slug}.md")), text).unwrap();
        self
    }

    fn marker(&self, number: u32, slugs: &[&str]) -> &Self {
        fs::write(
            self.0.join("frozen").join(format!("{number}.txt")),
            slugs
                .iter()
                .map(|slug| format!("{slug}\n"))
                .collect::<String>(),
        )
        .unwrap();
        self
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_tree_with_nothing_unfrozen_derives_its_highest_marker() {
    let tree = Tree::new("frozen");
    tree.fragment("one").marker(10, &["one"]);
    let derived = derive(&tree.0).unwrap();
    assert_eq!((derived.epoch, derived.frozen), (10, 10));
    assert!(derived.unfrozen.is_empty());
}

#[test]
fn two_concurrent_fragments_give_one_next_epoch_and_a_freeze_does_not_add_another() {
    let tree = Tree::new("concurrent");
    tree.fragment("one").marker(10, &["one"]);
    tree.fragment("two").fragment("three");
    let derived = derive(&tree.0).unwrap();
    assert_eq!(derived.epoch, 11);
    assert_eq!(derived.unfrozen, ["three", "two"]);

    // The same two fragments in either order of creation derive the same value.
    let other = Tree::new("concurrent-reversed");
    other
        .fragment("three")
        .fragment("two")
        .fragment("one")
        .marker(10, &["one"]);
    assert_eq!(derive(&other.0).unwrap().epoch, 11);

    // Freezing them releases that one epoch and moves nothing past it.
    tree.marker(11, &["three", "two"]);
    let derived = derive(&tree.0).unwrap();
    assert_eq!((derived.epoch, derived.frozen), (11, 11));
    assert!(derived.unfrozen.is_empty());

    // A further fragment moves it one more.
    tree.fragment("four");
    assert_eq!(derive(&tree.0).unwrap().epoch, 12);
}

#[test]
fn a_malformed_tree_is_refused_with_its_reason() {
    let refused = |name: &str, build: &dyn Fn(&Tree), expect: &str| {
        let tree = Tree::new(name);
        build(&tree);
        let error = derive(&tree.0).unwrap_err();
        assert!(error.contains(expect), "{name}: {error}");
    };
    refused(
        "no-marker",
        &|t| {
            t.fragment("one");
        },
        "no freeze marker",
    );
    refused(
        "bad-slug",
        &|t| {
            t.fragment("One").marker(1, &[]);
        },
        "slug must be",
    );
    refused(
        "no-front-matter",
        &|t| {
            t.raw_fragment("one", "text\n").marker(1, &[]);
        },
        "does not open",
    );
    refused(
        "no-summary",
        &|t| {
            t.raw_fragment("one", "---\nrow: T-1\n---\n").marker(1, &[]);
        },
        "needs both",
    );
    refused(
        "empty-row",
        &|t| {
            t.raw_fragment("one", "---\nrow:\nsummary: x\n---\n")
                .marker(1, &[]);
        },
        "non-empty",
    );
    refused(
        "unclosed",
        &|t| {
            t.raw_fragment("one", "---\nrow: T-1\nsummary: x\n")
                .marker(1, &[]);
        },
        "no closing",
    );
    refused(
        "twice-row",
        &|t| {
            t.raw_fragment("one", "---\nrow: a\nrow: b\nsummary: x\n---\n")
                .marker(1, &[]);
        },
        "two `row:`",
    );
    refused(
        "in-two-markers",
        &|t| {
            t.fragment("one").marker(1, &["one"]).marker(2, &["one"]);
        },
        "more than one",
    );
    refused(
        "twice-in-marker",
        &|t| {
            t.fragment("one").marker(1, &["one", "one"]);
        },
        "more than one",
    );
    refused(
        "missing-fragment",
        &|t| {
            t.marker(1, &["gone"]);
        },
        "not a fragment",
    );
    refused(
        "gap",
        &|t| {
            t.marker(1, &[]).marker(3, &[]);
        },
        "leave a gap",
    );
    refused(
        "bad-marker-name",
        &|t| {
            fs::write(t.0.join("frozen").join("one.txt"), "").unwrap();
        },
        "not a `<epoch>.txt`",
    );
    refused(
        "leading-zero",
        &|t| {
            fs::write(t.0.join("frozen").join("01.txt"), "").unwrap();
        },
        "not a `<epoch>.txt`",
    );
    refused(
        "not-md",
        &|t| {
            fs::write(t.0.join("fragments").join("one.txt"), "").unwrap();
            t.marker(1, &[]);
        },
        "not a `<slug>.md`",
    );
}

#[test]
fn the_range_the_store_holds_is_enforced() {
    let tree = Tree::new("ceiling");
    tree.fragment("one").marker(255, &["one"]);
    assert_eq!(derive(&tree.0).unwrap().epoch, 255);
    tree.fragment("two");
    assert!(derive(&tree.0).unwrap_err().contains("outside 1..=255"));

    let tree = Tree::new("zero");
    tree.marker(0, &[]);
    assert!(derive(&tree.0).unwrap_err().contains("outside 1..=255"));
}

#[test]
fn the_shipped_tree_holds_the_epoch_the_hand_constant_held_at_the_switch() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("runtime-epoch");
    // The first freeze is epoch-preserving: 158 was the last hand-set value,
    // and its marker keeps the per-epoch history it replaced.
    let first = fs::read_to_string(root.join("frozen").join("158.txt")).unwrap();
    assert_eq!(first.trim(), "history-to-158");
    let history = fs::read_to_string(root.join("fragments").join("history-to-158.md")).unwrap();
    assert!(history.contains("Epoch 158: `credential_profile` carries `owner_identity`"));
    // The tree derives, and the constant the crate carries is the derived one.
    let derived = derive(&root).unwrap();
    assert!(derived.frozen >= 158, "{derived:?}");
    assert_eq!(
        derived.epoch,
        crate::runtime_db::runtime_operator_schema_epoch_for_tests()
    );
}

#[test]
fn the_signed_note_names_no_runtime_epoch_number() {
    // The note is a signed item; a number in it would need a re-sign each time
    // the epoch moves. Its historical per-epoch prose is not the current value.
    let note = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../.ryeos/knowledge/ryeos/development/persistence-schema-evolution.md");
    let text = fs::read_to_string(&note).unwrap();
    let marker = "the owned runtime SQLite operator schema epoch";
    let start = text.find(marker).expect("the note names the runtime epoch");
    let item = &text[start..];
    let end = item.find("\n\n").expect("the bullet ends at a blank line");
    let bullet = &item[..end];
    assert!(
        !bullet.bytes().any(|byte| byte.is_ascii_digit()),
        "the runtime epoch's bullet names a number: {bullet}"
    );
}
