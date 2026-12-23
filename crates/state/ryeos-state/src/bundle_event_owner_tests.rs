//! The owner is a key field of a bundle-event chain: two owners running the
//! same bundle, event kind and chain id never share a chain, an idempotency
//! key, a scan or a cursor, and a chain that exists only under another owner
//! answers exactly as an absent one.

use crate::bundle_event_owner::BundleEventOwner;
use crate::bundle_events::{
    BundleEventAppendRequest, BundleEventCursor, BundleEventCursorOwnerMismatch,
    append_bundle_event, read_bundle_event_chain, read_bundle_event_chain_page, scan_bundle_events,
};
use crate::objects::BundleEventAttribution;
use crate::principal_id::PrincipalId;
use crate::refs;
use crate::signer::{Signer, TestSigner};

fn person(name: &str) -> BundleEventOwner {
    BundleEventOwner::Principal(
        PrincipalId::solo(&format!("fp:{}", lillux::cas::sha256_hex(name.as_bytes()))).unwrap(),
    )
}

struct Store {
    _tmp: tempfile::TempDir,
    cas_root: std::path::PathBuf,
    refs_root: std::path::PathBuf,
    signer: TestSigner,
    trust: refs::TrustStore,
}

fn store() -> Store {
    let tmp = tempfile::tempdir().unwrap();
    let cas_root = tmp.path().join("objects");
    let refs_root = tmp.path().join("refs");
    std::fs::create_dir_all(&cas_root).unwrap();
    std::fs::create_dir_all(&refs_root).unwrap();
    let signer = TestSigner::default();
    let mut trust = refs::TrustStore::new();
    trust.insert(signer.fingerprint().to_string(), signer.verifying_key());
    Store {
        _tmp: tmp,
        cas_root,
        refs_root,
        signer,
        trust,
    }
}

fn request(owner: &BundleEventOwner, payload: &str, key: Option<&str>) -> BundleEventAppendRequest {
    BundleEventAppendRequest {
        owner: owner.clone(),
        effective_bundle_id: "shared-bundle".to_string(),
        bundle_id: Some("shared-bundle".to_string()),
        event_kind: "note".to_string(),
        chain_id: "chain_1".to_string(),
        event_type: "noted".to_string(),
        schema_version: 1,
        payload: serde_json::json!({ "text": payload }),
        expected_chain_head_hash: None,
        idempotency_key: key.map(str::to_owned),
        correlation_id: None,
        causation_id: None,
        attribution: BundleEventAttribution::default(),
        attachments: vec![],
    }
}

fn append(
    store: &Store,
    owner: &BundleEventOwner,
    payload: &str,
    key: Option<&str>,
) -> crate::bundle_events::BundleEventAppendResult {
    let mut request = request(owner, payload, key);
    // Append at the owner's own current head.
    request.expected_chain_head_hash = read_bundle_event_chain(
        &store.cas_root,
        &store.refs_root,
        owner,
        "shared-bundle",
        "note",
        "chain_1",
        &store.trust,
    )
    .unwrap()
    .last()
    .map(|record| record.event_hash.clone());
    append_bundle_event(
        &store.cas_root,
        &store.refs_root,
        request,
        &store.signer,
        &store.trust,
    )
    .unwrap()
}

fn read(store: &Store, owner: &BundleEventOwner) -> Vec<String> {
    read_bundle_event_chain(
        &store.cas_root,
        &store.refs_root,
        owner,
        "shared-bundle",
        "note",
        "chain_1",
        &store.trust,
    )
    .unwrap()
    .into_iter()
    .map(|record| record.event.payload["text"].as_str().unwrap().to_owned())
    .collect()
}

#[test]
fn two_owners_on_one_bundle_kind_and_chain_id_keep_two_chains() {
    let store = store();
    let (a, b) = (person("a"), person("b"));
    let first_a = append(&store, &a, "a1", None);
    let first_b = append(&store, &b, "b1", None);
    assert_ne!(first_a.chain_head_hash, first_b.chain_head_hash);
    let second_a = append(&store, &a, "a2-next", None);
    assert_eq!(second_a.event.chain_seq, 2, "A's chain moved on its own");
    assert_eq!(first_b.event.chain_seq, 1);
    assert_eq!(read(&store, &a), ["a1", "a2-next"]);
    assert_eq!(read(&store, &b), ["b1"]);
}

#[test]
fn a_scan_lists_the_chains_of_its_own_owner_only() {
    let store = store();
    let (a, b) = (person("a"), person("b"));
    append(&store, &a, "a1", None);
    append(&store, &b, "b1", None);
    let scanned = |owner: &BundleEventOwner| -> Vec<String> {
        scan_bundle_events(
            &store.cas_root,
            &store.refs_root,
            owner,
            "shared-bundle",
            "note",
            &store.trust,
        )
        .unwrap()
        .into_iter()
        .map(|record| record.event.payload["text"].as_str().unwrap().to_owned())
        .collect()
    };
    assert_eq!(scanned(&a), ["a1"]);
    assert_eq!(scanned(&b), ["b1"]);
    assert!(scanned(&person("c")).is_empty());
}

#[test]
fn an_idempotency_key_of_one_owner_does_not_deduplicate_anothers_append() {
    let store = store();
    let (a, b) = (person("a"), person("b"));
    let first = append(&store, &a, "a1", Some("same-key"));
    let other = append(&store, &b, "b1", Some("same-key"));
    assert!(!other.idempotent, "B's append is new, not A's retry");
    assert_ne!(first.event_hash, other.event_hash);
    let retry = append(&store, &a, "a1", Some("same-key"));
    assert!(retry.idempotent, "A's own retry is still recognised");
    assert_eq!(retry.event_hash, first.event_hash);
}

#[test]
fn a_chain_that_exists_only_under_another_owner_reads_as_absent() {
    let store = store();
    let (a, b) = (person("a"), person("b"));
    append(&store, &b, "b-only", None);
    assert!(read(&store, &a).is_empty());
    let page = read_page(&store, &a, None).unwrap();
    assert!(page.records.is_empty() && page.next_cursor.is_none());
    // The same answer as a chain nobody ever wrote.
    let nowhere = read_bundle_event_chain(
        &store.cas_root,
        &store.refs_root,
        &a,
        "shared-bundle",
        "note",
        "never_written",
        &store.trust,
    )
    .unwrap();
    assert!(nowhere.is_empty());
}

fn read_page(
    store: &Store,
    owner: &BundleEventOwner,
    cursor: Option<&BundleEventCursor>,
) -> anyhow::Result<crate::bundle_events::BundleEventChainPage> {
    let (_runtime, cas, refs_directory) = {
        let runtime = lillux::PinnedDirectory::open(store.cas_root.parent().unwrap())
            .unwrap()
            .unwrap();
        let cas_directory = runtime
            .open_child_directory(std::ffi::OsStr::new("objects"))
            .unwrap()
            .unwrap();
        let refs_directory = runtime
            .open_child_directory(std::ffi::OsStr::new("refs"))
            .unwrap()
            .unwrap();
        (
            runtime,
            lillux::CasStore::from_pinned_root(cas_directory),
            refs_directory,
        )
    };
    read_bundle_event_chain_page(
        &cas,
        &refs_directory,
        &store.trust,
        owner,
        "shared-bundle",
        "note",
        "chain_1",
        cursor,
        1,
        usize::MAX,
        &store.signer,
    )
}

#[test]
fn a_cursor_minted_for_another_owner_is_refused_with_the_typed_mismatch() {
    let store = store();
    let (a, b) = (person("a"), person("b"));
    append(&store, &b, "b1", None);
    append(&store, &b, "b2", None);
    append(&store, &a, "a1", None);
    let page = read_page(&store, &b, None).unwrap();
    let cursor = page.next_cursor.expect("B's page has a next cursor");
    let error = read_page(&store, &a, Some(&cursor)).unwrap_err();
    assert!(
        error
            .downcast_ref::<BundleEventCursorOwnerMismatch>()
            .is_some(),
        "{error:#}"
    );
    // B's own cursor still works.
    assert!(read_page(&store, &b, Some(&cursor)).is_ok());
}

#[test]
fn a_ref_written_in_the_old_shape_is_listed_and_read_by_no_other_owner() {
    let store = store();
    let (a, b, z) = (person("a"), person("b"), person("z"));
    append(&store, &a, "a1", None);
    // An event under z's own chain `old_chain`, and the head a previous build
    // left for the same chain under the old, ownerless name.
    let mut request = request(&z, "z-old", None);
    request.chain_id = "old_chain".to_string();
    let written = append_bundle_event(
        &store.cas_root,
        &store.refs_root,
        request,
        &store.signer,
        &store.trust,
    )
    .unwrap();
    let runtime = lillux::PinnedDirectory::open(store.cas_root.parent().unwrap())
        .unwrap()
        .unwrap();
    let refs_directory = runtime
        .open_child_directory(std::ffi::OsStr::new("refs"))
        .unwrap()
        .unwrap();
    let old_name = "shared-bundle/note/chains/old_chain";
    let lock = refs::GenericHeadLock::acquire_in_refs_directory(
        &refs_directory,
        crate::bundle_events::BUNDLE_EVENTS_NAMESPACE,
        old_name,
    )
    .unwrap();
    refs::advance_verified_generic_head_ref_in_directory(
        &refs_directory,
        crate::bundle_events::BUNDLE_EVENTS_NAMESPACE,
        old_name,
        &written.event_hash,
        None,
        &store.signer,
        &store.trust,
        &lock,
    )
    .unwrap();

    let scanned = |owner: &BundleEventOwner| -> Vec<(String, String)> {
        scan_bundle_events(
            &store.cas_root,
            &store.refs_root,
            owner,
            "shared-bundle",
            "note",
            &store.trust,
        )
        .unwrap()
        .into_iter()
        .map(|record| {
            (
                record.event.chain_id.clone(),
                record.event.payload["text"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
    };
    let read_old = |owner: &BundleEventOwner| {
        read_bundle_event_chain(
            &store.cas_root,
            &store.refs_root,
            owner,
            "shared-bundle",
            "note",
            "old_chain",
            &store.trust,
        )
        .unwrap()
    };
    // Scanned as every other owner, including the daemon's, the old ref is
    // listed by none of them, and none reads it as a chain.
    for owner in [&a, &b, &BundleEventOwner::Daemon] {
        assert!(
            scanned(owner).iter().all(|(chain, _)| chain != "old_chain"),
            "{owner:?} lists the old ref"
        );
        assert!(read_old(owner).is_empty(), "{owner:?} reads the old ref");
    }
    // z sees its own chain once, through its own segment, not through the old name.
    assert_eq!(
        scanned(&z)
            .iter()
            .filter(|(chain, _)| chain == "old_chain")
            .count(),
        1
    );
    assert_eq!(read_old(&z).len(), 1);
}
