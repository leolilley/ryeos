use super::*;

#[test]
fn the_table_matches_only_its_five_routes() {
    let hash = "a".repeat(64);
    let id = "1".repeat(32);
    let (route, captures) = match_route("/published").unwrap();
    assert_eq!(route, PublishedRoute::List);
    assert!(captures.is_empty());
    assert_eq!(match_route("/published/").unwrap().0, PublishedRoute::List);
    // The literal index route is matched before the capturing describe route.
    let (route, captures) = match_route("/published/index").unwrap();
    assert_eq!(route, PublishedRoute::Index);
    assert!(captures.is_empty());
    // So is the literal node route.
    let (route, captures) = match_route("/published/node").unwrap();
    assert_eq!(route, PublishedRoute::Node);
    assert!(captures.is_empty());
    let (route, captures) = match_route(&format!("/published/{id}")).unwrap();
    assert_eq!(route, PublishedRoute::Describe);
    assert_eq!(captures["id"], id);
    let (route, captures) = match_route(&format!("/published/{id}/blob/{hash}")).unwrap();
    assert_eq!(route, PublishedRoute::Blob);
    assert_eq!(
        (captures["id"].as_str(), captures["hash"].as_str()),
        (id.as_str(), hash.as_str())
    );
    for path in [
        format!("/published/{id}/blob"),
        format!("/published/{id}/blob/{hash}/more"),
        format!("/published/{id}/other/{hash}"),
        format!("/published//blob/{hash}"),
        "/publishedx".to_owned(),
        "/ui/api/published".to_owned(),
    ] {
        assert!(match_route(&path).is_none(), "{path}");
    }
}

#[test]
fn only_the_published_prefix_is_owned_by_the_table() {
    assert!(is_published_path("/published"));
    assert!(is_published_path("/published/abc"));
    assert!(!is_published_path("/publishedx"));
    assert!(!is_published_path("/public-key"));
    assert!(!is_published_path("/"));
}

#[test]
fn the_cap_reserves_before_serving_and_rolls_over_24_hours() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("served.ledger");
    let t0 = 1_800_000_000_000_i64;
    let mut ledger = ByteLedger::load(path.clone(), t0);
    assert_eq!(ledger.reserve(t0, 600, 1000).unwrap(), Ok(()));
    assert_eq!(ledger.reserve(t0 + 1, 400, 1000).unwrap(), Ok(()));
    // The next byte does not fit, and a refused reservation costs nothing.
    assert_eq!(
        ledger.reserve(t0 + 2, 1, 1000).unwrap(),
        Err(CapExhausted {
            used: 1000,
            cap: 1000
        })
    );
    assert_eq!(ledger.used(t0 + 3), 1000);
    // A restart keeps the day.
    let mut reloaded = ByteLedger::load(path.clone(), t0 + 10);
    assert_eq!(reloaded.used(t0 + 10), 1000);
    assert!(reloaded.reserve(t0 + 10, 1, 1000).unwrap().is_err());
    // After the window, the first reservation frees first.
    assert_eq!(reloaded.used(t0 + DAY_MS), 400);
    assert_eq!(reloaded.reserve(t0 + DAY_MS, 600, 1000).unwrap(), Ok(()));
    assert!(reloaded.reserve(t0 + DAY_MS, 1, 1000).unwrap().is_err());
    // Past the day, everything is free.
    assert_eq!(
        ByteLedger::load(path, t0 + 3 * DAY_MS).used(t0 + 3 * DAY_MS),
        0
    );
}

#[test]
fn the_journal_is_compacted_without_losing_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("served.ledger");
    let t0 = 1_800_000_000_000_i64;
    let mut ledger = ByteLedger::load(path.clone(), t0);
    for step in 0..(COMPACT_AFTER_APPENDS as i64 + 5) {
        ledger.reserve(t0 + step, 1, u64::MAX).unwrap().unwrap();
    }
    let used = ledger.used(t0 + 100_000);
    assert_eq!(used, COMPACT_AFTER_APPENDS as u64 + 5);
    assert_eq!(
        ByteLedger::load(path, t0 + 100_000).used(t0 + 100_000),
        used
    );
}

#[test]
fn a_garbled_journal_line_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("served.ledger");
    std::fs::write(
        &path,
        "1800000000000 10\nnot a line\n1800000000001 5 extra\n",
    )
    .unwrap();
    let mut ledger = ByteLedger::load(path, 1_800_000_000_002);
    assert_eq!(ledger.used(1_800_000_000_002), 10);
}

#[test]
fn a_full_limiter_answers_publication_busy_and_frees_with_the_slot() {
    let limiter = Arc::new(tokio::sync::Semaphore::new(2));
    let first = take_slot(&limiter).unwrap();
    let _second = take_slot(&limiter).unwrap();
    let busy = take_slot(&limiter).unwrap_err();
    assert_eq!(busy.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(busy.code, "publication_busy");
    assert!(busy.retry_after);
    drop(first);
    assert!(take_slot(&limiter).is_ok());
}

#[test]
fn the_index_sequence_moves_only_when_the_entries_change_and_survives_a_restart() {
    let app_root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(
        ryeos_engine::roots::RuntimeRoot::new(app_root.path().to_path_buf()).state(),
    )
    .unwrap();
    let first = index_sequence(app_root.path(), "aa").unwrap();
    assert_eq!(first, 1);
    assert_eq!(index_sequence(app_root.path(), "aa").unwrap(), 1);
    assert_eq!(index_sequence(app_root.path(), "bb").unwrap(), 2);
    assert_eq!(index_sequence(app_root.path(), "bb").unwrap(), 2);
    // Back to an earlier set of entries is still a change: the sequence only
    // goes up.
    assert_eq!(index_sequence(app_root.path(), "aa").unwrap(), 3);
}

#[test]
fn the_index_state_is_private_and_an_unreadable_one_is_refused_not_reset() {
    let app_root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(
        ryeos_engine::roots::RuntimeRoot::new(app_root.path().to_path_buf()).state(),
    )
    .unwrap();
    assert_eq!(index_sequence(app_root.path(), "aa").unwrap(), 1);
    let path = index_state_path(app_root.path());
    assert_eq!(
        lillux::permission_mode_for_test(&path).unwrap() & 0o777,
        0o600
    );

    lillux::atomic_fs::atomic_write_private(&path, b"not json").unwrap();
    let error = index_sequence(app_root.path(), "bb").unwrap_err();
    assert!(error.contains("unreadable"), "{error}");
    assert!(error.contains(&path.display().to_string()), "{error}");
    assert!(error.contains("not reset"), "{error}");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"not json",
        "the state is left as it was"
    );
}

#[test]
fn native_entry_emitted_for_a_pointer_publication() {
    use lillux::crypto::SigningKey;
    use ryeos_engine::trust::{
        CatalogChannelPointerBody, ChannelPointerCoordinate, PublicationRootKind,
    };

    let now = 1_800_000_000_u64;
    let node = SigningKey::from_bytes(&[3; 32]);
    let catalog_publisher = SigningKey::from_bytes(&[4; 32]);
    let coordinate = ChannelPointerCoordinate {
        catalog_publication_attestation_hash: "1".repeat(64),
        catalog_publication_hash: "2".repeat(64),
        catalog_snapshot_hash: "3".repeat(64),
        set_attestation_hash: "4".repeat(64),
        set_hash: "5".repeat(64),
    };
    let pointer = SignedCatalogChannelPointer::sign(
        CatalogChannelPointerBody::new(
            "ryeos-official",
            "core-set",
            "stable",
            coordinate,
            1,
            &lillux::time::iso8601_from_unix_secs(now + 86_400),
        ),
        &catalog_publisher,
    )
    .unwrap();
    let bytes = pointer.canonical_bytes().unwrap();
    let pointer_hash = lillux::sha256_hex(&bytes);
    let record = PublicationRecord::new_channel_pointer(
        &"a".repeat(32),
        "nonce",
        &lillux::signature::compute_fingerprint(&node.verifying_key()),
        &pointer_hash,
        "core-set",
        &base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            catalog_publisher.verifying_key().as_bytes(),
        ),
        "stable",
        &lillux::time::iso8601_from_unix_secs(now + 3600),
        &lillux::time::iso8601_from_unix_secs(now),
        1 << 20,
    );
    record.validate_shape().unwrap();

    let listing = pointer_listing(&record, &pointer_hash, &bytes).unwrap();
    let entry = index_entry(&record, record.body_hash().unwrap(), listing);
    assert_eq!(entry.lane, IndexLane::Native);
    assert_eq!(entry.root_kind, PublicationRootKind::CatalogChannelPointer);
    assert_eq!(entry.name, "core-set");
    assert_eq!(entry.version, "stable");
    assert_eq!(
        entry.publisher,
        lillux::crypto::fingerprint(&catalog_publisher.verifying_key())
    );
    assert!(entry.requires.is_empty());

    // The entry is admitted in a signed index, and the bundle resolve does
    // not answer with it.
    let index = ServedIndex::sign(
        PublicationIndexBody {
            schema: PUBLICATION_INDEX_SCHEMA.to_owned(),
            node_fingerprint: record.node_fingerprint.clone(),
            sequence: 1,
            generated_at: lillux::time::iso8601_from_unix_secs(now),
            valid_until: lillux::time::iso8601_from_unix_secs(now + INDEX_VALIDITY_SECS),
            entries: vec![entry],
        },
        &node,
    )
    .unwrap();
    index.verify(&node.verifying_key(), now + 10).unwrap();
    assert!(index.resolve("core-set", "stable").is_err());

    // Bytes that are not the named object, or a pointer for another channel,
    // are left out of the index.
    assert!(pointer_listing(&record, &"f".repeat(64), &bytes).is_err());
    let mut other = record.clone();
    other.version = "beta".to_owned();
    assert!(pointer_listing(&other, &pointer_hash, &bytes).is_err());
    // A record whose publisher key is not the pointer's signer is left out.
    let mut wrong_key = record.clone();
    wrong_key.publisher_public = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        node.verifying_key().as_bytes(),
    );
    assert!(pointer_listing(&wrong_key, &pointer_hash, &bytes).is_err());

    // A bundle-export record still lists in the publication lane.
    let export = PublicationRecord::new(
        &"b".repeat(32),
        "nonce",
        &record.node_fingerprint,
        &"6".repeat(64),
        "demo",
        &record.publisher_public,
        "1.0.0",
        &record.not_after,
        &record.created_at,
        1 << 20,
    );
    let entry = index_entry(
        &export,
        export.body_hash().unwrap(),
        RootListing {
            publisher: "7".repeat(64),
            requires: Vec::new(),
        },
    );
    assert_eq!(entry.lane, IndexLane::Publication);
    assert_eq!(entry.root_kind, PublicationRootKind::BundleExport);
}

/// The answer a refused read gives: status, code and extra body fields.
fn answer(refused: Refused) -> (StatusCode, &'static str, Value) {
    (refused.status, refused.code, refused.extra)
}

#[test]
fn pointer_describe_discloses_only_the_signed_fields() {
    use super::pointer_fixture::*;

    let node = Node::new();
    let catalog = node.store_catalog_closure();
    let pointer = node.pointer(&catalog, &catalog_publisher(), 1);
    let pointer_hash = node.store_pointer(&pointer);
    let record = node.pointer_record('a', &pointer_hash);
    node.publish(record.clone());

    let served = describe(&node.state, &record.id).unwrap();
    let body: Value = serde_json::from_slice(&served.bytes).unwrap();
    let mut top: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    top.sort_unstable();
    assert_eq!(
        top,
        vec![
            "node_signature",
            "operator_signature_digest",
            "pointer",
            "record",
            "record_hash",
        ]
    );
    assert_eq!(body["record"]["root"]["pointer_hash"], json!(pointer_hash));
    let mut fields: Vec<&str> = body["pointer"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        vec![
            "catalog_namespace",
            "catalog_publication_attestation_hash",
            "catalog_snapshot_hash",
            "channel",
            "coordinate",
            "not_after",
            "sequence",
            "set_attestation_hash",
            "set_name",
        ]
    );
    let signed = &pointer.body;
    assert_eq!(body["pointer"]["catalog_namespace"], json!(NAMESPACE));
    assert_eq!(
        body["pointer"]["catalog_publication_attestation_hash"],
        json!(catalog.attestation)
    );
    assert_eq!(
        body["pointer"]["catalog_snapshot_hash"],
        json!(catalog.snapshot)
    );
    assert_eq!(body["pointer"]["set_name"], json!(SET));
    assert_eq!(body["pointer"]["channel"], json!(CHANNEL));
    assert_eq!(
        body["pointer"]["set_attestation_hash"],
        json!(signed.set_attestation_hash)
    );
    assert_eq!(
        body["pointer"]["coordinate"],
        serde_json::to_value(&signed.coordinate).unwrap()
    );
    assert_eq!(body["pointer"]["sequence"], json!(1));
    assert_eq!(body["pointer"]["not_after"], json!(signed.not_after));
    // Neither the pointer's signature nor its signer is disclosed here; a
    // reader fetches the signed document as a blob of the closure.
    let text = String::from_utf8(served.bytes).unwrap();
    assert!(!text.contains(&pointer.signature), "{text}");
    assert!(!text.contains(&pointer.publisher), "{text}");
}

#[test]
fn blob_outside_every_live_closure_answers_one_refusal() {
    use super::pointer_fixture::*;

    let node = Node::new();
    let catalog = node.store_catalog_closure();
    let live_pointer = node.store_pointer(&node.pointer(&catalog, &catalog_publisher(), 1));
    let live = node.pointer_record('a', &live_pointer);
    node.publish(live.clone());
    let withdrawn_pointer = node.store_pointer(&node.pointer(&catalog, &catalog_publisher(), 2));
    let withdrawn = node.pointer_record('b', &withdrawn_pointer);
    node.publish(withdrawn.clone());
    // The withdrawn record's closure is served while it is live.
    blob(&node.state, &withdrawn.id, &withdrawn_pointer).unwrap();
    node.retire(&withdrawn.id);
    // The live closure is served.
    let served = blob(&node.state, &live.id, &catalog.attestation).unwrap();
    assert_eq!(lillux::sha256_hex(&served.bytes), catalog.attestation);

    let held = node.store_blob(b"held in the store, outside every closure");
    let unknown = "e".repeat(64);
    let unknown_id = "f".repeat(32);
    let cases = [
        ("held but off the closure", live.id.as_str(), held.as_str()),
        ("unknown", live.id.as_str(), unknown.as_str()),
        (
            "in a withdrawn record's closure",
            live.id.as_str(),
            withdrawn_pointer.as_str(),
        ),
        (
            "under the withdrawn record",
            withdrawn.id.as_str(),
            withdrawn_pointer.as_str(),
        ),
        (
            "a shared member under the withdrawn record",
            withdrawn.id.as_str(),
            catalog.attestation.as_str(),
        ),
        (
            "under an unknown record",
            unknown_id.as_str(),
            held.as_str(),
        ),
        ("under a malformed record id", "not-an-id", held.as_str()),
    ];
    let mut answers = Vec::new();
    for (case, id, hash) in cases {
        let refused = blob(&node.state, id, hash)
            .err()
            .unwrap_or_else(|| panic!("{case}: served"));
        let got = answer(refused);
        assert_eq!(
            (got.0, got.1),
            (StatusCode::NOT_FOUND, "object_not_in_scope"),
            "{case}"
        );
        answers.push(got);
    }
    assert!(
        answers.windows(2).all(|pair| pair[0] == pair[1]),
        "the answers differ: {answers:?}"
    );
}

#[test]
fn closure_is_served_only_while_a_live_record_names_it() {
    use super::pointer_fixture::*;

    let node = Node::new();
    let catalog = node.store_catalog_closure();
    let pointer = node.pointer(&catalog, &catalog_publisher(), 1);
    let pointer_hash = node.store_pointer(&pointer);
    let record = node.pointer_record('a', &pointer_hash);
    node.publish(record.clone());

    // The whole closure is served, each member by its own hash: the pointer
    // document and the catalog publication closure its coordinate names.
    let served = blob(&node.state, &record.id, &pointer_hash).unwrap();
    assert_eq!(served.bytes, pointer.canonical_bytes().unwrap());
    for hash in [
        &catalog.attestation,
        &catalog.publication,
        &catalog.snapshot,
    ] {
        let served = blob(&node.state, &record.id, hash).unwrap();
        assert_eq!(&lillux::sha256_hex(&served.bytes), hash);
    }

    node.retire(&record.id);
    for hash in [
        &pointer_hash,
        &catalog.attestation,
        &catalog.publication,
        &catalog.snapshot,
    ] {
        let refused = blob(&node.state, &record.id, hash)
            .err()
            .expect("a retired record's closure is not served");
        assert_eq!(
            (refused.status, refused.code),
            (StatusCode::NOT_FOUND, "object_not_in_scope")
        );
    }
    // The record itself still says why it is gone.
    let gone = describe(&node.state, &record.id)
        .err()
        .expect("a retired record is not described");
    assert_eq!(
        (gone.status, gone.code),
        (StatusCode::GONE, "publication_retired")
    );

    // A new live record naming the same pointer serves the closure again.
    let again = node.pointer_record('c', &pointer_hash);
    node.publish(again.clone());
    let served = blob(&node.state, &again.id, &catalog.attestation).unwrap();
    assert_eq!(lillux::sha256_hex(&served.bytes), catalog.attestation);
}

#[test]
fn a_qualified_product_record_is_recorded_but_not_served_or_indexed() {
    use super::pointer_fixture::*;

    let node = Node::new();
    let product = node.store_blob(b"product publication stand-in");
    let testimony = node.store_blob(b"testimony stand-in");
    let record = node.qualified_product_record('c', &product, &testimony);
    node.publish(record.clone());

    // Describe refuses the kind, typed.
    let refused = describe(&node.state, &record.id)
        .err()
        .expect("describe refuses");
    let (status, code, body) = answer(refused);
    assert_eq!(
        (status, code),
        (StatusCode::NOT_FOUND, "publication_root_kind_unsupported")
    );
    assert_eq!(body["root_kind"], json!("qualified_product"));
    // Every blob under it gets the one answer a blob outside a live closure
    // gets, a hash the record names included.
    for hash in [&product, &testimony] {
        let (status, code, _) = answer(
            blob(&node.state, &record.id, hash)
                .err()
                .expect("blob refuses"),
        );
        assert_eq!(
            (status, code),
            (StatusCode::NOT_FOUND, "object_not_in_scope")
        );
    }
    // The index leaves it out.
    let served = index(&node.state).unwrap();
    let listed: Value = serde_json::from_slice(&served.bytes).unwrap();
    assert!(!listed.to_string().contains(&record.id), "{listed:#}");
    // While live, the sweep keeps both objects it names.
    let roots = live_publication_roots(&node.state, lillux::time::unix_secs_now()).unwrap();
    assert!(roots.objects.contains(&product), "{roots:?}");
    assert!(roots.objects.contains(&testimony), "{roots:?}");
}
