//! Shard-path, blob-store, and batch-write hardening for `lillux::cas`.
//!
//! Companion to `cas_materialize_executable.rs`: exercises the content-
//! addressed store's addressing math (`shard_path`, `valid_hash`), the
//! `CasStore` blob round-trip and idempotency, and the crash-window guarantee
//! of `atomic_write_batch`.

use std::fs;
use std::path::Path;

#[cfg(unix)]
use lillux::PinnedDirectory;
#[cfg(unix)]
use lillux::cas::atomic_write_batch_in_pinned_root;
use lillux::cas::{CasStore, atomic_write_batch, canonical_json, shard_path, valid_hash};
use lillux::sha256_hex;

/// True when `dir` holds no atomic-write temp file (`*.tmp.<pid>`).
fn no_temp_files_left(dir: &Path) -> bool {
    fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .all(|e| !e.file_name().to_string_lossy().contains(".tmp."))
}

// ── shard-path addressing ──────────────────────────────────────────────

#[test]
fn shard_path_uses_two_level_hex_prefix() {
    let root = Path::new("/cas");
    let hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    let blob = shard_path(root, "blobs", hash, "");
    assert_eq!(blob, Path::new("/cas/blobs/ab/cd").join(hash));

    let object = shard_path(root, "objects", hash, ".json");
    assert_eq!(
        object,
        Path::new("/cas/objects/ab/cd").join(format!("{hash}.json"))
    );
}

#[test]
fn one_hash_length_constant_backs_valid_hash_and_the_digest_text() {
    let digest = lillux::sha256_hex(b"x");
    assert_eq!(digest.len(), lillux::HASH_HEX_LEN);
    assert!(valid_hash(&digest));
    assert!(!valid_hash(&digest[..lillux::HASH_HEX_LEN - 1]));
    assert!(!valid_hash(&format!("{digest}0")));
    assert_eq!(
        lillux::Sha256Digest::of(b"x").to_bare_hex().len(),
        lillux::HASH_HEX_LEN
    );
}

#[test]
fn valid_hash_edge_cases() {
    assert!(valid_hash(&"a".repeat(64)), "64 lowercase hex is valid");
    assert!(valid_hash(&"A".repeat(64)), "uppercase hex is valid");
    assert!(!valid_hash(&"a".repeat(63)), "63 chars is too short");
    assert!(!valid_hash(&"a".repeat(65)), "65 chars is too long");
    assert!(!valid_hash(""), "empty is invalid");
    assert!(
        !valid_hash(&format!("{}g", "a".repeat(63))),
        "non-hex character is invalid"
    );
}

#[test]
fn canonical_json_contract_has_stable_bytes_and_hash() {
    let value = serde_json::json!({
        "\u{1f600}": "\u{e9}",
        "\u{10000}": "supplementary",
        "\u{e000}": "bmp",
        "z": -0.0,
        "large": 9_007_199_254_740_993_u64,
        "fraction": 1.0,
        "a": "\u{0001}\n\t\"\\",
    });

    let bytes = canonical_json(&value).expect("canonical encoding");
    assert_eq!(
        bytes,
        r#"{"a":"\u0001\n\t\"\\","fraction":1.0,"large":9007199254740993,"z":-0.0,"\ue000":"bmp","\ud800\udc00":"supplementary","\ud83d\ude00":"\u00e9"}"#
    );
    assert_eq!(
        sha256_hex(bytes.as_bytes()),
        "ceef0b93428ef1491f105eff72899eb35a4ea1a210424196ad1b84f0e90c6386"
    );
}

#[test]
fn canonical_json_normalizes_typed_floats_to_decode_stable_bytes() {
    let typed_float =
        serde_json::to_value(3.0478680000000002_f64).expect("encode typed floating-point value");
    let canonical = canonical_json(&typed_float).expect("canonical encoding");
    assert_eq!(canonical, "3.047868");

    let decoded: serde_json::Value =
        serde_json::from_str(&canonical).expect("decode canonical number");
    assert_eq!(
        canonical_json(&decoded).expect("re-encode decoded number"),
        canonical,
        "canonical number bytes must survive the CAS decode boundary"
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let object = serde_json::json!({"spend_usd": typed_float});
    let hash = store.store_object(&object).expect("store object");
    let loaded = store
        .get_object(&hash)
        .expect("read object")
        .expect("object exists");
    assert_eq!(loaded["spend_usd"].as_f64(), Some(3.047868));
}

// ── CasStore blob round-trip ───────────────────────────────────────────

#[test]
fn store_blob_round_trip_and_membership() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let data = b"hello cas";

    let hash = store.store_blob(data).expect("store");
    assert_eq!(hash, sha256_hex(data), "hash must be the content digest");
    assert!(store.has_blob(&hash).expect("has blob"));
    assert!(store.has(&hash).expect("has typed entry"));
    assert_eq!(
        store.get_blob(&hash).expect("get").expect("present"),
        data,
        "round-tripped bytes must match"
    );
}

#[test]
fn bounded_blob_read_refuses_oversize_and_corruption() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let bytes = b"exact payload";
    let hash = store.store_blob(bytes).expect("store");
    assert_eq!(
        store.get_blob_bounded(&hash, bytes.len() as u64).unwrap(),
        Some(bytes.to_vec())
    );
    assert!(
        store
            .get_blob_bounded(&hash, bytes.len() as u64 - 1)
            .is_err()
    );
    let path = shard_path(store.root(), "blobs", &hash, "");
    fs::write(&path, b"wrong payload").expect("inject corruption");
    assert!(store.get_blob_bounded(&hash, 1024).is_err());
}

#[test]
fn streamed_blob_verification_refuses_oversize_and_corruption() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let bytes = vec![b'x'; 256 * 1024 + 13];
    let hash = store.store_blob(&bytes).expect("store");
    assert_eq!(
        store
            .verify_blob_bounded(&hash, bytes.len() as u64)
            .unwrap(),
        Some(bytes.len() as u64)
    );
    assert!(
        store
            .verify_blob_bounded(&hash, bytes.len() as u64 - 1)
            .is_err()
    );
    let path = shard_path(store.root(), "blobs", &hash, "");
    fs::write(&path, vec![b'y'; bytes.len()]).expect("inject same-size corruption");
    assert!(
        store
            .verify_blob_bounded(&hash, bytes.len() as u64)
            .is_err()
    );
}

#[test]
fn bounded_object_read_checks_address_and_canonical_encoding() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let value = serde_json::json!({"kind": "test", "schema": 1});
    let bytes = canonical_json(&value).unwrap();
    let hash = store.store_object(&value).unwrap();
    assert_eq!(
        store.get_object_bounded(&hash, bytes.len() as u64).unwrap(),
        Some(value)
    );
    assert!(
        store
            .get_object_bounded(&hash, bytes.len() as u64 - 1)
            .is_err()
    );
    let path = shard_path(store.root(), "objects", &hash, ".json");
    fs::write(&path, br#"{"schema":1,"kind":"test"}"#).unwrap();
    assert!(store.get_object_bounded(&hash, 1024).is_err());
}

#[test]
fn store_blob_is_idempotent() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let data = b"same bytes";

    let first = store.store_blob(data).expect("store 1");
    let second = store.store_blob(data).expect("store 2");
    assert_eq!(first, second, "same content addresses the same hash");

    let path = shard_path(store.root(), "blobs", &first, "");
    assert!(path.exists(), "blob lands at its shard path");
}

#[test]
fn store_blob_rehashes_and_rejects_a_corrupt_existing_entry() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let data = b"expected blob bytes";
    let hash = sha256_hex(data);
    let path = shard_path(store.root(), "blobs", &hash, "");
    fs::create_dir_all(path.parent().unwrap()).expect("create shard");
    fs::write(&path, b"substituted bytes").expect("seed corrupt entry");

    let error = store
        .store_blob(data)
        .expect_err("path existence must not satisfy a CAS write");

    let diagnostic = format!("{error:#}");
    assert!(diagnostic.contains("CAS corruption"), "{diagnostic}");
    assert!(diagnostic.contains(&hash), "{diagnostic}");
    assert!(
        diagnostic.contains(&sha256_hex(b"substituted bytes")),
        "{diagnostic}"
    );
    assert_eq!(
        fs::read(&path).expect("read corrupt entry"),
        b"substituted bytes",
        "failed verification must not silently repair or conceal corruption"
    );
}

#[test]
fn store_object_rehashes_and_rejects_a_corrupt_existing_entry() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let value = serde_json::json!({"kind": "test", "value": 7});
    let canonical = lillux::cas::canonical_json(&value).unwrap();
    let hash = sha256_hex(canonical.as_bytes());
    let path = shard_path(store.root(), "objects", &hash, ".json");
    fs::create_dir_all(path.parent().unwrap()).expect("create shard");
    fs::write(&path, br#"{"kind":"substituted"}"#).expect("seed corrupt entry");

    let error = store
        .store_object(&value)
        .expect_err("path existence must not satisfy a CAS object write");

    let diagnostic = format!("{error:#}");
    assert!(diagnostic.contains("CAS corruption"), "{diagnostic}");
    assert!(diagnostic.contains(&hash), "{diagnostic}");
    assert!(
        diagnostic.contains(&sha256_hex(br#"{"kind":"substituted"}"#)),
        "{diagnostic}"
    );
}

#[test]
fn get_and_has_reject_malformed_hash() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());

    assert!(!store.has_blob("nothex").expect("has malformed blob"));
    assert!(!store.has("too-short").expect("has malformed entry"));
    assert!(
        store.get_blob("not-a-valid-hash").expect("get").is_none(),
        "a malformed hash must never resolve to a blob"
    );
}

#[test]
fn get_blob_absent_returns_none() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let absent = "b".repeat(64);

    assert!(!store.has_blob(&absent).expect("has absent blob"));
    assert!(store.get_blob(&absent).expect("get").is_none());
}

#[test]
fn blob_capture_prune_is_exact_and_dry_run_is_mutation_free() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let staging = tmp.path().join("blobs/.staging");
    fs::create_dir_all(&staging).expect("create staging");
    fs::write(staging.join("capture.123.4.tmp"), b"first").expect("write first stage");
    fs::write(staging.join("capture.567.8.tmp"), b"second").expect("write second stage");

    let preview = store
        .prune_abandoned_blob_captures(true)
        .expect("preview capture prune");
    assert_eq!(preview.files, 2);
    assert_eq!(preview.bytes, 11);
    assert!(staging.join("capture.123.4.tmp").is_file());
    assert!(staging.join("capture.567.8.tmp").is_file());

    let removed = store
        .prune_abandoned_blob_captures(false)
        .expect("prune captures");
    assert_eq!(removed, preview);
    assert!(!staging.exists());
}

#[test]
fn blob_capture_prune_rejects_unknown_staging_entries() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let staging = tmp.path().join("blobs/.staging");
    fs::create_dir_all(&staging).expect("create staging");
    let unknown = staging.join("capture.not-a-pid.4.tmp");
    fs::write(&unknown, b"unknown").expect("write unknown stage");

    let error = store
        .prune_abandoned_blob_captures(false)
        .expect_err("unknown stage must fail closed");
    assert!(
        error
            .to_string()
            .contains("unexpected CAS blob capture staging entry")
    );
    assert!(unknown.is_file());
}

#[test]
fn blob_capture_prune_skips_exact_quarantine_name_but_refuses_near_miss() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let staging = tmp.path().join("blobs/.staging");
    fs::create_dir_all(&staging).expect("create staging");
    let exact = staging.join(".ryeos-quarantine.4242.1.YS5qc29u");
    fs::write(&exact, b"live").expect("write exact");
    store
        .prune_abandoned_blob_captures(false)
        .expect("exact quarantine name is skipped");
    assert!(exact.is_file());

    fs::write(staging.join(".ryeos-quarantine.4242.01.YS5qc29u"), b"x").expect("near miss");
    assert!(store.prune_abandoned_blob_captures(false).is_err());
}

#[test]
fn corrupt_existing_entry_is_an_error_and_is_never_replaced() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let expected = b"addressed bytes";
    let hash = store.store_blob(expected).expect("initial store");
    let path = shard_path(store.root(), "blobs", &hash, "");
    fs::write(&path, b"corrupt bytes").expect("inject corruption");

    assert!(store.get_blob(&hash).is_err());
    assert!(store.has_blob(&hash).is_err());
    assert!(store.store_blob(expected).is_err());
    assert_eq!(
        fs::read(&path).expect("read corrupt entry"),
        b"corrupt bytes",
        "a CAS store must not repair corruption by replacing authority"
    );
}

#[test]
fn canonical_json_reader_rejects_hash_valid_noncanonical_json() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let bytes = br#"{"b":2,"a":1}"#;
    let hash = sha256_hex(bytes);
    let path = shard_path(store.root(), "objects", &hash, ".json");
    fs::create_dir_all(path.parent().expect("object parent")).expect("create shard");
    fs::write(&path, bytes).expect("write noncanonical object");

    let error = store
        .get_object(&hash)
        .expect_err("hash-valid noncanonical bytes must fail closed");
    let message = format!("{error:#}");
    assert!(
        message.contains("violate the ryeos canonical JSON contract"),
        "{message}"
    );
    assert!(
        message.contains(&sha256_hex(br#"{"a":1,"b":2}"#)),
        "the diagnostic must identify the canonical content address: {message}"
    );
}

#[test]
fn canonical_json_reader_accepts_deployed_decimal_zero_encoding() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CasStore::new(tmp.path().to_path_buf());
    let bytes = br#"{"spend_usd":0.0}"#;
    let hash = "15f250824176b3f9990583a856ff21a8588c4e1db5683d10a466a2941a727e93";
    assert_eq!(sha256_hex(bytes), hash, "the deployed byte vector changed");

    let path = shard_path(store.root(), "objects", hash, ".json");
    fs::create_dir_all(path.parent().expect("object parent")).expect("create shard");
    fs::write(&path, bytes).expect("write deployed object");

    let value = store
        .get_object(hash)
        .expect("read deployed object")
        .expect("deployed object exists");
    assert_eq!(value["spend_usd"].as_f64(), Some(0.0));
}

#[cfg(unix)]
#[test]
fn cas_store_rejects_a_symlinked_root() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().expect("tempdir");
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).expect("outside");
    let root = tmp.path().join("cas-link");
    symlink(&outside, &root).expect("root symlink");
    let store = CasStore::new(root);
    let hash = "a".repeat(64);

    assert!(store.get_blob(&hash).is_err());
    assert!(store.store_blob(b"must not escape").is_err());
    assert!(
        fs::read_dir(&outside)
            .expect("outside listing")
            .next()
            .is_none()
    );
}

// ── atomic write crash-window behavior ─────────────────────────────────

#[test]
fn atomic_write_batch_single_writes_and_cleans_up() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let target = tmp.path().join("solo");

    atomic_write_batch(&[(target.clone(), b"only".to_vec())]).expect("batch");

    assert_eq!(fs::read(&target).expect("read"), b"only");
    assert!(no_temp_files_left(tmp.path()));
}

#[test]
fn atomic_write_batch_multi_writes_all_and_cleans_up() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let writes: Vec<_> = (0..3)
        .map(|i| {
            (
                tmp.path().join(format!("f{i}")),
                format!("body-{i}").into_bytes(),
            )
        })
        .collect();

    atomic_write_batch(&writes).expect("batch");

    for (path, body) in &writes {
        assert_eq!(&fs::read(path).expect("read"), body);
    }
    assert!(
        no_temp_files_left(tmp.path()),
        "no batch temp file may survive a successful flush"
    );
}

#[test]
fn atomic_write_batch_accepts_exact_existing_bytes_but_never_replaces_them() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let target = tmp.path().join("immutable");
    fs::write(&target, b"existing").expect("seed immutable entry");

    atomic_write_batch(&[(target.clone(), b"existing".to_vec())])
        .expect("exact existing bytes are idempotent");
    assert!(atomic_write_batch(&[(target.clone(), b"different".to_vec())]).is_err());
    assert_eq!(
        fs::read(&target).expect("read immutable entry"),
        b"existing"
    );
}

#[cfg(unix)]
#[test]
fn atomic_write_batch_rejects_a_symlinked_parent() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().expect("tempdir");
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).expect("outside");
    let linked = tmp.path().join("linked");
    symlink(&outside, &linked).expect("parent symlink");

    assert!(atomic_write_batch(&[(linked.join("escaped"), b"bytes".to_vec())]).is_err());
    assert!(!outside.join("escaped").exists());
}

#[cfg(unix)]
#[test]
fn pinned_atomic_batch_rejects_targets_outside_its_root() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root_path = tmp.path().join("cas");
    fs::create_dir(&root_path).expect("cas root");
    let root = PinnedDirectory::open(&root_path)
        .expect("open root")
        .expect("root exists");
    let outside = tmp.path().join("outside");

    assert!(
        atomic_write_batch_in_pinned_root(&root, &[(outside.clone(), b"must not escape".to_vec())])
            .is_err()
    );
    assert!(!outside.exists());
}

#[cfg(unix)]
#[test]
fn pinned_atomic_batch_does_not_rebind_after_root_replacement() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root_path = tmp.path().join("cas");
    fs::create_dir(&root_path).expect("cas root");
    let root = PinnedDirectory::open(&root_path)
        .expect("open root")
        .expect("root exists");
    let retained_path = tmp.path().join("retained-cas");
    fs::rename(&root_path, &retained_path).expect("move retained root");
    fs::create_dir(&root_path).expect("replacement root");
    let target = root_path.join("objects/aa/bb/value.json");

    atomic_write_batch_in_pinned_root(&root, &[(target, b"authority".to_vec())])
        .expect("write through retained root");

    assert_eq!(
        fs::read(retained_path.join("objects/aa/bb/value.json")).expect("retained object"),
        b"authority"
    );
    assert!(!root_path.join("objects/aa/bb/value.json").exists());
}
