//! The successor a registrations re-issue stands behind: it changes the
//! digests of registrations the completion already names and nothing else.

use super::*;

fn reissue_link(
    k: &Keys,
    pred: &Link,
    regs: &BTreeMap<String, String>,
    issued_at: &str,
    judged_against: Option<String>,
    signer: Option<&Ed25519SigningKey>,
) -> Link {
    let signer = signer.unwrap_or(&k.operator);
    let mut precondition = BTreeMap::new();
    precondition.insert(
        FACT_INIT_COMPLETION.to_owned(),
        judged_against.unwrap_or_else(|| pred.digest.clone()),
    );
    precondition.insert("ledger_head".to_owned(), hex('l'));
    let request = SignedRequest::sign(
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: fingerprint(&k.node),
            signer_fingerprint: fingerprint(signer),
            signer_grant_digest: None,
            signer_origin_site_id: None,
            operation: REISSUE_OPERATION.to_owned(),
            arguments: json!({}),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition,
            issued_at: issued_at.to_owned(),
            not_after: "2026-12-04T01:00:00Z".to_owned(),
        },
        signer,
    )
    .unwrap();
    let body = body(
        regs,
        Some(&tagged(&pred.digest)),
        json!({ "signed_by": "node_under_request", "request_digest": request.digest().unwrap() }),
        &hex('p'),
    );
    let signature = encode_signature(&k.node, &canonical(&body));
    Link::parse(encode(
        &json!({ "body": body, "request": request, "signature": signature }),
    ))
    .unwrap()
}

fn case() -> (Keys, Link, BTreeMap<String, String>) {
    let k = keys();
    let regs = registrations(&[("core", 'a'), ("extra", 'b')]);
    let pred = root(&k, &regs);
    let mut moved = regs.clone();
    moved.insert("core".into(), hex('c'));
    moved.insert("extra".into(), hex('d'));
    (k, pred, moved)
}

fn refused(k: &Keys, pred: &Link, link: &Link) -> &'static str {
    judged_with(k, pred, link, &position_holds)
        .expect_err("the successor is refused")
        .code()
}

#[test]
fn a_re_issue_that_moves_digests_of_the_names_it_holds_is_accepted() {
    let (k, pred, moved) = case();
    let link = reissue_link(&k, &pred, &moved, "2026-12-04T00:00:00Z", None, None);
    judged_with(&k, &pred, &link, &position_holds).unwrap();
}

#[test]
fn a_re_issue_that_adds_drops_or_leaves_a_registration_alone_is_refused_by_code() {
    let (k, pred, moved) = case();
    let at = "2026-12-04T00:00:00Z";

    let mut added = moved.clone();
    added.insert("docs".into(), hex('e'));
    let link = reissue_link(&k, &pred, &added, at, None, None);
    assert_eq!(
        refused(&k, &pred, &link),
        "completion_successor_registration_added"
    );

    let mut dropped = moved.clone();
    dropped.remove("extra");
    let link = reissue_link(&k, &pred, &dropped, at, None, None);
    assert_eq!(
        refused(&k, &pred, &link),
        "completion_successor_registration_removed"
    );

    let link = reissue_link(&k, &pred, &pred.registrations.clone(), at, None, None);
    assert_eq!(refused(&k, &pred, &link), "completion_successor_no_change");
}

#[test]
fn a_re_issue_judged_against_another_completion_or_signed_by_a_stranger_is_refused() {
    let (k, pred, moved) = case();
    let at = "2026-12-04T00:00:00Z";
    let link = reissue_link(&k, &pred, &moved, at, Some(hex('z')), None);
    assert_eq!(
        refused(&k, &pred, &link),
        "completion_successor_judged_against"
    );
    let stranger = key(9);
    let link = reissue_link(&k, &pred, &moved, at, None, Some(&stranger));
    assert_eq!(
        refused(&k, &pred, &link),
        "completion_successor_request_invalid"
    );
}

#[test]
fn a_run_killed_after_staging_leaves_a_link_the_rerun_sets_aside_and_the_chain_reads_back() {
    let k = keys();
    let disk = Disk::new();
    let base = root(&k, &registrations(&[("core", 'a')]));
    disk.publish_root(&base);
    let node = k.node.public_key();
    let operator = k.operator_key();
    // The head is already a successor, so the stray sits beyond a real link.
    let pred = successor(
        &k,
        &base,
        &registrations(&[("core", 'a'), ("extra", 'b')]),
        "extra",
        Shape::good(),
    );
    write_successor(disk.onboarding(), &disk.head(), &base, &pred).unwrap();
    let mut moved = pred.registrations.clone();
    moved.insert("core".into(), hex('c'));
    moved.insert("extra".into(), hex('d'));

    // The first run staged its link and was killed before the head.
    let first = reissue_link(&k, &pred, &moved, "2026-12-04T00:00:00Z", None, None);
    stage_successor(disk.onboarding(), &disk.head(), &pred, &first).unwrap();
    assert_eq!(disk.head_bytes(), pred.bytes);

    // The rerun is a new request whose bytes differ; its link follows the
    // head, and the stray goes aside instead of standing in the chain.
    let second = reissue_link(&k, &pred, &moved, "2026-12-04T00:05:00Z", None, None);
    stage_successor(disk.onboarding(), &disk.head(), &pred, &second).unwrap();
    publish_head(&disk.head(), &second).unwrap();
    assert!(
        disk.onboarding()
            .join(UNPUBLISHED_DIRECTORY)
            .join(link_file_name(2, &first.digest))
            .is_file()
    );
    let chain = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
        &|request: &str| {
            let named = [&pred, &second]
                .into_iter()
                .find(|link| link.request.as_ref().unwrap().digest().unwrap() == request)
                .map(|link| link.digest.clone())
                .unwrap_or_default();
            Ok(Receipt::Names(named))
        },
    )
    .unwrap();
    assert_eq!(chain.links.len(), 3);
    assert_eq!(chain.head().digest, second.digest);
    assert!(chain.unpublished.is_empty());
}
