//! The address a prepared document is offered at is made only from a
//! presentation identity of the exact shape the node issues. Anything else
//! (a path, a query, upper case, a missing group) gets no address, so a
//! tampered answer cannot make the page offer a link to another place.

use ryeos_client_runtime::documents::document_path;
use ryeos_client_runtime::error::RuntimeError;

const ISSUED: &str = "abcdef01-2345-4678-89ab-cdef01234567";

#[test]
fn a_presentation_identity_that_is_not_a_lowercase_uuid_gets_no_address() {
    let upper = ISSUED.to_uppercase();
    let query = format!("{ISSUED}&next=https://example.invalid/");
    let traversal = format!("{ISSUED}/../..");
    let short = ISSUED.replacen('-', "", 1);
    for bad in [
        "",
        "not-an-id",
        "../../ui/?presentation_id=x",
        upper.as_str(),
        query.as_str(),
        traversal.as_str(),
        short.as_str(),
    ] {
        assert!(
            matches!(document_path(bad), Err(RuntimeError::BindingRequest(_))),
            "{bad:?} must get no address"
        );
    }
    assert_eq!(
        document_path(ISSUED).unwrap(),
        format!("/ui/?presentation_id={ISSUED}")
    );
}
