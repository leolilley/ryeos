use super::*;

fn fp(seed: u8) -> String {
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
    ryeos_engine::trust::compute_fingerprint(&key.verifying_key())
}

fn identity(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .unwrap()
}

#[test]
fn genesis_states_custody_only_for_a_holder_key() {
    let genesis = NodeGenesis {
        schema: NODE_GENESIS_SCHEMA.to_owned(),
        node: GenesisNode {
            identity: identity('e'),
            key: format!("fp:{}", fp(1)),
            role: "node-own".to_owned(),
        },
        holders: vec![GenesisHolder {
            identity: identity('a'),
            key: format!("fp:{}", fp(2)),
            role: "full".to_owned(),
            custody: KeyCustody::File,
        }],
    };
    genesis.validate().unwrap();
    assert_eq!(genesis.holder_custody(&fp(2)), Some(KeyCustody::File));
    assert_eq!(genesis.holder_custody(&fp(1)), None, "the node key");
    assert_eq!(
        genesis.holder_custody(&fp(3)),
        None,
        "a key genesis does not name"
    );
}

#[test]
fn a_signature_round_trips_through_its_encoding() {
    use lillux::crypto::Signer as _;
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[4; 32]);
    let signature = key.sign(b"genesis");
    assert_eq!(
        decode_signature(&encode_signature(&signature)).unwrap(),
        signature
    );
}
