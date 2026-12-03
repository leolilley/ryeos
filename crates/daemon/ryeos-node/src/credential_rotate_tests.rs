use super::*;
use std::collections::BTreeMap;

/// Steps over an in-memory key per step, counting every rotation.
#[derive(Default)]
struct FakeSteps {
    keys: BTreeMap<&'static str, String>,
    rotations: Vec<RotateStep>,
    /// The operator rotation that was applied but whose key is not installed.
    staged_operator: Option<String>,
    /// Fail this step's rotation once, after the key changed (applied, then
    /// interrupted before the journal recorded it).
    interrupt_after_change: Option<RotateStep>,
}

impl FakeSteps {
    fn with_all() -> Self {
        let mut steps = Self::default();
        for step in RotateStep::ALL {
            steps.keys.insert(step.name(), format!("{}-0", step.name()));
        }
        steps
    }
}

impl RotateSteps for FakeSteps {
    fn current(&mut self, step: RotateStep) -> Result<Option<String>> {
        Ok(self.keys.get(step.name()).cloned())
    }

    fn finish_applied(&mut self, step: RotateStep) -> Result<()> {
        if step == RotateStep::Operator
            && let Some(staged) = self.staged_operator.take()
        {
            self.keys.insert(step.name(), staged);
        }
        Ok(())
    }

    fn rotate(&mut self, step: RotateStep) -> Result<String> {
        self.rotations.push(step);
        let new = format!("{}-{}", step.name(), self.rotations.len());
        if self.interrupt_after_change == Some(step) {
            self.interrupt_after_change = None;
            if step == RotateStep::Operator {
                // Applied on the node, private key not yet installed.
                self.staged_operator = Some(new);
            } else {
                self.keys.insert(step.name(), new);
            }
            bail!("interrupted after the {} key changed", step.name());
        }
        self.keys.insert(step.name(), new.clone());
        Ok(new)
    }
}

struct Node {
    root: tempfile::TempDir,
    identity: NodeIdentity,
}

fn node() -> Node {
    let root = tempfile::tempdir().unwrap();
    let identity =
        NodeIdentity::create(&root.path().join(".ryeos/node/identity/private_key.pem")).unwrap();
    Node { root, identity }
}

fn stop_after(step: Option<RotateStep>) {
    STOP_AFTER.with(|stop| stop.set(step));
}

#[test]
fn a_rotation_rotates_every_key_once_in_order_and_signs_one_receipt() {
    let node = node();
    let mut steps = FakeSteps::with_all();
    let receipt = rotate(node.root.path(), &node.identity, &mut steps).unwrap();
    assert_eq!(steps.rotations, RotateStep::ALL);
    let names: Vec<_> = receipt
        .body
        .steps
        .iter()
        .map(|record| record.step)
        .collect();
    assert_eq!(names, RotateStep::ALL);
    for record in &receipt.body.steps {
        assert_eq!(
            record.old_fingerprint.as_deref(),
            Some(format!("{}-0", record.step.name()).as_str())
        );
        assert!(record.new_fingerprint.is_some());
    }
    assert_eq!(receipt.body.stated_limits, STATED_LIMITS);
    let read = read_receipt(
        node.root.path(),
        &node.identity.signing_key().verifying_key(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(read, receipt);
    require_no_unfinished_rotate(node.root.path()).unwrap();
}

#[test]
fn an_interrupted_rotation_refuses_start_and_a_rerun_resumes_after_the_last_step() {
    let node = node();
    let mut steps = FakeSteps::with_all();
    stop_after(Some(RotateStep::Vault));
    let stopped = rotate(node.root.path(), &node.identity, &mut steps);
    stop_after(None);
    assert!(stopped.is_err());
    let refusal = require_no_unfinished_rotate(node.root.path()).unwrap_err();
    assert!(
        format!("{refusal:#}").contains("rotate_unfinished"),
        "{refusal:#}"
    );
    assert!(
        format!("{refusal:#}").contains("done: vault"),
        "{refusal:#}"
    );

    let receipt = rotate(node.root.path(), &node.identity, &mut steps).unwrap();
    assert_eq!(
        steps.rotations,
        RotateStep::ALL,
        "the vault is rotated once, never again on the rerun"
    );
    assert_eq!(receipt.body.steps.len(), 3);
    require_no_unfinished_rotate(node.root.path()).unwrap();
}

#[test]
fn a_step_interrupted_after_its_key_changed_is_recorded_and_never_rotated_twice() {
    for step in RotateStep::ALL {
        let node = node();
        let mut steps = FakeSteps::with_all();
        steps.interrupt_after_change = Some(step);
        assert!(rotate(node.root.path(), &node.identity, &mut steps).is_err());
        assert!(require_no_unfinished_rotate(node.root.path()).is_err());

        let receipt = rotate(node.root.path(), &node.identity, &mut steps).unwrap();
        assert_eq!(steps.rotations, RotateStep::ALL, "{}", step.name());
        let record = receipt
            .body
            .steps
            .iter()
            .find(|record| record.step == step)
            .unwrap();
        assert_eq!(
            record.old_fingerprint.as_deref(),
            Some(format!("{}-0", step.name()).as_str())
        );
        assert_eq!(
            record.new_fingerprint,
            steps.keys.get(step.name()).cloned(),
            "{}: the recorded new key is the one in place",
            step.name()
        );
    }
}

#[test]
fn a_key_the_node_does_not_hold_is_skipped_and_named() {
    let node = node();
    let mut steps = FakeSteps::with_all();
    steps.keys.remove(RotateStep::Authoring.name());
    let receipt = rotate(node.root.path(), &node.identity, &mut steps).unwrap();
    assert_eq!(steps.rotations, [RotateStep::Vault, RotateStep::Operator]);
    let authoring = &receipt.body.steps[2];
    assert_eq!(authoring.step, RotateStep::Authoring);
    assert!(authoring.new_fingerprint.is_none());
    assert!(
        authoring
            .skipped
            .as_deref()
            .unwrap()
            .contains("no authoring key")
    );
}

#[test]
fn a_journal_of_another_node_is_refused() {
    let node = node();
    let mut steps = FakeSteps::with_all();
    stop_after(Some(RotateStep::Vault));
    assert!(rotate(node.root.path(), &node.identity, &mut steps).is_err());
    stop_after(None);
    let other = NodeIdentity::create(&node.root.path().join("other.pem")).unwrap();
    let error = rotate(node.root.path(), &other, &mut steps).unwrap_err();
    assert!(
        format!("{error:#}").contains("rotate_journal_invalid"),
        "{error:#}"
    );
}

#[test]
fn a_tampered_receipt_does_not_verify() {
    let node = node();
    let mut steps = FakeSteps::with_all();
    let mut receipt = rotate(node.root.path(), &node.identity, &mut steps).unwrap();
    receipt.body.steps.pop();
    let error = receipt
        .verify(&node.identity.signing_key().verifying_key())
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("rotate_receipt_invalid"),
        "{error:#}"
    );
}
