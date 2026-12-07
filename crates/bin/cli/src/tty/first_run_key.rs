//! First-run key step: seal the operator key under a password, give the person
//! 24 recovery words, and add the key those words stand for to the person's
//! principal record.
//!
//! The step is safe to run twice. Every prompt comes before any write, so a
//! cancel at any prompt leaves the app root as it was. The writes are ordered
//! so that a stop between them is repaired by the next run: the key is sealed
//! in place keeping its fingerprint, the journal records the words key, then
//! the extended principal record is written, then the record is pinned when
//! the node is stopped.
//!
//! The words are shown once through [`FirstRunKeyUi::message`], read back at
//! three random positions, and never written, logged or copied anywhere. The
//! key they stand for signs its own `add_key` event in memory and is dropped
//! right after.
//!
//! The person's record is kept at `.ryeos/config/onboarding/` in the app root
//! (`person-principal-record.json`, public, mode 0644) and starts as the
//! operator key's solo record. When the node is stopped the extended record is
//! pinned through the same offline operation as `ryeos trust principal pin`;
//! when it is running or not yet initialised the record stays on disk and is
//! pinned by that command at the next stop.
//!
//! Async methods in [`FirstRunKeyUi`] are native `async fn`: the trait is
//! crate-private and its users await in place, so no `Send` bound is needed.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use lillux::crypto::key_file::{
    self, KeyPathContent, MAX_KEY_FILE_BYTES, SlotSpec, Unlock, classify_key_path_bytes,
};
use lillux::crypto::recovery_words::{RECOVERY_WORD_COUNT, RecoveryWords, generate_recovery_words};
use lillux::crypto::{Signature, Signer as _, SigningKey};
use ryeos_engine::trust::{PrincipalEventKind, PrincipalKeyState, PrincipalRecord};
use ryeos_state::principal_id::PrincipalId;
use zeroize::Zeroizing;

use super::interaction::SecretInput;
use super::onboarding_journal::{IdentityOrigin, Journal};
use crate::lifecycle_principal_authoring::{
    EventSigner, add_key_with, fingerprint_of, single_signature_event_with, tagged_public,
    verify_offline,
};

/// Wrong read-backs allowed before the step is cancelled.
const READ_BACK_ATTEMPTS: usize = 3;
/// Words asked back per read-back.
const READ_BACK_POSITIONS: usize = 3;
/// Password entries allowed before the step is cancelled.
const PASSWORD_ATTEMPTS: usize = 3;
/// Longest password or word the fields accept.
const FIELD_MAX_CHARS: usize = 256;
/// Largest person-record file read.
const RECORD_MAX_BYTES: u64 = 1024 * 1024;
/// Mode of the person's record: it holds public keys and signatures only.
const RECORD_MODE: u32 = 0o644;

/// What the step needs from the screen. The terminal flow implements it with
/// its own pages; tests script it.
pub(crate) trait FirstRunKeyUi {
    /// A hidden-input field. `None` is the person cancelling.
    async fn secret_field(
        &mut self,
        title: &str,
        help: &str,
        max: usize,
        allow_empty: bool,
    ) -> Result<Option<SecretInput>>;
    /// A page the person reads and dismisses.
    async fn message(&mut self, title: &str, body: &str) -> Result<()>;
    /// A yes or no question; `false` is no.
    async fn confirm(&mut self, title: &str, body: &str) -> Result<bool>;
}

/// What the step did.
#[derive(Debug)]
pub(crate) struct FirstRunKeyOutcome {
    pub key_path: PathBuf,
    /// The operator key's fingerprint, bare lowercase hex.
    pub fingerprint: String,
    /// New recovery words were shown in this run.
    pub words_shown: bool,
    /// Nothing was left to do: the key was sealed and the words key was
    /// already in the person's record.
    pub already_done: bool,
    /// The web service's recovery-words key was revoked in this run.
    pub web_words_revoked: bool,
}

/// The person cancelled at a prompt (or read the words back wrongly too many
/// times); nothing was written.
#[derive(Debug)]
pub(crate) struct FirstRunKeyCancelled;

impl std::fmt::Display for FirstRunKeyCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "first_run_key_cancelled: the first-run key step was cancelled; nothing was written",
        )
    }
}

impl std::error::Error for FirstRunKeyCancelled {}

fn cancelled() -> anyhow::Error {
    anyhow::Error::new(FirstRunKeyCancelled)
}

/// How the extended person record reaches the node.
trait RecordPinner {
    /// Pin `record_bytes`; `Ok(true)` when applied, `Ok(false)` when it must
    /// wait for a stopped, initialised node.
    fn pin(&self, app_root: &Path, record_bytes: &[u8], head_digest: &str) -> Result<bool>;
}

/// Pins through the offline operation `ryeos trust principal pin` uses.
struct OfflinePinner;

impl RecordPinner for OfflinePinner {
    fn pin(&self, app_root: &Path, record_bytes: &[u8], head_digest: &str) -> Result<bool> {
        if ryeos_node::trust_registry::refuse_while_running(app_root).is_err() {
            return Ok(false);
        }
        let arguments = ryeos_node::offline_operation::handlers::PrincipalPinArguments {
            expected_head_digest: head_digest.to_owned(),
        };
        arguments.validate()?;
        let host = crate::offline_apply::CliHost::new();
        let applied = host.apply(
            app_root,
            "node.principal.pin",
            serde_json::to_value(arguments)?,
            std::collections::BTreeMap::from([("record".to_owned(), record_bytes.to_vec())]),
            std::collections::BTreeMap::new(),
        );
        // A node that is not initialised yet refuses the operation; the
        // record is on disk for `ryeos trust principal pin`.
        Ok(applied.is_ok())
    }
}

/// A key held in memory that signs principal events without a prompt.
struct MemorySigner {
    key: SigningKey,
    fingerprint: String,
    public: String,
}

impl MemorySigner {
    fn new(key: SigningKey) -> Self {
        Self {
            fingerprint: fingerprint_of(&key.verifying_key()),
            public: tagged_public(&key.verifying_key()),
            key,
        }
    }
}

impl EventSigner for MemorySigner {
    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn public_b64(&self) -> &str {
        &self.public
    }

    fn sign(&self, _summary: &str, domain: &str, payload: &[u8]) -> Result<Signature> {
        let framed = ryeos_client_transport::wallet::domains::frame(domain, payload)?;
        Ok(self.key.sign(&framed))
    }
}

fn record_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("config")
        .join("onboarding")
        .join("person-principal-record.json")
}

fn read_person_record(app_root: &Path) -> Result<Option<PrincipalRecord>> {
    let path = record_path(app_root);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    }
    let bytes = lillux::read_regular_file_bounded_no_follow(&path, RECORD_MAX_BYTES)
        .with_context(|| format!("read the person's record {}", path.display()))?;
    let record: PrincipalRecord = serde_json::from_slice(&bytes)
        .with_context(|| format!("the person's record {} is not a record", path.display()))?;
    verify_offline(&record).map_err(|error| {
        anyhow!(
            "the person's record {} does not verify: {error}",
            path.display()
        )
    })?;
    Ok(Some(record))
}

/// The record that has only the key itself: its solo principal.
fn solo_record(key: &SigningKey) -> Result<PrincipalRecord> {
    let principal = PrincipalId::solo(&fingerprint_of(&key.verifying_key()))?;
    Ok(PrincipalRecord {
        principal: principal.to_string(),
        root_public: tagged_public(&key.verifying_key()),
        events: Vec::new(),
    })
}

fn key_state(record: &PrincipalRecord, fingerprint: &str) -> Result<Option<PrincipalKeyState>> {
    let verified = verify_offline(record).map_err(anyhow::Error::from)?;
    Ok(verified.key_state(fingerprint))
}

/// Ask for a new password twice; the entries must match.
async fn ask_new_password(ui: &mut impl FirstRunKeyUi) -> Result<Zeroizing<String>> {
    for attempt in 0..PASSWORD_ATTEMPTS {
        let help = if attempt == 0 {
            "Choose a password for your key. You type it whenever the key signs. If you forget it, only your 24 recovery words can recover the key."
        } else {
            "The two entries did not match. Choose a password again."
        };
        let Some(mut first) = ui
            .secret_field("Choose a password", help, FIELD_MAX_CHARS, false)
            .await?
        else {
            return Err(cancelled());
        };
        let Some(mut second) = ui
            .secret_field(
                "Type the password again",
                "Type the same password once more to confirm it.",
                FIELD_MAX_CHARS,
                false,
            )
            .await?
        else {
            return Err(cancelled());
        };
        let (first, second) = (first.take_secret(), second.take_secret());
        if *first == *second && !first.is_empty() {
            return Ok(first);
        }
    }
    Err(cancelled())
}

/// Open the sealed operator key: with the process unlock when that opens it,
/// otherwise with a password typed here.
async fn open_sealed_operator_key(
    ui: &mut impl FirstRunKeyUi,
    key_path: &Path,
    slot_kinds: &[String],
) -> Result<SigningKey> {
    if let Ok(opened) = key_file::open_path(key_path, &key_file::process_unlock()) {
        return Ok(SigningKey::from_bytes(opened.seed()));
    }
    if !slot_kinds.iter().any(|kind| kind == "password") {
        bail!(
            "first_run_key_locked: the operator key at {} has no password slot and this process holds no unlock for it",
            key_path.display()
        );
    }
    for attempt in 0..PASSWORD_ATTEMPTS {
        let help = if attempt == 0 {
            "Type your key's password so it can sign the addition of your recovery words."
        } else {
            "That password did not open the key. Type it again."
        };
        let Some(mut input) = ui
            .secret_field("Your password", help, FIELD_MAX_CHARS, false)
            .await?
        else {
            return Err(cancelled());
        };
        let password = input.take_secret();
        if let Ok(opened) =
            key_file::open_path(key_path, &Unlock::none().with_password(password.as_bytes()))
        {
            return Ok(SigningKey::from_bytes(opened.seed()));
        }
    }
    Err(cancelled())
}

fn words_page(words: &RecoveryWords) -> Zeroizing<String> {
    let mut page = Zeroizing::new(String::new());
    page.push_str(
        "Write these 24 words on paper, in this order, and keep the paper somewhere safe. \
         They are shown only once. If you forget your password, the key is recovered only with these words.\n\n",
    );
    for (index, word) in words.words().iter().enumerate() {
        page.push_str(&format!("{:>2}. {word}\n", index + 1));
    }
    page
}

/// Three distinct word positions (1-based), chosen from OS randomness.
fn read_back_positions() -> Vec<usize> {
    let mut positions: Vec<usize> = Vec::new();
    while positions.len() < READ_BACK_POSITIONS {
        for byte in lillux::crypto::generate_random_bytes::<16>() {
            // 240 is a multiple of 24, so the remainder is unbiased.
            if byte < 240 {
                let position = usize::from(byte) % RECOVERY_WORD_COUNT + 1;
                if !positions.contains(&position) && positions.len() < READ_BACK_POSITIONS {
                    positions.push(position);
                }
            }
        }
    }
    positions.sort_unstable();
    positions
}

/// Generate words, show them once, and have the person prove they wrote them
/// down. A cancel, a "not yet" or three failed read-backs return the
/// cancelled refusal.
async fn show_and_verify_words(ui: &mut impl FirstRunKeyUi) -> Result<RecoveryWords> {
    let words = generate_recovery_words();
    let mut attempt = 0;
    loop {
        {
            let page = words_page(&words);
            ui.message("Your recovery words", &page).await?;
        }
        if !ui
            .confirm(
                "Recovery words",
                "I have written all 24 words down, in order.",
            )
            .await?
        {
            return Err(cancelled());
        }
        let list = words.words();
        let mut all_right = true;
        for position in read_back_positions() {
            let help = format!("Type word number {position} of your recovery words.");
            let Some(mut input) = ui
                .secret_field("Check your words", &help, FIELD_MAX_CHARS, false)
                .await?
            else {
                return Err(cancelled());
            };
            let typed = input.take_secret();
            if typed.trim().to_lowercase() != list[position - 1] {
                all_right = false;
            }
        }
        if all_right {
            return Ok(words);
        }
        attempt += 1;
        if attempt >= READ_BACK_ATTEMPTS {
            return Err(cancelled());
        }
        ui.message(
            "Those words did not match",
            "One or more of the words you typed was wrong. The words are shown again; check the paper against them and try again.",
        )
        .await?;
    }
}

/// Run the first-run key step against `app_root`.
pub(crate) async fn first_run_key_step(
    ui: &mut impl FirstRunKeyUi,
    app_root: &Path,
) -> Result<FirstRunKeyOutcome> {
    first_run_key_step_with(ui, app_root, &OfflinePinner).await
}

async fn first_run_key_step_with(
    ui: &mut impl FirstRunKeyUi,
    app_root: &Path,
    pinner: &dyn RecordPinner,
) -> Result<FirstRunKeyOutcome> {
    let key_path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_signing_key_path();
    let mut journal = Journal::load(app_root)?;
    let existing_record = read_person_record(app_root)?;

    // What the operator key is now.
    let bytes = lillux::read_regular_file_bounded_no_follow(&key_path, MAX_KEY_FILE_BYTES)
        .with_context(|| format!("read the operator key {}", key_path.display()))?;
    let (sealed_fingerprint, slot_kinds) = match classify_key_path_bytes(&bytes) {
        KeyPathContent::KeyFile => {
            let header = key_file::read_header(&bytes).map_err(anyhow::Error::new)?;
            (
                Some(header.fingerprint_hex().map_err(anyhow::Error::new)?),
                header.slot_kinds,
            )
        }
        KeyPathContent::PlainPrivateKey => (None, Vec::new()),
        KeyPathContent::Unreadable(reason) => bail!(
            "first_run_key_unreadable: the operator key at {} is neither a plain key nor a key file: {reason}",
            key_path.display()
        ),
    };
    drop(bytes);

    // What is already done.
    let words_key_in_record = |record: &PrincipalRecord| -> Result<bool> {
        match &journal.recovery_words_key {
            Some(fp) => Ok(key_state(record, fp)? == Some(PrincipalKeyState::Active)),
            None => Ok(false),
        }
    };
    let words_done = match &existing_record {
        Some(record) => words_key_in_record(record)?,
        None => false,
    };
    let web_key_to_revoke = match (&journal.identity_origin, &journal.web_words_key) {
        (Some(IdentityOrigin::Web), Some(web_fp)) => {
            let state = match &existing_record {
                Some(record) => key_state(record, web_fp)?,
                None => None,
            };
            match state {
                Some(PrincipalKeyState::Revoked) => None,
                Some(_) => Some(web_fp.clone()),
                None => bail!(
                    "first_run_key_web_key_missing: the journal names web recovery-words key {web_fp} but the person's record does not hold it"
                ),
            }
        }
        _ => None,
    };
    let needs_seal = sealed_fingerprint.is_none();
    let web_origin_pending = web_key_to_revoke.is_some();

    if !needs_seal && words_done && !web_origin_pending {
        return Ok(FirstRunKeyOutcome {
            key_path,
            fingerprint: sealed_fingerprint.unwrap_or_default(),
            words_shown: false,
            already_done: true,
            web_words_revoked: false,
        });
    }

    // Prompts only; nothing is written until all of them are answered.
    let new_password = if needs_seal {
        Some(ask_new_password(ui).await?)
    } else {
        None
    };
    let replace_web_words = match &web_key_to_revoke {
        Some(_) => {
            ui.confirm(
                "Replace the recovery words this node has seen and revoke them",
                "Your identity was created on the web, where the service generated recovery words and saw them. Replace them with new words that only you hold, and revoke the old ones?",
            )
            .await?
        }
        None => false,
    };
    // A web-origin identity that keeps the web's words is not given more.
    let wants_words = replace_web_words || (!words_done && !web_origin_pending);
    // The key is opened before the words are shown, so a wrong password
    // cannot come after the person has written the words down.
    let operator_key = match (&new_password, wants_words, sealed_fingerprint.is_some()) {
        (None, true, true) => Some(open_sealed_operator_key(ui, &key_path, &slot_kinds).await?),
        _ => None,
    };
    let new_words = if wants_words {
        Some(show_and_verify_words(ui).await?)
    } else {
        None
    };

    // Writes.
    let (fingerprint, operator_key) = match &new_password {
        Some(password) => {
            let imported = lillux::crypto::import_plain_key(
                &key_path,
                None,
                "operator",
                &[password_slot(password)],
            )
            .with_context(|| format!("seal the operator key {}", key_path.display()))?;
            let key = if wants_words {
                let opened = key_file::open_path(
                    &key_path,
                    &Unlock::none().with_password(password.as_bytes()),
                )?;
                Some(SigningKey::from_bytes(opened.seed()))
            } else {
                None
            };
            (imported.fingerprint, key)
        }
        None => (sealed_fingerprint.unwrap_or_default(), operator_key),
    };

    let mut outcome = FirstRunKeyOutcome {
        key_path,
        fingerprint,
        words_shown: false,
        already_done: false,
        web_words_revoked: false,
    };
    let (Some(words), Some(operator_key)) = (new_words, operator_key) else {
        return Ok(outcome);
    };

    let operator = MemorySigner::new(operator_key);
    let record = match existing_record {
        Some(record) => record,
        None => solo_record(&operator.key)?,
    };
    let words_signer = MemorySigner::new(words.identity_signing_key());
    drop(words);
    let (mut extended, _) = add_key_with(&record, &words_signer, &operator, &mut |_| Ok(()))?;
    let words_fp = words_signer.fingerprint.clone();
    drop(words_signer);
    if let (true, Some(web_fp)) = (replace_web_words, &web_key_to_revoke) {
        let (revoked, _) = single_signature_event_with(
            &extended,
            PrincipalEventKind::RevokeKey,
            web_fp,
            &operator,
            &mut |_| Ok(()),
        )?;
        extended = revoked;
        outcome.web_words_revoked = true;
    }
    drop(operator);

    // The journal first: a stop before the record is written leaves a journal
    // whose key the record does not hold, which the next run treats as undone.
    journal.recovery_words_key = Some(words_fp);
    if outcome.web_words_revoked {
        journal.web_words_key = None;
    }
    journal.save(app_root)?;

    let verified = verify_offline(&extended).map_err(anyhow::Error::from)?;
    let mut bytes = serde_json::to_vec_pretty(&extended)?;
    bytes.push(b'\n');
    let path = record_path(app_root);
    lillux::atomic_write_with_mode(&path, &bytes, RECORD_MODE)
        .map_err(|error| anyhow!("write the person's record {}: {error}", path.display()))?;
    outcome.words_shown = true;

    let applied = pinner.pin(app_root, &bytes, verified.head_digest())?;
    let note = if applied {
        "Your recovery words key is recorded and pinned on this node."
    } else {
        "Your recovery words key is recorded. It is pinned on this node the next time the node is stopped and `ryeos trust principal pin` runs on the record kept under the app root's config/onboarding folder."
    };
    ui.message("Recovery words saved", note).await?;
    Ok(outcome)
}

#[cfg(not(test))]
fn password_slot(password: &str) -> SlotSpec {
    SlotSpec::password_calibrated(password.as_bytes())
}

/// Tests seal at the default parameters: calibration times real derivations.
#[cfg(test)]
fn password_slot(password: &str) -> SlotSpec {
    SlotSpec::password(password.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use base64::Engine as _;

    use super::*;

    /// Scripted answers; records what was shown and asked.
    #[derive(Default)]
    struct FakeUi {
        secrets: VecDeque<Option<String>>,
        confirms: VecDeque<bool>,
        messages: Vec<(String, String)>,
        secret_titles: Vec<String>,
        /// The words, as the person would read them off the screen.
        shown_words: Vec<String>,
    }

    impl FirstRunKeyUi for FakeUi {
        async fn secret_field(
            &mut self,
            title: &str,
            help: &str,
            max: usize,
            _allow_empty: bool,
        ) -> Result<Option<SecretInput>> {
            self.secret_titles.push(title.to_owned());
            // A read-back asks for "word number N": answer from the last page.
            let correct = matches!(self.secrets.front(), Some(Some(text)) if text == "<correct>");
            let answer = if title == "Check your words" && correct {
                self.secrets.pop_front();
                let number: usize = help
                    .split_whitespace()
                    .nth(3)
                    .and_then(|n| n.parse().ok())
                    .expect("a position in the help text");
                Some(self.shown_words[number - 1].clone())
            } else {
                self.secrets.pop_front().expect("a scripted answer")
            };
            Ok(answer.map(|text| {
                let mut input = SecretInput::new(max);
                input.paste(&text);
                input
            }))
        }

        async fn message(&mut self, title: &str, body: &str) -> Result<()> {
            self.messages.push((title.to_owned(), body.to_owned()));
            if title == "Your recovery words" {
                self.shown_words = body
                    .lines()
                    .filter_map(|line| line.split_once(". "))
                    .filter(|(number, _)| number.trim().parse::<usize>().is_ok())
                    .map(|(_, word)| word.to_owned())
                    .collect();
            }
            Ok(())
        }

        async fn confirm(&mut self, _title: &str, _body: &str) -> Result<bool> {
            Ok(self.confirms.pop_front().expect("a scripted answer"))
        }
    }

    impl FakeUi {
        fn pages_with_words(&self) -> usize {
            self.messages
                .iter()
                .filter(|(title, _)| title == "Your recovery words")
                .count()
        }
    }

    struct FakePinner {
        pinned: RefCell<Vec<String>>,
    }

    impl RecordPinner for FakePinner {
        fn pin(&self, _app_root: &Path, _bytes: &[u8], head: &str) -> Result<bool> {
            self.pinned.borrow_mut().push(head.to_owned());
            Ok(true)
        }
    }

    fn pinner() -> FakePinner {
        FakePinner {
            pinned: RefCell::new(Vec::new()),
        }
    }

    fn put_plain_key(app_root: &Path, seed: [u8; 32]) -> SigningKey {
        let path = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
            .operator_signing_key_path();
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&seed);
        let body = base64::engine::general_purpose::STANDARD.encode(&der);
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        lillux::atomic_write_private(&path, pem.as_bytes()).unwrap();
        SigningKey::from_bytes(&seed)
    }

    fn put_sealed_key(app_root: &Path, seed: [u8; 32], password: &str) {
        let path = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
            .operator_signing_key_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        key_file::create_path(
            &path,
            key_file::KeyFileAlgorithm::Ed25519,
            &seed,
            "operator",
            &[SlotSpec::password(password.as_bytes())],
        )
        .unwrap();
    }

    fn script(ui: &mut FakeUi, secrets: &[&str], confirms: &[bool]) {
        ui.secrets = secrets
            .iter()
            .map(|text| Some((*text).to_owned()))
            .collect();
        ui.confirms = confirms.iter().copied().collect();
    }

    fn run(ui: &mut FakeUi, app_root: &Path, pinner: &FakePinner) -> Result<FirstRunKeyOutcome> {
        futures_executor_block_on(first_run_key_step_with(ui, app_root, pinner))
    }

    fn futures_executor_block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn slot_kinds(path: &Path) -> Vec<String> {
        let bytes = std::fs::read(path).unwrap();
        key_file::read_header(&bytes).unwrap().slot_kinds
    }

    fn record_of(app_root: &Path) -> PrincipalRecord {
        read_person_record(app_root).unwrap().expect("a record")
    }

    #[test]
    fn a_plain_key_is_sealed_under_the_password_keeping_its_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let key = put_plain_key(dir.path(), [5; 32]);
        let mut ui = FakeUi::default();
        script(
            &mut ui,
            &["hunter2", "hunter2", "<correct>", "<correct>", "<correct>"],
            &[true],
        );
        let pins = pinner();
        let outcome = run(&mut ui, dir.path(), &pins).unwrap();
        assert_eq!(
            outcome.fingerprint,
            lillux::signature::compute_fingerprint(&key.verifying_key())
        );
        assert_eq!(slot_kinds(&outcome.key_path), ["password"]);
        let opened =
            key_file::open_path(&outcome.key_path, &Unlock::none().with_password(b"hunter2"))
                .unwrap();
        assert_eq!(opened.seed(), &[5; 32]);
        assert!(outcome.words_shown && !outcome.already_done);
    }

    #[test]
    fn the_words_are_shown_once_and_the_record_gains_one_add_key_for_the_words_key() {
        let dir = tempfile::tempdir().unwrap();
        put_plain_key(dir.path(), [6; 32]);
        let mut ui = FakeUi::default();
        script(
            &mut ui,
            &["pw", "pw", "<correct>", "<correct>", "<correct>"],
            &[true],
        );
        let pins = pinner();
        run(&mut ui, dir.path(), &pins).unwrap();
        assert_eq!(ui.pages_with_words(), 1);
        assert_eq!(
            ui.messages
                .iter()
                .filter(|(_, body)| body.contains(&ui.shown_words[0]) && body.contains("24 words"))
                .count(),
            1
        );
        let words = RecoveryWords::parse(&ui.shown_words.join(" ")).unwrap();
        let words_fp = fingerprint_of(&words.identity_signing_key().verifying_key());
        let record = record_of(dir.path());
        assert_eq!(record.events.len(), 1);
        assert_eq!(record.events[0].body.kind, PrincipalEventKind::AddKey);
        assert_eq!(record.events[0].body.subject, words_fp);
        assert_eq!(
            Journal::load(dir.path()).unwrap().recovery_words_key,
            Some(words_fp)
        );
        assert_eq!(pins.pinned.borrow().len(), 1);
        assert!(!ui.messages.iter().any(|(_, body)| body.contains("pw")));
    }

    #[test]
    fn a_second_run_is_already_done_and_shows_nothing() {
        let dir = tempfile::tempdir().unwrap();
        put_plain_key(dir.path(), [7; 32]);
        let mut ui = FakeUi::default();
        script(
            &mut ui,
            &["pw", "pw", "<correct>", "<correct>", "<correct>"],
            &[true],
        );
        let pins = pinner();
        run(&mut ui, dir.path(), &pins).unwrap();
        let mut again = FakeUi::default();
        let outcome = run(&mut again, dir.path(), &pins).unwrap();
        assert!(outcome.already_done && !outcome.words_shown && !outcome.web_words_revoked);
        assert!(again.messages.is_empty() && again.secret_titles.is_empty());
        assert_eq!(record_of(dir.path()).events.len(), 1);
    }

    #[test]
    fn an_already_sealed_key_asks_no_new_password() {
        let dir = tempfile::tempdir().unwrap();
        put_sealed_key(dir.path(), [8; 32], "old");
        let mut ui = FakeUi::default();
        // One password to sign, then the read-back.
        script(
            &mut ui,
            &["old", "<correct>", "<correct>", "<correct>"],
            &[true],
        );
        let pins = pinner();
        let outcome = run(&mut ui, dir.path(), &pins).unwrap();
        assert!(outcome.words_shown);
        assert!(
            !ui.secret_titles
                .iter()
                .any(|title| title == "Choose a password")
        );
        assert_eq!(ui.secret_titles[0], "Your password");
        assert_eq!(slot_kinds(&outcome.key_path), ["password"]);
    }

    #[test]
    fn three_wrong_read_backs_cancel_and_write_nothing() {
        let dir = tempfile::tempdir().unwrap();
        put_plain_key(dir.path(), [9; 32]);
        let before = std::fs::read(
            ryeos_engine::roots::RuntimeRoot::new(dir.path().to_path_buf())
                .operator_signing_key_path(),
        )
        .unwrap();
        let mut ui = FakeUi::default();
        let mut secrets = vec!["pw", "pw"];
        secrets.extend(std::iter::repeat_n("wrong", 9));
        script(&mut ui, &secrets, &[true, true, true]);
        let pins = pinner();
        let error = run(&mut ui, dir.path(), &pins).unwrap_err();
        assert!(error.downcast_ref::<FirstRunKeyCancelled>().is_some());
        assert!(error.to_string().starts_with("first_run_key_cancelled"));
        assert_eq!(ui.pages_with_words(), 3);
        assert_eq!(
            std::fs::read(
                ryeos_engine::roots::RuntimeRoot::new(dir.path().to_path_buf())
                    .operator_signing_key_path()
            )
            .unwrap(),
            before
        );
        assert!(read_person_record(dir.path()).unwrap().is_none());
        assert!(!record_path(dir.path()).exists());
        assert!(pins.pinned.borrow().is_empty());
    }

    #[test]
    fn cancelling_at_the_password_or_the_confirmation_writes_nothing() {
        for confirms in [vec![], vec![false]] {
            let dir = tempfile::tempdir().unwrap();
            put_plain_key(dir.path(), [10; 32]);
            let mut ui = FakeUi {
                secrets: if confirms.is_empty() {
                    VecDeque::from([None])
                } else {
                    VecDeque::from([Some("pw".to_owned()), Some("pw".to_owned())])
                },
                confirms: confirms.into(),
                ..FakeUi::default()
            };
            let error = run(&mut ui, dir.path(), &pinner()).unwrap_err();
            assert!(error.downcast_ref::<FirstRunKeyCancelled>().is_some());
            let path = ryeos_engine::roots::RuntimeRoot::new(dir.path().to_path_buf())
                .operator_signing_key_path();
            let bytes = std::fs::read(path).unwrap();
            assert_eq!(
                classify_key_path_bytes(&bytes),
                KeyPathContent::PlainPrivateKey
            );
            assert!(!record_path(dir.path()).exists());
            assert!(
                Journal::load(dir.path())
                    .unwrap()
                    .recovery_words_key
                    .is_none()
            );
        }
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn a_web_origin_identity_is_offered_new_words_and_the_web_key_is_revoked() {
        let dir = tempfile::tempdir().unwrap();
        put_sealed_key(dir.path(), [11; 32], "pw");
        let operator = SigningKey::from_bytes(&[11; 32]);
        let web_words = RecoveryWords::from_entropy_bytes(&[3; 32]);
        let web_key = web_words.identity_signing_key();
        let record = solo_record(&operator).unwrap();
        let (record, _) = add_key_with(
            &record,
            &MemorySigner::new(web_key.clone()),
            &MemorySigner::new(operator.clone()),
            &mut |_| Ok(()),
        )
        .unwrap();
        let web_fp = fingerprint_of(&web_key.verifying_key());
        let path = record_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        let mut journal = Journal::default();
        journal.identity_origin = Some(IdentityOrigin::Web);
        journal.web_words_key = Some(web_fp.clone());
        journal.save(dir.path()).unwrap();

        let mut ui = FakeUi::default();
        script(
            &mut ui,
            &["pw", "<correct>", "<correct>", "<correct>"],
            &[true, true],
        );
        let outcome = run(&mut ui, dir.path(), &pinner()).unwrap();
        assert!(outcome.web_words_revoked && outcome.words_shown);
        let record = record_of(dir.path());
        let kinds: Vec<_> = record.events.iter().map(|event| event.body.kind).collect();
        assert_eq!(
            kinds,
            [
                PrincipalEventKind::AddKey,
                PrincipalEventKind::AddKey,
                PrincipalEventKind::RevokeKey
            ]
        );
        assert_eq!(record.events[2].body.subject, web_fp);
        assert_eq!(
            key_state(&record, &web_fp).unwrap(),
            Some(PrincipalKeyState::Revoked)
        );
        let journal = Journal::load(dir.path()).unwrap();
        assert!(journal.web_words_key.is_none() && journal.recovery_words_key.is_some());
        // The new words are not the web's.
        let new = RecoveryWords::parse(&ui.shown_words.join(" ")).unwrap();
        assert_ne!(*new.phrase(), *web_words.phrase());
        // And a second run has nothing to offer.
        let mut again = FakeUi::default();
        assert!(run(&mut again, dir.path(), &pinner()).unwrap().already_done);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn declining_the_web_offer_keeps_the_web_words_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        put_sealed_key(dir.path(), [12; 32], "pw");
        let operator = SigningKey::from_bytes(&[12; 32]);
        let web_key = RecoveryWords::from_entropy_bytes(&[4; 32]).identity_signing_key();
        let (record, _) = add_key_with(
            &solo_record(&operator).unwrap(),
            &MemorySigner::new(web_key.clone()),
            &MemorySigner::new(operator),
            &mut |_| Ok(()),
        )
        .unwrap();
        let path = record_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let before = serde_json::to_vec(&record).unwrap();
        std::fs::write(&path, &before).unwrap();
        let mut journal = Journal::default();
        journal.identity_origin = Some(IdentityOrigin::Web);
        journal.web_words_key = Some(fingerprint_of(&web_key.verifying_key()));
        journal.save(dir.path()).unwrap();
        let mut ui = FakeUi::default();
        script(&mut ui, &[], &[false]);
        let outcome = run(&mut ui, dir.path(), &pinner()).unwrap();
        assert!(!outcome.words_shown && !outcome.web_words_revoked);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}
