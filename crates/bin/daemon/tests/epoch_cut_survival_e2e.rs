//! One node crosses a runtime epoch cut and an Operational schema cut through
//! the real `ryeos node reset execution-history` command, and everything the
//! cuts must keep is read back after the restart: the node and operator
//! identity, the trust registry, a sealed vault secret, an operator
//! endorsement, the accounting store and the signed node journal. A thread
//! run under the predecessor epoch and the predecessor Operational store are
//! gone, and the node boots on a fresh Operational store.

#![cfg(all(unix, feature = "scheduling"))]
#![recursion_limit = "256"]

use ryeosd::test_support as common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result};
use common::fast_fixture::{FastFixture, register_workflow_bundles};
use common::{DaemonHarness, ryeos_binary};
use lillux::crypto::Ed25519SigningKey;
use ryeos_engine::contracts::SignatureEnvelope;
use ryeos_engine::trust::{
    EndorsedItem, EndorsementBody, SignedEndorsement, TrustStore, compute_fingerprint,
};
use ryeos_node::node_journal::NodeJournal;
use ryeos_node::offline_operation::BareHost;
use ryeos_node::offline_operation::apply::{LocalDraft, apply_local};
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_state::project_identity::{ProjectIdentity, ProjectName};
use serde_json::{Value, json};

const KNOWLEDGE_REF: &str = "knowledge:acme/note";
const PROJECT_NAME: &str = "cut-project";
const SECRET_NAME: &str = "CUT_SURVIVOR_TOKEN";

fn runtime_dir(h: &DaemonHarness) -> PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(h.state_path.clone()).state()
}

fn reset_command(h: &DaemonHarness) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(ryeos_binary());
    command
        .args([
            "node",
            "reset",
            "execution-history",
            "--confirm",
            "--json",
            "--app-root",
        ])
        .arg(&h.state_path)
        .env("RYEOS_APP_ROOT", &h.state_path)
        .env("HOME", h.user_space.path())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

async fn reset_output(h: &DaemonHarness) -> Result<std::process::Output> {
    reset_command(h)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("spawn ryeos node reset execution-history")
}

/// Where a SQLite database header holds `PRAGMA user_version`.
const SQLITE_HEADER_USER_VERSION: u64 = 60;
/// Where a SQLite database header holds `PRAGMA application_id`.
const SQLITE_HEADER_APPLICATION_ID: u64 = 68;

/// Step a SQLite store back to its predecessor stamp, as a node issued before
/// a cut holds it: `edit` maps the current value to the predecessor one.
///
/// The test process links the guarded native SQLite host, which refuses an
/// unissued open, so the stamp is written straight into the database header
/// (a 4-byte big-endian field). A stopped node may still hold committed WAL
/// frames that would shadow the header page, so they are first checkpointed
/// into the database file.
fn stamp_predecessor(path: &Path, offset: u64, edit: impl Fn(u32) -> u32) -> Result<u32> {
    use std::io::{Read, Seek, SeekFrom, Write};
    checkpoint_stopped_wal(path)?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("open {} to stamp it", path.display()))?;
    let mut field = [0u8; 4];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut field)?;
    let predecessor = edit(u32::from_be_bytes(field));
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&predecessor.to_be_bytes())?;
    file.sync_all()?;
    Ok(predecessor)
}

/// Checkpoint the WAL of a store whose node has stopped, as SQLite would on
/// its last close: copy every frame up to the last valid commit frame into
/// the database file, truncate the file to that commit's size, then empty the
/// WAL and its shared-memory index. A frame is valid while its salts match
/// the WAL header and its cumulative checksum holds. A WAL with no committed
/// frame is left untouched.
fn checkpoint_stopped_wal(path: &Path) -> Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let sibling = |suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    let (wal_path, shm_path) = (sibling("-wal"), sibling("-shm"));
    let wal = match std::fs::read(&wal_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error).context(format!("read {}", wal_path.display())),
    };
    if wal.len() >= 32 {
        let word = |at: usize| u32::from_be_bytes(wal[at..at + 4].try_into().unwrap());
        let magic = word(0);
        anyhow::ensure!(
            magic & !1 == 0x377f_0682,
            "{} is not a SQLite WAL",
            wal_path.display()
        );
        let big_endian = magic & 1 == 1;
        let checksum = |seed: (u32, u32), bytes: &[u8]| {
            bytes.chunks_exact(8).fold(seed, |(s0, s1), pair| {
                let read = |b: &[u8]| {
                    let b: [u8; 4] = b.try_into().unwrap();
                    if big_endian {
                        u32::from_be_bytes(b)
                    } else {
                        u32::from_le_bytes(b)
                    }
                };
                let s0 = s0.wrapping_add(read(&pair[..4])).wrapping_add(s1);
                (s0, s1.wrapping_add(read(&pair[4..])).wrapping_add(s0))
            })
        };
        let page_size = match word(8) {
            1 => 65_536,
            size => size as usize,
        };
        let salts = (word(16), word(20));
        let mut running = checksum((0, 0), &wal[..24]);
        anyhow::ensure!(
            running == (word(24), word(28)),
            "{} has a corrupt header",
            wal_path.display()
        );
        let mut pending = Vec::new();
        let mut committed: Option<(Vec<(u32, usize)>, u32)> = None;
        let mut at = 32;
        while at + 24 + page_size <= wal.len() {
            let (page, commit) = (word(at), word(at + 4));
            if (word(at + 8), word(at + 12)) != salts {
                break;
            }
            running = checksum(running, &wal[at..at + 8]);
            running = checksum(running, &wal[at + 24..at + 24 + page_size]);
            if running != (word(at + 16), word(at + 20)) {
                break;
            }
            pending.push((page, at + 24));
            if commit != 0 {
                committed = Some((pending.clone(), commit));
            }
            at += 24 + page_size;
        }
        if let Some((frames, pages)) = committed {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .with_context(|| format!("open {} to checkpoint it", path.display()))?;
            for (page, data) in frames {
                file.seek(SeekFrom::Start(u64::from(page - 1) * page_size as u64))?;
                file.write_all(&wal[data..data + page_size])?;
            }
            file.set_len(u64::from(pages) * page_size as u64)?;
            file.sync_all()?;
            // The sidecars stay in place: a strict read-only inspection opens
            // the store without creating them. An empty WAL holds no frames,
            // and a zeroed index carries no header, so the next open rebuilds
            // it from that empty WAL.
            truncate_in_place(&wal_path, |file| file.set_len(0))?;
            truncate_in_place(&shm_path, |file| {
                let len = file.metadata()?.len();
                file.seek(SeekFrom::Start(0))?;
                std::io::copy(&mut std::io::repeat(0).take(len), file)?;
                Ok(())
            })?;
        }
    }
    Ok(())
}

/// Rewrite an existing sidecar in place and sync it; an absent one is left
/// absent.
fn truncate_in_place(
    path: &Path,
    rewrite: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    let mut file = match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context(format!("open {}", path.display())),
    };
    rewrite(&mut file).with_context(|| format!("rewrite {}", path.display()))?;
    file.sync_all()?;
    Ok(())
}

fn plant_sealed_vault_secrets(state_path: &Path, secrets: &HashMap<String, String>) -> Result<()> {
    let vault_dir = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault");
    let sk = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&vault_dir.join("private_key.pem"), &sk)?;
    let pk = sk.public_key();
    lillux::vault::write_public_key(&vault_dir.join("public_key.pem"), &pk)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pk, secrets)?;
    Ok(())
}

fn project_identity(operator: &Ed25519SigningKey) -> ProjectIdentity {
    let owner = ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(&compute_fingerprint(&operator.public_key()))
        .expect("the operator key owns a principal")
        .principal;
    ProjectIdentity::new(owner, ProjectName::new(PROJECT_NAME).expect("project name"))
}

fn envelope() -> SignatureEnvelope {
    SignatureEnvelope {
        prefix: "<!--".to_owned(),
        suffix: Some("-->".to_owned()),
        after_shebang: false,
    }
}

/// Write a signed knowledge note into `project`; returns its content digest.
fn plant_note(project: &Path, signer: &Ed25519SigningKey) -> String {
    let ai = project.join(".ryeos");
    std::fs::create_dir_all(ai.join("knowledge/acme")).unwrap();
    std::fs::write(ai.join("manifest.yaml"), format!("name: {PROJECT_NAME}\n")).unwrap();
    let content = "```yaml\nname: note\ncategory: \"acme\"\n```\n\nsurvives the cuts\n";
    let signed = lillux::signature::sign_content(content, signer, "<!--", Some("-->"));
    std::fs::write(ai.join("knowledge/acme/note.md"), &signed).unwrap();
    ryeos_engine::item_resolution::parse_signature_header(&signed, &envelope())
        .expect("signature header")
        .content_hash
}

async fn service(h: &DaemonHarness, service: &str, params: Value) -> (u16, Value) {
    let (status, body) = h
        .post_execute(service, ".", params)
        .await
        .expect("post /execute");
    (status.as_u16(), body)
}

/// What `ryeos endorse` does: read the ledger head, sign here, submit.
async fn endorse_note(h: &DaemonHarness, operator: &Ed25519SigningKey, digest: &str) -> Value {
    let (status, facts) = service(h, "service:endorsements/record", json!({})).await;
    assert_eq!(status, 200, "{facts:#}");
    let head = facts["result"]["ledger_head"].as_str().expect("head");
    let nonce: [u8; 16] = rand::random();
    let body = EndorsementBody::for_items(
        &project_identity(operator),
        &format!("fp:{}", compute_fingerprint(&operator.public_key())),
        vec![EndorsedItem {
            item_ref: KNOWLEDGE_REF.to_owned(),
            kind: "knowledge".to_owned(),
            digest: digest.to_owned(),
        }],
        &lillux::time::iso8601_now(),
        &nonce
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        head,
    );
    let signed = SignedEndorsement::sign(body, operator).expect("sign");
    let (status, recorded) = service(
        h,
        "service:endorsements/record",
        json!({ "endorsement": signed }),
    )
    .await;
    assert_eq!(status, 200, "{recorded:#}");
    recorded
}

/// Register `project` as the operator's checkout while the node is stopped.
async fn register_project(h: &mut DaemonHarness, operator: &Ed25519SigningKey, project: &Path) {
    h.kill_daemon().await.expect("stop the daemon");
    apply_local(
        &h.state_path,
        &BareHost,
        operator,
        LocalDraft {
            operation: "node.project.register".to_owned(),
            arguments: json!({ "path": project.canonicalize().unwrap().to_str().unwrap() }),
            inputs: std::collections::BTreeMap::new(),
            expected_result: std::collections::BTreeMap::new(),
        },
    )
    .expect("register the project");
    h.respawn_with(|_| {}).await.expect("restart the daemon");
}

/// Everything the cuts keep, read from a stopped node.
#[derive(Debug, PartialEq)]
struct Survivors {
    identity: Vec<(String, String)>,
    vault_files: Vec<(String, String)>,
    vault_names: Vec<String>,
    endorsements: usize,
    signers: String,
    endorsement_index: String,
    accounting_db: Option<String>,
    accounting_rows: Vec<(String, i64)>,
    journal: Vec<String>,
}

fn digest_of(path: &Path) -> Result<String> {
    Ok(lillux::sha256_hex(
        &std::fs::read(path).with_context(|| path.display().to_string())?,
    ))
}

/// Row count of every table in the accounting store, by name.
fn accounting_rows(db: &Path) -> Vec<(String, i64)> {
    ryeos_app::test_support::read_existing_accounting(db, |connection| {
        let mut tables = connection.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let names = tables
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut counts = Vec::new();
        for name in names {
            let count: i64 =
                connection.query_row(&format!("SELECT COUNT(*) FROM \"{name}\""), [], |row| {
                    row.get(0)
                })?;
            counts.push((name, count));
        }
        Ok(counts)
    })
}

fn survivors(h: &DaemonHarness) -> Result<Survivors> {
    let root = &h.state_path;
    let node = root.join(ryeos_engine::AI_DIR).join("node");
    let identity = ["identity/private_key.pem"]
        .iter()
        .map(|rel| Ok(((*rel).to_owned(), digest_of(&node.join(rel))?)))
        .collect::<Result<Vec<_>>>()?;
    let vault_files = ["vault/private_key.pem", "vault/public_key.pem"]
        .iter()
        .map(|rel| Ok(((*rel).to_owned(), digest_of(&node.join(rel))?)))
        .collect::<Result<Vec<_>>>()?;
    let vault_names =
        ryeos_app::vault::SealedEnvelopeVault::open_read_only(root).operator_secret_names()?;
    let registry = TrustStore::load_node_registry(root).context("trust registry loads")?;
    let accounting = root
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join(ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME);
    let accounting_db = if accounting.exists() {
        Some(digest_of(&accounting)?)
    } else {
        None
    };
    let node_key = NodeIdentity::load(&node.join("identity/private_key.pem"))?;
    let journal = NodeJournal::for_app_root(root, node_key)
        .read()
        .context("the journal verifies against the node key")?
        .records
        .iter()
        .map(|record| format!("{:?}", record.body.record_type))
        .collect();
    Ok(Survivors {
        identity,
        vault_files,
        vault_names,
        endorsements: registry.endorsement_index().len(),
        signers: format!("{:?}", registry.signer_entries()),
        endorsement_index: format!("{:?}", registry.endorsement_index()),
        accounting_rows: if accounting_db.is_some() {
            accounting_rows(&accounting)
        } else {
            Vec::new()
        },
        accounting_db,
        journal,
    })
}

/// Run a core tool to its end under the current epoch; returns its thread id.
async fn run_old_thread(h: &DaemonHarness) -> Result<String> {
    let (status, body) = h
        .post_json(
            "/execute/launch",
            json!({
                "item_ref": "tool:ryeos/core/identity/public_key",
                "launch_id": "L-0123456789abcdef0123456789abc162",
                "ref_bindings": {},
                "project_path": null,
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                    ryeos_app::execution_policy::ExecutionResponse::Accepted,
                ),
            }),
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::ACCEPTED,
        "launch before the cut: {status} {body}"
    );
    let thread_id = body["thread_id"]
        .as_str()
        .context("no thread id")?
        .to_owned();
    let timer = lillux::time::MonotonicTimer::start();
    loop {
        let thread = h.get_thread(&thread_id).await?;
        let terminal = thread
            .as_ref()
            .and_then(|thread| thread["thread"]["status"].as_str())
            .is_some_and(|s| matches!(s, "completed" | "failed" | "cancelled" | "killed"));
        if terminal {
            return Ok(thread_id);
        }
        anyhow::ensure!(
            timer.elapsed() < lillux::time::Duration::from_secs(60),
            "the thread before the cut never ended: {thread:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cuts_keep_identity_trust_vault_endorsements_accounting_and_journal() -> Result<()> {
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        plant_sealed_vault_secrets(
            state_path,
            &HashMap::from([(SECRET_NAME.to_owned(), "survivor".to_owned())]),
        )
    };
    let (mut h, fixture) = DaemonHarness::start_fast_with(plant, |_| {}).await?;
    let project = tempfile::tempdir()?;
    let digest = plant_note(project.path(), &fixture.authoring);
    register_project(&mut h, &fixture.user, project.path()).await;
    let recorded = endorse_note(&h, &fixture.user, &digest).await;
    assert_eq!(recorded["result"]["newly_recorded"], true, "{recorded:#}");
    // A row in the Operational store of the predecessor version.
    let (status, created) = service(
        &h,
        "service:credential-profiles/create",
        json!({ "profile_id": "survivor-profile", "activation": { "kind": "ceremony" } }),
    )
    .await;
    assert_eq!(status, 200, "{created:#}");
    let (_, listed) = service(&h, "service:credential-profiles/list", json!({})).await;
    assert!(
        listed.to_string().contains("survivor-profile"),
        "the old Operational row exists before the cut: {listed:#}"
    );
    let old_thread = run_old_thread(&h).await?;
    h.stop_gracefully().await?;

    let before = survivors(&h)?;
    assert_eq!(before.endorsements, 1, "{before:?}");
    assert_eq!(
        before.vault_names,
        vec![SECRET_NAME.to_owned()],
        "{before:?}"
    );

    // The node now looks as one issued before both cuts.
    let runtime = runtime_dir(&h);
    let operational = ryeos_state::operational::OPERATIONAL_DB_FILENAME;
    let marker = ryeos_state::operational::OPERATIONAL_INITIALIZED_FILENAME;
    let current = ryeos_app::runtime_db::RuntimeDb::current_operator_schema_epoch();
    let predecessor = current
        .checked_sub(1)
        .context("the epoch has a predecessor")?;
    stamp_predecessor(
        &runtime.join("runtime.sqlite3"),
        SQLITE_HEADER_APPLICATION_ID,
        |id| (id & !0xff) | predecessor,
    )?;
    stamp_predecessor(
        &runtime.join(operational),
        SQLITE_HEADER_USER_VERSION,
        |v| v - 1,
    )?;

    // The reset refuses the predecessor Operational store and names the cure.
    let refused = reset_output(&h).await?;
    let refusal = format!(
        "{}{}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
    anyhow::ensure!(
        !refused.status.success() && refusal.contains("this binary has no migration"),
        "the predecessor Operational store must be refused with its cure: {refusal}"
    );
    let aside = tempfile::tempdir()?;
    for name in [
        operational.to_owned(),
        format!("{operational}-wal"),
        format!("{operational}-shm"),
        marker.to_owned(),
    ] {
        let source = runtime.join(&name);
        if source.exists() {
            std::fs::rename(&source, aside.path().join(&name))?;
        }
    }
    let done = reset_output(&h).await?;
    anyhow::ensure!(
        done.status.success(),
        "reset exited {}: {}",
        done.status,
        String::from_utf8_lossy(&done.stderr)
    );
    let report: Value = serde_json::from_slice(&done.stdout).context("decode reset report")?;
    assert_eq!(report["performed"], true, "{report}");

    // The node boots; the Operational store is fresh; the survivors are read back.
    h.respawn_with(|_| {}).await?;
    anyhow::ensure!(
        runtime.join(marker).is_file() && runtime.join(operational).is_file(),
        "the first start after the cut must create a fresh Operational store"
    );
    let (_, listed) = service(&h, "service:credential-profiles/list", json!({})).await;
    assert!(
        !listed.to_string().contains("survivor-profile"),
        "the old Operational row is gone after the cut: {listed:#}"
    );
    assert!(
        aside.path().join(operational).is_file(),
        "the set-aside store still holds the old row"
    );
    anyhow::ensure!(
        h.get_thread(&old_thread).await?.is_none(),
        "the thread of the superseded epoch is gone after the cut"
    );
    h.stop_gracefully().await?;
    let after = survivors(&h)?;
    assert_eq!(after.identity, before.identity);
    assert_eq!(after.vault_files, before.vault_files);
    assert_eq!(after.vault_names, before.vault_names);
    assert_eq!(after.endorsements, before.endorsements);
    assert_eq!(
        after.signers, before.signers,
        "trusted signers are unchanged"
    );
    assert_eq!(
        after.endorsement_index, before.endorsement_index,
        "the endorsement index is unchanged"
    );
    assert!(
        after.journal.starts_with(&before.journal),
        "the journal keeps every record: {:?} then {:?}",
        before.journal,
        after.journal
    );
    assert!(
        before.accounting_rows.iter().any(|(_, count)| *count > 0),
        "the node holds accounting rows before the cuts: {:?}",
        before.accounting_rows
    );
    assert_eq!(
        after.accounting_rows, before.accounting_rows,
        "accounting rows survive"
    );
    if let Some(digest) = &before.accounting_db {
        assert!(
            after.accounting_db.is_some(),
            "the accounting store survives ({digest})"
        );
    }
    Ok(())
}
