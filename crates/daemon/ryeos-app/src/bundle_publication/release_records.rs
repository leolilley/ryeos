//! Durable bundle-release operation records and the CAS roots they hold.
//!
//! Every release run and every release step writes one record under
//! `<app_root>/.ryeos/state/bundle-release/operations/<id>.json`.
//!
//! - A run record names the pre-minted root thread of one release Graph
//!   launch. It is written before the Graph's first step and goes terminal
//!   when that root thread does.
//! - A step record names the CAS objects and blobs the step wrote, and the
//!   chain root of the execution that invoked it, when an execution did.
//!
//! GC roots the outputs of a step while the run record of its chain is
//! unfinished; a step that names no run (a direct operator call) is rooted
//! while its own record is unfinished. A run launched from inside another run
//! stays held while the run that launched it is. Only a terminal state, or an
//! explicit abandon that moves a record aside, releases a root; age never
//! does. A record that cannot be read or parsed stops GC: it is never taken as
//! naming no roots.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Schema of every bundle-release operation record, run or step.
pub const RELEASE_OPERATION_RECORD_SCHEMA: &str = "ryeos.bundle_release_operation.v1";

/// The signed, local-signer-only offline operation that moves one record
/// aside so it no longer holds roots or stops GC.
pub const ABANDON_RELEASE_RECORD_OPERATION: &str = "node.bundle-release.abandon-record";

/// Operation name of a run record written for a pinned release Graph or Tool
/// launch (a release Graph submission records `submit`).
pub const PINNED_RELEASE_RUN_OPERATION: &str = "pinned_release_run";

const OPERATIONS_RELATIVE: &str = ".ryeos/state/bundle-release/operations";
const ABANDONED_RELATIVE: &str = ".ryeos/state/bundle-release/abandoned";

/// Stable code of GC's refusal while a record cannot be read or parsed.
pub const RELEASE_RECORD_UNREADABLE_CODE: &str = "bundle_release_record_unreadable";

/// Stable code of the refusal of a release step whose invoking chain has no
/// unfinished release run to hold its outputs.
pub const RELEASE_STEP_UNROOTED_CODE: &str = "bundle_release_step_unrooted";

/// Stable code of the refusal of a second genesis release for a catalog that
/// already holds an open or completed genesis or submission run.
pub const GENESIS_EXISTS_CODE: &str = "bundle_release_genesis_exists";

/// Operation name of the first release of a catalog.
pub const BOOTSTRAP_RELEASE_OPERATION: &str = "bootstrap";

/// Operation name of a release after the first.
pub const SUBMIT_RELEASE_OPERATION: &str = "submit";

/// Serializes the genesis check with the write of the run record it guards,
/// so two concurrent genesis launches cannot both find the catalog empty.
static GENESIS_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Upper bound of continuation hops followed from a run's root thread.
const MAX_RUN_CONTINUATION_HOPS: usize = 4096;

/// Upper bound of one record's bytes. The writer refuses a larger record, so
/// a larger file is not a record this node wrote.
pub const MAX_RELEASE_RECORD_BYTES: u64 = 4 * 1024 * 1024;

/// Lifecycle state of a run or step record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseRecordState {
    Submitted,
    Completed,
    Failed,
    Cancelled,
}

impl ReleaseRecordState {
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Submitted)
    }
}

/// Whether a named CAS output is a JSON object (whose typed closure GC
/// follows) or an opaque blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CasOutputKind {
    Object,
    Blob,
}

/// One CAS coordinate a step wrote.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasOutput {
    pub kind: CasOutputKind,
    pub hash: String,
}

impl CasOutput {
    pub fn object(hash: impl Into<String>) -> Self {
        Self {
            kind: CasOutputKind::Object,
            hash: hash.into(),
        }
    }

    pub fn blob(hash: impl Into<String>) -> Self {
        Self {
            kind: CasOutputKind::Blob,
            hash: hash.into(),
        }
    }
}

/// The catalog a release run was launched for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseCatalog {
    pub catalog_remote: String,
    pub catalog_namespace: String,
}

/// One stored record. A run record carries `root_thread_id` and no outputs;
/// a step record carries no `root_thread_id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseOperationRecord {
    pub schema: String,
    pub operation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    pub state: ReleaseRecordState,
    /// Pre-minted root thread of the release run this record describes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_thread_id: Option<String>,
    /// Chain root of the execution that invoked this step or launched this
    /// run, as the executor established it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invoking_chain_root: Option<String>,
    /// The catalog a release run was launched for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<ReleaseCatalog>,
    /// SHA-256 of the canonical JSON of the request that launched this run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_digest: Option<String>,
    /// CAS coordinates this step wrote.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<CasOutput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ReleaseOperationRecord {
    fn new(operation_id: String, operation: &str) -> Self {
        Self {
            schema: RELEASE_OPERATION_RECORD_SCHEMA.to_owned(),
            operation_id,
            operation: Some(operation.to_owned()),
            state: ReleaseRecordState::Submitted,
            root_thread_id: None,
            invoking_chain_root: None,
            catalog: None,
            request_digest: None,
            outputs: Vec::new(),
            result: None,
            error: None,
        }
    }

    pub fn is_run(&self) -> bool {
        self.root_thread_id.is_some()
    }

    fn validate(&self, file_name: &OsStr) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.schema == RELEASE_OPERATION_RECORD_SCHEMA,
            "record schema `{}` is not `{RELEASE_OPERATION_RECORD_SCHEMA}`",
            self.schema
        );
        validate_operation_id(&self.operation_id)?;
        anyhow::ensure!(
            file_name.to_str() == Some(format!("{}.json", self.operation_id).as_str()),
            "record operation_id `{}` does not match its file name",
            self.operation_id
        );
        for thread in [&self.root_thread_id, &self.invoking_chain_root]
            .into_iter()
            .flatten()
        {
            validate_thread_id(thread)?;
        }
        anyhow::ensure!(
            !self.is_run() || self.outputs.is_empty(),
            "a run record names no outputs of its own"
        );
        if let Some(digest) = &self.request_digest {
            validate_hash(digest)?;
        }
        for output in &self.outputs {
            validate_hash(&output.hash)?;
        }
        Ok(())
    }
}

/// How a run's root thread ended, for closing its record.
#[derive(Debug, Clone, Copy)]
pub enum ReleaseRunOutcome<'a> {
    Completed(&'a Value),
    Failed(&'a str),
    Cancelled(&'a str),
}

/// What the thread store says about a run's root thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunRootThread {
    /// No thread with the pre-minted id exists: the launch never created it.
    Absent,
    /// The thread exists and has not reached a final terminal status.
    Unfinished,
    /// The thread reached a final terminal status.
    Terminal(ReleaseRecordState),
}

/// Map a stored thread status to what it means for the run record.
/// `continued` hands the chain to a successor, so the run is not finished.
pub fn run_root_thread_from_status(status: &str) -> RunRootThread {
    match status {
        "completed" => RunRootThread::Terminal(ReleaseRecordState::Completed),
        "failed" | "timed_out" => RunRootThread::Terminal(ReleaseRecordState::Failed),
        "cancelled" | "killed" => RunRootThread::Terminal(ReleaseRecordState::Cancelled),
        _ => RunRootThread::Unfinished,
    }
}

/// One thread as the continuation walk reads it.
pub struct ChainThread {
    pub status: String,
    /// The continuation successor this thread handed off to, if any.
    pub successor_thread_id: Option<String>,
}

/// What a run's root thread means for its record, following continuation
/// successors to the head of the chain. A run ends when the chain's head
/// reaches a final terminal status, not when its root hands off.
pub fn run_root_thread_through_successors(
    root_thread_id: &str,
    mut thread: impl FnMut(&str) -> anyhow::Result<Option<ChainThread>>,
) -> anyhow::Result<RunRootThread> {
    let Some(mut current) = thread(root_thread_id)? else {
        return Ok(RunRootThread::Absent);
    };
    let mut seen = BTreeSet::from([root_thread_id.to_owned()]);
    while let Some(successor) = current.successor_thread_id.take() {
        anyhow::ensure!(
            seen.len() < MAX_RUN_CONTINUATION_HOPS,
            "release run {root_thread_id} continues past {MAX_RUN_CONTINUATION_HOPS} successors"
        );
        anyhow::ensure!(
            seen.insert(successor.clone()),
            "release run {root_thread_id} has a continuation cycle at {successor}"
        );
        match thread(&successor)? {
            Some(next) => current = next,
            // A successor is named only once it exists; one that cannot be
            // read now leaves the run open, never closes it.
            None => return Ok(RunRootThread::Unfinished),
        }
    }
    Ok(run_root_thread_from_status(&current.status))
}

/// A run's root thread as this node's thread store records it, followed
/// through its continuation successors.
pub fn release_run_root_thread(
    threads: &crate::thread_lifecycle::ThreadLifecycleService,
    root_thread_id: &str,
) -> anyhow::Result<RunRootThread> {
    run_root_thread_through_successors(root_thread_id, |thread_id| {
        Ok(threads.get_thread(thread_id)?.map(|thread| ChainThread {
            status: thread.status,
            successor_thread_id: thread.successor_thread_id,
        }))
    })
}

/// A record that GC cannot read is a refusal, never "no roots".
#[derive(Debug, thiserror::Error)]
pub enum ReleaseRecordRefusal {
    #[error(
        "bundle release record {path} cannot be read ({reason}); GC refuses to run while it is \
         unreadable. Fix: move it aside with the signed offline operation \
         `{ABANDON_RELEASE_RECORD_OPERATION}`"
    )]
    Unreadable { path: PathBuf, reason: String },
    #[error(
        "bundle release record {path} cannot be parsed ({reason}); GC refuses to run while it is \
         unparsable. Fix: move it aside with the signed offline operation \
         `{ABANDON_RELEASE_RECORD_OPERATION}`"
    )]
    Unparsable { path: PathBuf, reason: String },
}

impl ReleaseRecordRefusal {
    pub fn path(&self) -> &Path {
        match self {
            Self::Unreadable { path, .. } | Self::Unparsable { path, .. } => path,
        }
    }

    pub fn reason(&self) -> &str {
        match self {
            Self::Unreadable { reason, .. } | Self::Unparsable { reason, .. } => reason,
        }
    }
}

/// One parsed record and where it lives.
#[derive(Debug, Clone)]
pub struct LoadedReleaseRecord {
    pub name: OsString,
    pub path: PathBuf,
    pub record: ReleaseOperationRecord,
}

/// The roots every unfinished record holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseRecordRoots {
    pub object_hashes: BTreeSet<String>,
    pub blob_hashes: BTreeSet<String>,
    /// Operation ids of the step records whose outputs are rooted.
    pub rooted_records: BTreeSet<String>,
}

impl ReleaseRecordRoots {
    fn add(&mut self, operation_id: &str, outputs: &[CasOutput]) {
        if outputs.is_empty() {
            return;
        }
        self.rooted_records.insert(operation_id.to_owned());
        for output in outputs {
            match output.kind {
                CasOutputKind::Object => self.object_hashes.insert(output.hash.clone()),
                CasOutputKind::Blob => self.blob_hashes.insert(output.hash.clone()),
            };
        }
    }

    /// Roots every unfinished record names, over parsed records.
    pub fn of(records: &[LoadedReleaseRecord]) -> Self {
        let runs = runs_by_root(records);
        let mut roots = Self::default();
        for loaded in records {
            let record = &loaded.record;
            if record.is_run() || record.outputs.is_empty() {
                continue;
            }
            let holds = match record
                .invoking_chain_root
                .as_deref()
                .filter(|chain| runs.contains_key(chain))
            {
                Some(chain) => run_is_held(&runs, chain, &mut BTreeSet::new()),
                None => !record.state.is_terminal(),
            };
            if holds {
                roots.add(&record.operation_id, &record.outputs);
            }
        }
        roots
    }
}

fn runs_by_root(records: &[LoadedReleaseRecord]) -> BTreeMap<&str, Vec<&ReleaseOperationRecord>> {
    let mut runs: BTreeMap<&str, Vec<&ReleaseOperationRecord>> = BTreeMap::new();
    for loaded in records {
        if let Some(root) = loaded.record.root_thread_id.as_deref() {
            runs.entry(root).or_default().push(&loaded.record);
        }
    }
    runs
}

/// A run is held while it, or the run that launched it, is unfinished.
fn run_is_held(
    runs: &BTreeMap<&str, Vec<&ReleaseOperationRecord>>,
    root: &str,
    visiting: &mut BTreeSet<String>,
) -> bool {
    let Some(records) = runs.get(root) else {
        return false;
    };
    if !visiting.insert(root.to_owned()) {
        return false;
    }
    records.iter().any(|run| {
        !run.state.is_terminal()
            || run
                .invoking_chain_root
                .as_deref()
                .is_some_and(|parent| run_is_held(runs, parent, visiting))
    })
}

/// Result of moving one record aside.
#[derive(Debug, Clone, Serialize)]
pub struct AbandonReleaseRecordReport {
    pub record: String,
    pub kept_at: PathBuf,
    /// The record was already in the abandoned directory (a rerun after the
    /// move was made).
    pub already_abandoned: bool,
    /// `run`, `step`, or `unparsable`.
    pub record_kind: &'static str,
    pub released_objects: Vec<String>,
    pub released_blobs: Vec<String>,
    pub statement: String,
}

/// Count and bytes of what unfinished records hold, for doctor.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReleaseRecordInspection {
    pub records: usize,
    pub rooted_records: usize,
    pub rooted_objects: usize,
    pub rooted_blobs: usize,
    /// Bytes of the named outputs themselves, as stored in CAS. Objects their
    /// closures reach are not counted.
    pub held_bytes: u64,
    /// Named outputs absent from CAS: GC would refuse their closure.
    pub absent_outputs: Vec<String>,
    /// Records that stop GC, with why.
    pub unreadable: Vec<(PathBuf, String)>,
}

/// Records of one node's application root.
#[derive(Debug, Clone)]
pub struct ReleaseRecordStore {
    operations: PathBuf,
    abandoned: PathBuf,
}

impl ReleaseRecordStore {
    pub fn for_app_root(app_root: &Path) -> Self {
        Self {
            operations: app_root.join(OPERATIONS_RELATIVE),
            abandoned: app_root.join(ABANDONED_RELATIVE),
        }
    }

    pub fn operations_dir(&self) -> &Path {
        &self.operations
    }

    pub fn abandoned_dir(&self) -> &Path {
        &self.abandoned
    }

    fn write(&self, record: &ReleaseOperationRecord) -> anyhow::Result<()> {
        validate_operation_id(&record.operation_id)?;
        let directory = lillux::PinnedDirectory::open_or_create(&self.operations)?;
        let name = format!("{}.json", record.operation_id);
        let incumbent = directory.open_regular(OsStr::new(&name), false)?;
        let bytes = lillux::canonical_json(&serde_json::to_value(record)?)?.into_bytes();
        // Never write a record the reader would refuse.
        anyhow::ensure!(
            bytes.len() as u64 <= MAX_RELEASE_RECORD_BYTES,
            "bundle release record {} would exceed {MAX_RELEASE_RECORD_BYTES} bytes",
            record.operation_id
        );
        directory.atomic_write_if_same(
            OsStr::new(&name),
            incumbent.as_ref(),
            &bytes,
            0o600,
            crate::APP_TEMP_PURPOSE,
        )?;
        directory.ensure_path_binding()?;
        Ok(())
    }

    /// One record's stored JSON, as written.
    pub fn read_value(&self, operation_id: &str) -> anyhow::Result<Value> {
        validate_operation_id(operation_id)?;
        let directory = lillux::PinnedDirectory::open(&self.operations)?
            .with_context(|| format!("bundle release operation {operation_id} is absent"))?;
        let name = OsString::from(format!("{operation_id}.json"));
        let bytes = read_record_bytes(&directory, &name)?
            .with_context(|| format!("bundle release operation {operation_id} is absent"))?;
        directory.ensure_path_binding()?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn read(&self, operation_id: &str) -> anyhow::Result<ReleaseOperationRecord> {
        let record: ReleaseOperationRecord =
            serde_json::from_value(self.read_value(operation_id)?)?;
        record.validate(OsStr::new(&format!("{operation_id}.json")))?;
        Ok(record)
    }

    /// Record a step before its authority is called.
    pub fn begin_step(
        &self,
        operation: &str,
        invoking_chain_root: Option<&str>,
    ) -> anyhow::Result<String> {
        self.require_rooted_step(operation, invoking_chain_root)?;
        let mut record = ReleaseOperationRecord::new(uuid::Uuid::new_v4().to_string(), operation);
        record.invoking_chain_root = invoking_chain_root.map(str::to_owned);
        self.write(&record)?;
        Ok(record.operation_id)
    }

    /// Refuse a release step invoked from an execution chain that no
    /// unfinished release run holds. Its outputs would be rooted by nothing
    /// once it completed, so GC could collect them between two steps. Only a
    /// release Graph launched by submission or by the pinned paths writes a
    /// run record. A step with no invoking chain is a direct operator call
    /// and is held by its own record while it is open.
    pub fn require_rooted_step(
        &self,
        operation: &str,
        invoking_chain_root: Option<&str>,
    ) -> anyhow::Result<()> {
        let Some(chain) = invoking_chain_root else {
            return Ok(());
        };
        let readable = self
            .load_each()?
            .into_iter()
            .filter_map(Result::ok)
            .collect::<Vec<_>>();
        if run_is_held(&runs_by_root(&readable), chain, &mut BTreeSet::new()) {
            return Ok(());
        }
        Err(anyhow::Error::new(crate::handler_error::typed_refusal(
            RELEASE_STEP_UNROOTED_CODE,
            409,
            format!(
                "bundle release step `{operation}` was invoked from execution chain {chain}, \
                 which no unfinished release run holds; launch the release Graph through \
                 release submission or a pinned release execution"
            ),
        )))
    }

    /// Record a begun step's outputs and result. The write is durable when
    /// this returns.
    pub fn complete_step(
        &self,
        operation_id: &str,
        outputs: Vec<CasOutput>,
        result: &Value,
    ) -> anyhow::Result<()> {
        let mut record = self.read(operation_id)?;
        anyhow::ensure!(
            !record.is_run() && record.state == ReleaseRecordState::Submitted,
            "bundle release step {operation_id} is not an open step"
        );
        record.state = ReleaseRecordState::Completed;
        record.outputs = canonical_outputs(outputs)?;
        record.result = Some(result.clone());
        self.write(&record)
    }

    /// Record a step whose outputs were written in one guarded section, so
    /// its record is written completed at once.
    pub fn record_completed_step(
        &self,
        operation: &str,
        invoking_chain_root: Option<&str>,
        outputs: Vec<CasOutput>,
        result: &Value,
    ) -> anyhow::Result<String> {
        self.require_rooted_step(operation, invoking_chain_root)?;
        let mut record = ReleaseOperationRecord::new(uuid::Uuid::new_v4().to_string(), operation);
        record.invoking_chain_root = invoking_chain_root.map(str::to_owned);
        record.state = ReleaseRecordState::Completed;
        record.outputs = canonical_outputs(outputs)?;
        record.result = Some(result.clone());
        self.write(&record)?;
        Ok(record.operation_id)
    }

    /// Record a step that failed. It names no outputs.
    pub fn fail_step(&self, operation_id: &str, error: &str) -> anyhow::Result<()> {
        let mut record = self.read(operation_id)?;
        anyhow::ensure!(
            !record.is_run(),
            "bundle release operation {operation_id} is a run, not a step"
        );
        record.state = ReleaseRecordState::Failed;
        record.outputs.clear();
        record.error = Some(error.to_owned());
        self.write(&record)
    }

    /// Record a run before its root thread is created. `root_thread_id` is
    /// the pre-minted id the launch will use.
    pub fn begin_run(
        &self,
        operation: &str,
        root_thread_id: &str,
        invoking_chain_root: Option<&str>,
    ) -> anyhow::Result<String> {
        validate_thread_id(root_thread_id)?;
        let mut record = ReleaseOperationRecord::new(uuid::Uuid::new_v4().to_string(), operation);
        record.root_thread_id = Some(root_thread_id.to_owned());
        record.invoking_chain_root = invoking_chain_root.map(str::to_owned);
        self.write(&record)?;
        Ok(record.operation_id)
    }

    /// Record a release run launched for `catalog` by a request with
    /// `request_digest`. A genesis run (`bootstrap`) is refused, before any
    /// record is written, when the catalog already holds an open or completed
    /// genesis or submission run (one that failed or was cancelled does not
    /// count), or when any record cannot be read.
    pub fn begin_catalog_run(
        &self,
        operation: &str,
        catalog: ReleaseCatalog,
        request_digest: String,
        root_thread_id: &str,
        invoking_chain_root: Option<&str>,
    ) -> anyhow::Result<String> {
        validate_thread_id(root_thread_id)?;
        validate_hash(&request_digest)?;
        let _gate = GENESIS_GATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if operation == BOOTSTRAP_RELEASE_OPERATION {
            // A record that cannot be read could be this catalog's genesis, so
            // it refuses the launch rather than being skipped.
            let records = self
                .load_all()
                .map_err(|refusal| {
                    anyhow::Error::new(crate::handler_error::typed_refusal(
                        RELEASE_RECORD_UNREADABLE_CODE,
                        409,
                        refusal.to_string(),
                    ))
                })?
                .into_iter()
                .map(|loaded| loaded.record)
                .collect::<Vec<_>>();
            require_no_genesis(&records, &catalog)?;
        }
        let mut record = ReleaseOperationRecord::new(uuid::Uuid::new_v4().to_string(), operation);
        record.root_thread_id = Some(root_thread_id.to_owned());
        record.invoking_chain_root = invoking_chain_root.map(str::to_owned);
        record.catalog = Some(catalog);
        record.request_digest = Some(request_digest);
        self.write(&record)?;
        Ok(record.operation_id)
    }

    /// Close a run record. A record already terminal is left as it is.
    pub fn close_run(
        &self,
        operation_id: &str,
        outcome: ReleaseRunOutcome<'_>,
    ) -> anyhow::Result<()> {
        let mut record = self.read(operation_id)?;
        anyhow::ensure!(
            record.is_run(),
            "bundle release operation {operation_id} is not a run"
        );
        if record.state.is_terminal() {
            return Ok(());
        }
        match outcome {
            ReleaseRunOutcome::Completed(result) => {
                record.state = ReleaseRecordState::Completed;
                record.result = Some(result.clone());
            }
            ReleaseRunOutcome::Failed(error) => {
                record.state = ReleaseRecordState::Failed;
                record.error = Some(error.to_owned());
            }
            ReleaseRunOutcome::Cancelled(error) => {
                record.state = ReleaseRecordState::Cancelled;
                record.error = Some(error.to_owned());
            }
        }
        self.write(&record)
    }

    /// Close a run record from its root thread's state. An unfinished thread
    /// leaves the record open; a thread that was never created fails it.
    /// Returns whether the record is now terminal.
    pub fn close_run_from_thread(
        &self,
        operation_id: &str,
        thread: RunRootThread,
        result: Option<&Value>,
        error: Option<&str>,
    ) -> anyhow::Result<bool> {
        let null = Value::Null;
        let message = error.unwrap_or("the release run's root thread did not complete");
        match thread {
            RunRootThread::Unfinished => Ok(false),
            RunRootThread::Absent => {
                self.close_run(
                    operation_id,
                    ReleaseRunOutcome::Failed(
                        error.unwrap_or("the release run's root thread was never created"),
                    ),
                )?;
                Ok(true)
            }
            RunRootThread::Terminal(ReleaseRecordState::Completed) => {
                self.close_run(
                    operation_id,
                    ReleaseRunOutcome::Completed(result.unwrap_or(&null)),
                )?;
                Ok(true)
            }
            RunRootThread::Terminal(ReleaseRecordState::Cancelled) => {
                self.close_run(operation_id, ReleaseRunOutcome::Cancelled(message))?;
                Ok(true)
            }
            RunRootThread::Terminal(_) => {
                self.close_run(operation_id, ReleaseRunOutcome::Failed(message))?;
                Ok(true)
            }
        }
    }

    /// Every record, each parsed or refused on its own.
    pub fn load_each(
        &self,
    ) -> Result<Vec<Result<LoadedReleaseRecord, ReleaseRecordRefusal>>, ReleaseRecordRefusal> {
        let unreadable_directory = |error: anyhow::Error| ReleaseRecordRefusal::Unreadable {
            path: self.operations.clone(),
            reason: format!("{error:#}"),
        };
        let Some(directory) =
            lillux::PinnedDirectory::open(&self.operations).map_err(unreadable_directory)?
        else {
            return Ok(Vec::new());
        };
        let names = directory.entry_names().map_err(unreadable_directory)?;
        let mut loaded = Vec::with_capacity(names.len());
        for name in names {
            let path = self.operations.join(&name);
            match lillux::parse_secure_temp_name(&name) {
                // An atomic write in flight, or the debris of one a crash
                // interrupted. It never becomes a record under this name.
                lillux::SecureTempClass::Temp { .. } => continue,
                lillux::SecureTempClass::Malformed => {
                    loaded.push(Err(ReleaseRecordRefusal::Unparsable {
                        path,
                        reason: "a temporary-file name that is not well formed".to_owned(),
                    }));
                    continue;
                }
                lillux::SecureTempClass::NotTemp => {}
            }
            let bytes = match read_record_bytes(&directory, &name) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    loaded.push(Err(ReleaseRecordRefusal::Unreadable {
                        path,
                        reason: "the record disappeared while it was read".to_owned(),
                    }));
                    continue;
                }
                Err(error) => {
                    loaded.push(Err(ReleaseRecordRefusal::Unreadable {
                        path,
                        reason: format!("{error:#}"),
                    }));
                    continue;
                }
            };
            loaded.push(
                parse_record(&name, &bytes)
                    .map_err(|error| ReleaseRecordRefusal::Unparsable {
                        path: path.clone(),
                        reason: format!("{error:#}"),
                    })
                    .map(|record| LoadedReleaseRecord { name, path, record }),
            );
        }
        directory
            .ensure_path_binding()
            .map_err(unreadable_directory)?;
        Ok(loaded)
    }

    /// Every record, refusing on the first that cannot be read or parsed.
    pub fn load_all(&self) -> Result<Vec<LoadedReleaseRecord>, ReleaseRecordRefusal> {
        self.load_each()?.into_iter().collect()
    }

    /// The roots GC must keep. This is the one reader online and offline GC
    /// share.
    pub fn gc_roots(&self) -> Result<ReleaseRecordRoots, ReleaseRecordRefusal> {
        Ok(ReleaseRecordRoots::of(&self.load_all()?))
    }

    /// Close every open run record whose root thread already ended. Records
    /// that cannot be read are left for GC to refuse and doctor to name.
    pub fn reconcile_runs(
        &self,
        mut root_thread: impl FnMut(&str) -> anyhow::Result<RunRootThread>,
    ) -> anyhow::Result<usize> {
        let mut closed = 0;
        for loaded in self.load_each()? {
            let loaded = match loaded {
                Ok(loaded) => loaded,
                Err(refusal) => {
                    tracing::warn!(error = %refusal, "bundle release record left for its abandon");
                    continue;
                }
            };
            let record = &loaded.record;
            let Some(root) = record.root_thread_id.as_deref() else {
                continue;
            };
            if record.state.is_terminal() {
                continue;
            }
            let thread = root_thread(root)
                .with_context(|| format!("read root thread {root} of release run"))?;
            if self.close_run_from_thread(
                &record.operation_id,
                thread,
                None,
                Some("the release run's chain ended before its record was closed"),
            )? {
                closed += 1;
            }
        }
        Ok(closed)
    }

    /// Move one record aside, kept, never deleted. `selector` is the record's
    /// operation id, its file name, or its path inside the operations
    /// directory. A record that cannot be parsed is moved too: it names
    /// nothing this can release, and it stops refusing GC.
    pub fn abandon(&self, selector: &str) -> anyhow::Result<AbandonReleaseRecordReport> {
        let name = self.record_name(selector)?;
        let display_name = name.to_string_lossy().into_owned();
        let abandoned = lillux::PinnedDirectory::open_or_create(&self.abandoned)?;
        let kept_at = self.abandoned.join(&name);
        let Some(directory) = lillux::PinnedDirectory::open(&self.operations)? else {
            return self.already_abandoned(&abandoned, &name, display_name, kept_at);
        };
        let Some(file) = directory.open_regular(&name, false)? else {
            return self.already_abandoned(&abandoned, &name, display_name, kept_at);
        };
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_RELEASE_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)?;
        let parsed = (bytes.len() as u64 <= MAX_RELEASE_RECORD_BYTES)
            .then(|| parse_record(&name, &bytes).ok())
            .flatten();
        // What this record releases is exactly what the readable records
        // root with it and no longer root without it.
        let readable = self
            .load_each()?
            .into_iter()
            .filter_map(Result::ok)
            .collect::<Vec<_>>();
        let before = ReleaseRecordRoots::of(&readable);
        let without = readable
            .iter()
            .filter(|loaded| loaded.name != name)
            .cloned()
            .collect::<Vec<_>>();
        let after = ReleaseRecordRoots::of(&without);
        anyhow::ensure!(
            abandoned.entry_no_follow(&name)?.is_none(),
            "an abandoned bundle release record named {display_name} is already kept at {}; \
             it is not replaced",
            kept_at.display()
        );
        abandoned.rename_regular_from(&name, &directory, &name, &file)?;
        directory.ensure_path_binding()?;
        abandoned.ensure_path_binding()?;
        let released_objects = before
            .object_hashes
            .difference(&after.object_hashes)
            .cloned()
            .collect::<Vec<_>>();
        let released_blobs = before
            .blob_hashes
            .difference(&after.blob_hashes)
            .cloned()
            .collect::<Vec<_>>();
        let record_kind = match &parsed {
            Some(record) if record.is_run() => "run",
            Some(_) => "step",
            None => "unparsable",
        };
        let statement = match record_kind {
            "unparsable" => format!(
                "record {display_name} could not be parsed, so it names no objects this abandon \
                 can release; it no longer stops GC, and its bytes are kept at {}",
                kept_at.display()
            ),
            _ if released_objects.is_empty() && released_blobs.is_empty() => format!(
                "record {display_name} held no roots; it is kept at {}",
                kept_at.display()
            ),
            _ => format!(
                "the {} object(s) and {} blob(s) record {display_name} named are no longer rooted \
                 and may be collected by the next GC; the record is kept at {}",
                released_objects.len(),
                released_blobs.len(),
                kept_at.display()
            ),
        };
        Ok(AbandonReleaseRecordReport {
            record: display_name,
            kept_at,
            already_abandoned: false,
            record_kind,
            released_objects,
            released_blobs,
            statement,
        })
    }

    fn already_abandoned(
        &self,
        abandoned: &lillux::PinnedDirectory,
        name: &OsStr,
        display_name: String,
        kept_at: PathBuf,
    ) -> anyhow::Result<AbandonReleaseRecordReport> {
        anyhow::ensure!(
            abandoned.open_regular(name, false)?.is_some(),
            "no bundle release record named {display_name} exists in {}",
            self.operations.display()
        );
        Ok(AbandonReleaseRecordReport {
            statement: format!(
                "record {display_name} was already abandoned; it is kept at {}",
                kept_at.display()
            ),
            record: display_name,
            kept_at,
            already_abandoned: true,
            record_kind: "abandoned",
            released_objects: Vec::new(),
            released_blobs: Vec::new(),
        })
    }

    fn record_name(&self, selector: &str) -> anyhow::Result<OsString> {
        anyhow::ensure!(
            !selector.is_empty() && selector.len() <= 4096 && !selector.contains('\0'),
            "bundle release record selector is empty or not a name"
        );
        let path = Path::new(selector);
        let name = if path.components().count() > 1 {
            let parent = path
                .parent()
                .context("bundle release record path has no parent")?;
            anyhow::ensure!(
                parent == self.operations || parent == Path::new(OPERATIONS_RELATIVE),
                "bundle release record path {selector} is not inside {}",
                self.operations.display()
            );
            path.file_name()
                .context("bundle release record path names no file")?
                .to_owned()
        } else if selector.ends_with(".json") {
            OsString::from(selector)
        } else {
            OsString::from(format!("{selector}.json"))
        };
        let text = name
            .to_str()
            .context("bundle release record name is not UTF-8")?;
        anyhow::ensure!(
            !text.is_empty() && text.len() <= 255 && !text.starts_with('.') && !text.contains('/'),
            "bundle release record name {text} is not a plain file name"
        );
        Ok(name)
    }

    /// What unfinished records hold, with byte sizes read from `cas`.
    pub fn inspect(&self, cas: &lillux::CasStore) -> anyhow::Result<ReleaseRecordInspection> {
        let mut inspection = ReleaseRecordInspection::default();
        let mut readable = Vec::new();
        for loaded in self.load_each()? {
            inspection.records += 1;
            match loaded {
                Ok(loaded) => readable.push(loaded),
                Err(refusal) => inspection
                    .unreadable
                    .push((refusal.path().to_path_buf(), refusal.reason().to_owned())),
            }
        }
        let roots = ReleaseRecordRoots::of(&readable);
        inspection.rooted_records = roots.rooted_records.len();
        inspection.rooted_objects = roots.object_hashes.len();
        inspection.rooted_blobs = roots.blob_hashes.len();
        for hash in &roots.object_hashes {
            match cas.open_object(hash)? {
                Some((_, size)) => inspection.held_bytes += size,
                None => inspection.absent_outputs.push(hash.clone()),
            }
        }
        for hash in &roots.blob_hashes {
            match cas.open_blob(hash)? {
                Some((_, size)) => inspection.held_bytes += size,
                None => inspection.absent_outputs.push(hash.clone()),
            }
        }
        Ok(inspection)
    }
}

/// Refuse a genesis release for `catalog` when `records` already hold a
/// genesis or submission run for it that is open or completed.
pub fn require_no_genesis(
    records: &[ReleaseOperationRecord],
    catalog: &ReleaseCatalog,
) -> anyhow::Result<()> {
    let exists = records.iter().any(|record| {
        record.is_run()
            && matches!(
                record.operation.as_deref(),
                Some(BOOTSTRAP_RELEASE_OPERATION | SUBMIT_RELEASE_OPERATION)
            )
            && record.catalog.as_ref() == Some(catalog)
            && matches!(
                record.state,
                ReleaseRecordState::Submitted | ReleaseRecordState::Completed
            )
    });
    if !exists {
        return Ok(());
    }
    Err(anyhow::Error::new(crate::handler_error::typed_refusal(
        GENESIS_EXISTS_CODE,
        409,
        format!(
            "catalog `{}` in remote `{}` already holds an open or completed release run; \
             the first release happens once per catalog, later releases go through submission",
            catalog.catalog_namespace, catalog.catalog_remote
        ),
    )))
}

fn read_record_bytes(
    directory: &lillux::PinnedDirectory,
    name: &OsStr,
) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(file) = directory.open_regular(name, false)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_RELEASE_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_RELEASE_RECORD_BYTES,
        "bundle release record exceeds {MAX_RELEASE_RECORD_BYTES} bytes"
    );
    Ok(Some(bytes))
}

fn parse_record(name: &OsStr, bytes: &[u8]) -> anyhow::Result<ReleaseOperationRecord> {
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_RELEASE_RECORD_BYTES,
        "bundle release record exceeds {MAX_RELEASE_RECORD_BYTES} bytes"
    );
    let record: ReleaseOperationRecord = serde_json::from_slice(bytes)?;
    record.validate(name)?;
    Ok(record)
}

fn canonical_outputs(outputs: Vec<CasOutput>) -> anyhow::Result<Vec<CasOutput>> {
    for output in &outputs {
        validate_hash(&output.hash)?;
    }
    Ok(outputs
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

fn validate_operation_id(id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.hyphenated().to_string() == id),
        "bundle release operation id `{id}` is not a canonical UUID"
    );
    Ok(())
}

fn validate_thread_id(id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !id.is_empty() && id.len() <= 256 && id.trim() == id && !id.chars().any(char::is_control),
        "bundle release thread id is not canonical"
    );
    Ok(())
}

fn validate_hash(hash: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        hash.len() == 64
            && hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "bundle release output `{hash}` is not a lowercase SHA-256 identity"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(byte: char) -> String {
        byte.to_string().repeat(64)
    }

    fn store() -> (tempfile::TempDir, ReleaseRecordStore) {
        let root = tempfile::tempdir().unwrap();
        let store = ReleaseRecordStore::for_app_root(root.path());
        (root, store)
    }

    #[test]
    fn a_completed_step_is_held_while_its_run_is_unfinished_and_released_when_it_ends() {
        let (_root, store) = store();
        let run = store.begin_run("submit", "T-run", None).unwrap();
        store
            .record_completed_step(
                "set_compose",
                Some("T-run"),
                vec![CasOutput::object(hash('a')), CasOutput::blob(hash('b'))],
                &serde_json::json!({}),
            )
            .unwrap();
        let held = store.gc_roots().unwrap();
        assert!(held.object_hashes.contains(&hash('a')));
        assert!(held.blob_hashes.contains(&hash('b')));

        store
            .close_run(&run, ReleaseRunOutcome::Failed("stopped"))
            .unwrap();
        assert_eq!(store.gc_roots().unwrap(), ReleaseRecordRoots::default());
    }

    #[test]
    fn a_run_launched_inside_an_unfinished_run_stays_held_with_it() {
        let (_root, store) = store();
        let outer = store.begin_run("submit", "T-outer", None).unwrap();
        let inner = store
            .begin_run(PINNED_RELEASE_RUN_OPERATION, "T-inner", Some("T-outer"))
            .unwrap();
        store
            .record_completed_step(
                "generation_finalize",
                Some("T-inner"),
                vec![CasOutput::object(hash('c'))],
                &serde_json::json!({}),
            )
            .unwrap();
        store
            .close_run(&inner, ReleaseRunOutcome::Completed(&serde_json::json!({})))
            .unwrap();
        assert!(store.gc_roots().unwrap().object_hashes.contains(&hash('c')));
        store
            .close_run(&outer, ReleaseRunOutcome::Completed(&serde_json::json!({})))
            .unwrap();
        assert!(store.gc_roots().unwrap().object_hashes.is_empty());
    }

    #[test]
    fn a_direct_step_is_held_only_while_its_own_record_is_open() {
        let (_root, store) = store();
        let step = store.begin_step("request_authorization", None).unwrap();
        // An open step names nothing yet; its permit is what guards it.
        assert!(store.gc_roots().unwrap().object_hashes.is_empty());
        store
            .complete_step(
                &step,
                vec![CasOutput::object(hash('d'))],
                &serde_json::json!({}),
            )
            .unwrap();
        // Completed with no run: nothing holds it any more.
        assert!(store.gc_roots().unwrap().object_hashes.is_empty());
    }

    #[test]
    fn an_unparsable_record_refuses_gc_until_it_is_abandoned_and_its_bytes_are_kept() {
        let (_root, store) = store();
        std::fs::create_dir_all(store.operations_dir()).unwrap();
        let name = "00000000-0000-4000-8000-000000000002.json";
        std::fs::write(store.operations_dir().join(name), b"{torn").unwrap();
        let refusal = store.gc_roots().unwrap_err();
        assert!(matches!(refusal, ReleaseRecordRefusal::Unparsable { .. }));
        assert!(
            refusal
                .to_string()
                .contains(ABANDON_RELEASE_RECORD_OPERATION)
        );

        let report = store.abandon(name.trim_end_matches(".json")).unwrap();
        assert_eq!(report.record_kind, "unparsable");
        assert!(report.released_objects.is_empty());
        assert_eq!(std::fs::read(&report.kept_at).unwrap(), b"{torn");
        assert!(store.gc_roots().is_ok());

        // A rerun after the move changes nothing and says so.
        let again = store.abandon(name).unwrap();
        assert!(again.already_abandoned);
    }

    #[test]
    fn abandoning_a_run_releases_what_its_steps_named() {
        let (_root, store) = store();
        let run = store.begin_run("submit", "T-stuck", None).unwrap();
        store
            .record_completed_step(
                "set_compose",
                Some("T-stuck"),
                vec![CasOutput::object(hash('e'))],
                &serde_json::json!({}),
            )
            .unwrap();
        let report = store.abandon(&run).unwrap();
        assert_eq!(report.record_kind, "run");
        assert_eq!(report.released_objects, vec![hash('e')]);
        assert!(report.statement.contains("may be collected"));
        assert!(store.gc_roots().unwrap().object_hashes.is_empty());
        assert!(report.kept_at.exists());
    }

    #[test]
    fn boot_reconcile_closes_a_run_whose_root_ended_while_the_daemon_was_down() {
        let (_root, store) = store();
        // The thread reached its terminal state; the daemon died before the
        // record closed.
        let ended = store.begin_run("submit", "T-ended", None).unwrap();
        let running = store.begin_run("submit", "T-running", None).unwrap();
        let never = store.begin_run("submit", "T-never-created", None).unwrap();
        let closed = store
            .reconcile_runs(|root| {
                Ok(match root {
                    "T-ended" => RunRootThread::Terminal(ReleaseRecordState::Completed),
                    "T-running" => RunRootThread::Unfinished,
                    _ => RunRootThread::Absent,
                })
            })
            .unwrap();
        assert_eq!(closed, 2);
        assert_eq!(
            store.read(&ended).unwrap().state,
            ReleaseRecordState::Completed
        );
        assert_eq!(
            store.read(&running).unwrap().state,
            ReleaseRecordState::Submitted
        );
        assert_eq!(
            store.read(&never).unwrap().state,
            ReleaseRecordState::Failed
        );
    }

    #[test]
    fn a_continued_thread_is_not_the_end_of_its_run() {
        assert_eq!(
            run_root_thread_from_status("continued"),
            RunRootThread::Unfinished
        );
        assert_eq!(
            run_root_thread_from_status("running"),
            RunRootThread::Unfinished
        );
        assert_eq!(
            run_root_thread_from_status("timed_out"),
            RunRootThread::Terminal(ReleaseRecordState::Failed)
        );
    }

    #[test]
    fn a_step_from_a_chain_no_unfinished_run_holds_is_refused_typed() {
        let (_root, store) = store();
        let refused = |result: anyhow::Result<String>| {
            let error = result.unwrap_err();
            let typed = error
                .downcast_ref::<crate::handler_error::HandlerError>()
                .expect("a typed refusal");
            assert!(
                format!("{typed:?}").contains(RELEASE_STEP_UNROOTED_CODE),
                "{typed:?}"
            );
        };
        // A graph no submission or pinned launch recorded.
        refused(store.begin_step("request_authorization", Some("T-unlaunched")));
        refused(store.record_completed_step(
            "set_compose",
            Some("T-unlaunched"),
            vec![CasOutput::object(hash('f'))],
            &serde_json::json!({}),
        ));
        // A run that already ended holds nothing new either.
        let run = store.begin_run("submit", "T-ended-run", None).unwrap();
        store
            .close_run(&run, ReleaseRunOutcome::Completed(&serde_json::json!({})))
            .unwrap();
        refused(store.begin_step("request_authorization", Some("T-ended-run")));
        // Nothing was written for the refused steps.
        assert_eq!(store.load_all().unwrap().len(), 1);
        // A direct operator call carries no chain and is not refused.
        store.begin_step("request_authorization", None).unwrap();
        // A run launched inside an unfinished run holds its own steps.
        store.begin_run("submit", "T-outer-open", None).unwrap();
        let inner = store
            .begin_run(
                PINNED_RELEASE_RUN_OPERATION,
                "T-inner-done",
                Some("T-outer-open"),
            )
            .unwrap();
        store
            .close_run(&inner, ReleaseRunOutcome::Completed(&serde_json::json!({})))
            .unwrap();
        store
            .begin_step("request_authorization", Some("T-inner-done"))
            .unwrap();
    }

    fn chain<'a>(
        threads: &'a [(&'a str, &'a str, Option<&'a str>)],
    ) -> impl FnMut(&str) -> anyhow::Result<Option<ChainThread>> + 'a {
        move |id| {
            Ok(threads
                .iter()
                .find(|(thread, _, _)| *thread == id)
                .map(|(_, status, successor)| ChainThread {
                    status: (*status).to_owned(),
                    successor_thread_id: successor.map(str::to_owned),
                }))
        }
    }

    #[test]
    fn a_continued_run_ends_with_the_head_of_its_chain() {
        let continued = [
            ("T-root", "continued", Some("T-next")),
            ("T-next", "continued", Some("T-head")),
            ("T-head", "running", None),
        ];
        assert_eq!(
            run_root_thread_through_successors("T-root", chain(&continued)).unwrap(),
            RunRootThread::Unfinished
        );
        let ended = [
            ("T-root", "continued", Some("T-head")),
            ("T-head", "failed", None),
        ];
        assert_eq!(
            run_root_thread_through_successors("T-root", chain(&ended)).unwrap(),
            RunRootThread::Terminal(ReleaseRecordState::Failed)
        );
        // An operator follow-up keeps a completed root's status and names a
        // successor: the run is not over while the successor runs.
        let followed = [
            ("T-root", "completed", Some("T-head")),
            ("T-head", "running", None),
        ];
        assert_eq!(
            run_root_thread_through_successors("T-root", chain(&followed)).unwrap(),
            RunRootThread::Unfinished
        );
        let unreadable_successor = [("T-root", "continued", Some("T-missing"))];
        assert_eq!(
            run_root_thread_through_successors("T-root", chain(&unreadable_successor)).unwrap(),
            RunRootThread::Unfinished
        );
        assert_eq!(
            run_root_thread_through_successors("T-absent", chain(&[])).unwrap(),
            RunRootThread::Absent
        );
        let cycle = [
            ("T-root", "continued", Some("T-next")),
            ("T-next", "continued", Some("T-root")),
        ];
        assert!(run_root_thread_through_successors("T-root", chain(&cycle)).is_err());
    }

    #[test]
    fn reconcile_closes_a_continued_run_only_when_its_chain_head_ends() {
        let (_root, store) = store();
        let run = store.begin_run("submit", "T-root", None).unwrap();
        let running = [
            ("T-root", "continued", Some("T-head")),
            ("T-head", "running", None),
        ];
        let closed = store
            .reconcile_runs(|root| run_root_thread_through_successors(root, chain(&running)))
            .unwrap();
        assert_eq!(closed, 0);
        assert_eq!(
            store.read(&run).unwrap().state,
            ReleaseRecordState::Submitted
        );
        let ended = [
            ("T-root", "continued", Some("T-head")),
            ("T-head", "completed", None),
        ];
        let closed = store
            .reconcile_runs(|root| run_root_thread_through_successors(root, chain(&ended)))
            .unwrap();
        assert_eq!(closed, 1);
        assert_eq!(
            store.read(&run).unwrap().state,
            ReleaseRecordState::Completed
        );
    }

    #[test]
    fn a_closed_run_stays_closed_and_a_follow_up_step_after_it_is_refused() {
        let (_root, store) = store();
        let run = store.begin_run("submit", "T-root", None).unwrap();
        let ended = [("T-root", "completed", None)];
        assert_eq!(
            store
                .reconcile_runs(|root| run_root_thread_through_successors(root, chain(&ended)))
                .unwrap(),
            1
        );
        // An operator follow-up continues the completed root after the close.
        // The record is final: no reconcile reopens it.
        let followed = [
            ("T-root", "completed", Some("T-follow")),
            ("T-follow", "running", None),
        ];
        assert_eq!(
            store
                .reconcile_runs(|root| run_root_thread_through_successors(root, chain(&followed)))
                .unwrap(),
            0
        );
        assert_eq!(
            store.read(&run).unwrap().state,
            ReleaseRecordState::Completed
        );
        // A release step from the follow-up shares the chain root, which no
        // unfinished run holds any more.
        let error = store
            .begin_step("request_authorization", Some("T-root"))
            .unwrap_err();
        assert!(
            format!("{error:?}").contains(RELEASE_STEP_UNROOTED_CODE),
            "{error:?}"
        );
    }

    fn catalog(remote: &str, namespace: &str) -> ReleaseCatalog {
        ReleaseCatalog {
            catalog_remote: remote.to_owned(),
            catalog_namespace: namespace.to_owned(),
        }
    }

    fn begin(
        store: &ReleaseRecordStore,
        operation: &str,
        catalog: ReleaseCatalog,
        thread: &str,
    ) -> anyhow::Result<String> {
        store.begin_catalog_run(operation, catalog, hash('d'), thread, None)
    }

    fn assert_genesis_exists(result: anyhow::Result<String>) {
        let error = result.unwrap_err();
        let typed = error
            .downcast_ref::<crate::handler_error::HandlerError>()
            .expect("a typed refusal");
        assert!(
            format!("{typed:?}").contains(GENESIS_EXISTS_CODE),
            "{typed:?}"
        );
    }

    #[test]
    fn a_second_genesis_is_refused_while_the_first_is_open() {
        let (_root, store) = store();
        let first = begin(&store, "bootstrap", catalog("r", "official"), "T-one").unwrap();
        assert_genesis_exists(begin(
            &store,
            "bootstrap",
            catalog("r", "official"),
            "T-two",
        ));
        // Nothing was written for the refused launch.
        assert_eq!(store.load_all().unwrap().len(), 1);
        let record = store.read(&first).unwrap();
        assert_eq!(record.operation.as_deref(), Some("bootstrap"));
        assert_eq!(record.catalog, Some(catalog("r", "official")));
        assert_eq!(record.request_digest, Some(hash('d')));
    }

    #[test]
    fn a_genesis_is_refused_after_a_completed_submission() {
        let (_root, store) = store();
        let run = begin(&store, "submit", catalog("r", "official"), "T-sub").unwrap();
        store
            .close_run(&run, ReleaseRunOutcome::Completed(&serde_json::json!({})))
            .unwrap();
        assert_genesis_exists(begin(
            &store,
            "bootstrap",
            catalog("r", "official"),
            "T-gen",
        ));
        assert_eq!(store.load_all().unwrap().len(), 1);
    }

    #[test]
    fn a_genesis_is_allowed_after_a_failed_or_cancelled_one_and_for_another_catalog() {
        let (_root, store) = store();
        let failed = begin(&store, "bootstrap", catalog("r", "official"), "T-a").unwrap();
        store
            .close_run(&failed, ReleaseRunOutcome::Failed("stopped"))
            .unwrap();
        let cancelled = begin(&store, "bootstrap", catalog("r", "official"), "T-b").unwrap();
        store
            .close_run(&cancelled, ReleaseRunOutcome::Cancelled("cancelled"))
            .unwrap();
        // Another namespace and another remote are other catalogs.
        begin(&store, "bootstrap", catalog("r", "other"), "T-c").unwrap();
        begin(&store, "bootstrap", catalog("s", "official"), "T-d").unwrap();
        // The retry on the original catalog is now the open one.
        begin(&store, "bootstrap", catalog("r", "official"), "T-e").unwrap();
        assert_genesis_exists(begin(&store, "bootstrap", catalog("r", "official"), "T-f"));
    }

    #[test]
    fn an_unreadable_record_refuses_a_genesis_and_writes_nothing() {
        let (root, store) = store();
        let operations = root.path().join(OPERATIONS_RELATIVE);
        begin(&store, "submit", catalog("r", "other"), "T-a").unwrap();
        let written = std::fs::read_dir(&operations)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        std::fs::write(&written, b"not a record").unwrap();
        let error = begin(&store, "bootstrap", catalog("r", "official"), "T-b").unwrap_err();
        let typed = error
            .downcast_ref::<crate::handler_error::HandlerError>()
            .expect("a typed refusal");
        assert!(
            format!("{typed:?}").contains(RELEASE_RECORD_UNREADABLE_CODE),
            "{typed:?}"
        );
        assert_eq!(std::fs::read_dir(&operations).unwrap().count(), 1);
    }

    #[test]
    fn a_submission_is_not_limited_to_one_per_catalog() {
        let (_root, store) = store();
        begin(&store, "submit", catalog("r", "official"), "T-a").unwrap();
        begin(&store, "submit", catalog("r", "official"), "T-b").unwrap();
    }
}
