//! Command-surface model and registry.
//!
//! Commands are the user-facing CLI surface: token spellings, argument binding,
//! project behavior, and dispatch intent. They replace the legacy
//! alias/verb command model. A command descriptor does not grant authority;
//! execution authorization remains based on the final item ref.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandDef {
    #[serde(skip)]
    pub name: String,
    pub tokens: Vec<String>,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<CommandAliasDef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<CommandHelpDef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<CommandArgumentDef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forms: Vec<CommandArgumentForm>,
    /// Argument fields whose values must never be reproduced in CLI display
    /// labels. Binding and dispatch still receive the original values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub defaults: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_binding: Option<CommandParameterBinding>,
    /// Declared control flags (e.g. `--async`, `--method`, `--args`). Stripped
    /// from the CLI tail before parameter binding and routed per their
    /// `binding`. Data-driven so the dispatcher and help never hardcode flag
    /// spellings or destinations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_flags: Vec<CommandControlFlag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<CommandProjectPolicy>,
    pub dispatch: CommandDispatch,
    #[serde(skip)]
    pub source_file: PathBuf,
    #[serde(skip)]
    pub provenance: CommandProvenance,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandProvenance {
    pub origin: CommandOrigin,
    pub command_registration_caps: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CommandOrigin {
    #[default]
    InstalledBundle,
    SystemSpace,
    SourceLocal,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommandRegistrationPolicy {
    #[serde(default)]
    pub claim_rules: Vec<CommandRegistrationRule>,
    #[serde(default)]
    pub system_source_caps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommandRegistrationRule {
    pub claim: CommandRegistrationClaimPattern,
    #[serde(default)]
    pub required_caps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommandRegistrationClaimPattern {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRegistrationClaim {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandAliasDef {
    pub tokens: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_tokens: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_in: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandHelpDef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<String>,
    /// The flags the command takes, each with what it does, shown as the
    /// command's options. Each flag starts with `--` and appears once.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "checked_help_options"
    )]
    pub options: Vec<CommandHelpOptionDef>,
}

/// One flag a command's help lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandHelpOptionDef {
    /// The long flag, such as `--app-root`.
    pub flag: String,
    pub summary: String,
}

fn checked_help_options<'de, D>(deserializer: D) -> Result<Vec<CommandHelpOptionDef>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let options = Vec::<CommandHelpOptionDef>::deserialize(deserializer)?;
    let mut seen = std::collections::BTreeSet::new();
    for option in &options {
        let name = option.flag.strip_prefix("--").unwrap_or_default();
        if name.is_empty()
            || name.starts_with('-')
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(serde::de::Error::custom(format!(
                "help option flag '{}' must be `--` then a flag name",
                option.flag
            )));
        }
        if !seen.insert(option.flag.as_str()) {
            return Err(serde::de::Error::custom(format!(
                "help option flag '{}' is listed twice",
                option.flag
            )));
        }
    }
    Ok(options)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandArgumentDef {
    pub name: String,
    #[serde(default)]
    pub kind: CommandArgumentKind,
    pub positional: usize,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub arity: CommandArgumentArity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandArgumentForm {
    #[serde(default)]
    pub slots: Vec<CommandArgumentSlot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandArgumentSlot {
    pub field: String,
    #[serde(default)]
    pub matcher: CommandArgumentKind,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandArgumentKind {
    #[default]
    String,
    CanonicalRef,
    Path,
    Json,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandArgumentArity {
    #[default]
    One,
    Optional,
    Variadic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandParameterBinding {
    pub mode: CommandParameterBindingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_flag: Option<String>,
    #[serde(default)]
    pub single_json_object_arg: bool,
    #[serde(default)]
    pub flag_key_normalization: FlagKeyNormalization,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandParameterBindingMode {
    #[default]
    None,
    TailObject,
    SchemaObject,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlagKeyNormalization {
    #[default]
    HyphenToUnderscore,
    Preserve,
}

/// Kind-agnostic input contract for command/invocation parameter binding.
///
/// This is intentionally not tied to any executable kind. Kind-specific item
/// metadata may be normalized into this small vocabulary before command argv is
/// converted into JSON parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InvocationInputContract {
    pub fields: BTreeMap<String, InvocationInputField>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvocationInputField {
    pub ty: InvocationInputType,
    /// Whether the lightweight declaration omits the trailing `?`. Most
    /// requiredness remains handler-owned; the normalizer enforces presence
    /// only when a field is both required and nullable, where omission must
    /// not be conflated with an explicit authority-bearing null.
    pub required: bool,
    /// Whether the declaration explicitly includes `|null`.
    pub nullable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvocationInputType {
    String,
    Integer,
    Number,
    Boolean,
    Json,
    Object,
    Array,
}

impl InvocationInputContract {
    /// Parse the lightweight effective-item schema used by command help, e.g.
    /// `{ "limit": "integer?", "project_context": "object|null" }`.
    /// A trailing `?` marks field optionality; the explicit `|null` suffix
    /// marks a nullable value. These are independent wire-contract properties.
    pub fn from_lightweight_schema_value(value: &Value) -> Result<Option<Self>, String> {
        let Some(schema) = value.as_object() else {
            if value.is_null() {
                return Ok(None);
            }
            return Err("invocation schema must be an object".into());
        };
        if schema.is_empty() {
            return Ok(None);
        }

        let mut fields = BTreeMap::new();
        for (name, spec) in schema {
            let raw = spec
                .as_str()
                .ok_or_else(|| format!("schema field '{name}' must be a type string"))?
                .trim();
            if raw.is_empty() {
                return Err(format!("schema field '{name}' has an empty type"));
            }
            let required = !raw.ends_with('?');
            let raw = raw.strip_suffix('?').unwrap_or(raw).trim();
            let (ty, nullable) = match raw.strip_suffix("|null") {
                Some(ty) if !ty.trim().is_empty() => (ty.trim(), true),
                Some(_) => {
                    return Err(format!(
                        "schema field '{name}' has an empty type before '|null'"
                    ));
                }
                None if raw.contains("|null") || raw.starts_with("null|") => {
                    return Err(format!(
                        "schema field '{name}' has malformed nullable type '{raw}'"
                    ));
                }
                None => (raw, false),
            };
            let array_element = ty.strip_suffix("[]").map(str::trim);
            let scalar_ty = array_element.unwrap_or(ty);
            let ty = match scalar_ty {
                "string" => InvocationInputType::String,
                "integer" => InvocationInputType::Integer,
                "number" => InvocationInputType::Number,
                "boolean" => InvocationInputType::Boolean,
                "json" => InvocationInputType::Json,
                "object" | "mapping" => InvocationInputType::Object,
                "array" | "sequence" => InvocationInputType::Array,
                other => {
                    return Err(format!(
                        "schema field '{name}' has unsupported type '{other}'"
                    ));
                }
            };
            let ty = if array_element.is_some() {
                InvocationInputType::Array
            } else {
                ty
            };
            fields.insert(
                name.clone(),
                InvocationInputField {
                    ty,
                    required,
                    nullable,
                },
            );
        }

        Ok(Some(Self { fields }))
    }
}

/// A control flag on a command: stripped from the CLI tail before parameter
/// binding and routed into the outgoing request (or CLI display state) per its
/// `binding`. Declared in command data so the dispatcher and help never
/// hardcode flag spellings or their destinations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommandControlFlag {
    /// Flag spelling without leading dashes, e.g. `async`, `method`.
    pub flag: String,
    /// One-line help shown in the command's flag list.
    pub help: String,
    /// Where the flag's value lands.
    pub binding: ControlFlagBinding,
    /// For `ref_binding`, bind the flag's value directly under this declared
    /// name. When absent, the generic `name=canonical-ref` value form is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_binding_name: Option<String>,
    /// Additional spellings that bind identically, e.g. `json` for `no_stream`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

/// A static authoring observation is distinct from complete execution validation.
/// It never selects a product or supplies executable admission authority.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ValidationScope {
    #[default]
    CompleteExecution,
    SourceObservation,
}

/// Generic vocabulary for where a control flag routes — a request field or CLI
/// display state. A closed set the dispatcher knows how to apply; command data
/// chooses which flag maps to which, but never invents new destinations (the
/// runtime knows the request/display vocabulary, never a specific command).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlFlagBinding {
    /// Presence → a non-executable source observation beneath validate-only.
    SourceObservation,
    /// Presence → request `launch_mode = "accepted"`.
    LaunchModeAccepted,
    /// Presence → force the live stream on.
    StreamOn,
    /// Presence → force the live stream off (buffered JSON result).
    StreamOff,
    /// Presence → request the debug block on the result.
    DebugRaw,
    /// Presence → capture the complete local project at admission and run
    /// from a daemon-owned copy-on-write generation.
    PinProjectAtAdmission,
    /// Presence → resolve the caller's already-published principal project
    /// HEAD at admission and run from a daemon-owned copy-on-write generation.
    PinCurrentHeadAtAdmission,
    /// Takes an exact published snapshot hash and executes that snapshot as
    /// an immutable read-only realization.
    ProjectSnapshot,
    /// Presence → authorize project-backed child roots to receive independent
    /// private COW generations retained for explicit owner disposition.
    RetainChildResults,
    /// Presence → demand the live project explicitly (`project.intent: live`):
    /// a launch whose resolved root is not the live project is refused.
    LiveProject,
    /// Presence → exclude the operator vault from an otherwise ordinary
    /// project-environment overlay.
    ExcludeOperatorVault,
    /// Takes a value → request `call.method` (string).
    CallMethod,
    /// Takes a value → request `call.args` (parsed JSON object).
    CallArgs,
    /// Takes a value → request `state_root` (absolutized against the CLI's
    /// cwd, not canonicalized — the daemon creates it on demand): run against
    /// the resolved project source while runtime state is placed under this
    /// path instead.
    StateRoot,
    /// Takes a `name=canonical-ref` value and inserts it into the request's
    /// complete secondary execution identity map.
    RefBinding,
    /// Takes one closed JSON object and routes it to the invocation-time
    /// product selector control field. Semantic validation remains at the
    /// execution admission boundary.
    ProductSelections,
}

impl ControlFlagBinding {
    /// Whether the flag consumes a following value (vs a presence boolean).
    pub fn takes_value(self) -> bool {
        matches!(
            self,
            Self::CallMethod
                | Self::CallArgs
                | Self::StateRoot
                | Self::RefBinding
                | Self::ProductSelections
                | Self::ProjectSnapshot
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandProjectPolicy {
    #[serde(default)]
    pub resolution: CommandProjectResolution,
    #[serde(default)]
    pub default: CommandProjectDefault,
    #[serde(default)]
    pub no_project_flag: bool,
    #[serde(default)]
    pub request_project_path: bool,
    /// Capture the selected live project as an immutable generation at the
    /// daemon admission boundary. This is command-owned execution policy, not
    /// an item parameter or an argv-only control.
    #[serde(default)]
    pub pin_at_admission: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_parameter: Option<String>,
    /// Project the explicit projectless selector into this service parameter.
    /// Accepting a CLI selector is separate from forwarding it: many consumers
    /// need no boolean, while execution-envelope projectlessness has its own owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_no_project_parameter: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandProjectResolution {
    #[default]
    None,
    Optional,
    Required,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandProjectDefault {
    #[default]
    None,
    DiscoverUpwardAi,
}

/// Where the CLI resolves a local-handler item.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandResolve {
    /// From the node's own verified registry; with no node the item is
    /// refused as needing one.
    #[default]
    Node,
    /// From the installed package's verified items, before any node config
    /// loads, with or without a node: its handler runs with no node snapshot.
    Package,
}

/// Whether a package-resolved item runs with or without a node: a node
/// exists when `<app_root>/.ryeos/node` does.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeAvailability {
    /// Needs a node; with none it is refused naming the item.
    Node,
    /// Runs with or without a node.
    Any,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CommandDispatch {
    Group,
    LocalHandler {
        handler: String,
        /// Where the CLI finds this item: in the node's registry, or in the
        /// installed package before any node config loads.
        #[serde(default)]
        resolve: CommandResolve,
        /// Whether the item runs with or without a node. Required for an item
        /// that resolves from the package, and refused on one that resolves
        /// from the node, which always has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        availability: Option<NodeAvailability>,
        /// The handler's own settings, part of the signed item. Each handler
        /// reads them into its own typed shape; a handler that takes none
        /// leaves this out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settings: Option<Value>,
        /// Token sequences that name this command only on a machine with no
        /// node, the empty sequence included (a bare `ryeos`). A node's
        /// registry never reads them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        no_node_tokens: Vec<Vec<String>>,
    },
    DirectExecuteItemRef {
        item_ref_arg: String,
        /// The item kinds this command accepts. Absent means any kind; a
        /// present list is never empty. A ref of another kind is refused
        /// before dispatch.
        #[serde(default)]
        item_kinds: Option<Vec<String>>,
        /// Dispatches through the existing pre-spawn validation boundary when
        /// true. This is command intent, never an item input named `validate`.
        validate_only: bool,
        #[serde(default)]
        availability: CommandAvailability,
    },
    ExecuteRef {
        execute: String,
        #[serde(default)]
        availability: CommandAvailability,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandAvailability {
    #[default]
    Auto,
    Daemon,
    Local,
    StoppedNode,
    Both,
}

#[derive(Debug, thiserror::Error)]
pub enum CommandRegistryError {
    #[error("command '{name}' has empty tokens")]
    EmptyTokens { name: String },
    #[error("command '{name}' token '{token}' is invalid")]
    InvalidToken { name: String, token: String },
    #[error(
        "command_item_availability_missing: command '{name}' resolves from the package and declares no availability (node or any)"
    )]
    AvailabilityMissing { name: String },
    #[error(
        "command '{name}' declares availability but resolves from the node (resolve: node), which always has one"
    )]
    AvailabilityWithoutPackageResolve { name: String },
    #[error("command '{name}' declares no_node_tokens but resolves from the node (resolve: node)")]
    NoNodeTokensWithoutPackageResolve { name: String },
    #[error("command token collision for {tokens:?}: '{first}' and '{second}'")]
    DuplicateTokens {
        tokens: Vec<String>,
        first: String,
        second: String,
    },
    #[error(
        "command '{name}' claim {claim_kind}={claim_value} requires missing registration capability '{required_cap}' (source: {source_file})"
    )]
    MissingRegistrationCap {
        name: String,
        claim_kind: String,
        claim_value: String,
        required_cap: String,
        source_file: PathBuf,
    },
    #[error("command '{name}' execute ref '{execute}' is not canonical: {detail}")]
    InvalidExecuteRef {
        name: String,
        execute: String,
        detail: String,
    },
    #[error("command '{name}' marks undeclared argument field '{field}' as sensitive")]
    UndeclaredSensitiveField { name: String, field: String },
    #[error("command '{name}' control flag '--{flag}' has invalid fixed ref binding '{binding}'")]
    InvalidControlRefBinding {
        name: String,
        flag: String,
        binding: String,
    },
    #[error("command '{name}' control flag '--{flag}' sets ref_binding_name for a non-ref binding")]
    MisplacedControlRefBinding { name: String, flag: String },
    #[error("command '{name}' has an invalid projectless parameter binding '{field}'")]
    InvalidProjectlessBinding { name: String, field: String },
    #[error("no command matches tokens {tokens:?}")]
    NoMatch { tokens: Vec<String> },
}

#[derive(Debug, Clone)]
pub struct MatchedCommand {
    pub command: CommandDef,
    pub matched_tokens: Vec<String>,
    pub consumed: usize,
    pub tail: Vec<String>,
    pub alias: Option<CommandAliasDef>,
}

#[derive(Debug, Clone, Default)]
pub struct CommandRegistry {
    commands: Vec<CommandDef>,
    by_tokens: HashMap<Vec<String>, usize>,
}

impl CommandRegistry {
    pub fn from_records(
        records: &[CommandDef],
        policy: &CommandRegistrationPolicy,
    ) -> Result<Self, CommandRegistryError> {
        Self::build(records, policy, false)
    }

    /// The registry of a machine with no node: [`Self::from_records`] plus
    /// each package-resolved item's `no_node_tokens`, which may be empty.
    pub fn from_records_without_node(
        records: &[CommandDef],
        policy: &CommandRegistrationPolicy,
    ) -> Result<Self, CommandRegistryError> {
        Self::build(records, policy, true)
    }

    fn build(
        records: &[CommandDef],
        policy: &CommandRegistrationPolicy,
        without_node: bool,
    ) -> Result<Self, CommandRegistryError> {
        let mut commands = Vec::new();
        let mut by_tokens = HashMap::new();

        for record in records {
            validate_command(record, policy)?;
            let index = commands.len();
            insert_tokens(
                &mut by_tokens,
                &commands,
                index,
                &record.tokens,
                &record.name,
            )?;
            for alias in &record.aliases {
                validate_tokens(&record.name, &alias.tokens)?;
                insert_tokens(
                    &mut by_tokens,
                    &commands,
                    index,
                    &alias.tokens,
                    &record.name,
                )?;
            }
            if let CommandDispatch::LocalHandler {
                resolve,
                no_node_tokens,
                ..
            } = &record.dispatch
                && !no_node_tokens.is_empty()
            {
                if *resolve != CommandResolve::Package {
                    return Err(CommandRegistryError::NoNodeTokensWithoutPackageResolve {
                        name: record.name.clone(),
                    });
                }
                for tokens in no_node_tokens {
                    if !tokens.is_empty() {
                        validate_tokens(&record.name, tokens)?;
                    }
                    if without_node {
                        insert_tokens(&mut by_tokens, &commands, index, tokens, &record.name)?;
                    }
                }
            }
            commands.push(record.clone());
        }

        Ok(Self {
            commands,
            by_tokens,
        })
    }

    pub fn all_commands(&self) -> &[CommandDef] {
        &self.commands
    }

    pub fn resolve(&self, argv: &[String]) -> Result<MatchedCommand, CommandRegistryError> {
        // Length zero matches only an empty `no_node_tokens` sequence, which
        // only the registry of a machine with no node holds, and only a bare
        // invocation (see [`is_bare`]): a word names some other command,
        // which the empty sequence never takes in.
        for len in (0..=argv.len()).rev() {
            if len == 0 && !is_bare(argv) {
                continue;
            }
            let prefix = argv[..len].to_vec();
            if let Some(index) = self.by_tokens.get(&prefix) {
                let command = self.commands[*index].clone();
                let alias = command
                    .aliases
                    .iter()
                    .find(|alias| alias.tokens == prefix)
                    .cloned();
                return Ok(MatchedCommand {
                    command,
                    matched_tokens: prefix,
                    consumed: len,
                    tail: argv[len..].to_vec(),
                    alias,
                });
            }
        }
        Err(CommandRegistryError::NoMatch {
            tokens: argv.to_vec(),
        })
    }
}

/// Whether `argv` is a bare invocation: flags only, each word being the value
/// of the flag just before it (`--name value`). A word anywhere else, first
/// or after a flag's value or after `--name=value`, names a command.
fn is_bare(argv: &[String]) -> bool {
    let mut value_may_follow = false;
    for token in argv {
        if token.starts_with('-') {
            value_may_follow = token.starts_with("--") && !token.contains('=');
        } else if value_may_follow {
            value_may_follow = false;
        } else {
            return false;
        }
    }
    true
}

fn validate_command(
    record: &CommandDef,
    policy: &CommandRegistrationPolicy,
) -> Result<(), CommandRegistryError> {
    validate_tokens(&record.name, &record.tokens)?;
    if let Some(project) = &record.project
        && let Some(field) = &project.bind_no_project_parameter
        && (!project.no_project_flag
            || !valid_ref_binding_name(field)
            || project.bind_parameter.as_ref() == Some(field)
            || field == "project")
    {
        return Err(CommandRegistryError::InvalidProjectlessBinding {
            name: record.name.clone(),
            field: field.clone(),
        });
    }
    if let CommandDispatch::LocalHandler {
        resolve,
        availability,
        ..
    } = &record.dispatch
    {
        match (resolve, availability) {
            (CommandResolve::Package, None) => {
                return Err(CommandRegistryError::AvailabilityMissing {
                    name: record.name.clone(),
                });
            }
            (CommandResolve::Node, Some(_)) => {
                return Err(CommandRegistryError::AvailabilityWithoutPackageResolve {
                    name: record.name.clone(),
                });
            }
            _ => {}
        }
    }
    if let CommandDispatch::ExecuteRef { execute, .. } = &record.dispatch {
        ryeos_engine::canonical_ref::CanonicalRef::parse(execute).map_err(|e| {
            CommandRegistryError::InvalidExecuteRef {
                name: record.name.clone(),
                execute: execute.clone(),
                detail: e.to_string(),
            }
        })?;
    }
    for alias in &record.aliases {
        validate_tokens(&record.name, &alias.tokens)?;
    }
    for field in &record.sensitive_fields {
        let declared = record
            .arguments
            .iter()
            .any(|argument| argument.name == *field)
            || record
                .forms
                .iter()
                .flat_map(|form| form.slots.iter())
                .any(|slot| slot.field == *field);
        if !declared {
            return Err(CommandRegistryError::UndeclaredSensitiveField {
                name: record.name.clone(),
                field: field.clone(),
            });
        }
    }
    for flag in &record.control_flags {
        match (flag.binding, flag.ref_binding_name.as_deref()) {
            (ControlFlagBinding::RefBinding, Some(binding)) if !valid_ref_binding_name(binding) => {
                return Err(CommandRegistryError::InvalidControlRefBinding {
                    name: record.name.clone(),
                    flag: flag.flag.clone(),
                    binding: binding.to_string(),
                });
            }
            (ControlFlagBinding::RefBinding, _) => {}
            (_, Some(_)) => {
                return Err(CommandRegistryError::MisplacedControlRefBinding {
                    name: record.name.clone(),
                    flag: flag.flag.clone(),
                });
            }
            (_, None) => {}
        }
    }
    validate_registration_caps(record, policy)?;
    Ok(())
}

fn valid_ref_binding_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.split('_').enumerate().all(|(index, segment)| {
            !segment.is_empty()
                && segment.chars().enumerate().all(|(char_index, ch)| {
                    ch.is_ascii_lowercase() || ch.is_ascii_digit() && (index > 0 || char_index > 0)
                })
                && (index > 0
                    || segment
                        .chars()
                        .next()
                        .is_some_and(|ch| ch.is_ascii_lowercase()))
        })
}

fn validate_tokens(name: &str, tokens: &[String]) -> Result<(), CommandRegistryError> {
    if tokens.is_empty() {
        return Err(CommandRegistryError::EmptyTokens { name: name.into() });
    }
    for token in tokens {
        if token.is_empty() || token.starts_with('-') {
            return Err(CommandRegistryError::InvalidToken {
                name: name.into(),
                token: token.clone(),
            });
        }
    }
    Ok(())
}

fn validate_registration_caps(
    record: &CommandDef,
    policy: &CommandRegistrationPolicy,
) -> Result<(), CommandRegistryError> {
    for claim in derive_registration_claims(record) {
        for required_cap in required_caps_for_claim(policy, &claim) {
            let granted = record
                .provenance
                .command_registration_caps
                .iter()
                .any(|grant| crate::authorizer::cap_matches(grant, required_cap));
            if !granted {
                return Err(CommandRegistryError::MissingRegistrationCap {
                    name: record.name.clone(),
                    claim_kind: claim.kind,
                    claim_value: claim.value,
                    required_cap: required_cap.clone(),
                    source_file: record.source_file.clone(),
                });
            }
        }
    }
    Ok(())
}

/// The capabilities `policy`'s claim rules require for the claims `record`
/// makes, sorted and unique. A record that makes no claim needs none.
pub fn required_registration_caps(
    record: &CommandDef,
    policy: &CommandRegistrationPolicy,
) -> Vec<String> {
    let mut caps = std::collections::BTreeSet::new();
    for claim in derive_registration_claims(record) {
        caps.extend(required_caps_for_claim(policy, &claim).into_iter().cloned());
    }
    caps.into_iter().collect()
}

pub fn derive_registration_claims(record: &CommandDef) -> Vec<CommandRegistrationClaim> {
    let mut claims = Vec::new();
    if let Some(root) = record.tokens.first() {
        claims.push(CommandRegistrationClaim {
            kind: "command.root".to_string(),
            value: root.clone(),
        });
    }
    for alias in &record.aliases {
        if let Some(root) = alias.tokens.first() {
            claims.push(CommandRegistrationClaim {
                kind: "command.root".to_string(),
                value: root.clone(),
            });
        }
    }
    claims.push(CommandRegistrationClaim {
        kind: "command.dispatch.kind".to_string(),
        value: dispatch_kind_name(&record.dispatch).to_string(),
    });
    claims
}

fn required_caps_for_claim<'a>(
    policy: &'a CommandRegistrationPolicy,
    claim: &CommandRegistrationClaim,
) -> Vec<&'a String> {
    policy
        .claim_rules
        .iter()
        .filter(|rule| claim_matches(&rule.claim, claim))
        .flat_map(|rule| rule.required_caps.iter())
        .collect()
}

fn claim_matches(
    pattern: &CommandRegistrationClaimPattern,
    claim: &CommandRegistrationClaim,
) -> bool {
    pattern.kind == claim.kind && pattern.value == claim.value
}

fn dispatch_kind_name(dispatch: &CommandDispatch) -> &'static str {
    match dispatch {
        CommandDispatch::Group => "group",
        CommandDispatch::LocalHandler { .. } => "local_handler",
        CommandDispatch::DirectExecuteItemRef { .. } => "direct_execute_item_ref",
        CommandDispatch::ExecuteRef { .. } => "execute_ref",
    }
}

fn insert_tokens(
    by_tokens: &mut HashMap<Vec<String>, usize>,
    commands: &[CommandDef],
    index: usize,
    tokens: &[String],
    name: &str,
) -> Result<(), CommandRegistryError> {
    if let Some(prev_index) = by_tokens.get(tokens) {
        let first = commands
            .get(*prev_index)
            .map(|command| command.name.clone())
            .unwrap_or_else(|| name.to_string());
        return Err(CommandRegistryError::DuplicateTokens {
            tokens: tokens.to_vec(),
            first,
            second: name.to_string(),
        });
    }
    by_tokens.insert(tokens.to_vec(), index);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn help_with_options(options: &str) -> Result<CommandHelpDef, serde_yaml::Error> {
        serde_yaml::from_str(&format!("usage: ryeos demo\noptions:\n{options}"))
    }

    #[test]
    fn help_options_take_a_long_flag_once_each_and_no_other_field() {
        let help = help_with_options(
            "  - flag: --app-root\n    summary: Application root\n  - flag: --json\n    summary: JSON\n",
        )
        .unwrap();
        assert_eq!(
            help.options
                .iter()
                .map(|option| option.flag.as_str())
                .collect::<Vec<_>>(),
            ["--app-root", "--json"]
        );
        for (options, says) in [
            (
                "  - flag: app-root\n    summary: x\n",
                "must be `--` then a flag name",
            ),
            (
                "  - flag: -a\n    summary: x\n",
                "must be `--` then a flag name",
            ),
            (
                "  - flag: --\n    summary: x\n",
                "must be `--` then a flag name",
            ),
            (
                "  - flag: --app root\n    summary: x\n",
                "must be `--` then a flag name",
            ),
            (
                "  - flag: --json\n    summary: x\n  - flag: --json\n    summary: y\n",
                "is listed twice",
            ),
            (
                "  - flag: --json\n    summary: x\n    value: y\n",
                "unknown field",
            ),
        ] {
            let error = help_with_options(options).unwrap_err().to_string();
            assert!(error.contains(says), "{options:?}: {error}");
        }
    }

    fn command(name: &str, tokens: &[&str]) -> CommandDef {
        CommandDef {
            name: name.into(),
            tokens: tokens.iter().map(|token| token.to_string()).collect(),
            description: name.into(),
            aliases: Vec::new(),
            help: None,
            arguments: Vec::new(),
            forms: Vec::new(),
            sensitive_fields: Vec::new(),
            defaults: Default::default(),
            parameter_binding: None,
            control_flags: Vec::new(),
            project: None,
            dispatch: CommandDispatch::ExecuteRef {
                execute: format!("tool:test/{name}"),
                availability: CommandAvailability::Auto,
            },
            source_file: PathBuf::new(),
            provenance: CommandProvenance::default(),
        }
    }

    /// The empty no-node sequence names a bare `ryeos` (no words, or flags
    /// only); a word after it names another command and never resolves to
    /// the bare one, so `ryeos node status` on a machine with no node is not
    /// read as the bare command with `node status` as its arguments.
    /// A package-resolved item says whether it needs a node; a node-resolved
    /// one always has one and may not say.
    #[test]
    fn availability_is_required_on_package_items_and_refused_on_node_items() {
        let local = |resolve, availability| {
            let mut item = command("demo", &["demo"]);
            item.dispatch = CommandDispatch::LocalHandler {
                handler: "demo".into(),
                resolve,
                availability,
                settings: None,
                no_node_tokens: Vec::new(),
            };
            CommandRegistry::from_records(&[item], &policy())
        };
        assert!(matches!(
            local(CommandResolve::Package, None),
            Err(CommandRegistryError::AvailabilityMissing { name }) if name == "demo"
        ));
        assert!(matches!(
            local(CommandResolve::Node, Some(NodeAvailability::Any)),
            Err(CommandRegistryError::AvailabilityWithoutPackageResolve { .. })
        ));
        for availability in [NodeAvailability::Node, NodeAvailability::Any] {
            local(CommandResolve::Package, Some(availability)).unwrap();
        }
        local(CommandResolve::Node, None).unwrap();
        let no_node = serde_json::from_value::<CommandDispatch>(serde_json::json!({
            "kind": "local_handler",
            "handler": "demo",
            "resolve": "package",
            "availability": "no_node",
        }));
        assert!(no_node.is_err(), "no_node is not a value");
    }

    #[test]
    fn the_empty_no_node_sequence_takes_a_bare_invocation_only() {
        let mut bare = command("init", &["init"]);
        bare.dispatch = CommandDispatch::LocalHandler {
            handler: "init".into(),
            resolve: CommandResolve::Package,
            availability: Some(NodeAvailability::Any),
            settings: None,
            no_node_tokens: vec![Vec::new()],
        };
        let registry = CommandRegistry::from_records_without_node(&[bare], &policy()).unwrap();
        let argv = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        for words in [
            &[][..],
            &["--node-profile", "standard"][..],
            &["--node-profile", "standard", "--json"][..],
            &["--app-root=/x", "--json"][..],
        ] {
            let matched = registry.resolve(&argv(words)).unwrap();
            assert_eq!(matched.command.name, "init", "{words:?}");
            assert_eq!(matched.consumed, 0, "{words:?}");
        }
        assert_eq!(registry.resolve(&argv(&["init"])).unwrap().consumed, 1);
        for words in [
            &["node", "status"][..],
            &["status", "--json"][..],
            &["--app-root", "/x", "node", "status"][..],
            &["--json", "node", "status"][..],
            &["--app-root=/x", "node"][..],
        ] {
            assert!(registry.resolve(&argv(words)).is_err(), "{words:?}");
        }
    }

    fn policy() -> CommandRegistrationPolicy {
        CommandRegistrationPolicy {
            claim_rules: vec![
                CommandRegistrationRule {
                    claim: CommandRegistrationClaimPattern {
                        kind: "command.root".into(),
                        value: "execute".into(),
                    },
                    required_caps: vec!["ryeos.register.command.root.execute".into()],
                },
                CommandRegistrationRule {
                    claim: CommandRegistrationClaimPattern {
                        kind: "command.dispatch.kind".into(),
                        value: "direct_execute_item_ref".into(),
                    },
                    required_caps: vec![
                        "ryeos.register.command.dispatch.direct_execute_item_ref".into(),
                    ],
                },
            ],
            system_source_caps: vec![],
        }
    }

    #[test]
    fn projectless_binding_requires_an_unambiguous_declared_selector() {
        let mut record = command("demo", &["demo"]);
        record.project = Some(CommandProjectPolicy {
            resolution: CommandProjectResolution::Optional,
            default: CommandProjectDefault::None,
            no_project_flag: true,
            request_project_path: false,
            pin_at_admission: false,
            bind_parameter: Some("project_path".into()),
            bind_no_project_parameter: Some("no_project".into()),
        });
        CommandRegistry::from_records(&[record.clone()], &policy()).unwrap();
        for field in ["", "project", "project_path", "nested.field", "bad-name"] {
            let mut invalid = record.clone();
            invalid.project.as_mut().unwrap().bind_no_project_parameter = Some(field.into());
            assert!(matches!(
                CommandRegistry::from_records(&[invalid], &policy()),
                Err(CommandRegistryError::InvalidProjectlessBinding { .. })
            ));
        }
        record.project.as_mut().unwrap().no_project_flag = false;
        assert!(matches!(
            CommandRegistry::from_records(&[record], &policy()),
            Err(CommandRegistryError::InvalidProjectlessBinding { .. })
        ));
    }

    #[test]
    fn duplicate_alias_matching_primary_errors_without_panicking() {
        let mut record = command("demo", &["demo"]);
        record.aliases.push(CommandAliasDef {
            tokens: vec!["demo".into()],
            description: None,
            deprecated: None,
            replacement_tokens: None,
            removed_in: None,
        });

        let err = CommandRegistry::from_records(&[record], &policy()).unwrap_err();
        assert!(matches!(err, CommandRegistryError::DuplicateTokens { .. }));
    }

    /// A bundle named with `[]` holds no registration caps and still registers
    /// a command whose claims no rule protects. This is why a bundle the
    /// policy does not name at all is refused any command, not treated as `[]`.
    #[test]
    fn a_command_claiming_nothing_protected_registers_with_no_caps() {
        let record = command("plain-tool", &["plain-tool"]);
        assert!(record.provenance.command_registration_caps.is_empty());
        CommandRegistry::from_records(&[record], &policy()).unwrap();
    }

    #[test]
    fn command_claiming_protected_root_requires_registration_cap() {
        let err =
            CommandRegistry::from_records(&[command("fake-execute", &["execute"])], &policy())
                .unwrap_err();
        assert!(matches!(
            err,
            CommandRegistryError::MissingRegistrationCap { .. }
        ));
    }

    #[test]
    fn protected_root_passes_with_matching_registration_cap() {
        let mut record = command("fake-execute", &["execute"]);
        record
            .provenance
            .command_registration_caps
            .push("ryeos.register.command.root.execute".into());

        CommandRegistry::from_records(&[record], &policy()).unwrap();
    }

    #[test]
    fn sensitive_fields_must_name_declared_arguments() {
        let mut record = command("vault-set", &["vault", "set"]);
        record.sensitive_fields.push("value".into());

        let err = CommandRegistry::from_records(&[record], &policy()).unwrap_err();
        assert!(matches!(
            err,
            CommandRegistryError::UndeclaredSensitiveField { field, .. } if field == "value"
        ));
    }

    #[test]
    fn direct_execute_item_ref_requires_registration_cap() {
        let mut record = command("demo", &["demo"]);
        record.dispatch = CommandDispatch::DirectExecuteItemRef {
            item_ref_arg: "item_ref".into(),
            item_kinds: None,
            validate_only: false,
            availability: CommandAvailability::Both,
        };

        let err = CommandRegistry::from_records(&[record], &policy()).unwrap_err();
        assert!(matches!(
            err,
            CommandRegistryError::MissingRegistrationCap { .. }
        ));
    }

    #[test]
    fn wildcard_registration_grant_satisfies_required_cap() {
        let mut record = command("demo", &["demo"]);
        record.dispatch = CommandDispatch::DirectExecuteItemRef {
            item_ref_arg: "item_ref".into(),
            item_kinds: None,
            validate_only: false,
            availability: CommandAvailability::Both,
        };
        record
            .provenance
            .command_registration_caps
            .push("ryeos.register.command.*".into());

        CommandRegistry::from_records(&[record], &policy()).unwrap();
    }

    #[test]
    fn the_plain_resolver_refuses_a_command_that_declares_item_kinds() {
        let build = |item_kinds: Option<Vec<String>>| {
            let mut record = command("demo", &["demo"]);
            record.dispatch = CommandDispatch::DirectExecuteItemRef {
                item_ref_arg: "item_ref".into(),
                item_kinds,
                validate_only: false,
                availability: CommandAvailability::Both,
            };
            record
                .provenance
                .command_registration_caps
                .push("ryeos.register.command.*".into());
            CommandRegistry::from_records(&[record], &policy()).unwrap()
        };
        let tokens = vec!["demo".to_owned()];

        let declared = build(Some(vec!["worker_execution".into()]));
        let any = build(None);
        // With no declared kinds the resolver is not the thing that refuses (it
        // fails later only because this fixture names no item ref).
        assert!(!matches!(
            crate::resolver::resolve_command(&tokens, &any),
            Err(crate::resolver::ResolveError::ItemKindsNotEnforced { .. })
        ));
        let error = crate::resolver::resolve_command(&tokens, &declared).unwrap_err();
        assert!(
            matches!(
                error,
                crate::resolver::ResolveError::ItemKindsNotEnforced { ref command } if command == "demo"
            ),
            "{error:?}"
        );
    }

    #[test]
    fn derive_registration_claims_includes_primary_alias_and_dispatch() {
        let mut record = command("demo", &["demo"]);
        record.aliases.push(CommandAliasDef {
            tokens: vec!["alias".into()],
            description: None,
            deprecated: None,
            replacement_tokens: None,
            removed_in: None,
        });
        record.dispatch = CommandDispatch::DirectExecuteItemRef {
            item_ref_arg: "item_ref".into(),
            item_kinds: None,
            validate_only: false,
            availability: CommandAvailability::Both,
        };

        let claims = derive_registration_claims(&record);
        assert_eq!(
            claims,
            vec![
                CommandRegistrationClaim {
                    kind: "command.root".into(),
                    value: "demo".into(),
                },
                CommandRegistrationClaim {
                    kind: "command.root".into(),
                    value: "alias".into(),
                },
                CommandRegistrationClaim {
                    kind: "command.dispatch.kind".into(),
                    value: "direct_execute_item_ref".into(),
                },
            ]
        );
    }

    #[test]
    fn direct_execute_item_ref_requires_explicit_validation_intent() {
        let mut record = command("demo", &["demo"]);
        record.dispatch = CommandDispatch::DirectExecuteItemRef {
            item_ref_arg: "item_ref".into(),
            item_kinds: None,
            validate_only: true,
            availability: CommandAvailability::Both,
        };

        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["dispatch"]["validate_only"], true);

        let mut missing = value;
        missing["dispatch"]
            .as_object_mut()
            .unwrap()
            .remove("validate_only");
        let error = serde_json::from_value::<CommandDef>(missing).unwrap_err();
        assert!(error.to_string().contains("validate_only"));
    }

    #[test]
    fn invocation_contract_parses_lightweight_optional_integer() {
        let schema = serde_json::json!({
            "limit": "integer?",
            "enabled": "boolean",
        });

        let contract = InvocationInputContract::from_lightweight_schema_value(&schema)
            .unwrap()
            .unwrap();

        assert_eq!(contract.fields["limit"].ty, InvocationInputType::Integer);
        assert!(!contract.fields["limit"].required);
        assert_eq!(contract.fields["enabled"].ty, InvocationInputType::Boolean);
        assert!(contract.fields["enabled"].required);
        assert!(!contract.fields["enabled"].nullable);
    }

    #[test]
    fn invocation_contract_rejects_unknown_lightweight_type() {
        let schema = serde_json::json!({
            "limit": "usize?",
        });

        let err = InvocationInputContract::from_lightweight_schema_value(&schema).unwrap_err();

        assert!(err.contains("unsupported type 'usize'"));
    }

    #[test]
    fn invocation_contract_parses_lightweight_array_type() {
        let schema = serde_json::json!({
            "scopes": "string[]?",
        });

        let contract = InvocationInputContract::from_lightweight_schema_value(&schema)
            .unwrap()
            .unwrap();

        assert_eq!(contract.fields["scopes"].ty, InvocationInputType::Array);
        assert!(!contract.fields["scopes"].required);
    }

    #[test]
    fn invocation_contract_separates_requiredness_from_nullability() {
        let schema = serde_json::json!({
            "project_context": "object|null",
            "optional_context": "object|null?",
        });

        let contract = InvocationInputContract::from_lightweight_schema_value(&schema)
            .unwrap()
            .unwrap();

        assert!(contract.fields["project_context"].required);
        assert!(contract.fields["project_context"].nullable);
        assert!(!contract.fields["optional_context"].required);
        assert!(contract.fields["optional_context"].nullable);
    }

    #[test]
    fn invocation_contract_rejects_malformed_nullable_types() {
        for ty in ["|null", "null|object", "object|null|null", "object|null??"] {
            let schema = serde_json::json!({"project_context": ty});
            assert!(
                InvocationInputContract::from_lightweight_schema_value(&schema).is_err(),
                "unexpectedly accepted {ty}"
            );
        }
    }
}
