//! Sandboxed, versioned rule and data-parser extensions for TraceLens.
//!
//! Plugins are WebAssembly core modules executed by Wasmi. The host registers
//! no imports and no WASI functions, so a plugin can only process the bounded
//! JSON input supplied for one invocation. A fresh Wasmi store is created for
//! every invocation.
//!
//! The host explicitly supplies a bounded JSON value for each invocation.
//! A parser input may contain fields such as `payload_hex`, but these are only
//! data provided by the host. Parser extensions do not collect ETW data, open
//! event sessions, or replace the native ETW collectors.
//!
//! ## Core extension ABI 1.0
//!
//! A plugin exports a 32-bit function named `tracelens_abi_version` that
//! returns `(major << 16) | minor`, a memory named `memory`, and a function
//! named `tracelens_run_rule` with the signature
//! `(input_ptr, input_len, output_ptr, output_capacity) -> output_len`.
//! The host places UTF-8 JSON input at memory offset zero and reserves an
//! output area immediately after it. A rule extension writes a JSON object of
//! the form `{"findings": [...]}` into that area. A data parser writes
//! `{"records": [...]}`. Rule modules declare `rule_extension` and export
//! `tracelens_run_rule`. Parser modules declare `data_parser` and export
//! `tracelens_parse_data`. A module declaring both capabilities exports both
//! functions. A negative return value means the extension rejected the input.
//! Module imports are prohibited.
//!
//! Registration bounds module bytes and compiled-module structure. Execution
//! bounds guest memory, tables, stack, recursion, fuel and JSON transfers.
//! Fuel is an instruction budget and does not provide a wall-clock deadline or
//! process isolation. Callers should load and run plugins on a worker thread.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use serde_json::Value;
use wasmi::{
    CompilationMode, Config, EnforcedLimits, Engine, Error as WasmiError, ExternType, FuncType,
    Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TrapCode, ValType,
};

mod package;

pub use package::{
    InstalledPlugin, PluginInstallPolicy, PluginLifecycleState, PluginPackageError,
    PluginPackageLimits, PluginPackageManager, PluginPackageManifest, PluginPermission,
};

/// The ABI version currently implemented by the host.
pub const HOST_PLUGIN_ABI: PluginAbiVersion = PluginAbiVersion { major: 1, minor: 0 };

const WASM_PAGE_BYTES: usize = 65_536;
const MAX_FINDINGS: usize = 4_096;
const MAX_PARSED_RECORDS: usize = 4_096;
const MAX_PARSED_FIELDS_PER_RECORD: usize = 256;
const MAX_INPUT_JSON_DEPTH: usize = 64;

/// A plugin ABI version. A plugin is accepted when its major version matches
/// the host and its minor version is no newer than the host's minor version.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Deserialize, serde::Serialize,
)]
#[serde(deny_unknown_fields)]
pub struct PluginAbiVersion {
    pub major: u16,
    pub minor: u16,
}

impl PluginAbiVersion {
    /// Encodes this version as `(major << 16) | minor` for the module export.
    pub const fn encode(self) -> i32 {
        i32::from_be_bytes([
            (self.major >> 8) as u8,
            self.major as u8,
            (self.minor >> 8) as u8,
            self.minor as u8,
        ])
    }

    /// Decodes the value returned by `tracelens_abi_version`.
    pub const fn decode(value: i32) -> Self {
        let [major_hi, major_lo, minor_hi, minor_lo] = value.to_be_bytes();
        Self {
            major: u16::from_be_bytes([major_hi, major_lo]),
            minor: u16::from_be_bytes([minor_hi, minor_lo]),
        }
    }
}

/// A plugin's own semantic version.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

/// Extension surfaces a plugin declares it can provide.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PluginCapability {
    RuleExtension,
    DataParser,
}

/// Metadata validated before a module is registered.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub plugin_id: String,
    pub name: String,
    pub description: String,
    pub version: PluginVersion,
    pub abi_version: PluginAbiVersion,
    pub capabilities: Vec<PluginCapability>,
}

const MAX_PLUGIN_ID_BYTES: usize = 128;
const RESERVED_WINDOWS_DEVICE_NAMES: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Validates that a plugin ID is a single, safe, Windows-compatible path
/// component. IDs are used as directory names inside the private package
/// store, so empty names, dot aliases, separators, drive or UNC prefixes,
/// control characters, trailing dots, and reserved device names are rejected.
pub fn validate_plugin_id(plugin_id: &str) -> Result<(), String> {
    if plugin_id.is_empty() || plugin_id.len() > MAX_PLUGIN_ID_BYTES {
        return Err("plugin_id must be 1-128 bytes".into());
    }
    if !plugin_id.bytes().all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || byte == b'.'
            || byte == b'_'
            || byte == b'-'
    }) {
        return Err(
            "plugin_id must be lowercase ASCII letters, digits, '.', '_' or '-' only".into(),
        );
    }
    if plugin_id == "." || plugin_id == ".." || plugin_id.contains("..") {
        return Err("plugin_id must not contain dot-only path segments".into());
    }
    if plugin_id.starts_with('.') || plugin_id.ends_with('.') {
        return Err("plugin_id must not start or end with '.'".into());
    }
    if plugin_id.eq_ignore_ascii_case("state.json") {
        return Err("plugin_id must not collide with the package store state file".into());
    }
    let stem = plugin_id.split('.').next().unwrap_or(plugin_id);
    if RESERVED_WINDOWS_DEVICE_NAMES.contains(&stem) {
        return Err("plugin_id must not use a reserved Windows device name".into());
    }
    Ok(())
}

impl PluginManifest {
    /// Checks metadata that is independent from the module bytes.
    pub fn validate(&self) -> Result<(), PluginError> {
        validate_plugin_id(&self.plugin_id).map_err(PluginError::InvalidManifest)?;
        if self.name.trim().is_empty() || self.name.len() > 256 {
            return Err(PluginError::InvalidManifest(
                "name must be non-empty and at most 256 bytes".into(),
            ));
        }
        if self.description.len() > 4_096 {
            return Err(PluginError::InvalidManifest(
                "description exceeds 4096 bytes".into(),
            ));
        }
        if self.capabilities.is_empty() {
            return Err(PluginError::InvalidManifest(
                "at least one capability must be declared".into(),
            ));
        }
        let distinct: BTreeSet<_> = self.capabilities.iter().copied().collect();
        if distinct.len() != self.capabilities.len() {
            return Err(PluginError::InvalidManifest(
                "capabilities must not contain duplicates".into(),
            ));
        }
        validate_abi(self.abi_version)
    }
}

/// Runtime resource budgets applied to every plugin invocation.
#[derive(Clone, Debug)]
pub struct PluginRuntimeConfig {
    pub max_registered_plugins: usize,
    pub max_manifest_bytes: usize,
    pub max_module_bytes: usize,
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
    pub max_memory_bytes: usize,
    pub max_table_elements: usize,
    pub fuel_per_invocation: u64,
    pub max_stack_bytes: usize,
    pub max_recursion_depth: usize,
}

impl Default for PluginRuntimeConfig {
    fn default() -> Self {
        Self {
            max_registered_plugins: 128,
            max_manifest_bytes: 64 * 1024,
            max_module_bytes: 8 * 1024 * 1024,
            max_input_bytes: 1024 * 1024,
            max_output_bytes: 1024 * 1024,
            max_memory_bytes: 16 * 1024 * 1024,
            max_table_elements: 1_024,
            fuel_per_invocation: 5_000_000,
            max_stack_bytes: 1024 * 1024,
            max_recursion_depth: 128,
        }
    }
}

impl PluginRuntimeConfig {
    fn validate(&self) -> Result<(), PluginError> {
        if self.max_registered_plugins == 0
            || self.max_manifest_bytes == 0
            || self.max_manifest_bytes > 1024 * 1024
            || self.max_module_bytes == 0
            || self.max_module_bytes > 64 * 1024 * 1024
            || self.max_input_bytes == 0
            || self.max_output_bytes == 0
            || self.max_memory_bytes < WASM_PAGE_BYTES
            || self.max_memory_bytes > i32::MAX as usize
            || self.max_table_elements == 0
            || self.fuel_per_invocation == 0
            || self.max_stack_bytes == 0
            || self.max_recursion_depth == 0
        {
            return Err(PluginError::InvalidConfig(
                "all limits must be nonzero and memory must fit the 32-bit plugin ABI".into(),
            ));
        }
        let maximum_transfer = self
            .max_input_bytes
            .checked_add(self.max_output_bytes)
            .ok_or_else(|| PluginError::InvalidConfig("input/output limits overflow".into()))?;
        if maximum_transfer > self.max_memory_bytes || maximum_transfer > i32::MAX as usize {
            return Err(PluginError::InvalidConfig(
                "input plus output limits must fit within the memory limit".into(),
            ));
        }
        Ok(())
    }
}

/// Severity assigned by an extension rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

/// One finding returned by a rule extension.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginFinding {
    pub rule_id: String,
    pub summary: String,
    pub severity: PluginSeverity,
    pub evidence_references: Vec<String>,
}

/// JSON output accepted from a rule extension.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleExtensionOutput {
    pub findings: Vec<PluginFinding>,
}

/// One typed record returned by a data-parser extension.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedDataRecord {
    pub record_type: String,
    pub fields: BTreeMap<String, Value>,
    #[serde(default)]
    pub evidence_references: Vec<String>,
}

/// Typed JSON output accepted from a data-parser extension.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct DataParserOutput {
    pub records: Vec<ParsedDataRecord>,
}

/// A successful invocation, including its resource budget remainder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginInvocationSuccess {
    pub plugin_id: String,
    pub abi_version: PluginAbiVersion,
    pub output: RuleExtensionOutput,
    pub fuel_remaining: u64,
}

/// A successful data-parser invocation, including its resource budget
/// remainder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataParserInvocationSuccess {
    pub plugin_id: String,
    pub abi_version: PluginAbiVersion,
    pub output: DataParserOutput,
    pub fuel_remaining: u64,
}

/// Registry view suitable for a plugin-management UI.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginStatus {
    pub manifest: PluginManifest,
    pub enabled: bool,
}

/// Errors are returned per plugin invocation so one faulty extension need not
/// stop evaluation of other enabled extensions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PluginError {
    InvalidConfig(String),
    InvalidManifest(String),
    IncompatibleAbi {
        requested: PluginAbiVersion,
        supported: PluginAbiVersion,
    },
    DuplicatePlugin(String),
    RegistryFull {
        maximum: usize,
    },
    UnknownPlugin(String),
    DisabledPlugin(String),
    MissingCapability {
        plugin_id: String,
        capability: PluginCapability,
    },
    ModuleTooLarge {
        actual: usize,
        maximum: usize,
    },
    PackageFileTooLarge {
        kind: &'static str,
        actual: usize,
        maximum: usize,
    },
    PackageRead {
        path: String,
        message: String,
    },
    MalformedModule(String),
    ImportsDenied(Vec<String>),
    InvalidExport(&'static str),
    InitialMemoryTooLarge {
        actual: usize,
        maximum: usize,
    },
    AbiMismatch {
        manifest: PluginAbiVersion,
        module: PluginAbiVersion,
    },
    InputTooLarge {
        actual: usize,
        maximum: usize,
    },
    OutputTooLarge {
        actual: usize,
        maximum: usize,
    },
    InvalidInput(String),
    InvalidOutput(String),
    PluginRejected(i32),
    FuelExhausted,
    ResourceLimit(String),
    Execution(String),
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "invalid plugin runtime config: {message}"),
            Self::InvalidManifest(message) => write!(f, "invalid plugin manifest: {message}"),
            Self::IncompatibleAbi {
                requested,
                supported,
            } => write!(
                f,
                "plugin ABI {}.{} is incompatible with host ABI {}.{}",
                requested.major, requested.minor, supported.major, supported.minor
            ),
            Self::DuplicatePlugin(plugin_id) => {
                write!(f, "plugin {plugin_id} is already registered")
            }
            Self::RegistryFull { maximum } => {
                write!(f, "plugin registry reached its {maximum}-plugin limit")
            }
            Self::UnknownPlugin(plugin_id) => write!(f, "plugin {plugin_id} is not registered"),
            Self::DisabledPlugin(plugin_id) => write!(f, "plugin {plugin_id} is disabled"),
            Self::MissingCapability {
                plugin_id,
                capability,
            } => {
                write!(f, "plugin {plugin_id} did not declare {capability:?}")
            }
            Self::ModuleTooLarge { actual, maximum } => {
                write!(
                    f,
                    "module is {actual} bytes, exceeding the {maximum}-byte limit"
                )
            }
            Self::PackageFileTooLarge {
                kind,
                actual,
                maximum,
            } => write!(
                f,
                "plugin {kind} file is {actual} bytes, exceeding the {maximum}-byte limit"
            ),
            Self::PackageRead { path, message } => {
                write!(f, "could not read plugin package file {path}: {message}")
            }
            Self::MalformedModule(message) => write!(f, "invalid WebAssembly module: {message}"),
            Self::ImportsDenied(imports) => {
                write!(f, "plugin imports are denied: {}", imports.join(", "))
            }
            Self::InvalidExport(name) => {
                write!(f, "plugin has a missing or incompatible export {name}")
            }
            Self::InitialMemoryTooLarge { actual, maximum } => write!(
                f,
                "plugin initial memory is {actual} bytes, exceeding the {maximum}-byte limit"
            ),
            Self::AbiMismatch { manifest, module } => write!(
                f,
                "manifest ABI {}.{} differs from module ABI {}.{}",
                manifest.major, manifest.minor, module.major, module.minor
            ),
            Self::InputTooLarge { actual, maximum } => {
                write!(
                    f,
                    "plugin input is {actual} bytes, exceeding the {maximum}-byte limit"
                )
            }
            Self::OutputTooLarge { actual, maximum } => {
                write!(
                    f,
                    "plugin output is {actual} bytes, exceeding the {maximum}-byte limit"
                )
            }
            Self::InvalidInput(message) => write!(f, "plugin input is invalid JSON: {message}"),
            Self::InvalidOutput(message) => write!(f, "plugin output is invalid: {message}"),
            Self::PluginRejected(code) => write!(f, "plugin returned error code {code}"),
            Self::FuelExhausted => f.write_str("plugin exhausted its fuel budget"),
            Self::ResourceLimit(message) => write!(f, "plugin resource limit exceeded: {message}"),
            Self::Execution(message) => write!(f, "plugin execution failed: {message}"),
        }
    }
}

impl std::error::Error for PluginError {}

struct RegisteredPlugin {
    manifest: PluginManifest,
    module: Module,
    enabled: bool,
    /// Effective ceilings for the module: the smaller of the host runtime
    /// limit, any package-declared request, and the module's own memory
    /// maximum. A package can lower its budget but never raise the host's.
    max_memory_bytes: usize,
    max_input_bytes: usize,
    max_output_bytes: usize,
    fuel_per_invocation: u64,
}

/// In-process registry for validated, sandboxed WebAssembly plugins.
pub struct PluginRegistry {
    engine: Engine,
    config: PluginRuntimeConfig,
    plugins: BTreeMap<String, RegisteredPlugin>,
}

impl PluginRegistry {
    /// Creates a registry with the supplied per-plugin resource limits.
    pub fn new(config: PluginRuntimeConfig) -> Result<Self, PluginError> {
        config.validate()?;
        let mut engine_config = Config::default();
        engine_config
            .consume_fuel(true)
            .compilation_mode(CompilationMode::Eager)
            .enforced_limits(EnforcedLimits::strict())
            .ignore_custom_sections(true)
            .wasm_multi_memory(false)
            .set_min_stack_height(0)
            .set_max_stack_height(config.max_stack_bytes)
            .set_max_recursion_depth(config.max_recursion_depth);
        Ok(Self {
            engine: Engine::new(&engine_config),
            config,
            plugins: BTreeMap::new(),
        })
    }

    /// Registers a plugin module after validating its metadata, imports and
    /// exported ABI shape. New plugins are disabled by default.
    pub fn register(
        &mut self,
        manifest: PluginManifest,
        module_bytes: &[u8],
    ) -> Result<(), PluginError> {
        self.register_with_package_limits(manifest, module_bytes, None)
    }

    /// Registers a plugin while honoring package-declared resource limits as
    /// upper bounds. Each effective limit is the smaller of the declared
    /// value and the host runtime configuration.
    pub fn register_with_package_limits(
        &mut self,
        manifest: PluginManifest,
        module_bytes: &[u8],
        limits: Option<&PluginPackageLimits>,
    ) -> Result<(), PluginError> {
        manifest.validate()?;
        if self.plugins.contains_key(&manifest.plugin_id) {
            return Err(PluginError::DuplicatePlugin(manifest.plugin_id));
        }
        if self.plugins.len() >= self.config.max_registered_plugins {
            return Err(PluginError::RegistryFull {
                maximum: self.config.max_registered_plugins,
            });
        }
        if module_bytes.len() > self.config.max_module_bytes {
            return Err(PluginError::ModuleTooLarge {
                actual: module_bytes.len(),
                maximum: self.config.max_module_bytes,
            });
        }

        let module = Module::new(&self.engine, module_bytes)
            .map_err(|error| PluginError::MalformedModule(error.to_string()))?;
        let imports: Vec<_> = module
            .imports()
            .map(|import| format!("{}::{}", import.module(), import.name()))
            .collect();
        if !imports.is_empty() {
            return Err(PluginError::ImportsDenied(imports));
        }

        let abi_func_type = FuncType::new([], [ValType::I32]);
        require_function_export(&module, "tracelens_abi_version", &abi_func_type)?;
        let extension_func_type = FuncType::new(
            [ValType::I32, ValType::I32, ValType::I32, ValType::I32],
            [ValType::I32],
        );
        if manifest
            .capabilities
            .contains(&PluginCapability::RuleExtension)
        {
            require_function_export(&module, "tracelens_run_rule", &extension_func_type)?;
        }
        if manifest
            .capabilities
            .contains(&PluginCapability::DataParser)
        {
            require_function_export(&module, "tracelens_parse_data", &extension_func_type)?;
        }
        let memory_type = match module.get_export("memory") {
            Some(ExternType::Memory(memory_type)) => memory_type,
            _ => return Err(PluginError::InvalidExport("memory")),
        };
        if memory_type.is_64() {
            return Err(PluginError::InvalidExport("memory (must be memory32)"));
        }
        let requested_memory = limits
            .map(|limits| limits.max_memory_bytes.min(self.config.max_memory_bytes))
            .unwrap_or(self.config.max_memory_bytes);
        // Wasm memory grows only in whole pages; floor the declared budget so
        // StoreLimits and ensure_memory_size agree on the usable ceiling.
        let requested_memory = (requested_memory / WASM_PAGE_BYTES) * WASM_PAGE_BYTES;
        if requested_memory < WASM_PAGE_BYTES {
            return Err(PluginError::ResourceLimit(
                "plugin memory budget must allow at least one Wasm page".into(),
            ));
        }
        let initial_memory_bytes = usize::try_from(memory_type.minimum())
            .ok()
            .and_then(|pages| pages.checked_mul(WASM_PAGE_BYTES))
            .ok_or(PluginError::InitialMemoryTooLarge {
                actual: usize::MAX,
                maximum: requested_memory,
            })?;
        if initial_memory_bytes > requested_memory {
            return Err(PluginError::InitialMemoryTooLarge {
                actual: initial_memory_bytes,
                maximum: requested_memory,
            });
        }
        let max_memory_bytes = match memory_type.maximum() {
            Some(pages) => usize::try_from(pages.saturating_mul(WASM_PAGE_BYTES as u64))
                .unwrap_or(usize::MAX)
                .min(requested_memory),
            None => requested_memory,
        };
        if max_memory_bytes < initial_memory_bytes {
            return Err(PluginError::InitialMemoryTooLarge {
                actual: initial_memory_bytes,
                maximum: max_memory_bytes,
            });
        }
        let max_input_bytes = limits
            .map(|limits| limits.max_input_bytes.min(self.config.max_input_bytes))
            .unwrap_or(self.config.max_input_bytes);
        let max_output_bytes = limits
            .map(|limits| limits.max_output_bytes.min(self.config.max_output_bytes))
            .unwrap_or(self.config.max_output_bytes);
        let fuel_per_invocation = limits
            .map(|limits| {
                limits
                    .fuel_per_invocation
                    .min(self.config.fuel_per_invocation)
            })
            .unwrap_or(self.config.fuel_per_invocation);

        self.plugins.insert(
            manifest.plugin_id.clone(),
            RegisteredPlugin {
                manifest,
                module,
                enabled: false,
                max_memory_bytes,
                max_input_bytes,
                max_output_bytes,
                fuel_per_invocation,
            },
        );
        Ok(())
    }

    /// Loads exactly the two caller-selected files and registers them as one
    /// plugin. Both flat [`PluginManifest`] files and full P18 package
    /// manifests are accepted. Package manifests are verified for digest,
    /// signature, and the default trust policy before registration; flat
    /// manifests retain the pre-P18 validation behavior.
    ///
    /// No directory enumeration or background discovery is performed. Both
    /// files are size-checked before allocation and read with a one-byte-over
    /// limit cap to handle concurrent file growth.
    pub fn register_package(
        &mut self,
        manifest_path: impl AsRef<Path>,
        module_path: impl AsRef<Path>,
    ) -> Result<(), PluginError> {
        let manifest_path = manifest_path.as_ref();
        let manifest_bytes =
            read_bounded_file(manifest_path, self.config.max_manifest_bytes, "manifest")?;

        // Full package manifests carry author/digest/signature fields. Try
        // them first so installed examples and packages are verified with the
        // package trust policy instead of being rejected as unknown fields.
        if let Ok(package_manifest) =
            serde_json::from_slice::<PluginPackageManifest>(&manifest_bytes)
        {
            let module_bytes =
                read_bounded_file(module_path.as_ref(), self.config.max_module_bytes, "module")?;
            package::verify_package(
                &package_manifest,
                &module_bytes,
                &PluginInstallPolicy::default(),
            )
            .map_err(|error| {
                PluginError::InvalidManifest(format!("package validation failed: {error}"))
            })?;
            return self.register_with_package_limits(
                package_manifest.to_plugin_manifest(),
                &module_bytes,
                Some(&package_manifest.resource_limits),
            );
        }

        let manifest: PluginManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|error| PluginError::InvalidManifest(error.to_string()))?;
        manifest.validate()?;

        let module_bytes =
            read_bounded_file(module_path.as_ref(), self.config.max_module_bytes, "module")?;
        self.register(manifest, &module_bytes)
    }

    /// Removes a registered plugin from the in-memory registry. Persisted
    /// package state is managed separately by `PluginPackageManager`.
    pub fn unregister(&mut self, plugin_id: &str) -> Option<PluginManifest> {
        self.plugins.remove(plugin_id).map(|plugin| plugin.manifest)
    }

    /// Returns whether a plugin ID is currently registered in memory.
    pub fn is_registered(&self, plugin_id: &str) -> bool {
        self.plugins.contains_key(plugin_id)
    }

    /// Enables or disables one registered plugin.
    pub fn set_enabled(&mut self, plugin_id: &str, enabled: bool) -> Result<(), PluginError> {
        let plugin = self
            .plugins
            .get_mut(plugin_id)
            .ok_or_else(|| PluginError::UnknownPlugin(plugin_id.into()))?;
        plugin.enabled = enabled;
        Ok(())
    }

    /// Returns plugin metadata and enabled state, ordered by plugin ID.
    pub fn statuses(&self) -> Vec<PluginStatus> {
        self.plugins
            .values()
            .map(|plugin| PluginStatus {
                manifest: plugin.manifest.clone(),
                enabled: plugin.enabled,
            })
            .collect()
    }

    /// Runs one enabled rule extension with a JSON input snapshot.
    pub fn run_rule(
        &self,
        plugin_id: &str,
        input: &Value,
    ) -> Result<PluginInvocationSuccess, PluginError> {
        let (abi_version, output_bytes, fuel_remaining) = self.invoke_json(
            plugin_id,
            PluginCapability::RuleExtension,
            "tracelens_run_rule",
            input,
        )?;
        let output: RuleExtensionOutput = serde_json::from_slice(&output_bytes)
            .map_err(|error| PluginError::InvalidOutput(error.to_string()))?;
        validate_output(&output)?;
        Ok(PluginInvocationSuccess {
            plugin_id: plugin_id.into(),
            abi_version,
            output,
            fuel_remaining,
        })
    }

    /// Runs one enabled data-parser extension on a host-supplied JSON value.
    /// Parser plugins do not receive ETW handles or collect events themselves.
    pub fn run_data_parser(
        &self,
        plugin_id: &str,
        input: &Value,
    ) -> Result<DataParserInvocationSuccess, PluginError> {
        let (abi_version, output_bytes, fuel_remaining) = self.invoke_json(
            plugin_id,
            PluginCapability::DataParser,
            "tracelens_parse_data",
            input,
        )?;
        let output: DataParserOutput = serde_json::from_slice(&output_bytes)
            .map_err(|error| PluginError::InvalidOutput(error.to_string()))?;
        validate_data_parser_output(&output)?;
        Ok(DataParserInvocationSuccess {
            plugin_id: plugin_id.into(),
            abi_version,
            output,
            fuel_remaining,
        })
    }

    /// Runs every enabled data-parser extension independently. A failure from
    /// one parser is returned with that parser's result and does not prevent
    /// later parsers from processing the same host-supplied JSON value.
    pub fn run_enabled_data_parsers(
        &self,
        input: &Value,
    ) -> Vec<(String, Result<DataParserInvocationSuccess, PluginError>)> {
        self.plugins
            .iter()
            .filter(|(_, plugin)| {
                plugin.enabled
                    && plugin
                        .manifest
                        .capabilities
                        .contains(&PluginCapability::DataParser)
            })
            .map(|(plugin_id, _)| (plugin_id.clone(), self.run_data_parser(plugin_id, input)))
            .collect()
    }

    fn invoke_json(
        &self,
        plugin_id: &str,
        capability: PluginCapability,
        export_name: &'static str,
        input: &Value,
    ) -> Result<(PluginAbiVersion, Vec<u8>, u64), PluginError> {
        let plugin = self
            .plugins
            .get(plugin_id)
            .ok_or_else(|| PluginError::UnknownPlugin(plugin_id.into()))?;
        if !plugin.enabled {
            return Err(PluginError::DisabledPlugin(plugin_id.into()));
        }
        if !plugin.manifest.capabilities.contains(&capability) {
            return Err(PluginError::MissingCapability {
                plugin_id: plugin_id.into(),
                capability,
            });
        }

        let input_bytes = serialize_bounded_input(input, plugin.max_input_bytes)?;
        // Reserve as much output space as the module's effective memory
        // ceiling can accommodate after the input. Modules or packages may
        // declare a smaller maximum than the host budget (the official smoke
        // packages declare 1 MiB total), so the guest capacity is clamped.
        let available_output_bytes = plugin
            .max_memory_bytes
            .checked_sub(input_bytes.len())
            .ok_or_else(|| {
                PluginError::ResourceLimit("input exceeds plugin memory budget".into())
            })?;
        let output_capacity_bytes = plugin.max_output_bytes.min(available_output_bytes);
        let transfer_len = input_bytes
            .len()
            .checked_add(output_capacity_bytes)
            .ok_or_else(|| PluginError::ResourceLimit("input/output size overflow".into()))?;
        if transfer_len > self.config.max_memory_bytes || transfer_len > plugin.max_memory_bytes {
            return Err(PluginError::ResourceLimit(
                "input and output buffers exceed the memory budget".into(),
            ));
        }

        let limits = StoreLimitsBuilder::new()
            .memory_size(plugin.max_memory_bytes)
            .table_elements(self.config.max_table_elements)
            .instances(1)
            .tables(1)
            .memories(1)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(&self.engine, limits);
        store.limiter(|limits| limits);
        store
            .set_fuel(plugin.fuel_per_invocation)
            .map_err(wasmi_error)?;

        let linker = Linker::<StoreLimits>::new(&self.engine);
        let instance = linker
            .instantiate_and_start(&mut store, &plugin.module)
            .map_err(wasmi_error)?;
        let module_abi_func = instance
            .get_typed_func::<(), i32>(&store, "tracelens_abi_version")
            .map_err(wasmi_error)?;
        let module_abi =
            PluginAbiVersion::decode(module_abi_func.call(&mut store, ()).map_err(wasmi_error)?);
        if module_abi != plugin.manifest.abi_version {
            return Err(PluginError::AbiMismatch {
                manifest: plugin.manifest.abi_version,
                module: module_abi,
            });
        }
        validate_abi(module_abi)?;

        let memory = instance
            .get_memory(&store, "memory")
            .ok_or(PluginError::InvalidExport("memory"))?;
        ensure_memory_size(
            &memory,
            &mut store,
            transfer_len,
            self.config.max_memory_bytes,
        )?;
        memory
            .write(&mut store, 0, &input_bytes)
            .map_err(|error| PluginError::ResourceLimit(error.to_string()))?;

        let run_func = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, export_name)
            .map_err(wasmi_error)?;
        let input_len =
            i32::try_from(input_bytes.len()).map_err(|_| PluginError::InputTooLarge {
                actual: input_bytes.len(),
                maximum: i32::MAX as usize,
            })?;
        let output_capacity = i32::try_from(output_capacity_bytes).map_err(|_| {
            PluginError::InvalidConfig("output limit must fit the 32-bit ABI".into())
        })?;
        let output_ptr = input_len;
        let output_len = run_func
            .call(&mut store, (0, input_len, output_ptr, output_capacity))
            .map_err(wasmi_error)?;
        if output_len < 0 {
            return Err(PluginError::PluginRejected(output_len));
        }
        let output_len = output_len as usize;
        if output_len > output_capacity_bytes {
            return Err(PluginError::OutputTooLarge {
                actual: output_len,
                maximum: output_capacity_bytes,
            });
        }
        let mut output_bytes = vec![0; output_len];
        memory
            .read(&store, output_ptr as usize, &mut output_bytes)
            .map_err(|error| PluginError::Execution(error.to_string()))?;
        let fuel_remaining = store.get_fuel().map_err(wasmi_error)?;
        Ok((module_abi, output_bytes, fuel_remaining))
    }

    /// Runs every enabled rule extension independently. A trap or invalid
    /// output from one plugin is captured in that plugin's result and does not
    /// prevent later plugins from running.
    pub fn run_enabled_rule_plugins(
        &self,
        input: &Value,
    ) -> Vec<(String, Result<PluginInvocationSuccess, PluginError>)> {
        self.plugins
            .iter()
            .filter(|(_, plugin)| {
                plugin.enabled
                    && plugin
                        .manifest
                        .capabilities
                        .contains(&PluginCapability::RuleExtension)
            })
            .map(|(plugin_id, _)| (plugin_id.clone(), self.run_rule(plugin_id, input)))
            .collect()
    }
}

struct BoundedJsonWriter {
    bytes: Vec<u8>,
    maximum: usize,
    rejected_size: Option<usize>,
}

impl Write for BoundedJsonWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let attempted = self.bytes.len().saturating_add(bytes.len());
        if attempted > self.maximum {
            self.rejected_size = Some(attempted);
            return Err(io::Error::other(
                "plugin input exceeds configured size limit",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_bounded_input(input: &Value, maximum: usize) -> Result<Vec<u8>, PluginError> {
    let mut visited = 0;
    validate_input_structure(input, 0, maximum, &mut visited)?;
    let mut writer = BoundedJsonWriter {
        bytes: Vec::with_capacity(maximum.min(4_096)),
        maximum,
        rejected_size: None,
    };
    if let Err(error) = serde_json::to_writer(&mut writer, input) {
        if let Some(actual) = writer.rejected_size {
            return Err(PluginError::InputTooLarge { actual, maximum });
        }
        return Err(PluginError::InvalidInput(error.to_string()));
    }
    Ok(writer.bytes)
}

fn validate_input_structure(
    input: &Value,
    depth: usize,
    maximum_bytes: usize,
    visited: &mut usize,
) -> Result<(), PluginError> {
    if depth > MAX_INPUT_JSON_DEPTH {
        return Err(PluginError::InvalidInput(format!(
            "JSON nesting exceeds {MAX_INPUT_JSON_DEPTH} levels"
        )));
    }
    *visited = visited.saturating_add(1);
    // Each JSON value needs at least one byte, so this is a conservative
    // early rejection before recursive validation or serialization can walk
    // more values than the input transfer budget permits.
    if *visited > maximum_bytes {
        return Err(PluginError::InputTooLarge {
            actual: *visited,
            maximum: maximum_bytes,
        });
    }
    match input {
        Value::Array(values) => {
            if values.len() > maximum_bytes {
                return Err(PluginError::InputTooLarge {
                    actual: values.len(),
                    maximum: maximum_bytes,
                });
            }
            for value in values {
                validate_input_structure(value, depth + 1, maximum_bytes, visited)?;
            }
        }
        Value::Object(values) => {
            if values.len() > maximum_bytes {
                return Err(PluginError::InputTooLarge {
                    actual: values.len(),
                    maximum: maximum_bytes,
                });
            }
            for (name, value) in values {
                if name.len() > maximum_bytes {
                    return Err(PluginError::InputTooLarge {
                        actual: name.len(),
                        maximum: maximum_bytes,
                    });
                }
                validate_input_structure(value, depth + 1, maximum_bytes, visited)?;
            }
        }
        Value::String(value) if value.len() > maximum_bytes => {
            return Err(PluginError::InputTooLarge {
                actual: value.len(),
                maximum: maximum_bytes,
            });
        }
        _ => {}
    }
    Ok(())
}

fn validate_abi(requested: PluginAbiVersion) -> Result<(), PluginError> {
    if requested.major != HOST_PLUGIN_ABI.major || requested.minor > HOST_PLUGIN_ABI.minor {
        return Err(PluginError::IncompatibleAbi {
            requested,
            supported: HOST_PLUGIN_ABI,
        });
    }
    Ok(())
}

fn read_bounded_file(
    path: &Path,
    maximum: usize,
    kind: &'static str,
) -> Result<Vec<u8>, PluginError> {
    let path_text = path.display().to_string();
    let file = File::open(path).map_err(|error| PluginError::PackageRead {
        path: path_text.clone(),
        message: error.to_string(),
    })?;
    let metadata = file.metadata().map_err(|error| PluginError::PackageRead {
        path: path_text.clone(),
        message: error.to_string(),
    })?;
    if metadata.len() > maximum as u64 {
        return Err(PluginError::PackageFileTooLarge {
            kind,
            actual: usize::try_from(metadata.len()).unwrap_or(usize::MAX),
            maximum,
        });
    }

    let read_limit = u64::try_from(maximum).unwrap_or(u64::MAX).saturating_add(1);
    let mut capped_file = file.take(read_limit);
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(maximum));
    capped_file
        .read_to_end(&mut bytes)
        .map_err(|error| PluginError::PackageRead {
            path: path_text,
            message: error.to_string(),
        })?;
    if bytes.len() > maximum {
        return Err(PluginError::PackageFileTooLarge {
            kind,
            actual: bytes.len(),
            maximum,
        });
    }
    Ok(bytes)
}

fn require_function_export(
    module: &Module,
    name: &'static str,
    expected: &FuncType,
) -> Result<(), PluginError> {
    match module.get_export(name) {
        Some(ExternType::Func(actual)) if actual == *expected => Ok(()),
        _ => Err(PluginError::InvalidExport(name)),
    }
}

fn ensure_memory_size(
    memory: &Memory,
    store: &mut Store<StoreLimits>,
    needed: usize,
    maximum: usize,
) -> Result<(), PluginError> {
    if needed > maximum {
        return Err(PluginError::ResourceLimit(
            "requested memory exceeds configured limit".into(),
        ));
    }
    let current = memory.data_size(&*store);
    if current >= needed {
        return Ok(());
    }
    let missing = needed - current;
    let pages = missing.div_ceil(WASM_PAGE_BYTES);
    memory
        .grow(&mut *store, pages as u64)
        .map_err(|error| PluginError::ResourceLimit(error.to_string()))?;
    Ok(())
}

fn wasmi_error(error: WasmiError) -> PluginError {
    if error.as_trap_code() == Some(TrapCode::OutOfFuel) {
        PluginError::FuelExhausted
    } else {
        PluginError::Execution(error.to_string())
    }
}

fn validate_output(output: &RuleExtensionOutput) -> Result<(), PluginError> {
    if output.findings.len() > MAX_FINDINGS {
        return Err(PluginError::InvalidOutput(format!(
            "finding count exceeds {MAX_FINDINGS}"
        )));
    }
    for finding in &output.findings {
        if finding.rule_id.trim().is_empty() || finding.rule_id.len() > 256 {
            return Err(PluginError::InvalidOutput(
                "finding rule_id must be non-empty and at most 256 bytes".into(),
            ));
        }
        if finding.summary.trim().is_empty() || finding.summary.len() > 4_096 {
            return Err(PluginError::InvalidOutput(
                "finding summary must be non-empty and at most 4096 bytes".into(),
            ));
        }
        if finding.evidence_references.len() > 256
            || finding
                .evidence_references
                .iter()
                .any(|reference| reference.is_empty() || reference.len() > 512)
        {
            return Err(PluginError::InvalidOutput(
                "evidence references must be non-empty, at most 512 bytes each, and no more than 256 per finding".into(),
            ));
        }
    }
    Ok(())
}

fn validate_data_parser_output(output: &DataParserOutput) -> Result<(), PluginError> {
    if output.records.len() > MAX_PARSED_RECORDS {
        return Err(PluginError::InvalidOutput(format!(
            "parsed record count exceeds {MAX_PARSED_RECORDS}"
        )));
    }
    for record in &output.records {
        if record.record_type.trim().is_empty() || record.record_type.len() > 256 {
            return Err(PluginError::InvalidOutput(
                "record_type must be non-empty and at most 256 bytes".into(),
            ));
        }
        if record.fields.len() > MAX_PARSED_FIELDS_PER_RECORD
            || record
                .fields
                .iter()
                .any(|(name, _)| name.trim().is_empty() || name.len() > 256)
        {
            return Err(PluginError::InvalidOutput(format!(
                "each record must have at most {MAX_PARSED_FIELDS_PER_RECORD} fields with non-empty names no longer than 256 bytes"
            )));
        }
        if record.evidence_references.len() > 256
            || record
                .evidence_references
                .iter()
                .any(|reference| reference.is_empty() || reference.len() > 512)
        {
            return Err(PluginError::InvalidOutput(
                "evidence references must be non-empty, at most 512 bytes each, and no more than 256 per record".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn manifest(plugin_id: &str) -> PluginManifest {
        PluginManifest {
            plugin_id: plugin_id.into(),
            name: format!("Plugin {plugin_id}"),
            description: "test extension".into(),
            version: PluginVersion {
                major: 1,
                minor: 0,
                patch: 0,
            },
            abi_version: HOST_PLUGIN_ABI,
            capabilities: vec![PluginCapability::RuleExtension],
        }
    }

    fn rule_module(output: &str, abi: PluginAbiVersion) -> Vec<u8> {
        let output_bytes = output.as_bytes();
        let stores = output_bytes
            .iter()
            .enumerate()
            .map(|(offset, byte)| {
                format!("local.get $out i32.const {offset} i32.add i32.const {byte} i32.store8")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let wasm = format!(
            r#"(module
                (memory (export "memory") 1 256)
                (func (export "tracelens_abi_version") (result i32)
                    i32.const {})
                (func (export "tracelens_run_rule")
                    (param $input i32) (param $input_len i32)
                    (param $out i32) (param $out_capacity i32) (result i32)
                    {stores}
                    i32.const {})
            )"#,
            abi.encode(),
            output_bytes.len()
        );
        wat::parse_str(&wasm).expect("test module WAT should parse")
    }

    fn parser_manifest(plugin_id: &str) -> PluginManifest {
        let mut plugin_manifest = manifest(plugin_id);
        plugin_manifest.capabilities = vec![PluginCapability::DataParser];
        plugin_manifest
    }

    fn parser_module(output: &str, abi: PluginAbiVersion) -> Vec<u8> {
        let output_bytes = output.as_bytes();
        let stores = output_bytes
            .iter()
            .enumerate()
            .map(|(offset, byte)| {
                format!("local.get $out i32.const {offset} i32.add i32.const {byte} i32.store8")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let wasm = format!(
            r#"(module
                (memory (export "memory") 1 256)
                (func (export "tracelens_abi_version") (result i32)
                    i32.const {})
                (func (export "tracelens_parse_data")
                    (param $input i32) (param $input_len i32)
                    (param $out i32) (param $out_capacity i32) (result i32)
                    {stores}
                    i32.const {})
            )"#,
            abi.encode(),
            output_bytes.len()
        );
        wat::parse_str(&wasm).expect("test parser module WAT should parse")
    }

    fn register_enabled_parser(
        registry: &mut PluginRegistry,
        plugin_id: &str,
        module: &[u8],
    ) -> Result<(), PluginError> {
        registry.register(parser_manifest(plugin_id), module)?;
        registry.set_enabled(plugin_id, true)
    }

    fn register_enabled(
        registry: &mut PluginRegistry,
        plugin_id: &str,
        module: &[u8],
    ) -> Result<(), PluginError> {
        registry.register(manifest(plugin_id), module)?;
        registry.set_enabled(plugin_id, true)
    }

    #[test]
    fn validates_manifest_and_abi_versions() {
        let mut valid = manifest("example.plugin-1");
        assert!(valid.validate().is_ok());

        valid.plugin_id = "Invalid ID".into();
        assert!(matches!(
            valid.validate(),
            Err(PluginError::InvalidManifest(_))
        ));

        let mut future = manifest("future");
        future.abi_version.minor = HOST_PLUGIN_ABI.minor + 1;
        assert!(matches!(
            future.validate(),
            Err(PluginError::IncompatibleAbi { .. })
        ));
    }

    #[test]
    fn registers_and_runs_a_rule_extension() {
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        let output = r#"{"findings":[{"rule_id":"cpu.high","summary":"CPU threshold exceeded","severity":"warning","evidence_references":["event:42"]}]}"#;
        register_enabled(
            &mut registry,
            "cpu-rule",
            &rule_module(output, HOST_PLUGIN_ABI),
        )
        .unwrap();

        let success = registry
            .run_rule("cpu-rule", &json!({"sample": 7}))
            .unwrap();
        assert_eq!(success.output.findings.len(), 1);
        assert_eq!(success.output.findings[0].rule_id, "cpu.high");
        assert_eq!(success.abi_version, HOST_PLUGIN_ABI);
        assert!(success.fuel_remaining < PluginRuntimeConfig::default().fuel_per_invocation);
    }

    #[test]
    fn rejects_malformed_module_and_incompatible_module_abi() {
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        assert!(matches!(
            registry.register(manifest("broken"), b"not wasm"),
            Err(PluginError::MalformedModule(_))
        ));

        let module_abi = PluginAbiVersion { major: 2, minor: 0 };
        register_enabled(
            &mut registry,
            "wrong-abi",
            &rule_module(r#"{"findings":[]}"#, module_abi),
        )
        .unwrap();
        assert!(matches!(
            registry.run_rule("wrong-abi", &json!({})),
            Err(PluginError::AbiMismatch { .. })
        ));
    }

    #[test]
    fn rejects_imports_and_disabled_plugins() {
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        let importing_module = br#"(module
            (import "wasi_snapshot_preview1" "proc_exit" (func))
            (memory (export "memory") 1 1)
            (func (export "tracelens_abi_version") (result i32) i32.const 65536)
            (func (export "tracelens_run_rule") (param i32 i32 i32 i32) (result i32) i32.const 0)
        )"#;
        let importing_module =
            wat::parse_str(std::str::from_utf8(importing_module).unwrap()).unwrap();
        assert!(matches!(
            registry.register(manifest("importer"), &importing_module),
            Err(PluginError::ImportsDenied(_))
        ));

        registry
            .register(
                manifest("disabled"),
                &rule_module(r#"{"findings":[]}"#, HOST_PLUGIN_ABI),
            )
            .unwrap();
        assert!(matches!(
            registry.run_rule("disabled", &json!({})),
            Err(PluginError::DisabledPlugin(_))
        ));
    }

    #[test]
    fn enforces_initial_memory_and_fuel_limits() {
        let config = PluginRuntimeConfig {
            max_memory_bytes: WASM_PAGE_BYTES,
            max_input_bytes: 16,
            max_output_bytes: 1,
            fuel_per_invocation: 1_000,
            ..PluginRuntimeConfig::default()
        };
        let mut registry = PluginRegistry::new(config).unwrap();
        let too_large = br#"(module
            (memory (export "memory") 2 2)
            (func (export "tracelens_abi_version") (result i32) i32.const 65536)
            (func (export "tracelens_run_rule") (param i32 i32 i32 i32) (result i32) i32.const 0)
        )"#;
        let too_large = wat::parse_str(std::str::from_utf8(too_large).unwrap()).unwrap();
        assert!(matches!(
            registry.register(manifest("large-memory"), &too_large),
            Err(PluginError::InitialMemoryTooLarge { .. })
        ));

        let looping = br#"(module
            (memory (export "memory") 1 1)
            (func (export "tracelens_abi_version") (result i32) i32.const 65536)
            (func (export "tracelens_run_rule") (param i32 i32 i32 i32) (result i32)
                (loop $forever (br $forever))
                unreachable)
        )"#;
        let looping = wat::parse_str(std::str::from_utf8(looping).unwrap()).unwrap();
        register_enabled(&mut registry, "loop", &looping).unwrap();
        assert_eq!(
            registry.run_rule("loop", &json!({})).unwrap_err(),
            PluginError::FuelExhausted
        );
    }

    #[test]
    fn traps_are_isolated_between_enabled_plugins() {
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        let trap = br#"(module
            (memory (export "memory") 1 1)
            (func (export "tracelens_abi_version") (result i32) i32.const 65536)
            (func (export "tracelens_run_rule") (param i32 i32 i32 i32) (result i32) unreachable)
        )"#;
        let trap = wat::parse_str(std::str::from_utf8(trap).unwrap()).unwrap();
        register_enabled(&mut registry, "bad", &trap).unwrap();
        register_enabled(
            &mut registry,
            "good",
            &rule_module(r#"{"findings":[]}"#, HOST_PLUGIN_ABI),
        )
        .unwrap();

        let results = registry.run_enabled_rule_plugins(&json!({}));
        assert_eq!(results.len(), 2);
        assert!(results[0].1.is_err());
        assert!(results[1].1.is_ok());
    }

    #[test]
    fn rejects_invalid_json_input_and_unknown_plugin() {
        let registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        assert!(matches!(
            registry.run_rule("missing", &json!({})),
            Err(PluginError::UnknownPlugin(_))
        ));
        let too_large = PluginRuntimeConfig {
            max_input_bytes: 1,
            max_output_bytes: 1,
            max_memory_bytes: WASM_PAGE_BYTES,
            ..PluginRuntimeConfig::default()
        };
        let mut registry = PluginRegistry::new(too_large).unwrap();
        register_enabled(
            &mut registry,
            "bounded",
            &rule_module(r#"{"findings":[]}"#, HOST_PLUGIN_ABI),
        )
        .unwrap();
        assert!(matches!(
            registry.run_rule("bounded", &json!({"long": true})),
            Err(PluginError::InputTooLarge { .. })
        ));
    }

    #[test]
    fn loads_caller_selected_package_and_round_trips_ui_status() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "tracelens-plugin-package-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let manifest_path = directory.join("manifest.json");
        let module_path = directory.join("module.wasm");
        let serialized_manifest = serde_json::to_vec(&manifest("package-test")).unwrap();
        std::fs::write(&manifest_path, serialized_manifest).unwrap();
        std::fs::write(
            &module_path,
            rule_module(r#"{"findings":[]}"#, HOST_PLUGIN_ABI),
        )
        .unwrap();

        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        registry
            .register_package(&manifest_path, &module_path)
            .unwrap();
        let status = registry.statuses().pop().unwrap();
        assert!(!status.enabled);
        assert_eq!(status.manifest.plugin_id, "package-test");

        let encoded_status = serde_json::to_vec(&status).unwrap();
        let decoded_status: PluginStatus = serde_json::from_slice(&encoded_status).unwrap();
        assert_eq!(decoded_status, status);

        std::fs::remove_file(manifest_path).unwrap();
        std::fs::remove_file(module_path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn rejects_oversized_package_file_before_wasm_validation() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "tracelens-plugin-limit-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let manifest_path = directory.join("manifest.json");
        let module_path = directory.join("module.wasm");
        std::fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest("oversized")).unwrap(),
        )
        .unwrap();
        std::fs::write(&module_path, vec![0; 33]).unwrap();

        let config = PluginRuntimeConfig {
            max_module_bytes: 32,
            ..PluginRuntimeConfig::default()
        };
        let mut registry = PluginRegistry::new(config).unwrap();
        assert!(matches!(
            registry.register_package(&manifest_path, &module_path),
            Err(PluginError::PackageFileTooLarge { kind: "module", .. })
        ));

        std::fs::remove_file(manifest_path).unwrap();
        std::fs::remove_file(module_path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn registers_and_runs_parser_only_module_with_host_supplied_json() {
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        let output = r#"{"records":[{"record_type":"tcp_event","fields":{"local_port":443,"payload_hex":"010203"},"evidence_references":["event:18"]}]}"#;
        registry
            .register(
                parser_manifest("tcp-parser"),
                &parser_module(output, HOST_PLUGIN_ABI),
            )
            .unwrap();
        registry.set_enabled("tcp-parser", true).unwrap();

        let invocation = registry
            .run_data_parser("tcp-parser", &json!({"payload_hex": "010203"}))
            .unwrap();
        assert_eq!(invocation.output.records.len(), 1);
        assert_eq!(invocation.output.records[0].record_type, "tcp_event");
        assert_eq!(
            invocation.output.records[0].fields["payload_hex"],
            json!("010203")
        );
        assert_eq!(
            invocation.output.records[0].evidence_references,
            ["event:18"]
        );
        assert_eq!(invocation.abi_version, HOST_PLUGIN_ABI);
    }

    #[test]
    fn enforces_data_parser_capability_and_input_limit() {
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        register_enabled(
            &mut registry,
            "rule-only",
            &rule_module(r#"{"findings":[]}"#, HOST_PLUGIN_ABI),
        )
        .unwrap();
        assert_eq!(
            registry
                .run_data_parser("rule-only", &json!({}))
                .unwrap_err(),
            PluginError::MissingCapability {
                plugin_id: "rule-only".into(),
                capability: PluginCapability::DataParser,
            }
        );

        let config = PluginRuntimeConfig {
            max_input_bytes: 1,
            max_output_bytes: 1,
            max_memory_bytes: WASM_PAGE_BYTES,
            ..PluginRuntimeConfig::default()
        };
        let mut bounded_registry = PluginRegistry::new(config).unwrap();
        register_enabled_parser(
            &mut bounded_registry,
            "bounded-parser",
            &parser_module(r#"{"records":[]}"#, HOST_PLUGIN_ABI),
        )
        .unwrap();
        assert!(matches!(
            bounded_registry.run_data_parser("bounded-parser", &json!({})),
            Err(PluginError::InputTooLarge { .. })
        ));
    }

    #[test]
    fn parser_failure_is_isolated_from_other_enabled_parsers() {
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        let trap = br#"(module
            (memory (export "memory") 1 1)
            (func (export "tracelens_abi_version") (result i32) i32.const 65536)
            (func (export "tracelens_parse_data") (param i32 i32 i32 i32) (result i32) unreachable)
        )"#;
        let trap = wat::parse_str(std::str::from_utf8(trap).unwrap()).unwrap();
        register_enabled_parser(&mut registry, "broken-parser", &trap).unwrap();
        register_enabled_parser(
            &mut registry,
            "working-parser",
            &parser_module(r#"{"records":[]}"#, HOST_PLUGIN_ABI),
        )
        .unwrap();

        let results = registry.run_enabled_data_parsers(&json!({"payload_hex": "00"}));
        assert_eq!(results.len(), 2);
        assert!(results[0].1.is_err());
        assert!(results[1].1.is_ok());
    }

    #[test]
    fn caps_registered_plugin_count() {
        let config = PluginRuntimeConfig {
            max_registered_plugins: 1,
            ..PluginRuntimeConfig::default()
        };
        let mut registry = PluginRegistry::new(config).unwrap();
        let module = rule_module(r#"{"findings":[]}"#, HOST_PLUGIN_ABI);
        registry.register(manifest("first"), &module).unwrap();
        assert_eq!(
            registry.register(manifest("second"), &module),
            Err(PluginError::RegistryFull { maximum: 1 })
        );
    }

    #[test]
    fn failed_load_does_not_consume_registry_capacity_or_replace_a_plugin() {
        let config = PluginRuntimeConfig {
            max_registered_plugins: 1,
            ..PluginRuntimeConfig::default()
        };
        let mut registry = PluginRegistry::new(config).unwrap();
        assert!(matches!(
            registry.register(manifest("broken"), b"not a WebAssembly module"),
            Err(PluginError::MalformedModule(_))
        ));
        let module = rule_module(r#"{"findings":[]}"#, HOST_PLUGIN_ABI);
        register_enabled(&mut registry, "healthy", &module).unwrap();
        assert_eq!(
            registry.register(manifest("healthy"), b"also invalid"),
            Err(PluginError::DuplicatePlugin("healthy".into()))
        );
        assert!(registry.run_rule("healthy", &json!({})).is_ok());
        assert_eq!(registry.statuses().len(), 1);
    }

    #[test]
    fn rejects_all_host_import_kinds() {
        let import_declarations = [
            (
                r#"(import "host" "function" (func))"#,
                r#"(memory (export "memory") 1 1)"#,
            ),
            (
                r#"(import "host" "global" (global i32))"#,
                r#"(memory (export "memory") 1 1)"#,
            ),
            (
                r#"(import "host" "table" (table 1 funcref))"#,
                r#"(memory (export "memory") 1 1)"#,
            ),
            (
                r#"(import "host" "memory" (memory 1 1))"#,
                r#"(export "memory" (memory 0))"#,
            ),
        ];
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        for (import, memory) in import_declarations {
            let module = wat::parse_str(format!(
                r#"(module
                    {import}
                    {memory}
                    (func (export "tracelens_abi_version") (result i32) i32.const 65536)
                    (func (export "tracelens_run_rule") (param i32 i32 i32 i32) (result i32)
                        i32.const 0))"#
            ))
            .unwrap();
            assert!(matches!(
                registry.register(manifest("imports"), &module),
                Err(PluginError::ImportsDenied(_))
            ));
        }
        assert!(registry.statuses().is_empty());
    }

    #[test]
    fn guest_memory_growth_is_limited_for_rules_and_parsers() {
        let config = PluginRuntimeConfig {
            max_memory_bytes: WASM_PAGE_BYTES,
            max_input_bytes: 64,
            max_output_bytes: 64,
            ..PluginRuntimeConfig::default()
        };
        let mut registry = PluginRegistry::new(config).unwrap();
        for (plugin_id, export, is_parser) in [
            ("growing-rule", "tracelens_run_rule", false),
            ("growing-parser", "tracelens_parse_data", true),
        ] {
            let module = wat::parse_str(format!(
                r#"(module
                    (memory (export "memory") 1 4)
                    (func (export "tracelens_abi_version") (result i32) i32.const 65536)
                    (func (export "{export}") (param i32 i32 i32 i32) (result i32)
                        i32.const 1 memory.grow drop i32.const 0))"#
            ))
            .unwrap();
            if is_parser {
                register_enabled_parser(&mut registry, plugin_id, &module).unwrap();
                assert!(matches!(
                    registry.run_data_parser(plugin_id, &json!({})),
                    Err(PluginError::Execution(_))
                ));
            } else {
                register_enabled(&mut registry, plugin_id, &module).unwrap();
                assert!(matches!(
                    registry.run_rule(plugin_id, &json!({})),
                    Err(PluginError::Execution(_))
                ));
            }
        }
    }

    #[test]
    fn rejects_output_length_beyond_capacity_for_rules_and_parsers() {
        let config = PluginRuntimeConfig {
            max_output_bytes: 8,
            ..PluginRuntimeConfig::default()
        };
        let mut registry = PluginRegistry::new(config).unwrap();
        for (plugin_id, export, is_parser) in [
            ("oversized-rule", "tracelens_run_rule", false),
            ("oversized-parser", "tracelens_parse_data", true),
        ] {
            let module = wat::parse_str(format!(
                r#"(module
                    (memory (export "memory") 1 256)
                    (func (export "tracelens_abi_version") (result i32) i32.const 65536)
                    (func (export "{export}") (param i32 i32 i32 i32) (result i32)
                        i32.const 9))"#
            ))
            .unwrap();
            let error = if is_parser {
                register_enabled_parser(&mut registry, plugin_id, &module).unwrap();
                registry.run_data_parser(plugin_id, &json!({})).unwrap_err()
            } else {
                register_enabled(&mut registry, plugin_id, &module).unwrap();
                registry.run_rule(plugin_id, &json!({})).unwrap_err()
            };
            assert_eq!(
                error,
                PluginError::OutputTooLarge {
                    actual: 9,
                    maximum: 8,
                }
            );
        }
    }

    #[test]
    fn execution_lists_only_include_the_requested_capability() {
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        register_enabled(
            &mut registry,
            "rule-only",
            &rule_module(r#"{"findings":[]}"#, HOST_PLUGIN_ABI),
        )
        .unwrap();
        register_enabled_parser(
            &mut registry,
            "parser-only",
            &parser_module(r#"{"records":[]}"#, HOST_PLUGIN_ABI),
        )
        .unwrap();

        let rules = registry.run_enabled_rule_plugins(&json!({}));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].0, "rule-only");
        assert!(rules[0].1.is_ok());
        let parsers = registry.run_enabled_data_parsers(&json!({}));
        assert_eq!(parsers.len(), 1);
        assert_eq!(parsers[0].0, "parser-only");
        assert!(parsers[0].1.is_ok());
    }

    #[test]
    fn bounded_json_writer_limits_escaped_input_and_nesting() {
        assert!(matches!(
            serialize_bounded_input(&json!("\n\n\n\n"), 8),
            Err(PluginError::InputTooLarge { maximum: 8, .. })
        ));
        let mut nested = Value::Null;
        for _ in 0..=MAX_INPUT_JSON_DEPTH {
            nested = Value::Array(vec![nested]);
        }
        assert!(matches!(
            serialize_bounded_input(&nested, 1_024),
            Err(PluginError::InvalidInput(_))
        ));
        assert_eq!(
            serialize_bounded_input(&json!({"key": [1, 2]}), 128).unwrap(),
            br#"{"key":[1,2]}"#
        );
    }

    #[test]
    fn accepts_small_stack_budget_without_panicking() {
        let config = PluginRuntimeConfig {
            max_stack_bytes: 64,
            ..PluginRuntimeConfig::default()
        };
        assert!(PluginRegistry::new(config).is_ok());
    }
}
