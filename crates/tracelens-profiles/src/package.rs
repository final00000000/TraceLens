//! Signed package installation and persisted lifecycle state for WASM plugins.
//!
//! A TraceLens plugin package is a directory containing exactly the files the
//! host needs to validate and install:
//!
//! * `manifest.json` containing [`PluginPackageManifest`]
//! * `plugin.wasm` containing the core WASM module
//!
//! Installation is deliberately separate from execution. The package manager
//! validates size, ABI, digest, Ed25519 signature policy, and declared
//! permissions before writing the exact validated bytes into its private
//! versioned store. It never enables or executes a third-party plugin
//! implicitly. Stored packages are re-verified before they are loaded into a
//! registry.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    PluginError, PluginManifest, PluginRegistry, PluginRuntimeConfig, PluginVersion,
    validate_plugin_id,
};

const MAX_PACKAGE_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_MODULE_BYTES: usize = 64 * 1024 * 1024;
const MAX_AUTHOR_BYTES: usize = 256;
const MAX_DESCRIPTION_BYTES: usize = 8 * 1024;
const MAX_PERMISSION_COUNT: usize = 32;
const MAX_TRACELENS_VERSION_BYTES: usize = 64;
const MAX_DIGEST_BYTES: usize = 64;
const HOST_TRACELENS_VERSION: (u16, u16, u16) = parse_version_const(env!("CARGO_PKG_VERSION"));

/// Public key of the TraceLens official example packages shipped under
/// `examples/plugins/official`. It is the default trusted signing key; an
/// explicit policy can add or replace trust anchors for a private deployment.
pub const OFFICIAL_SIGNING_KEY: &str =
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

static STATE_LOCK: Mutex<()> = Mutex::new(());
static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn lock_state() -> MutexGuard<'static, ()> {
    STATE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn unique_name(prefix: &str) -> String {
    let counter = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{counter}", std::process::id())
}

/// Package permissions are declarations for future host capabilities. The
/// current core ABI grants no host imports, so declaring one never grants it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginPermission {
    ReadEvents,
    ReadMetrics,
    ReadProcesses,
    ReadFiles,
    ReadNetwork,
}

/// Resource limits requested by a package. The host always applies its own
/// runtime limits and never trusts a package to raise them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct PluginPackageLimits {
    pub max_memory_bytes: usize,
    pub fuel_per_invocation: u64,
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
}

impl Default for PluginPackageLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 16 * 1024 * 1024,
            fuel_per_invocation: 5_000_000,
            max_input_bytes: 1024 * 1024,
            max_output_bytes: 1024 * 1024,
        }
    }
}

impl PluginPackageLimits {
    fn validate(&self) -> Result<(), PluginPackageError> {
        if self.max_memory_bytes == 0
            || self.fuel_per_invocation == 0
            || self.max_input_bytes == 0
            || self.max_output_bytes == 0
        {
            return Err(PluginPackageError::InvalidManifest(
                "resource limits must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

/// Manifest stored in a plugin package.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PluginPackageManifest {
    #[serde(flatten)]
    pub plugin: PluginManifest,
    pub author: String,
    #[serde(alias = "min_tracelens_version")]
    pub minimum_tracelens_version: String,
    pub permissions: Vec<PluginPermission>,
    pub resource_limits: PluginPackageLimits,
    /// Lower-case hexadecimal SHA-256 digest of `plugin.wasm`.
    pub wasm_sha256: String,
    /// Lower-case hexadecimal Ed25519 public key. Both key and signature must
    /// be present together. Unsigned packages are accepted only when the
    /// install policy explicitly permits them.
    #[serde(default)]
    pub signing_key: Option<String>,
    /// Lower-case hexadecimal Ed25519 signature over the unsigned manifest
    /// bytes produced by [`PluginPackageManifest::signing_payload`].
    #[serde(default)]
    pub signature: Option<String>,
}

impl<'de> Deserialize<'de> for PluginPackageManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Deserialize through a strict flat shape because `serde(flatten)`
        // cannot be combined with `deny_unknown_fields`.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawPackageManifest {
            plugin_id: String,
            name: String,
            description: String,
            version: PluginVersion,
            abi_version: super::PluginAbiVersion,
            capabilities: Vec<super::PluginCapability>,
            author: String,
            #[serde(alias = "min_tracelens_version")]
            minimum_tracelens_version: String,
            permissions: Vec<PluginPermission>,
            resource_limits: PluginPackageLimits,
            wasm_sha256: String,
            #[serde(default)]
            signing_key: Option<String>,
            #[serde(default)]
            signature: Option<String>,
        }
        let raw = RawPackageManifest::deserialize(deserializer)?;
        Ok(Self {
            plugin: PluginManifest {
                plugin_id: raw.plugin_id,
                name: raw.name,
                description: raw.description,
                version: raw.version,
                abi_version: raw.abi_version,
                capabilities: raw.capabilities,
            },
            author: raw.author,
            minimum_tracelens_version: raw.minimum_tracelens_version,
            permissions: raw.permissions,
            resource_limits: raw.resource_limits,
            wasm_sha256: raw.wasm_sha256,
            signing_key: raw.signing_key,
            signature: raw.signature,
        })
    }
}

impl PluginPackageManifest {
    pub fn validate(&self) -> Result<(), PluginPackageError> {
        self.plugin.validate().map_err(PluginPackageError::Plugin)?;
        if self.author.trim().is_empty() || self.author.len() > MAX_AUTHOR_BYTES {
            return Err(PluginPackageError::InvalidManifest(
                "author must be non-empty and at most 256 bytes".into(),
            ));
        }
        if self.plugin.description.len() > MAX_DESCRIPTION_BYTES {
            return Err(PluginPackageError::InvalidManifest(
                "description exceeds 8192 bytes".into(),
            ));
        }
        if self.minimum_tracelens_version.trim().is_empty()
            || self.minimum_tracelens_version.len() > MAX_TRACELENS_VERSION_BYTES
        {
            return Err(PluginPackageError::InvalidManifest(
                "min_tracelens_version is missing or too long".into(),
            ));
        }
        let Some(minimum_version) = parse_version(&self.minimum_tracelens_version) else {
            return Err(PluginPackageError::InvalidManifest(
                "min_tracelens_version must be major.minor.patch".into(),
            ));
        };
        if minimum_version > HOST_TRACELENS_VERSION {
            return Err(PluginPackageError::InvalidManifest(format!(
                "package requires TraceLens {}.{}.{} or newer; this host is {}.{}.{}",
                minimum_version.0,
                minimum_version.1,
                minimum_version.2,
                HOST_TRACELENS_VERSION.0,
                HOST_TRACELENS_VERSION.1,
                HOST_TRACELENS_VERSION.2
            )));
        }
        if self.permissions.len() > MAX_PERMISSION_COUNT {
            return Err(PluginPackageError::InvalidManifest(
                "too many declared permissions".into(),
            ));
        }
        let distinct: BTreeSet<_> = self.permissions.iter().copied().collect();
        if distinct.len() != self.permissions.len() {
            return Err(PluginPackageError::InvalidManifest(
                "permissions must not contain duplicates".into(),
            ));
        }
        self.resource_limits.validate()?;
        validate_digest(&self.wasm_sha256)?;
        match (&self.signing_key, &self.signature) {
            (Some(key), Some(signature)) => {
                if key.len() != 64 || signature.len() != 128 {
                    return Err(PluginPackageError::InvalidSignatureEncoding);
                }
                if !is_lower_hex(key) || !is_lower_hex(signature) {
                    return Err(PluginPackageError::InvalidSignatureEncoding);
                }
            }
            (None, None) => {}
            _ => {
                return Err(PluginPackageError::InvalidManifest(
                    "signing_key and signature must be provided together".into(),
                ));
            }
        }
        Ok(())
    }

    /// Serializes the manifest with its signature removed. This stable JSON
    /// payload is what package authors sign and what the installer verifies.
    pub fn signing_payload(&self) -> Result<Vec<u8>, PluginPackageError> {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        serde_json::to_vec(&unsigned)
            .map_err(|error| PluginPackageError::InvalidManifest(error.to_string()))
    }

    pub fn to_plugin_manifest(&self) -> PluginManifest {
        self.plugin.clone()
    }
}

/// Whether an installer accepts unsigned packages and which signing keys it
/// trusts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginInstallPolicy {
    /// When true, unsigned packages are rejected. Signed packages must still
    /// present a key from `trusted_signing_keys`; an empty allow-list with
    /// `require_signature` rejects every signed package as untrusted.
    pub require_signature: bool,
    /// Public keys trusted for Ed25519 signature verification. The default
    /// contains [`OFFICIAL_SIGNING_KEY`] only. An intentionally open
    /// development policy sets `require_signature` to false and leaves this
    /// set empty.
    pub trusted_signing_keys: BTreeSet<String>,
}

impl Default for PluginInstallPolicy {
    fn default() -> Self {
        Self {
            require_signature: true,
            trusted_signing_keys: BTreeSet::from([OFFICIAL_SIGNING_KEY.to_owned()]),
        }
    }
}

/// Persisted lifecycle state for an installed plugin.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginLifecycleState {
    Installed,
    Enabled,
    Disabled,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledPlugin {
    pub plugin_id: String,
    pub version: PluginVersion,
    pub install_directory: PathBuf,
    pub state: PluginLifecycleState,
    pub last_error: Option<String>,
    pub previous_versions: Vec<PluginVersion>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PluginStateFile {
    plugins: BTreeMap<String, InstalledPlugin>,
}

/// Errors from package validation and lifecycle management.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PluginPackageError {
    Plugin(PluginError),
    Io {
        operation: &'static str,
        path: PathBuf,
        message: String,
    },
    InvalidManifest(String),
    PackageTooLarge {
        kind: &'static str,
        actual: usize,
        maximum: usize,
    },
    InvalidDigest,
    IntegrityMismatch {
        expected: String,
        actual: String,
    },
    InvalidSignatureEncoding,
    SignatureRequired,
    UntrustedSigningKey(String),
    SignatureInvalid,
    UnknownPlugin(String),
    InvalidState(String),
}

impl fmt::Display for PluginPackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plugin(error) => write!(f, "plugin validation failed: {error}"),
            Self::Io {
                operation,
                path,
                message,
            } => {
                write!(f, "could not {operation} {}: {message}", path.display())
            }
            Self::InvalidManifest(message) => write!(f, "invalid package manifest: {message}"),
            Self::PackageTooLarge {
                kind,
                actual,
                maximum,
            } => write!(
                f,
                "package {kind} is {actual} bytes, exceeding the {maximum}-byte limit"
            ),
            Self::InvalidDigest => f.write_str("invalid SHA-256 digest"),
            Self::IntegrityMismatch { expected, actual } => {
                write!(f, "WASM digest mismatch, expected {expected}, got {actual}")
            }
            Self::InvalidSignatureEncoding => f.write_str("invalid Ed25519 signature encoding"),
            Self::SignatureRequired => f.write_str("a signed package is required by policy"),
            Self::UntrustedSigningKey(key) => write!(f, "untrusted package signing key {key}"),
            Self::SignatureInvalid => f.write_str("package signature verification failed"),
            Self::UnknownPlugin(id) => write!(f, "plugin {id} is not installed"),
            Self::InvalidState(message) => write!(f, "invalid plugin lifecycle state: {message}"),
        }
    }
}

impl std::error::Error for PluginPackageError {}

/// A package manager with a private versioned store and persisted state.
pub struct PluginPackageManager {
    root: PathBuf,
    state_path: PathBuf,
    policy: PluginInstallPolicy,
    state: PluginStateFile,
}

struct PreparedPackage {
    manifest: PluginPackageManifest,
    manifest_bytes: Vec<u8>,
    module: Vec<u8>,
    destination: PathBuf,
    plugin_root: PathBuf,
    record: InstalledPlugin,
}

impl PluginPackageManager {
    pub fn open(
        root: impl Into<PathBuf>,
        policy: PluginInstallPolicy,
    ) -> Result<Self, PluginPackageError> {
        let _guard = lock_state();
        let root = root.into();
        fs::create_dir_all(&root).map_err(|error| io_error("create plugin store", &root, error))?;
        let state_path = root.join("state.json");
        let mut manager = Self {
            root,
            state_path,
            policy,
            state: PluginStateFile::default(),
        };
        manager.reload_state_locked()?;
        Ok(manager)
    }

    /// Returns the latest in-memory snapshot of installed package records.
    pub fn list(&self) -> Vec<InstalledPlugin> {
        self.state.plugins.values().cloned().collect()
    }

    /// Returns one installed package record by ID.
    pub fn get(&self, plugin_id: &str) -> Option<&InstalledPlugin> {
        self.state.plugins.get(plugin_id)
    }

    /// Scans the private store for valid installed packages. Versioned
    /// packages (`root/<id>/<version>/`) are validated with the same digest,
    /// signature, trust-policy, and ABI checks as installation. When state
    /// records an active version for an ID, only that version is reported.
    /// Invalid or tampered directories are skipped without hiding valid ones.
    pub fn discover(&self) -> Result<Vec<PluginPackageManifest>, PluginPackageError> {
        let _guard = lock_state();
        let state = self.read_state_from_disk()?;
        let mut manifests = Vec::new();
        let entries = fs::read_dir(&self.root)
            .map_err(|error| io_error("read plugin store", &self.root, error))?;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => continue,
            };
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
                continue;
            };
            if name.starts_with('.') || validate_plugin_id(name).is_err() {
                continue;
            }
            if ensure_contained(&self.root, &path).is_err() {
                continue;
            }
            if path.join("manifest.json").is_file() {
                if let Ok(manifest) = self.validate_package_dir(&path)
                    && manifest.plugin.plugin_id == name
                {
                    manifests.push(manifest);
                }
                continue;
            }
            let active_version = state
                .plugins
                .get(name)
                .map(|record| version_name(record.version));
            let versions = match fs::read_dir(&path) {
                Ok(versions) => versions,
                Err(_) => continue,
            };
            for version_entry in versions {
                let Ok(version_entry) = version_entry else {
                    continue;
                };
                let version_path = version_entry.path();
                if !version_path.is_dir() {
                    continue;
                }
                let Some(version_label) = version_path.file_name().and_then(|value| value.to_str())
                else {
                    continue;
                };
                if let Some(active) = &active_version
                    && active != version_label
                {
                    continue;
                }
                if ensure_contained(&self.root, &version_path).is_err() {
                    continue;
                }
                if let Ok(manifest) = self.validate_package_dir(&version_path)
                    && manifest.plugin.plugin_id == name
                    && version_name(manifest.plugin.version) == version_label
                {
                    manifests.push(manifest);
                }
            }
        }
        manifests.sort_by(|left, right| {
            left.plugin
                .plugin_id
                .cmp(&right.plugin.plugin_id)
                .then_with(|| {
                    version_key(left.plugin.version).cmp(&version_key(right.plugin.version))
                })
        });
        Ok(manifests)
    }

    /// Validates and installs a package directory without registering or
    /// enabling it. The exact bytes that were validated are written into the
    /// store.
    pub fn install_directory(
        &mut self,
        package_dir: impl AsRef<Path>,
    ) -> Result<InstalledPlugin, PluginPackageError> {
        let _guard = lock_state();
        self.reload_state_locked()?;
        let prepared = self.prepare_package(package_dir.as_ref())?;
        self.publish_prepared(&prepared)?;
        self.commit_prepared(prepared)
    }

    /// Validates, installs, and registers a package into a registry in one
    /// transactional operation. New packages are registered disabled. If the
    /// same plugin ID is already loaded from the package store (an upgrade),
    /// the previous version is unloaded first and restored if the operation
    /// fails.
    pub fn install_and_register(
        &mut self,
        registry: &mut PluginRegistry,
        package_dir: impl AsRef<Path>,
    ) -> Result<InstalledPlugin, PluginPackageError> {
        let _guard = lock_state();
        self.reload_state_locked()?;
        let prepared = self.prepare_package(package_dir.as_ref())?;
        let id = prepared.record.plugin_id.clone();

        let registry_has_id = registry.is_registered(&id);
        let old_record = self.state.plugins.get(&id).cloned();
        if registry_has_id && old_record.is_none() {
            return Err(PluginPackageError::InvalidState(format!(
                "plugin {id} is registered directly; stop the plugin host before installing a package with the same id"
            )));
        }
        let old_enabled = registry
            .statuses()
            .into_iter()
            .find(|status| status.manifest.plugin_id == id)
            .map(|status| status.enabled);
        let upgrade_enabled = old_enabled == Some(true);

        self.publish_prepared(&prepared)?;
        if registry_has_id {
            let _ = registry.unregister(&id);
        }
        if let Err(error) = registry.register_with_package_limits(
            prepared.manifest.to_plugin_manifest(),
            &prepared.module,
            Some(&prepared.manifest.resource_limits),
        ) {
            let _ = remove_contained(&self.root, &prepared.destination);
            let _ = fs::remove_dir(&prepared.plugin_root);
            if let (Some(old), Some(enabled)) = (&old_record, old_enabled) {
                let _ = self.restore_registration(registry, old, enabled);
            }
            return Err(PluginPackageError::Plugin(error));
        }

        let mut prepared = prepared;
        if upgrade_enabled {
            if let Err(error) = registry.set_enabled(&id, true) {
                let _ = registry.unregister(&id);
                let _ = remove_contained(&self.root, &prepared.destination);
                let _ = fs::remove_dir(&prepared.plugin_root);
                if let (Some(old), Some(enabled)) = (&old_record, old_enabled) {
                    let _ = self.restore_registration(registry, old, enabled);
                }
                return Err(PluginPackageError::Plugin(error));
            }
            prepared.record.state = PluginLifecycleState::Enabled;
        }

        let previous = self
            .state
            .plugins
            .insert(id.clone(), prepared.record.clone());
        if let Err(error) = self.persist() {
            match previous {
                Some(old) => {
                    self.state.plugins.insert(id.clone(), old);
                }
                None => {
                    self.state.plugins.remove(&id);
                }
            }
            let _ = registry.unregister(&id);
            let _ = remove_contained(&self.root, &prepared.destination);
            let _ = fs::remove_dir(&prepared.plugin_root);
            if let (Some(old), Some(enabled)) = (&old_record, old_enabled) {
                let _ = self.restore_registration(registry, old, enabled);
            }
            return Err(error);
        }
        Ok(prepared.record)
    }

    pub fn enable(&mut self, plugin_id: &str) -> Result<(), PluginPackageError> {
        self.set_state(plugin_id, PluginLifecycleState::Enabled)
    }

    pub fn disable(&mut self, plugin_id: &str) -> Result<(), PluginPackageError> {
        self.set_state(plugin_id, PluginLifecycleState::Disabled)
    }

    pub fn mark_failed(
        &mut self,
        plugin_id: &str,
        error: impl Into<String>,
    ) -> Result<(), PluginPackageError> {
        let _guard = lock_state();
        self.reload_state_locked()?;
        let old = self
            .state
            .plugins
            .get(plugin_id)
            .cloned()
            .ok_or_else(|| PluginPackageError::UnknownPlugin(plugin_id.into()))?;
        let mut updated = old.clone();
        updated.state = PluginLifecycleState::Failed;
        updated.last_error = Some(error.into());
        self.state.plugins.insert(plugin_id.into(), updated);
        if let Err(persist_error) = self.persist() {
            self.state.plugins.insert(plugin_id.into(), old);
            return Err(persist_error);
        }
        Ok(())
    }

    /// Removes an installed package record and its private files. Files are
    /// first moved to a private trash directory so a removal or persistence
    /// failure leaves the original package record usable for retry.
    pub fn uninstall(&mut self, plugin_id: &str) -> Result<(), PluginPackageError> {
        let _guard = lock_state();
        self.reload_state_locked()?;
        validate_plugin_id(plugin_id).map_err(PluginPackageError::InvalidManifest)?;
        let record = self
            .state
            .plugins
            .get(plugin_id)
            .cloned()
            .ok_or_else(|| PluginPackageError::UnknownPlugin(plugin_id.into()))?;
        let plugin_root = self.root.join(&record.plugin_id);
        ensure_contained(&self.root, &plugin_root)?;
        let mut trashed = None;
        if plugin_root.exists() {
            let metadata = fs::symlink_metadata(&plugin_root)
                .map_err(|error| io_error("inspect plugin directory", &plugin_root, error))?;
            if metadata.file_type().is_symlink() {
                return Err(PluginPackageError::InvalidState(
                    "refusing to remove a symbolic link from the plugin store".into(),
                ));
            }
            let trash = self
                .root
                .join(unique_name(&format!(".trash-{}", record.plugin_id)));
            ensure_contained(&self.root, &trash)?;
            rename_with_retry(&plugin_root, &trash, "remove plugin files")?;
            trashed = Some(trash);
        }
        let removed = self.state.plugins.remove(plugin_id);
        if let Err(error) = self.persist() {
            if let Some(removed) = removed {
                self.state.plugins.insert(plugin_id.into(), removed);
            }
            if let Some(trash) = &trashed {
                let _ = rename_with_retry(trash, &plugin_root, "restore plugin files");
            }
            return Err(error);
        }
        if let Some(trash) = trashed {
            let _ = fs::remove_dir_all(&trash);
        }
        Ok(())
    }

    /// Selects the immediate previous version. The superseded version's
    /// directory is removed after state is persisted so that reinstalling
    /// that version is not blocked by an orphaned directory. An enabled
    /// package remains enabled for the next host start.
    pub fn rollback(&mut self, plugin_id: &str) -> Result<InstalledPlugin, PluginPackageError> {
        let _guard = lock_state();
        self.reload_state_locked()?;
        validate_plugin_id(plugin_id).map_err(PluginPackageError::InvalidManifest)?;
        let record = self
            .state
            .plugins
            .get(plugin_id)
            .cloned()
            .ok_or_else(|| PluginPackageError::UnknownPlugin(plugin_id.into()))?;
        let previous =
            record.previous_versions.last().copied().ok_or_else(|| {
                PluginPackageError::InvalidState("no previous plugin version".into())
            })?;
        let target_dir = self.version_dir(plugin_id, previous)?;
        let current_dir = self.version_dir(plugin_id, record.version)?;
        let _ = self.load_package_at(plugin_id, previous)?;

        let mut updated = record.clone();
        updated.version = previous;
        updated.install_directory = target_dir;
        updated.state = match record.state {
            PluginLifecycleState::Enabled => PluginLifecycleState::Enabled,
            _ => PluginLifecycleState::Disabled,
        };
        updated.last_error = None;
        updated.previous_versions.pop();
        let superseded =
            record.version != previous && !updated.previous_versions.contains(&record.version);

        self.state.plugins.insert(plugin_id.into(), updated.clone());
        if let Err(error) = self.persist() {
            self.state.plugins.insert(plugin_id.into(), record);
            return Err(error);
        }
        if superseded {
            let _ = remove_contained(&self.root, &current_dir);
        }
        Ok(updated)
    }

    /// Loads every installed package into the registry. Validity and policy
    /// are re-checked against the stored bytes on every call. Disabled
    /// packages are registered disabled so they remain visible and
    /// manageable; enabled packages are enabled; a package that fails
    /// verification is marked `Failed` with its error and does not prevent
    /// later packages from loading.
    pub fn load_active_into_registry(
        &mut self,
        registry: &mut PluginRegistry,
    ) -> Result<(), PluginPackageError> {
        let _guard = lock_state();
        self.reload_state_locked()?;
        let ids: Vec<String> = self.state.plugins.keys().cloned().collect();
        let mut changed = false;
        for id in ids {
            let Some(record) = self.state.plugins.get(&id).cloned() else {
                continue;
            };
            match self.register_record_into(registry, &record) {
                Ok(()) => {
                    if record.state == PluginLifecycleState::Failed
                        && let Some(current) = self.state.plugins.get_mut(&id)
                    {
                        current.state = PluginLifecycleState::Disabled;
                        current.last_error = None;
                        changed = true;
                    }
                }
                Err(error) => {
                    if let Some(current) = self.state.plugins.get_mut(&id) {
                        current.state = PluginLifecycleState::Failed;
                        current.last_error = Some(error.to_string());
                        changed = true;
                    }
                }
            }
        }
        if changed {
            let _ = self.persist();
        }
        Ok(())
    }

    /// Re-verifies an installed package and reloads it into the registry,
    /// replacing any currently registered module with the same ID. Used after
    /// rollback so the selected version becomes active immediately.
    pub fn reload_plugin_into_registry(
        &mut self,
        registry: &mut PluginRegistry,
        plugin_id: &str,
    ) -> Result<InstalledPlugin, PluginPackageError> {
        let _guard = lock_state();
        self.reload_state_locked()?;
        let record = self
            .state
            .plugins
            .get(plugin_id)
            .cloned()
            .ok_or_else(|| PluginPackageError::UnknownPlugin(plugin_id.into()))?;
        let (manifest, module) = self.load_record_package(&record)?;
        if registry.is_registered(plugin_id) {
            let _ = registry.unregister(plugin_id);
        }
        registry
            .register_with_package_limits(
                manifest.to_plugin_manifest(),
                &module,
                Some(&manifest.resource_limits),
            )
            .map_err(PluginPackageError::Plugin)?;
        if record.state == PluginLifecycleState::Enabled {
            registry
                .set_enabled(plugin_id, true)
                .map_err(PluginPackageError::Plugin)?;
        }
        Ok(record)
    }

    fn set_state(
        &mut self,
        plugin_id: &str,
        state: PluginLifecycleState,
    ) -> Result<(), PluginPackageError> {
        let _guard = lock_state();
        self.reload_state_locked()?;
        let old = self
            .state
            .plugins
            .get(plugin_id)
            .cloned()
            .ok_or_else(|| PluginPackageError::UnknownPlugin(plugin_id.into()))?;
        let mut updated = old.clone();
        updated.state = state;
        updated.last_error = None;
        self.state.plugins.insert(plugin_id.into(), updated);
        if let Err(error) = self.persist() {
            self.state.plugins.insert(plugin_id.into(), old);
            return Err(error);
        }
        Ok(())
    }

    fn prepare_package(&self, package_dir: &Path) -> Result<PreparedPackage, PluginPackageError> {
        let manifest_bytes = read_bounded(
            &package_dir.join("manifest.json"),
            MAX_PACKAGE_MANIFEST_BYTES,
            "manifest",
        )?;
        let manifest: PluginPackageManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|error| PluginPackageError::InvalidManifest(error.to_string()))?;
        let module = read_bounded(
            &package_dir.join("plugin.wasm"),
            MAX_MODULE_BYTES,
            "WASM module",
        )?;
        verify_package(&manifest, &module, &self.policy)?;

        let id = manifest.plugin.plugin_id.clone();
        let version = manifest.plugin.version;
        let plugin_root = self.root.join(&id);
        ensure_contained(&self.root, &plugin_root)?;
        let destination = self.version_dir(&id, version)?;
        let existing = self.state.plugins.get(&id);
        if let Some(record) = existing {
            if record.version == version {
                return Err(PluginPackageError::InvalidState(format!(
                    "plugin version {id}@{} is already installed",
                    version_name(version)
                )));
            }
            if record.previous_versions.contains(&version) {
                return Err(PluginPackageError::InvalidState(format!(
                    "plugin version {id}@{} is already kept for rollback",
                    version_name(version)
                )));
            }
        }
        let mut previous_versions = existing
            .map(|record| record.previous_versions.clone())
            .unwrap_or_default();
        if let Some(record) = existing
            && record.version != version
            && !previous_versions.contains(&record.version)
        {
            previous_versions.push(record.version);
        }
        let record = InstalledPlugin {
            plugin_id: id,
            version,
            install_directory: destination.clone(),
            state: PluginLifecycleState::Disabled,
            last_error: None,
            previous_versions,
        };
        Ok(PreparedPackage {
            manifest,
            manifest_bytes,
            module,
            destination,
            plugin_root,
            record,
        })
    }

    fn publish_prepared(&self, prepared: &PreparedPackage) -> Result<(), PluginPackageError> {
        let staging = self.root.join(unique_name(&format!(
            ".staging-{}-{}",
            prepared.record.plugin_id,
            version_name(prepared.record.version)
        )));
        ensure_contained(&self.root, &staging)?;
        fs::create_dir_all(&staging)
            .map_err(|error| io_error("create plugin staging directory", &staging, error))?;
        let result = (|| {
            write_synced(&staging.join("manifest.json"), &prepared.manifest_bytes)?;
            write_synced(&staging.join("plugin.wasm"), &prepared.module)?;
            fs::create_dir_all(&prepared.plugin_root).map_err(|error| {
                io_error(
                    "create plugin store directory",
                    &prepared.plugin_root,
                    error,
                )
            })?;
            ensure_contained(&self.root, &prepared.plugin_root)?;
            if prepared.destination.exists() {
                remove_contained(&self.root, &prepared.destination)?;
            }
            rename_with_retry(
                &staging,
                &prepared.destination,
                "publish plugin version directory",
            )
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        result
    }

    fn commit_prepared(
        &mut self,
        prepared: PreparedPackage,
    ) -> Result<InstalledPlugin, PluginPackageError> {
        let id = prepared.record.plugin_id.clone();
        let previous = self
            .state
            .plugins
            .insert(id.clone(), prepared.record.clone());
        if let Err(error) = self.persist() {
            match previous {
                Some(old) => {
                    self.state.plugins.insert(id, old);
                }
                None => {
                    self.state.plugins.remove(&id);
                }
            }
            let _ = remove_contained(&self.root, &prepared.destination);
            let _ = fs::remove_dir(&prepared.plugin_root);
            return Err(error);
        }
        Ok(prepared.record)
    }

    fn load_package_at(
        &self,
        plugin_id: &str,
        version: PluginVersion,
    ) -> Result<(PluginPackageManifest, Vec<u8>), PluginPackageError> {
        let dir = self.version_dir(plugin_id, version)?;
        let manifest = read_manifest(&dir.join("manifest.json"))?;
        if manifest.plugin.plugin_id != plugin_id || manifest.plugin.version != version {
            return Err(PluginPackageError::InvalidState(format!(
                "stored package manifest for {plugin_id} does not match the recorded version"
            )));
        }
        let module = read_bounded(&dir.join("plugin.wasm"), MAX_MODULE_BYTES, "WASM module")?;
        verify_package(&manifest, &module, &self.policy)?;
        Ok((manifest, module))
    }

    fn load_record_package(
        &self,
        record: &InstalledPlugin,
    ) -> Result<(PluginPackageManifest, Vec<u8>), PluginPackageError> {
        validate_plugin_id(&record.plugin_id).map_err(PluginPackageError::InvalidManifest)?;
        self.load_package_at(&record.plugin_id, record.version)
    }

    fn register_record_into(
        &self,
        registry: &mut PluginRegistry,
        record: &InstalledPlugin,
    ) -> Result<(), PluginPackageError> {
        let (manifest, module) = self.load_record_package(record)?;
        let enabled = record.state == PluginLifecycleState::Enabled;
        if registry.is_registered(&record.plugin_id) {
            registry
                .set_enabled(&record.plugin_id, enabled)
                .map_err(PluginPackageError::Plugin)?;
            return Ok(());
        }
        registry
            .register_with_package_limits(
                manifest.to_plugin_manifest(),
                &module,
                Some(&manifest.resource_limits),
            )
            .map_err(PluginPackageError::Plugin)?;
        if enabled {
            registry
                .set_enabled(&record.plugin_id, true)
                .map_err(PluginPackageError::Plugin)?;
        }
        Ok(())
    }

    fn restore_registration(
        &self,
        registry: &mut PluginRegistry,
        record: &InstalledPlugin,
        enabled: bool,
    ) -> Result<(), PluginPackageError> {
        let (manifest, module) = self.load_record_package(record)?;
        if registry.is_registered(&record.plugin_id) {
            let _ = registry.unregister(&record.plugin_id);
        }
        registry
            .register_with_package_limits(
                manifest.to_plugin_manifest(),
                &module,
                Some(&manifest.resource_limits),
            )
            .map_err(PluginPackageError::Plugin)?;
        registry
            .set_enabled(&record.plugin_id, enabled)
            .map_err(PluginPackageError::Plugin)?;
        Ok(())
    }

    fn validate_package_dir(
        &self,
        dir: &Path,
    ) -> Result<PluginPackageManifest, PluginPackageError> {
        let manifest = read_manifest(&dir.join("manifest.json"))?;
        let module = read_bounded(&dir.join("plugin.wasm"), MAX_MODULE_BYTES, "WASM module")?;
        verify_package(&manifest, &module, &self.policy)?;
        Ok(manifest)
    }

    fn version_dir(
        &self,
        plugin_id: &str,
        version: PluginVersion,
    ) -> Result<PathBuf, PluginPackageError> {
        validate_plugin_id(plugin_id).map_err(PluginPackageError::InvalidManifest)?;
        let plugin_root = self.root.join(plugin_id);
        ensure_contained(&self.root, &plugin_root)?;
        let destination = plugin_root.join(version_name(version));
        ensure_contained(&self.root, &destination)?;
        Ok(destination)
    }

    fn reload_state_locked(&mut self) -> Result<(), PluginPackageError> {
        let mut state = self.read_state_from_disk()?;
        Self::normalize_state(&self.root, &mut state);
        self.state = state;
        Ok(())
    }

    fn read_state_from_disk(&self) -> Result<PluginStateFile, PluginPackageError> {
        if self.state_path.exists() {
            let bytes = read_bounded(&self.state_path, MAX_PACKAGE_MANIFEST_BYTES, "plugin state")?;
            serde_json::from_slice(&bytes)
                .map_err(|error| PluginPackageError::InvalidManifest(error.to_string()))
        } else {
            Ok(PluginStateFile::default())
        }
    }

    fn normalize_state(root: &Path, state: &mut PluginStateFile) {
        let invalid_keys: Vec<String> = state
            .plugins
            .keys()
            .filter(|plugin_id| validate_plugin_id(plugin_id).is_err())
            .cloned()
            .collect();
        for key in invalid_keys {
            state.plugins.remove(&key);
        }
        for (id, record) in state.plugins.iter_mut() {
            if record.plugin_id != *id {
                record.plugin_id = id.clone();
            }
            let expected = root.join(id).join(version_name(record.version));
            let matches = record.install_directory == expected
                || (record.install_directory.exists()
                    && expected.exists()
                    && fs::canonicalize(&record.install_directory).ok()
                        == fs::canonicalize(&expected).ok());
            if !matches {
                record.state = PluginLifecycleState::Failed;
                record.last_error =
                    Some("stored install directory did not match the private plugin store".into());
            }
            record.install_directory = expected;
        }
    }

    fn persist(&self) -> Result<(), PluginPackageError> {
        let bytes = serde_json::to_vec_pretty(&self.state)
            .map_err(|error| PluginPackageError::InvalidManifest(error.to_string()))?;
        let temporary = self
            .root
            .join(format!("{}.json.tmp", unique_name(".state")));
        ensure_contained(&self.root, &temporary)?;
        let result = (|| {
            let mut file = File::create(&temporary)
                .map_err(|error| io_error("create plugin state", &temporary, error))?;
            file.write_all(&bytes)
                .map_err(|error| io_error("write plugin state", &temporary, error))?;
            file.sync_all()
                .map_err(|error| io_error("flush plugin state", &temporary, error))?;
            drop(file);
            rename_with_retry(&temporary, &self.state_path, "replace plugin state")
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

/// Verifies a package manifest and module against the policy and Core ABI
/// shape without installing or enabling anything.
pub(crate) fn verify_package(
    manifest: &PluginPackageManifest,
    module: &[u8],
    policy: &PluginInstallPolicy,
) -> Result<(), PluginPackageError> {
    manifest.validate()?;
    let actual = sha256_hex(module);
    if actual != manifest.wasm_sha256 {
        return Err(PluginPackageError::IntegrityMismatch {
            expected: manifest.wasm_sha256.clone(),
            actual,
        });
    }
    match (&manifest.signing_key, &manifest.signature) {
        (Some(key_hex), Some(signature_hex)) => {
            let trusted = policy.trusted_signing_keys.contains(key_hex)
                || (!policy.require_signature && policy.trusted_signing_keys.is_empty());
            if !trusted {
                return Err(PluginPackageError::UntrustedSigningKey(key_hex.clone()));
            }
            let key_bytes =
                decode_hex(key_hex).map_err(|_| PluginPackageError::InvalidSignatureEncoding)?;
            let signature_bytes = decode_hex(signature_hex)
                .map_err(|_| PluginPackageError::InvalidSignatureEncoding)?;
            let key = VerifyingKey::from_bytes(
                &key_bytes
                    .try_into()
                    .map_err(|_| PluginPackageError::InvalidSignatureEncoding)?,
            )
            .map_err(|_| PluginPackageError::InvalidSignatureEncoding)?;
            let signature = Signature::from_bytes(
                &signature_bytes
                    .try_into()
                    .map_err(|_| PluginPackageError::InvalidSignatureEncoding)?,
            );
            let payload = manifest.signing_payload()?;
            key.verify(&payload, &signature)
                .map_err(|_| PluginPackageError::SignatureInvalid)?;
        }
        (None, None) if policy.require_signature => {
            return Err(PluginPackageError::SignatureRequired);
        }
        (None, None) => {}
        _ => return Err(PluginPackageError::InvalidSignatureEncoding),
    }
    let mut registry =
        PluginRegistry::new(PluginRuntimeConfig::default()).map_err(PluginPackageError::Plugin)?;
    registry
        .register_with_package_limits(
            manifest.to_plugin_manifest(),
            module,
            Some(&manifest.resource_limits),
        )
        .map_err(PluginPackageError::Plugin)?;
    Ok(())
}

const fn parse_version_const(value: &str) -> (u16, u16, u16) {
    // Evaluated only for the compile-time crate version, which Cargo always
    // provides as major.minor.patch.
    let bytes = value.as_bytes();
    let mut index = 0;
    let mut numbers = [0u16; 3];
    let mut part = 0;
    while index < bytes.len() && part < 3 {
        let mut value = 0u16;
        let mut digits = 0;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            value = value
                .saturating_mul(10)
                .saturating_add((bytes[index] - b'0') as u16);
            index += 1;
            digits += 1;
        }
        numbers[part] = if digits == 0 { 0 } else { value };
        part += 1;
        if index < bytes.len() && bytes[index] == b'.' {
            index += 1;
        } else {
            break;
        }
    }
    (numbers[0], numbers[1], numbers[2])
}

fn parse_version(value: &str) -> Option<(u16, u16, u16)> {
    let value = value.trim();
    let mut parts = value.split('.');
    let major = parts.next()?.parse::<u16>().ok()?;
    let minor = parts.next()?.parse::<u16>().ok()?;
    let patch = parts.next()?.parse::<u16>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn version_name(version: PluginVersion) -> String {
    format!("{}.{}.{}", version.major, version.minor, version.patch)
}

fn version_key(version: PluginVersion) -> (u16, u16, u16) {
    (version.major, version.minor, version.patch)
}

fn ensure_contained(root: &Path, candidate: &Path) -> Result<(), PluginPackageError> {
    let escape = || {
        PluginPackageError::InvalidState(format!(
            "path {} escapes the private plugin store {}",
            candidate.display(),
            root.display()
        ))
    };
    let relative = candidate.strip_prefix(root).map_err(|_| escape())?;
    let mut normal_components = 0;
    for component in relative.components() {
        match component {
            Component::Normal(_) => normal_components += 1,
            _ => return Err(escape()),
        }
    }
    if normal_components == 0 {
        return Err(escape());
    }
    let mut probe = candidate.to_path_buf();
    while !probe.exists() {
        if probe == root {
            break;
        }
        match probe.parent() {
            Some(parent) if parent != probe => probe = parent.to_path_buf(),
            _ => break,
        }
    }
    if probe.exists() {
        let canonical_root = fs::canonicalize(root)
            .map_err(|error| io_error("resolve plugin store", root, error))?;
        let canonical_probe = fs::canonicalize(&probe)
            .map_err(|error| io_error("resolve plugin store path", &probe, error))?;
        if !canonical_probe.starts_with(&canonical_root) {
            return Err(escape());
        }
        if probe == candidate && canonical_probe == canonical_root {
            return Err(escape());
        }
    }
    Ok(())
}

fn remove_contained(root: &Path, path: &Path) -> Result<(), PluginPackageError> {
    ensure_contained(root, path)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(PluginPackageError::InvalidState(format!(
                    "refusing to remove symbolic link {} from the plugin store",
                    path.display()
                )));
            }
            if metadata.is_dir() {
                fs::remove_dir_all(path)
                    .map_err(|error| io_error("remove plugin files", path, error))
            } else {
                fs::remove_file(path).map_err(|error| io_error("remove plugin file", path, error))
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("inspect plugin path", path, error)),
    }
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), PluginPackageError> {
    let mut file =
        File::create(path).map_err(|error| io_error("create package file", path, error))?;
    file.write_all(bytes)
        .map_err(|error| io_error("write package file", path, error))?;
    file.sync_all()
        .map_err(|error| io_error("flush package file", path, error))
}

fn read_manifest(path: &Path) -> Result<PluginPackageManifest, PluginPackageError> {
    let bytes = read_bounded(path, MAX_PACKAGE_MANIFEST_BYTES, "manifest")?;
    serde_json::from_slice(&bytes)
        .map_err(|error| PluginPackageError::InvalidManifest(error.to_string()))
}

fn read_bounded(
    path: &Path,
    maximum: usize,
    kind: &'static str,
) -> Result<Vec<u8>, PluginPackageError> {
    let metadata =
        fs::metadata(path).map_err(|error| io_error("read package metadata", path, error))?;
    if metadata.len() > maximum as u64 {
        return Err(PluginPackageError::PackageTooLarge {
            kind,
            actual: metadata.len().min(usize::MAX as u64) as usize,
            maximum,
        });
    }
    let file = File::open(path).map_err(|error| io_error("open package file", path, error))?;
    let mut bytes = Vec::with_capacity(metadata.len().min(maximum as u64) as usize);
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io_error("read package file", path, error))?;
    if bytes.len() > maximum {
        return Err(PluginPackageError::PackageTooLarge {
            kind,
            actual: bytes.len(),
            maximum,
        });
    }
    Ok(bytes)
}

fn rename_with_retry(
    from: &Path,
    to: &Path,
    operation: &'static str,
) -> Result<(), PluginPackageError> {
    // Windows antivirus and indexers can briefly hold a handle on newly
    // created package files, making an otherwise valid directory rename fail
    // with access denied. Retry a few times before reporting the error.
    let mut attempts = 0;
    loop {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied && attempts < 4 => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(20 * attempts));
            }
            Err(error) => return Err(io_error(operation, to, error)),
        }
    }
}

fn io_error(operation: &'static str, path: &Path, error: io::Error) -> PluginPackageError {
    PluginPackageError::Io {
        operation,
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

fn validate_digest(digest: &str) -> Result<(), PluginPackageError> {
    if digest.len() != MAX_DIGEST_BYTES || !is_lower_hex(digest) {
        return Err(PluginPackageError::InvalidDigest);
    }
    Ok(())
}

fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode_hex(value: &str) -> Result<Vec<u8>, ()> {
    if !value.len().is_multiple_of(2) {
        return Err(());
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(());
    }
    for pair in pairs {
        let high = hex_digit(pair[0]).ok_or(())?;
        let low = hex_digit(pair[1]).ok_or(())?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HOST_PLUGIN_ABI, PluginCapability};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tracelens-package-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn dev_policy() -> PluginInstallPolicy {
        PluginInstallPolicy {
            require_signature: false,
            trusted_signing_keys: BTreeSet::new(),
        }
    }

    fn package_manifest(id: &str, wasm: &[u8]) -> PluginPackageManifest {
        PluginPackageManifest {
            plugin: PluginManifest {
                plugin_id: id.into(),
                name: id.into(),
                description: "test plugin".into(),
                version: PluginVersion {
                    major: 1,
                    minor: 0,
                    patch: 0,
                },
                abi_version: HOST_PLUGIN_ABI,
                capabilities: vec![PluginCapability::RuleExtension],
            },
            author: "TraceLens tests".into(),
            minimum_tracelens_version: "0.1.0".into(),
            permissions: Vec::new(),
            resource_limits: PluginPackageLimits {
                max_memory_bytes: 65_536,
                fuel_per_invocation: 1_000,
                max_input_bytes: 1_024,
                max_output_bytes: 1_024,
            },
            wasm_sha256: sha256_hex(wasm),
            signing_key: None,
            signature: None,
        }
    }

    fn valid_module() -> Vec<u8> {
        wat::parse_str(
            r#"(module
                (memory (export "memory") 1 1)
                (func (export "tracelens_abi_version") (result i32) i32.const 65536)
                (func (export "tracelens_run_rule") (param i32 i32 i32 i32) (result i32)
                    i32.const 0))"#,
        )
        .unwrap()
    }

    fn write_package(root: &Path, manifest: &PluginPackageManifest, module: &[u8]) {
        fs::create_dir_all(root).unwrap();
        fs::write(
            root.join("manifest.json"),
            serde_json::to_vec(manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("plugin.wasm"), module).unwrap();
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut output = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            output.push_str(&format!("{byte:02x}"));
        }
        output
    }

    fn official_dir(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/plugins/official")
            .join(name)
    }

    #[test]
    fn package_digest_and_manifest_are_validated() {
        let root = temp_root("digest");
        let package = root.join("package");
        let store = root.join("store");
        let module = valid_module();
        let manifest = package_manifest("digest-test", &module);
        write_package(&package, &manifest, &module);
        let mut manager = PluginPackageManager::open(&store, dev_policy()).unwrap();
        let installed = manager.install_directory(&package).unwrap();
        assert_eq!(installed.plugin_id, "digest-test");
        fs::write(package.join("plugin.wasm"), b"tampered").unwrap();
        assert!(matches!(
            manager.install_directory(&package),
            Err(PluginPackageError::IntegrityMismatch { .. })
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn lifecycle_persists_and_rolls_back() {
        let root = temp_root("lifecycle");
        let package_v1 = root.join("v1");
        let package_v2 = root.join("v2");
        let module = valid_module();
        let mut manifest_v1 = package_manifest("lifecycle-test", &module);
        manifest_v1.plugin.version.patch = 0;
        write_package(&package_v1, &manifest_v1, &module);
        let mut manager = PluginPackageManager::open(root.join("store"), dev_policy()).unwrap();
        manager.install_directory(&package_v1).unwrap();
        manager.enable("lifecycle-test").unwrap();
        manifest_v1.plugin.version.patch = 1;
        write_package(&package_v2, &manifest_v1, &module);
        manager.install_directory(&package_v2).unwrap();
        assert_eq!(manager.list()[0].version.patch, 1);
        manager.enable("lifecycle-test").unwrap();
        let rolled_back = manager.rollback("lifecycle-test").unwrap();
        assert_eq!(rolled_back.version.patch, 0);
        assert_eq!(rolled_back.state, PluginLifecycleState::Enabled);
        assert_eq!(manager.list()[0].state, PluginLifecycleState::Enabled);
        // The superseded directory was removed, so reinstalling it succeeds.
        manager.install_directory(&package_v2).unwrap();
        let reinstalled = manager.list().remove(0);
        assert_eq!(reinstalled.version.patch, 1);
        assert_eq!(
            reinstalled.previous_versions,
            vec![PluginVersion {
                major: 1,
                minor: 0,
                patch: 0
            }]
        );
        manager.disable("lifecycle-test").unwrap();
        assert_eq!(manager.list()[0].state, PluginLifecycleState::Disabled);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unsigned_package_is_rejected_by_default() {
        let root = temp_root("signature");
        let package = root.join("package");
        let module = valid_module();
        write_package(
            &package,
            &package_manifest("signature-test", &module),
            &module,
        );
        let mut manager =
            PluginPackageManager::open(root.join("store"), PluginInstallPolicy::default()).unwrap();
        assert_eq!(
            manager.install_directory(&package),
            Err(PluginPackageError::SignatureRequired)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_self_signed_package_unless_key_is_trusted() {
        use ed25519_dalek::{Signer, SigningKey};

        let root = temp_root("trust-policy");
        let package = root.join("package");
        let module = valid_module();
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut manifest = package_manifest("self-signed", &module);
        let key_hex = hex_encode(signing_key.verifying_key().as_bytes());
        assert_ne!(key_hex, OFFICIAL_SIGNING_KEY);
        manifest.signing_key = Some(key_hex.clone());
        let payload = manifest.signing_payload().unwrap();
        manifest.signature = Some(hex_encode(&signing_key.sign(&payload).to_bytes()));
        write_package(&package, &manifest, &module);

        let mut default_manager =
            PluginPackageManager::open(root.join("default-store"), PluginInstallPolicy::default())
                .unwrap();
        assert_eq!(
            default_manager.install_directory(&package),
            Err(PluginPackageError::UntrustedSigningKey(key_hex.clone()))
        );

        let trusted_policy = PluginInstallPolicy {
            require_signature: true,
            trusted_signing_keys: BTreeSet::from([key_hex]),
        };
        let mut trusted_manager =
            PluginPackageManager::open(root.join("trusted-store"), trusted_policy).unwrap();
        trusted_manager.install_directory(&package).unwrap();

        let mut tampered = manifest.clone();
        let signature = tampered.signature.take().unwrap();
        let mut bytes = decode_hex(&signature).unwrap();
        bytes[0] ^= 0xff;
        tampered.signature = Some(hex_encode(&bytes));
        write_package(&root.join("tampered-package"), &tampered, &module);
        let mut second_manager = PluginPackageManager::open(
            root.join("trusted-store-2"),
            PluginInstallPolicy {
                require_signature: true,
                trusted_signing_keys: BTreeSet::from([hex_encode(
                    signing_key.verifying_key().as_bytes(),
                )]),
            },
        )
        .unwrap();
        assert_eq!(
            second_manager.install_directory(root.join("tampered-package")),
            Err(PluginPackageError::SignatureInvalid)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn official_examples_install_enable_reload_and_run_smoke_api() {
        let root = temp_root("official");
        let store = root.join("store");
        let names = ["disk-anomaly", "network-anomaly", "system-stutter"];
        let mut manager =
            PluginPackageManager::open(&store, PluginInstallPolicy::default()).unwrap();
        for name in names {
            let installed = manager.install_directory(official_dir(name)).unwrap();
            assert_eq!(installed.state, PluginLifecycleState::Disabled);
            let id = format!("official.{name}");
            manager.enable(&id).unwrap();
        }

        // Reopen as a fresh host start would.
        let mut manager =
            PluginPackageManager::open(&store, PluginInstallPolicy::default()).unwrap();
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        manager.load_active_into_registry(&mut registry).unwrap();
        assert_eq!(registry.statuses().len(), 3);
        for name in names {
            let id = format!("official.{name}");
            let status = registry
                .statuses()
                .into_iter()
                .find(|status| status.manifest.plugin_id == id)
                .expect("official example should be registered");
            assert!(status.enabled);
            let invocation = registry
                .run_rule(&id, &serde_json::json!({"window": {"start": 0, "end": 1}}))
                .unwrap();
            assert!(invocation.output.findings.is_empty());
        }
        assert_eq!(manager.discover().unwrap().len(), 3);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn registry_accepts_full_package_manifest_and_rejects_tampering() {
        let dir = official_dir("disk-anomaly");
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        registry
            .register_package(dir.join("manifest.json"), dir.join("plugin.wasm"))
            .unwrap();
        assert!(registry.is_registered("official.disk-anomaly"));

        let root = temp_root("registry-package");
        fs::write(
            root.join("manifest.json"),
            fs::read(dir.join("manifest.json")).unwrap(),
        )
        .unwrap();
        fs::write(root.join("plugin.wasm"), b"tampered").unwrap();
        let mut tampered_registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        assert!(matches!(
            tampered_registry
                .register_package(root.join("manifest.json"), root.join("plugin.wasm")),
            Err(PluginError::InvalidManifest(_))
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tampered_module_after_install_is_rejected_on_reload() {
        let root = temp_root("tamper");
        let store = root.join("store");
        let mut manager =
            PluginPackageManager::open(&store, PluginInstallPolicy::default()).unwrap();
        let installed = manager
            .install_directory(official_dir("disk-anomaly"))
            .unwrap();
        manager.enable(&installed.plugin_id).unwrap();
        fs::write(
            installed.install_directory.join("plugin.wasm"),
            b"tampered after install",
        )
        .unwrap();

        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        manager.load_active_into_registry(&mut registry).unwrap();
        assert!(registry.statuses().is_empty());
        let record = manager
            .list()
            .into_iter()
            .find(|record| record.plugin_id == installed.plugin_id)
            .unwrap();
        assert_eq!(record.state, PluginLifecycleState::Failed);
        assert!(
            record
                .last_error
                .as_deref()
                .is_some_and(|error| error.contains("digest")),
            "unexpected error: {:?}",
            record.last_error
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn disabled_and_failed_packages_do_not_block_startup() {
        let root = temp_root("startup");
        let store = root.join("store");
        let module = valid_module();
        for (id, version_patch) in [("good-one", 0), ("good-two", 0), ("bad-one", 0)] {
            let mut manifest = package_manifest(id, &module);
            manifest.plugin.version.patch = version_patch;
            write_package(&root.join(id), &manifest, &module);
        }
        let mut manager = PluginPackageManager::open(&store, dev_policy()).unwrap();
        for id in ["good-one", "good-two", "bad-one"] {
            manager.install_directory(root.join(id)).unwrap();
        }
        manager.enable("good-one").unwrap();
        manager.enable("bad-one").unwrap();
        let bad_dir = store.join("bad-one").join("1.0.0");
        fs::write(bad_dir.join("plugin.wasm"), b"corrupted").unwrap();

        let mut manager = PluginPackageManager::open(&store, dev_policy()).unwrap();
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        manager.load_active_into_registry(&mut registry).unwrap();

        let statuses = registry.statuses();
        assert_eq!(statuses.len(), 2);
        let good_one = statuses
            .iter()
            .find(|status| status.manifest.plugin_id == "good-one")
            .unwrap();
        assert!(good_one.enabled);
        let good_two = statuses
            .iter()
            .find(|status| status.manifest.plugin_id == "good-two")
            .unwrap();
        assert!(!good_two.enabled);
        let bad = manager.get("bad-one").unwrap();
        assert_eq!(bad.state, PluginLifecycleState::Failed);
        assert!(bad.last_error.is_some());

        // The failed state is persisted across another open.
        let reopened = PluginPackageManager::open(&store, dev_policy()).unwrap();
        assert_eq!(
            reopened.get("bad-one").unwrap().state,
            PluginLifecycleState::Failed
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unsafe_plugin_ids_cannot_escape_store_or_delete_data() {
        let root = temp_root("traversal");
        let store = root.join("store");
        let marker = root.join("marker.txt");
        fs::write(&marker, b"keep").unwrap();
        let module = valid_module();
        let mut manager = PluginPackageManager::open(&store, dev_policy()).unwrap();

        let bad_ids = [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "/absolute",
            "c:/windows",
            "\\\\server\\share",
            "con",
            "prn",
            "con.txt",
            "nul.pkg",
            "com1",
            "lpt9.log",
            "trailing.",
            "double..dot",
            ".hidden",
            "../escape",
        ];
        for id in bad_ids {
            assert!(validate_plugin_id(id).is_err(), "expected {id:?} rejected");
            let manifest = package_manifest(id, &module);
            assert!(manifest.validate().is_err(), "manifest {id:?} accepted");
            let package = root.join("package");
            write_package(&package, &manifest, &module);
            assert!(manager.install_directory(&package).is_err());
        }
        assert!(!root.join("1.0.0").exists());
        for id in [".", "..", "../escape", "", "con"] {
            assert!(manager.uninstall(id).is_err());
        }
        assert!(marker.exists());

        // Tampered state keys are discarded and never used for path operations.
        let tampered_state = serde_json::json!({
            "plugins": {
                "..": {
                    "plugin_id": "..",
                    "version": {"major": 1, "minor": 0, "patch": 0},
                    "install_directory": root.join("1.0.0").to_string_lossy(),
                    "state": "enabled",
                    "last_error": null,
                    "previous_versions": []
                }
            }
        });
        fs::write(
            store.join("state.json"),
            serde_json::to_vec(&tampered_state).unwrap(),
        )
        .unwrap();
        let mut manager = PluginPackageManager::open(&store, dev_policy()).unwrap();
        assert!(manager.list().is_empty());
        assert!(manager.uninstall("..").is_err());
        assert!(marker.exists());

        // A tampered install_directory is reset under the store and marked failed.
        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("marker.txt"), b"keep").unwrap();
        let redirected_state = serde_json::json!({
            "plugins": {
                "victim": {
                    "plugin_id": "victim",
                    "version": {"major": 1, "minor": 0, "patch": 0},
                    "install_directory": outside.to_string_lossy(),
                    "state": "enabled",
                    "last_error": null,
                    "previous_versions": []
                }
            }
        });
        fs::write(
            store.join("state.json"),
            serde_json::to_vec(&redirected_state).unwrap(),
        )
        .unwrap();
        let mut manager = PluginPackageManager::open(&store, dev_policy()).unwrap();
        let record = manager.get("victim").unwrap();
        assert_eq!(record.state, PluginLifecycleState::Failed);
        assert_eq!(record.install_directory, store.join("victim").join("1.0.0"));
        manager.uninstall("victim").unwrap();
        assert!(outside.join("marker.txt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn discover_reports_valid_installed_packages_only() {
        let root = temp_root("discover");
        let store = root.join("store");
        let module = valid_module();
        let mut v1 = package_manifest("discover-me", &module);
        v1.plugin.version.patch = 0;
        write_package(&root.join("v1"), &v1, &module);
        let mut v2 = package_manifest("discover-me", &module);
        v2.plugin.version.patch = 1;
        write_package(&root.join("v2"), &v2, &module);
        let mut manager = PluginPackageManager::open(&store, dev_policy()).unwrap();
        manager.install_directory(root.join("v1")).unwrap();
        manager.install_directory(root.join("v2")).unwrap();
        let manifests = manager.discover().unwrap();
        assert_eq!(manifests.len(), 1);
        assert_eq!(manifests[0].plugin.version.patch, 1);

        fs::write(
            store.join("discover-me").join("1.0.1").join("plugin.wasm"),
            b"tampered",
        )
        .unwrap();
        assert!(manager.discover().unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn install_and_register_upgrades_loaded_plugin_and_replaces_module() {
        let root = temp_root("upgrade");
        let store = root.join("store");
        let module = valid_module();
        let mut v1 = package_manifest("upgrade-me", &module);
        v1.plugin.version.patch = 0;
        write_package(&root.join("v1"), &v1, &module);
        let mut v2 = package_manifest("upgrade-me", &module);
        v2.plugin.version.patch = 1;
        write_package(&root.join("v2"), &v2, &module);

        let mut manager = PluginPackageManager::open(&store, dev_policy()).unwrap();
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        manager
            .install_and_register(&mut registry, root.join("v1"))
            .unwrap();
        manager.enable("upgrade-me").unwrap();
        registry.set_enabled("upgrade-me", true).unwrap();

        let upgraded = manager
            .install_and_register(&mut registry, root.join("v2"))
            .unwrap();
        assert_eq!(upgraded.version.patch, 1);
        assert_eq!(upgraded.state, PluginLifecycleState::Enabled);
        assert_eq!(
            upgraded.previous_versions,
            vec![PluginVersion {
                major: 1,
                minor: 0,
                patch: 0
            }]
        );
        let statuses = registry.statuses();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].manifest.version.patch, 1);
        assert!(statuses[0].enabled);

        let rolled_back = manager.rollback("upgrade-me").unwrap();
        assert_eq!(rolled_back.version.patch, 0);
        let record = manager
            .reload_plugin_into_registry(&mut registry, "upgrade-me")
            .unwrap();
        assert_eq!(record.version.patch, 0);
        assert_eq!(registry.statuses()[0].manifest.version.patch, 0);

        // Reinstalling the rolled-back-from version works because rollback
        // removed its orphaned directory.
        manager
            .install_and_register(&mut registry, root.join("v2"))
            .unwrap();
        assert_eq!(registry.statuses()[0].manifest.version.patch, 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn package_manifest_rejects_unknown_fields() {
        let module = valid_module();
        let manifest = package_manifest("strict-manifest", &module);
        let mut value = serde_json::to_value(&manifest).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), serde_json::json!(true));
        let error = serde_json::from_value::<PluginPackageManifest>(value)
            .expect_err("unknown package manifest field should be rejected");
        assert!(error.to_string().contains("unexpected"));
        let parsed: PluginPackageManifest =
            serde_json::from_value(serde_json::to_value(&manifest).unwrap()).unwrap();
        assert_eq!(parsed, manifest);
    }

    #[test]
    fn package_declared_limits_and_minimum_host_version_are_enforced() {
        let root = temp_root("limits");
        let module = wat::parse_str(
            r#"(module
                (memory (export "memory") 1 4)
                (func (export "tracelens_abi_version") (result i32) i32.const 65536)
                (func (export "tracelens_run_rule") (param i32 i32 i32 i32) (result i32)
                    i32.const 15))"#,
        )
        .unwrap();
        let mut manifest = package_manifest("limited-plugin", &module);
        manifest.resource_limits.max_output_bytes = 8;
        manifest.resource_limits.max_memory_bytes = 65_536;
        write_package(&root.join("limited"), &manifest, &module);
        let mut manager = PluginPackageManager::open(root.join("store"), dev_policy()).unwrap();
        let mut registry = PluginRegistry::new(PluginRuntimeConfig::default()).unwrap();
        manager
            .install_and_register(&mut registry, root.join("limited"))
            .unwrap();
        manager.enable("limited-plugin").unwrap();
        registry.set_enabled("limited-plugin", true).unwrap();
        assert_eq!(
            registry
                .run_rule("limited-plugin", &serde_json::json!({}))
                .unwrap_err(),
            PluginError::OutputTooLarge {
                actual: 15,
                maximum: 8
            }
        );

        let mut future = package_manifest("future-plugin", &module);
        future.minimum_tracelens_version = "99.0.0".into();
        assert!(matches!(
            future.validate(),
            Err(PluginPackageError::InvalidManifest(_))
        ));
        future.minimum_tracelens_version = "not-a-version".into();
        assert!(matches!(
            future.validate(),
            Err(PluginPackageError::InvalidManifest(_))
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn independent_managers_reload_state_before_mutations() {
        let root = temp_root("concurrent");
        let store = root.join("store");
        let module = valid_module();
        for id in ["first-plugin", "second-plugin"] {
            write_package(&root.join(id), &package_manifest(id, &module), &module);
        }
        let mut first = PluginPackageManager::open(&store, dev_policy()).unwrap();
        let mut second = PluginPackageManager::open(&store, dev_policy()).unwrap();
        first.install_directory(root.join("first-plugin")).unwrap();
        second
            .install_directory(root.join("second-plugin"))
            .unwrap();
        let reopened = PluginPackageManager::open(&store, dev_policy()).unwrap();
        let ids: Vec<String> = reopened
            .list()
            .into_iter()
            .map(|record| record.plugin_id)
            .collect();
        assert_eq!(ids, vec!["first-plugin", "second-plugin"]);
        fs::remove_dir_all(root).unwrap();
    }
}
