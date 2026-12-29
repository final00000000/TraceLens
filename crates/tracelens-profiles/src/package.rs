//! Signed package installation and persisted lifecycle state for WASM plugins.
//!
//! A TraceLens plugin package is a directory containing exactly the files the
//! host needs to validate and install:
//!
//! * `manifest.json` containing [`PluginPackageManifest`]
//! * `plugin.wasm` containing the core WASM module
//!
//! Installation is deliberately separate from execution. The package manager
//! validates size, ABI, digest, optional Ed25519 signature, and declared
//! permissions before copying the package into its private versioned store.
//! It never enables or executes a third-party plugin implicitly.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{PluginError, PluginManifest, PluginRegistry};

const MAX_PACKAGE_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_AUTHOR_BYTES: usize = 256;
const MAX_DESCRIPTION_BYTES: usize = 8 * 1024;
const MAX_PERMISSION_COUNT: usize = 32;
const MAX_TRACELENS_VERSION_BYTES: usize = 64;
const MAX_DIGEST_BYTES: usize = 64;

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
/// stricter runtime limits and never trusts a package to raise them.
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
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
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
                decode_hex(key).map_err(|_| PluginPackageError::InvalidSignatureEncoding)?;
                decode_hex(signature).map_err(|_| PluginPackageError::InvalidSignatureEncoding)?;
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

/// Whether an installer accepts unsigned packages.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginInstallPolicy {
    pub require_signature: bool,
    /// When non-empty, signatures must use one of these trusted public keys.
    pub trusted_signing_keys: BTreeSet<String>,
}

impl Default for PluginInstallPolicy {
    fn default() -> Self {
        Self {
            require_signature: true,
            trusted_signing_keys: BTreeSet::new(),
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
    pub version: super::PluginVersion,
    pub install_directory: PathBuf,
    pub state: PluginLifecycleState,
    pub last_error: Option<String>,
    pub previous_versions: Vec<super::PluginVersion>,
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

impl PluginPackageManager {
    pub fn open(
        root: impl Into<PathBuf>,
        policy: PluginInstallPolicy,
    ) -> Result<Self, PluginPackageError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|error| io_error("create plugin store", &root, error))?;
        let state_path = root.join("state.json");
        let state = if state_path.exists() {
            let bytes = read_bounded(&state_path, MAX_PACKAGE_MANIFEST_BYTES, "plugin state")?;
            serde_json::from_slice(&bytes)
                .map_err(|error| PluginPackageError::InvalidManifest(error.to_string()))?
        } else {
            PluginStateFile::default()
        };
        Ok(Self {
            root,
            state_path,
            policy,
            state,
        })
    }

    pub fn list(&self) -> Vec<InstalledPlugin> {
        self.state.plugins.values().cloned().collect()
    }

    pub fn discover(&self) -> Result<Vec<PluginPackageManifest>, PluginPackageError> {
        let mut manifests = Vec::new();
        let entries = fs::read_dir(&self.root)
            .map_err(|error| io_error("read plugin store", &self.root, error))?;
        for entry in entries {
            let entry =
                entry.map_err(|error| io_error("read plugin store entry", &self.root, error))?;
            let path = entry.path();
            if !path.is_dir()
                || path.file_name().and_then(|value| value.to_str()) == Some("state.json")
            {
                continue;
            }
            let manifest_path = path.join("manifest.json");
            if !manifest_path.exists() {
                continue;
            }
            let manifest = read_manifest(&manifest_path)?;
            manifest.validate()?;
            manifests.push(manifest);
        }
        manifests.sort_by(|left, right| left.plugin.plugin_id.cmp(&right.plugin.plugin_id));
        Ok(manifests)
    }

    pub fn install_directory(
        &mut self,
        package_dir: impl AsRef<Path>,
    ) -> Result<InstalledPlugin, PluginPackageError> {
        let package_dir = package_dir.as_ref();
        let manifest = read_manifest(&package_dir.join("manifest.json"))?;
        let module_path = package_dir.join("plugin.wasm");
        let module = read_bounded(&module_path, 64 * 1024 * 1024, "WASM module")?;
        self.validate_package(&manifest, &module)?;
        let id = &manifest.plugin.plugin_id;
        let version = manifest.plugin.version;
        let version_name = format!("{}.{}.{}", version.major, version.minor, version.patch);
        let plugin_root = self.root.join(id);
        let destination = plugin_root.join(&version_name);
        if destination.exists() {
            return Err(PluginPackageError::InvalidState(format!(
                "plugin version {id}@{version_name} is already installed"
            )));
        }
        fs::create_dir_all(&destination)
            .map_err(|error| io_error("create plugin version directory", &destination, error))?;
        fs::copy(
            package_dir.join("manifest.json"),
            destination.join("manifest.json"),
        )
        .map_err(|error| io_error("copy plugin manifest", &destination, error))?;
        fs::copy(&module_path, destination.join("plugin.wasm"))
            .map_err(|error| io_error("copy plugin WASM", &destination, error))?;

        let previous_versions = self
            .state
            .plugins
            .get(id)
            .map(|record| {
                let mut versions = record.previous_versions.clone();
                versions.push(record.version);
                versions
            })
            .unwrap_or_default();
        let record = InstalledPlugin {
            plugin_id: id.clone(),
            version,
            install_directory: destination,
            state: PluginLifecycleState::Disabled,
            last_error: None,
            previous_versions,
        };
        self.state.plugins.insert(id.clone(), record.clone());
        self.persist()?;
        Ok(record)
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
        let record = self
            .state
            .plugins
            .get_mut(plugin_id)
            .ok_or_else(|| PluginPackageError::UnknownPlugin(plugin_id.into()))?;
        record.state = PluginLifecycleState::Failed;
        record.last_error = Some(error.into());
        self.persist()
    }

    pub fn uninstall(&mut self, plugin_id: &str) -> Result<(), PluginPackageError> {
        let record = self
            .state
            .plugins
            .remove(plugin_id)
            .ok_or_else(|| PluginPackageError::UnknownPlugin(plugin_id.into()))?;
        fs::remove_dir_all(self.root.join(plugin_id))
            .map_err(|error| io_error("remove plugin files", &record.install_directory, error))?;
        self.persist()
    }

    pub fn rollback(&mut self, plugin_id: &str) -> Result<InstalledPlugin, PluginPackageError> {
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
        let version_name = format!("{}.{}.{}", previous.major, previous.minor, previous.patch);
        let destination = self.root.join(plugin_id).join(version_name);
        let manifest = read_manifest(&destination.join("manifest.json"))?;
        let module = read_bounded(
            &destination.join("plugin.wasm"),
            64 * 1024 * 1024,
            "WASM module",
        )?;
        self.validate_package(&manifest, &module)?;
        let mut updated = record;
        updated.version = previous;
        updated.install_directory = destination;
        updated.state = PluginLifecycleState::Disabled;
        updated.last_error = None;
        updated.previous_versions.pop();
        self.state.plugins.insert(plugin_id.into(), updated.clone());
        self.persist()?;
        Ok(updated)
    }

    pub fn load_active_into_registry(
        &self,
        registry: &mut PluginRegistry,
    ) -> Result<(), PluginPackageError> {
        for record in self
            .state
            .plugins
            .values()
            .filter(|record| record.state == PluginLifecycleState::Enabled)
        {
            let manifest_path = record.install_directory.join("manifest.json");
            let module_path = record.install_directory.join("plugin.wasm");
            registry
                .register_package(manifest_path, module_path)
                .map_err(PluginPackageError::Plugin)?;
            registry
                .set_enabled(&record.plugin_id, true)
                .map_err(PluginPackageError::Plugin)?;
        }
        Ok(())
    }

    fn set_state(
        &mut self,
        plugin_id: &str,
        state: PluginLifecycleState,
    ) -> Result<(), PluginPackageError> {
        let record = self
            .state
            .plugins
            .get_mut(plugin_id)
            .ok_or_else(|| PluginPackageError::UnknownPlugin(plugin_id.into()))?;
        record.state = state;
        record.last_error = None;
        self.persist()
    }

    fn validate_package(
        &self,
        manifest: &PluginPackageManifest,
        module: &[u8],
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
                if !self.policy.trusted_signing_keys.is_empty()
                    && !self.policy.trusted_signing_keys.contains(key_hex)
                {
                    return Err(PluginPackageError::UntrustedSigningKey(key_hex.clone()));
                }
                let key_bytes = decode_hex(key_hex)
                    .map_err(|_| PluginPackageError::InvalidSignatureEncoding)?;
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
            (None, None) if self.policy.require_signature => {
                return Err(PluginPackageError::SignatureRequired);
            }
            (None, None) => {}
            _ => return Err(PluginPackageError::InvalidSignatureEncoding),
        }
        let mut registry = PluginRegistry::new(super::PluginRuntimeConfig::default())
            .map_err(PluginPackageError::Plugin)?;
        registry
            .register(manifest.to_plugin_manifest(), module)
            .map_err(PluginPackageError::Plugin)?;
        Ok(())
    }

    fn persist(&self) -> Result<(), PluginPackageError> {
        let bytes = serde_json::to_vec_pretty(&self.state)
            .map_err(|error| PluginPackageError::InvalidManifest(error.to_string()))?;
        let temporary = self.state_path.with_extension("json.tmp");
        let mut file = File::create(&temporary)
            .map_err(|error| io_error("create plugin state", &temporary, error))?;
        file.write_all(&bytes)
            .map_err(|error| io_error("write plugin state", &temporary, error))?;
        file.sync_all()
            .map_err(|error| io_error("flush plugin state", &temporary, error))?;
        fs::rename(&temporary, &self.state_path)
            .map_err(|error| io_error("replace plugin state", &self.state_path, error))?;
        Ok(())
    }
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
    let mut file = File::open(path).map_err(|error| io_error("open package file", path, error))?;
    let mut bytes = Vec::with_capacity(metadata.len().min(maximum as u64) as usize);
    file.read_to_end(&mut bytes)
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

fn io_error(operation: &'static str, path: &Path, error: io::Error) -> PluginPackageError {
    PluginPackageError::Io {
        operation,
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

fn validate_digest(digest: &str) -> Result<(), PluginPackageError> {
    if digest.len() != MAX_DIGEST_BYTES || decode_hex(digest).is_err() {
        return Err(PluginPackageError::InvalidDigest);
    }
    Ok(())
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
    use crate::{HOST_PLUGIN_ABI, PluginCapability, PluginVersion};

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

    #[test]
    fn package_digest_and_manifest_are_validated() {
        let root =
            std::env::temp_dir().join(format!("tracelens-package-test-{}", std::process::id()));
        let package = root.join("package");
        let store = root.join("store");
        let module = valid_module();
        let manifest = package_manifest("digest-test", &module);
        write_package(&package, &manifest, &module);
        let mut manager = PluginPackageManager::open(
            &store,
            PluginInstallPolicy {
                require_signature: false,
                trusted_signing_keys: BTreeSet::new(),
            },
        )
        .unwrap();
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
        let root =
            std::env::temp_dir().join(format!("tracelens-lifecycle-test-{}", std::process::id()));
        let package_v1 = root.join("v1");
        let package_v2 = root.join("v2");
        let module = valid_module();
        let mut manifest_v1 = package_manifest("lifecycle-test", &module);
        write_package(&package_v1, &manifest_v1, &module);
        let mut manager = PluginPackageManager::open(
            root.join("store"),
            PluginInstallPolicy {
                require_signature: false,
                trusted_signing_keys: BTreeSet::new(),
            },
        )
        .unwrap();
        manager.install_directory(&package_v1).unwrap();
        manager.enable("lifecycle-test").unwrap();
        manifest_v1.plugin.version.patch = 1;
        write_package(&package_v2, &manifest_v1, &module);
        manager.install_directory(&package_v2).unwrap();
        assert_eq!(manager.list()[0].version.patch, 1);
        manager.rollback("lifecycle-test").unwrap();
        assert_eq!(manager.list()[0].version.patch, 0);
        manager.disable("lifecycle-test").unwrap();
        assert_eq!(manager.list()[0].state, PluginLifecycleState::Disabled);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unsigned_package_is_rejected_by_default() {
        let root =
            std::env::temp_dir().join(format!("tracelens-signature-test-{}", std::process::id()));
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
}
