//! Local plugin repository metadata.
//!
//! The repository index is deliberately passive. It stores metadata supplied by
//! the user or a future explicitly authorized refresh. It never downloads a
//! package and never enables or executes a plugin. This keeps repository
//! discovery separate from the WASM host and makes the opt-in boundary visible
//! to the UI.

use serde::{Deserialize, Serialize};
use tracelens_profiles::{HOST_PLUGIN_ABI, PluginAbiVersion, PluginVersion};

const MAX_ENTRIES: usize = 2_048;
const MAX_TEXT_BYTES: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RepositorySignatureStatus {
    Verified,
    Missing,
    Invalid,
    Unknown,
}

impl RepositorySignatureStatus {
    pub(crate) fn is_trusted(&self) -> bool {
        matches!(self, Self::Verified)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct RepositoryEntry {
    pub plugin_id: String,
    pub name: String,
    pub description: String,
    pub author: String,
    pub version: PluginVersion,
    pub api_version: PluginAbiVersion,
    pub minimum_tracelens_version: PluginVersion,
    pub sha256: String,
    pub signature: RepositorySignatureStatus,
    pub download_url: String,
}

impl RepositoryEntry {
    pub(crate) fn validate(&self) -> Result<(), RepositoryError> {
        if self.plugin_id.is_empty()
            || self.plugin_id.len() > 128
            || !self.plugin_id.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            })
        {
            return Err(RepositoryError::InvalidEntry(
                "plugin_id must use lowercase ASCII package characters".to_owned(),
            ));
        }
        for (field, value) in [
            ("name", self.name.as_str()),
            ("description", self.description.as_str()),
            ("author", self.author.as_str()),
        ] {
            if value.trim().is_empty() || value.len() > MAX_TEXT_BYTES {
                return Err(RepositoryError::InvalidEntry(format!(
                    "{field} must be non-empty and at most {MAX_TEXT_BYTES} bytes"
                )));
            }
        }
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(RepositoryError::InvalidEntry(
                "sha256 must be a 64-character hexadecimal digest".to_owned(),
            ));
        }
        if !self.download_url.starts_with("https://") {
            return Err(RepositoryError::InvalidEntry(
                "download_url must use HTTPS".to_owned(),
            ));
        }
        if self.download_url.len() > MAX_TEXT_BYTES * 4 {
            return Err(RepositoryError::InvalidEntry(
                "download_url is too long".to_owned(),
            ));
        }
        if self.api_version.major != HOST_PLUGIN_ABI.major
            || self.api_version.minor > HOST_PLUGIN_ABI.minor
        {
            return Err(RepositoryError::IncompatibleApi {
                requested: self.api_version,
                supported: HOST_PLUGIN_ABI,
            });
        }
        Ok(())
    }

    pub(crate) fn compatible_with(
        &self,
        tracelens_version: PluginVersion,
        api_version: PluginAbiVersion,
    ) -> bool {
        self.api_version.major == api_version.major
            && self.api_version.minor <= api_version.minor
            && version_key(self.minimum_tracelens_version) <= version_key(tracelens_version)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct UpdateNotice {
    pub plugin_id: String,
    pub installed: PluginVersion,
    pub available: PluginVersion,
    pub signature: RepositorySignatureStatus,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RepositoryError {
    Disabled,
    TooManyEntries {
        maximum: usize,
    },
    InvalidEntry(String),
    IncompatibleApi {
        requested: PluginAbiVersion,
        supported: PluginAbiVersion,
    },
}

impl std::fmt::Display for RepositoryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => formatter.write_str("plugin repository is disabled"),
            Self::TooManyEntries { maximum } => {
                write!(formatter, "plugin repository exceeds {maximum} entries")
            }
            Self::InvalidEntry(message) => write!(formatter, "invalid repository entry: {message}"),
            Self::IncompatibleApi {
                requested,
                supported,
            } => write!(
                formatter,
                "plugin API {}.{} is incompatible with host {}.{}",
                requested.major, requested.minor, supported.major, supported.minor
            ),
        }
    }
}

impl std::error::Error for RepositoryError {}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PluginRepositoryIndex {
    enabled: bool,
    entries: Vec<RepositoryEntry>,
}

impl PluginRepositoryIndex {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            entries: Vec::new(),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub(crate) fn entries(&self) -> &[RepositoryEntry] {
        &self.entries
    }

    pub(crate) fn replace_entries(
        &mut self,
        entries: Vec<RepositoryEntry>,
    ) -> Result<(), RepositoryError> {
        if !self.enabled {
            return Err(RepositoryError::Disabled);
        }
        if entries.len() > MAX_ENTRIES {
            return Err(RepositoryError::TooManyEntries {
                maximum: MAX_ENTRIES,
            });
        }
        let mut validated = Vec::with_capacity(entries.len());
        for entry in entries {
            entry.validate()?;
            if validated
                .iter()
                .any(|existing: &RepositoryEntry| existing.plugin_id == entry.plugin_id)
            {
                return Err(RepositoryError::InvalidEntry(format!(
                    "duplicate plugin_id {}",
                    entry.plugin_id
                )));
            }
            validated.push(entry);
        }
        validated.sort_by(|left, right| left.plugin_id.cmp(&right.plugin_id));
        self.entries = validated;
        Ok(())
    }

    pub(crate) fn search(&self, query: &str) -> Vec<&RepositoryEntry> {
        let query = query.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|entry| {
                query.is_empty()
                    || [
                        entry.plugin_id.as_str(),
                        entry.name.as_str(),
                        entry.description.as_str(),
                        entry.author.as_str(),
                    ]
                    .iter()
                    .any(|value| value.to_ascii_lowercase().contains(&query))
            })
            .collect()
    }

    pub(crate) fn compatible_entries(
        &self,
        tracelens_version: PluginVersion,
        api_version: PluginAbiVersion,
    ) -> Vec<&RepositoryEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.compatible_with(tracelens_version, api_version))
            .collect()
    }

    pub(crate) fn update_notices(
        &self,
        installed: impl IntoIterator<Item = (String, PluginVersion)>,
    ) -> Vec<UpdateNotice> {
        installed
            .into_iter()
            .filter_map(|(plugin_id, installed_version)| {
                let entry = self
                    .entries
                    .iter()
                    .find(|entry| entry.plugin_id == plugin_id)?;
                if version_key(entry.version) > version_key(installed_version) {
                    Some(UpdateNotice {
                        plugin_id,
                        installed: installed_version,
                        available: entry.version,
                        signature: entry.signature.clone(),
                    })
                } else {
                    None
                }
            })
            .collect()
    }
}

fn version_key(version: PluginVersion) -> (u16, u16, u16) {
    (version.major, version.minor, version.patch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, version: PluginVersion) -> RepositoryEntry {
        RepositoryEntry {
            plugin_id: id.to_owned(),
            name: "Example plugin".to_owned(),
            description: "Uses authorized host data".to_owned(),
            author: "TraceLens".to_owned(),
            version,
            api_version: HOST_PLUGIN_ABI,
            minimum_tracelens_version: PluginVersion {
                major: 0,
                minor: 1,
                patch: 0,
            },
            sha256: "a".repeat(64),
            signature: RepositorySignatureStatus::Verified,
            download_url: "https://example.invalid/plugin.tlp".to_owned(),
        }
    }

    #[test]
    fn disabled_repository_rejects_refresh() {
        let mut index = PluginRepositoryIndex::new(false);
        assert_eq!(
            index.replace_entries(vec![entry(
                "example.plugin",
                PluginVersion {
                    major: 1,
                    minor: 0,
                    patch: 0,
                },
            )]),
            Err(RepositoryError::Disabled)
        );
    }

    #[test]
    fn refresh_validates_entries_and_searches_metadata() {
        let mut index = PluginRepositoryIndex::new(true);
        index
            .replace_entries(vec![entry(
                "example.disk",
                PluginVersion {
                    major: 1,
                    minor: 2,
                    patch: 0,
                },
            )])
            .unwrap();
        assert_eq!(index.entries().len(), 1);
        assert_eq!(index.search("DISK").len(), 1);
        assert!(
            index
                .compatible_entries(
                    PluginVersion {
                        major: 0,
                        minor: 1,
                        patch: 0,
                    },
                    HOST_PLUGIN_ABI,
                )
                .len()
                == 1
        );
    }

    #[test]
    fn update_notice_is_read_only_and_signature_is_visible() {
        let mut index = PluginRepositoryIndex::new(true);
        index
            .replace_entries(vec![entry(
                "example.network",
                PluginVersion {
                    major: 2,
                    minor: 0,
                    patch: 0,
                },
            )])
            .unwrap();
        let notices = index.update_notices([(
            "example.network".to_owned(),
            PluginVersion {
                major: 1,
                minor: 0,
                patch: 0,
            },
        )]);
        assert_eq!(notices.len(), 1);
        assert!(notices[0].signature.is_trusted());
    }

    #[test]
    fn invalid_digest_and_non_https_url_are_rejected() {
        let mut invalid = entry(
            "example.invalid",
            PluginVersion {
                major: 1,
                minor: 0,
                patch: 0,
            },
        );
        invalid.sha256 = "not-a-digest".to_owned();
        assert!(matches!(
            invalid.validate(),
            Err(RepositoryError::InvalidEntry(_))
        ));
        invalid.sha256 = "a".repeat(64);
        invalid.download_url = "http://example.invalid/plugin.tlp".to_owned();
        assert!(matches!(
            invalid.validate(),
            Err(RepositoryError::InvalidEntry(_))
        ));
    }
}
