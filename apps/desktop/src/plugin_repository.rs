//! Local plugin repository metadata.
//!
//! The repository index is deliberately passive. It stores metadata supplied by
//! the user or a future explicitly authorized refresh. It never downloads a
//! package and never enables or executes a plugin. This keeps repository
//! discovery separate from the WASM host and makes the opt-in boundary visible
//! to the UI.

use serde::{Deserialize, Serialize};
use tracelens_profiles::{HOST_PLUGIN_ABI, PluginAbiVersion, PluginVersion, validate_plugin_id};

const MAX_ENTRIES: usize = 2_048;
const MAX_TEXT_BYTES: usize = 512;

/// Signature state supplied by repository metadata. Repository entries are
/// user-supplied metadata only: the host has not fetched or cryptographically
/// verified any package, so even a metadata claim of `verified` is treated as
/// an unverified `Claimed` status and never as trust.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RepositorySignatureStatus {
    #[serde(alias = "verified")]
    Claimed,
    Missing,
    Invalid,
    Unknown,
}

impl RepositorySignatureStatus {
    /// Metadata cannot establish cryptographic verification.
    pub(crate) fn is_trusted(&self) -> bool {
        false
    }

    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Claimed => "已声明（未验证）",
            Self::Missing => "缺失",
            Self::Invalid => "无效",
            Self::Unknown => "未知",
        }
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
        validate_plugin_id(&self.plugin_id).map_err(|message| {
            RepositoryError::InvalidEntry(format!("plugin_id 不是安全的包 ID：{message}"))
        })?;
        for (field, value) in [
            ("name", self.name.as_str()),
            ("description", self.description.as_str()),
            ("author", self.author.as_str()),
        ] {
            if value.trim().is_empty() || value.len() > MAX_TEXT_BYTES {
                return Err(RepositoryError::InvalidEntry(format!(
                    "{field} 必须非空且不超过 {MAX_TEXT_BYTES} 字节"
                )));
            }
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(RepositoryError::InvalidEntry(
                "sha256 必须是 64 位小写十六进制摘要".to_owned(),
            ));
        }
        validate_download_url(&self.download_url)?;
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
            Self::Disabled => formatter.write_str("插件仓库已禁用"),
            Self::TooManyEntries { maximum } => {
                write!(formatter, "插件仓库条目超过 {maximum} 个")
            }
            Self::InvalidEntry(message) => write!(formatter, "无效的仓库条目：{message}"),
            Self::IncompatibleApi {
                requested,
                supported,
            } => write!(
                formatter,
                "插件 API {}.{} 与宿主 {}.{} 不兼容",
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
                    "重复的 plugin_id {}",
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

/// Requires an exact `https://` URL with a non-empty, fully qualified DNS host
/// and no userinfo, IP literal, or control/whitespace characters. The
/// repository never downloads automatically; this validation keeps future
/// explicit refresh/download paths off loopback, private, and malformed URLs.
fn validate_download_url(url: &str) -> Result<(), RepositoryError> {
    let invalid = |message: &str| {
        Err(RepositoryError::InvalidEntry(format!(
            "download_url {message}"
        )))
    };
    if url.len() > MAX_TEXT_BYTES * 4 {
        return invalid("过长");
    }
    if url
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return invalid("不得包含空白或控制字符");
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return invalid("必须使用精确的 https 协议");
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let remainder = &rest[authority_end..];
    if authority.is_empty() {
        return invalid("必须包含主机");
    }
    if authority.contains('@') {
        return invalid("不得包含用户信息");
    }
    if authority.starts_with('[') || authority.contains('[') || authority.contains(']') {
        return invalid("不得使用 IP 字面量主机");
    }
    if remainder.contains('\\') {
        return invalid("不得包含反斜杠");
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port)) => {
            if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                return invalid("端口无效");
            }
            match port.parse::<u16>() {
                Ok(0) | Err(_) => return invalid("端口无效"),
                Ok(_) => {}
            }
            host
        }
        None => authority,
    };
    if host.is_empty() {
        return invalid("必须包含主机");
    }
    if host.len() > 253 {
        return invalid("主机过长");
    }
    if host.eq_ignore_ascii_case("localhost") {
        return invalid("不得引用 localhost");
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok()
        || host
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return invalid("不得使用 IP 地址主机");
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return invalid("必须使用完全限定主机名");
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return invalid("主机名无效");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return invalid("主机名无效");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return invalid("主机名无效");
        }
    }
    Ok(())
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
            signature: RepositorySignatureStatus::Claimed,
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
    fn update_notice_is_read_only_and_metadata_signature_is_never_trusted() {
        let mut index = PluginRepositoryIndex::new(true);
        let mut claimed = entry(
            "example.network",
            PluginVersion {
                major: 2,
                minor: 0,
                patch: 0,
            },
        );
        claimed.signature = RepositorySignatureStatus::Claimed;
        index.replace_entries(vec![claimed]).unwrap();
        let notices = index.update_notices([(
            "example.network".to_owned(),
            PluginVersion {
                major: 1,
                minor: 0,
                patch: 0,
            },
        )]);
        assert_eq!(notices.len(), 1);
        assert!(!notices[0].signature.is_trusted());
        assert_eq!(notices[0].signature.label(), "已声明（未验证）");

        let deserialized: RepositoryEntry = serde_json::from_value(serde_json::json!({
            "plugin_id": "example.network",
            "name": "Example",
            "description": "Example plugin",
            "author": "TraceLens",
            "version": {"major": 1, "minor": 0, "patch": 0},
            "api_version": {"major": 1, "minor": 0},
            "minimum_tracelens_version": {"major": 0, "minor": 1, "patch": 0},
            "sha256": "a".repeat(64),
            "signature": "verified",
            "download_url": "https://example.invalid/plugin.tlp"
        }))
        .unwrap();
        assert_eq!(deserialized.signature, RepositorySignatureStatus::Claimed);
        assert!(!deserialized.signature.is_trusted());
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
        for bad_url in [
            "https://",
            "https:///plugin.tlp",
            "https://example.invalid:0/plugin.tlp",
            "https://example.invalid:notaport/plugin.tlp",
            "https://user:password@example.invalid/plugin.tlp",
            "https://127.0.0.1/plugin.tlp",
            "https://10.0.0.1/plugin.tlp",
            "https://[::1]/plugin.tlp",
            "https://localhost/plugin.tlp",
            "https://intranet/plugin.tlp",
            "https://example.invalid/plugin.tlp extra",
            "https://example.invalid\\plugin.tlp",
            "HTTPS://example.invalid/plugin.tlp",
            "https://example.invalid./plugin.tlp",
        ] {
            invalid.download_url = bad_url.to_owned();
            assert!(
                matches!(invalid.validate(), Err(RepositoryError::InvalidEntry(_))),
                "expected {bad_url:?} to be rejected"
            );
        }
        for good_url in [
            "https://example.invalid/plugin.tlp",
            "https://plugins.example.com:8443/v1/plugin.tlp?download=1",
            "https://cdn.example.co.uk/plugin.tlp",
        ] {
            invalid.download_url = good_url.to_owned();
            assert!(invalid.validate().is_ok(), "expected {good_url:?} accepted");
        }
    }

    #[test]
    fn rejects_unsafe_plugin_ids() {
        for bad_id in [".", "..", "", "con", "a/b", "a\\b", "trailing."] {
            let mut candidate = entry(
                bad_id,
                PluginVersion {
                    major: 1,
                    minor: 0,
                    patch: 0,
                },
            );
            assert!(
                matches!(candidate.validate(), Err(RepositoryError::InvalidEntry(_))),
                "expected {bad_id:?} rejected"
            );
            candidate.plugin_id = "valid.id".to_owned();
            candidate.download_url = "https://example.invalid/plugin.tlp".to_owned();
            assert!(candidate.validate().is_ok());
        }
    }
}
