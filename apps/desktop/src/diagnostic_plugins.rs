//! Bounded background access to the local WASM registry.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::thread::{self, JoinHandle};

use tracelens_profiles::{
    PluginInstallPolicy, PluginPackageManager, PluginPackageManifest, PluginRegistry,
    PluginRuntimeConfig, PluginStatus,
};

use crate::plugin_repository::PluginRepositoryIndex;

pub(crate) enum PluginCommand {
    Register { manifest: String, module: String },
    InstallDirectory { package_dir: String },
    Enable { plugin_id: String, enabled: bool },
    Uninstall { plugin_id: String },
    Rollback { plugin_id: String },
    Rule { plugin_id: String, input: String },
    Parse { plugin_id: String, input: String },
}

pub(crate) struct PluginUpdate {
    pub statuses: Vec<PluginStatus>,
    pub output: Option<String>,
    pub error: Option<String>,
}

pub(crate) struct PluginWorker {
    sender: Option<SyncSender<PluginCommand>>,
    replies: Option<Receiver<PluginUpdate>>,
    handle: Option<JoinHandle<()>>,
}

/// UI-owned plugin management state. The worker remains the only component
/// that reads package files or executes WebAssembly. Repository metadata is
/// passive and disabled by default.
pub(crate) struct PluginManagerCenter {
    worker: Option<PluginWorker>,
    statuses: Vec<PluginStatus>,
    repository: PluginRepositoryIndex,
    repository_query: String,
    package_dir: String,
    last_output: Option<String>,
    last_error: Option<String>,
}

impl Default for PluginManagerCenter {
    fn default() -> Self {
        Self {
            worker: None,
            statuses: Vec::new(),
            repository: PluginRepositoryIndex::new(false),
            repository_query: String::new(),
            package_dir: String::new(),
            last_output: None,
            last_error: None,
        }
    }
}

impl PluginManagerCenter {
    pub(crate) fn poll(&mut self) {
        let Some(worker) = self.worker.as_ref() else {
            return;
        };
        loop {
            match worker.poll() {
                Ok(Some(update)) => {
                    self.statuses = update.statuses;
                    self.last_output = update.output;
                    self.last_error = update.error;
                }
                Ok(None) => break,
                Err(error) => {
                    self.last_error = Some(error);
                    break;
                }
            }
        }
    }

    pub(crate) fn render(&mut self, ui: &mut eframe::egui::Ui) {
        ui.heading("Plugin Manager");
        ui.label(
            "WASM plugins run only through the bounded host. Installation and repository refresh are explicit.",
        );
        ui.add_space(8.0);

        ui.group(|ui| {
            ui.label(eframe::egui::RichText::new("PLUGIN HOST").strong());
            if self.worker.is_none() {
                if ui.button("Start plugin host").clicked() {
                    match PluginWorker::start() {
                        Ok(worker) => {
                            self.worker = Some(worker);
                            self.last_error = None;
                        }
                        Err(error) => self.last_error = Some(error),
                    }
                }
                ui.label("Stopped. No plugin code can execute while the host is stopped.");
            } else {
                ui.colored_label(
                    eframe::egui::Color32::from_rgb(84, 204, 137),
                    "● Host running",
                );
                if ui.button("Stop plugin host").clicked() {
                    self.worker.take();
                    self.statuses.clear();
                }
            }
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(eframe::egui::RichText::new("INSTALL PACKAGE").strong());
            ui.label(
                "Provide an explicit package directory containing manifest.json and plugin.wasm.",
            );
            ui.horizontal(|ui| {
                ui.label("Package");
                ui.text_edit_singleline(&mut self.package_dir);
            });
            let can_submit = self.worker.is_some() && !self.package_dir.trim().is_empty();
            if ui
                .add_enabled(
                    can_submit,
                    eframe::egui::Button::new("Validate and install"),
                )
                .clicked()
                && let Some(worker) = self.worker.as_ref()
                && let Err(error) = worker.submit(PluginCommand::InstallDirectory {
                    package_dir: self.package_dir.trim().to_owned(),
                })
            {
                self.last_error = Some(error);
            }
            ui.label("New plugins start disabled. No package is downloaded automatically.");
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(eframe::egui::RichText::new("INSTALLED PLUGINS").strong());
            if self.statuses.is_empty() {
                ui.label("No validated plugins are installed.");
            }
            for status in self.statuses.clone() {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{} v{}.{}.{}",
                        status.manifest.name,
                        status.manifest.version.major,
                        status.manifest.version.minor,
                        status.manifest.version.patch
                    ));
                    ui.label(status.manifest.plugin_id.clone());
                    ui.label(if status.enabled {
                        "Enabled"
                    } else {
                        "Disabled"
                    });
                    if let Some(worker) = self.worker.as_ref()
                        && ui
                            .button(if status.enabled { "Disable" } else { "Enable" })
                            .clicked()
                        && let Err(error) = worker.submit(PluginCommand::Enable {
                            plugin_id: status.manifest.plugin_id.clone(),
                            enabled: !status.enabled,
                        })
                    {
                        self.last_error = Some(error);
                    }
                    if let Some(worker) = self.worker.as_ref()
                        && ui.button("Uninstall").clicked()
                        && let Err(error) = worker.submit(PluginCommand::Uninstall {
                            plugin_id: status.manifest.plugin_id.clone(),
                        })
                    {
                        self.last_error = Some(error);
                    }
                    if let Some(worker) = self.worker.as_ref()
                        && ui.button("Rollback").clicked()
                        && let Err(error) = worker.submit(PluginCommand::Rollback {
                            plugin_id: status.manifest.plugin_id.clone(),
                        })
                    {
                        self.last_error = Some(error);
                    }
                });
                ui.small(format!("Capabilities: {:?}", status.manifest.capabilities));
                ui.small("Declared permissions are informational only. The current ABI grants no host permissions. Runtime limits are enforced by the host and are not raised by the package.");
            }
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(eframe::egui::RichText::new("PLUGIN REPOSITORY").strong());
            let mut enabled = self.repository.enabled();
            if ui.checkbox(&mut enabled, "Enable repository metadata").changed() {
                self.repository.set_enabled(enabled);
            }
            ui.label("The repository index is local metadata only. Network refresh and package download remain disabled.");
            ui.horizontal(|ui| {
                ui.label("Search");
                ui.text_edit_singleline(&mut self.repository_query);
            });
            if !self.repository.enabled() {
                ui.label("Repository disabled");
            } else {
                let entries = self.repository.search(&self.repository_query);
                if entries.is_empty() {
                    ui.label("No indexed plugins. An explicitly authorized index refresh is required.");
                }
                for entry in entries {
                    ui.horizontal(|ui| {
                        ui.label(format!(
                            "{} v{}.{}.{}",
                            entry.name,
                            entry.version.major,
                            entry.version.minor,
                            entry.version.patch
                        ));
                        ui.label(format!("{} · {:?}", entry.plugin_id, entry.signature));
                    });
                }
            }
        });

        if let Some(error) = self.last_error.as_deref() {
            ui.colored_label(eframe::egui::Color32::LIGHT_RED, format!("Error: {error}"));
        }
        if let Some(output) = self.last_output.as_deref() {
            ui.collapsing("Last plugin output", |ui| {
                ui.monospace(output);
            });
        }
    }
}

impl PluginWorker {
    pub fn start() -> Result<Self, String> {
        let root = default_plugin_root();
        Self::start_with_root(root)
    }

    fn start_with_root(root: PathBuf) -> Result<Self, String> {
        let config = PluginRuntimeConfig::default();
        let input_limit = config.max_input_bytes;
        let mut registry = PluginRegistry::new(config).map_err(|error| error.to_string())?;
        let mut package_manager = PluginPackageManager::open(root, PluginInstallPolicy::default())
            .map_err(|error| error.to_string())?;
        package_manager
            .load_active_into_registry(&mut registry)
            .map_err(|error| error.to_string())?;
        let (sender, commands) = mpsc::sync_channel(1);
        let (updates, replies) = mpsc::sync_channel(1);
        let handle = thread::Builder::new()
            .name("tracelens-plugin-host".to_owned())
            .spawn(move || {
                while let Ok(command) = commands.recv() {
                    let result = execute(&mut registry, &mut package_manager, command, input_limit);
                    let (output, error) = match result {
                        Ok(output) => (output, None),
                        Err(error) => (None, Some(error)),
                    };
                    if updates
                        .send(PluginUpdate {
                            statuses: registry.statuses(),
                            output,
                            error,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .map_err(|error| format!("start plugin host worker: {error}"))?;
        Ok(Self {
            sender: Some(sender),
            replies: Some(replies),
            handle: Some(handle),
        })
    }

    pub fn submit(&self, command: PluginCommand) -> Result<(), String> {
        self.sender
            .as_ref()
            .ok_or_else(|| "plugin host has stopped".to_owned())?
            .try_send(command)
            .map_err(|error| format!("plugin host request was rejected: {error}"))
    }

    pub fn poll(&self) -> Result<Option<PluginUpdate>, String> {
        match self.replies.as_ref().map(Receiver::try_recv) {
            Some(Ok(update)) => Ok(Some(update)),
            Some(Err(TryRecvError::Empty)) => Ok(None),
            _ => Err("plugin host worker disconnected".to_owned()),
        }
    }
}

impl Drop for PluginWorker {
    fn drop(&mut self) {
        // Release both channels before joining, including an unconsumed reply.
        self.sender.take();
        self.replies.take();
        if let Some(handle) = self.handle.take()
            && handle.join().is_err()
        {
            eprintln!("TraceLens plugin host worker panicked during shutdown");
        }
    }
}

fn execute(
    registry: &mut PluginRegistry,
    package_manager: &mut PluginPackageManager,
    command: PluginCommand,
    input_limit: usize,
) -> Result<Option<String>, String> {
    match command {
        PluginCommand::Register { manifest, module } => registry
            .register_package(manifest, module)
            .map(|()| None)
            .map_err(|error| error.to_string()),
        PluginCommand::InstallDirectory { package_dir } => {
            let manifest_path = std::path::Path::new(&package_dir).join("manifest.json");
            let manifest_bytes = std::fs::read(&manifest_path)
                .map_err(|error| format!("read package manifest before install: {error}"))?;
            let incoming: PluginPackageManifest = serde_json::from_slice(&manifest_bytes)
                .map_err(|error| format!("parse package manifest before install: {error}"))?;
            if registry
                .statuses()
                .iter()
                .any(|status| status.manifest.plugin_id == incoming.plugin.plugin_id)
            {
                return Err(format!(
                    "plugin {} is loaded in this host; stop and restart the plugin host before upgrading it",
                    incoming.plugin.plugin_id
                ));
            }
            let installed = package_manager
                .install_directory(package_dir)
                .map_err(|error| error.to_string())?;
            let manifest_path = installed.install_directory.join("manifest.json");
            let module_path = installed.install_directory.join("plugin.wasm");
            registry
                .register_package(manifest_path, module_path)
                .map_err(|error| error.to_string())?;
            Ok(Some(format!(
                "installed {} v{}.{}.{} in disabled state",
                installed.plugin_id,
                installed.version.major,
                installed.version.minor,
                installed.version.patch
            )))
        }
        PluginCommand::Enable { plugin_id, enabled } => registry
            .set_enabled(&plugin_id, enabled)
            .map(|()| {
                let lifecycle = if enabled {
                    package_manager.enable(&plugin_id)
                } else {
                    package_manager.disable(&plugin_id)
                };
                if let Err(error) = lifecycle {
                    return Some(format!(
                        "plugin state changed in memory, but package state was not persisted: {error}"
                    ));
                }
                None
            })
            .map_err(|error| error.to_string()),
        PluginCommand::Uninstall { plugin_id } => {
            registry
                .set_enabled(&plugin_id, false)
                .map_err(|error| error.to_string())?;
            package_manager
                .uninstall(&plugin_id)
                .map_err(|error| error.to_string())?;
            Ok(Some(format!(
                "uninstalled {plugin_id}; restart the host before reinstalling the same ID"
            )))
        }
        PluginCommand::Rollback { plugin_id } => {
            registry
                .set_enabled(&plugin_id, false)
                .map_err(|error| error.to_string())?;
            let rolled_back = package_manager
                .rollback(&plugin_id)
                .map_err(|error| error.to_string())?;
            Ok(Some(format!(
                "rolled back {} to v{}.{}.{}; restart the host to load the selected version",
                rolled_back.plugin_id,
                rolled_back.version.major,
                rolled_back.version.minor,
                rolled_back.version.patch
            )))
        }
        PluginCommand::Rule { plugin_id, input } => {
            let input = parse_input(&input, input_limit)?;
            registry
                .run_rule(&plugin_id, &input)
                .map(|output| Some(format!("{output:#?}")))
                .map_err(|error| error.to_string())
        }
        PluginCommand::Parse { plugin_id, input } => {
            let input = parse_input(&input, input_limit)?;
            registry
                .run_data_parser(&plugin_id, &input)
                .map(|output| Some(format!("{output:#?}")))
                .map_err(|error| error.to_string())
        }
    }
}

fn default_plugin_root() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
        .join("TraceLens")
        .join("plugins")
}

fn parse_input(input: &str, limit: usize) -> Result<serde_json::Value, String> {
    if input.len() > limit {
        return Err(format!("plugin JSON input exceeds {limit} bytes"));
    }
    serde_json::from_str(input).map_err(|error| format!("invalid plugin JSON input: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_input_before_plugin_execution() {
        assert!(parse_input("invalid", 128).is_err());
        assert!(parse_input("{}", 1).is_err());
        assert_eq!(parse_input("{}", 2).unwrap(), serde_json::json!({}));
    }

    #[test]
    fn package_failure_does_not_stop_background_host() {
        let worker = PluginWorker::start().unwrap();
        worker
            .submit(PluginCommand::Register {
                manifest: "target/P11_TEST_FIXTURE_missing_manifest.json".to_owned(),
                module: "target/P11_TEST_FIXTURE_missing_module.wasm".to_owned(),
            })
            .unwrap();
        let update = worker
            .replies
            .as_ref()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert!(update.error.is_some());
        worker
            .submit(PluginCommand::Enable {
                plugin_id: "missing".to_owned(),
                enabled: true,
            })
            .unwrap();
        let update = worker
            .replies
            .as_ref()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert!(update.error.unwrap().contains("not registered"));
    }

    #[test]
    fn shutdown_releases_unconsumed_reply() {
        let worker = PluginWorker::start().unwrap();
        worker
            .submit(PluginCommand::Enable {
                plugin_id: "missing".to_owned(),
                enabled: false,
            })
            .unwrap();
        drop(worker);
    }
}
