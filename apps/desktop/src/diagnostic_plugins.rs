//! Bounded background access to the local WASM registry.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::thread::{self, JoinHandle};

use tracelens_profiles::{
    InstalledPlugin, PluginInstallPolicy, PluginLifecycleState, PluginPackageManager,
    PluginRegistry, PluginRuntimeConfig, PluginStatus,
};

use crate::plugin_repository::PluginRepositoryIndex;

#[allow(dead_code)]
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
    pub installed: Vec<InstalledPlugin>,
    pub output: Option<String>,
    pub error: Option<String>,
}

pub(crate) struct PluginWorker {
    sender: Option<SyncSender<PluginCommand>>,
    replies: Option<Receiver<PluginUpdate>>,
    handle: Option<JoinHandle<()>>,
    initial: Option<PluginUpdate>,
}

/// UI-owned plugin management state. The worker remains the only component
/// that reads package files or executes WebAssembly. Repository metadata is
/// passive and disabled by default.
pub(crate) struct PluginManagerCenter {
    worker: Option<PluginWorker>,
    statuses: Vec<PluginStatus>,
    installed: Vec<InstalledPlugin>,
    repository: PluginRepositoryIndex,
    repository_query: String,
    package_dir: String,
    invoke_plugin_id: String,
    invoke_input: String,
    last_output: Option<String>,
    last_error: Option<String>,
}

impl Default for PluginManagerCenter {
    fn default() -> Self {
        Self {
            worker: None,
            statuses: Vec::new(),
            installed: Vec::new(),
            repository: PluginRepositoryIndex::new(false),
            repository_query: String::new(),
            package_dir: String::new(),
            invoke_plugin_id: String::new(),
            invoke_input: "{}".to_owned(),
            last_output: None,
            last_error: None,
        }
    }
}

impl PluginManagerCenter {
    fn apply_update(&mut self, update: PluginUpdate) {
        self.statuses = update.statuses;
        self.installed = update.installed;
        self.last_output = update.output;
        self.last_error = update.error;
    }

    fn submit(&mut self, command: PluginCommand) {
        let result = self
            .worker
            .as_ref()
            .ok_or_else(|| "插件宿主已停止".to_owned())
            .and_then(|worker| worker.submit(command));
        if let Err(error) = result {
            self.last_error = Some(error);
        }
    }

    pub(crate) fn poll(&mut self) {
        if self.worker.is_none() {
            return;
        }
        loop {
            let outcome = match self.worker.as_ref() {
                Some(worker) => worker.poll(),
                None => return,
            };
            match outcome {
                Ok(Some(update)) => self.apply_update(update),
                Ok(None) => break,
                Err(error) => {
                    self.last_error = Some(error);
                    break;
                }
            }
        }
    }

    pub(crate) fn render(&mut self, ui: &mut eframe::egui::Ui) {
        ui.heading("插件管理器");
        ui.label("WASM 插件仅通过受限宿主运行。安装与仓库刷新均需显式操作。");
        ui.add_space(8.0);

        ui.group(|ui| {
            ui.label(eframe::egui::RichText::new("插件宿主").strong());
            if self.worker.is_none() {
                if ui.button("启动插件宿主").clicked() {
                    match PluginWorker::start() {
                        Ok(mut worker) => {
                            if let Some(initial) = worker.take_initial() {
                                self.apply_update(initial);
                            }
                            self.worker = Some(worker);
                            self.last_error = None;
                        }
                        Err(error) => self.last_error = Some(error),
                    }
                }
                ui.label("已停止。宿主停止期间不会执行任何插件代码。");
            } else {
                ui.colored_label(
                    eframe::egui::Color32::from_rgb(84, 204, 137),
                    "● 宿主运行中",
                );
                if ui.button("停止插件宿主").clicked() {
                    self.worker.take();
                    self.statuses.clear();
                }
            }
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(eframe::egui::RichText::new("安装包").strong());
            ui.label("请提供一个明确指定的包目录，其中包含 manifest.json 和 plugin.wasm。");
            ui.horizontal(|ui| {
                ui.label("包");
                ui.text_edit_singleline(&mut self.package_dir);
            });
            let can_submit = self.worker.is_some() && !self.package_dir.trim().is_empty();
            if ui
                .add_enabled(can_submit, eframe::egui::Button::new("校验并安装"))
                .clicked()
            {
                let package_dir = self.package_dir.trim().to_owned();
                self.submit(PluginCommand::InstallDirectory { package_dir });
            }
            ui.label("新插件默认以禁用状态启动。不会自动下载任何包。");
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(eframe::egui::RichText::new("已安装插件").strong());
            let host_running = self.worker.is_some();
            let installed = self.installed.clone();
            let statuses = self.statuses.clone();
            if installed.is_empty() && statuses.is_empty() {
                ui.label("暂无已安装且通过校验的插件。");
            }
            for record in &installed {
                let status = statuses
                    .iter()
                    .find(|status| status.manifest.plugin_id == record.plugin_id);
                let name = status
                    .map(|status| status.manifest.name.clone())
                    .unwrap_or_else(|| record.plugin_id.clone());
                let mut command = None;
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{} v{}.{}.{}",
                        name,
                        record.version.major,
                        record.version.minor,
                        record.version.patch
                    ));
                    ui.label(record.plugin_id.clone());
                    ui.label(lifecycle_label(record.state));
                    if record.state == PluginLifecycleState::Enabled {
                        if ui
                            .add_enabled(host_running, eframe::egui::Button::new("禁用"))
                            .clicked()
                        {
                            command = Some(PluginCommand::Enable {
                                plugin_id: record.plugin_id.clone(),
                                enabled: false,
                            });
                        }
                    } else if ui
                        .add_enabled(host_running, eframe::egui::Button::new("启用"))
                        .clicked()
                    {
                        command = Some(PluginCommand::Enable {
                            plugin_id: record.plugin_id.clone(),
                            enabled: true,
                        });
                    }
                    if ui
                        .add_enabled(host_running, eframe::egui::Button::new("卸载"))
                        .clicked()
                    {
                        command = Some(PluginCommand::Uninstall {
                            plugin_id: record.plugin_id.clone(),
                        });
                    }
                    if !record.previous_versions.is_empty()
                        && ui
                            .add_enabled(host_running, eframe::egui::Button::new("回滚"))
                            .clicked()
                    {
                        command = Some(PluginCommand::Rollback {
                            plugin_id: record.plugin_id.clone(),
                        });
                    }
                });
                if let Some(command) = command {
                    self.submit(command);
                }
                if status.is_none() {
                    ui.small("当前宿主中未加载。");
                }
                if let Some(status) = status {
                    ui.small(format!("能力：{:?}", status.manifest.capabilities));
                }
                if !record.previous_versions.is_empty() {
                    let versions = record
                        .previous_versions
                        .iter()
                        .map(|version| {
                            format!("{}.{}.{}", version.major, version.minor, version.patch)
                        })
                        .collect::<Vec<_>>()
                        .join("、");
                    ui.small(format!("可回滚版本：{versions}"));
                }
                ui.small("声明的权限仅供参考。当前 ABI 不授予任何宿主权限。运行时限制由宿主强制执行，包无法提高这些限制。");
                if let Some(error) = record.last_error.as_deref() {
                    ui.colored_label(
                        eframe::egui::Color32::from_rgb(220, 120, 100),
                        format!("包错误：{error}"),
                    );
                }
            }
            for status in statuses.iter().filter(|status| {
                !installed
                    .iter()
                    .any(|record| record.plugin_id == status.manifest.plugin_id)
            }) {
                let mut command = None;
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
                        "已启用"
                    } else {
                        "已禁用"
                    });
                    if ui
                        .add_enabled(host_running, eframe::egui::Button::new(if status.enabled {
                            "禁用"
                        } else {
                            "启用"
                        }))
                        .clicked()
                    {
                        command = Some(PluginCommand::Enable {
                            plugin_id: status.manifest.plugin_id.clone(),
                            enabled: !status.enabled,
                        });
                    }
                });
                if let Some(command) = command {
                    self.submit(command);
                }
                ui.small(format!("能力：{:?}", status.manifest.capabilities));
            }
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(eframe::egui::RichText::new("执行插件").strong());
            ui.label(
                "使用显式 JSON 输入运行已启用插件导出的规则或解析器。不会自动提供任何宿主数据。",
            );
            ui.horizontal(|ui| {
                ui.label("插件 ID");
                ui.text_edit_singleline(&mut self.invoke_plugin_id);
            });
            ui.horizontal(|ui| {
                ui.label("输入 JSON");
                ui.text_edit_singleline(&mut self.invoke_input);
            });
            let can_submit = self.worker.is_some()
                && !self.invoke_plugin_id.trim().is_empty()
                && !self.invoke_input.trim().is_empty();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(can_submit, eframe::egui::Button::new("运行规则"))
                    .clicked()
                {
                    self.submit(PluginCommand::Rule {
                        plugin_id: self.invoke_plugin_id.trim().to_owned(),
                        input: self.invoke_input.clone(),
                    });
                }
                if ui
                    .add_enabled(can_submit, eframe::egui::Button::new("运行解析器"))
                    .clicked()
                {
                    self.submit(PluginCommand::Parse {
                        plugin_id: self.invoke_plugin_id.trim().to_owned(),
                        input: self.invoke_input.clone(),
                    });
                }
            });
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(eframe::egui::RichText::new("插件仓库").strong());
            let mut enabled = self.repository.enabled();
            if ui.checkbox(&mut enabled, "启用仓库元数据").changed() {
                self.repository.set_enabled(enabled);
            }
            ui.label("仓库索引仅为本地元数据。网络刷新和包下载保持禁用。");
            ui.horizontal(|ui| {
                ui.label("搜索");
                ui.text_edit_singleline(&mut self.repository_query);
            });
            if !self.repository.enabled() {
                ui.label("仓库已禁用");
            } else {
                let entries = self.repository.search(&self.repository_query);
                if entries.is_empty() {
                    ui.label("暂无已索引插件。需要显式授权的索引刷新。");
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
                        ui.label(format!(
                            "{} · 签名：{}",
                            entry.plugin_id,
                            entry.signature.label()
                        ));
                    });
                }
            }
        });

        if let Some(error) = self.last_error.as_deref() {
            ui.colored_label(eframe::egui::Color32::LIGHT_RED, format!("错误：{error}"));
        }
        if let Some(output) = self.last_output.as_deref() {
            ui.collapsing("上次插件输出", |ui| {
                ui.monospace(output);
            });
        }
    }
}

fn lifecycle_label(state: PluginLifecycleState) -> &'static str {
    match state {
        PluginLifecycleState::Installed => "已安装",
        PluginLifecycleState::Enabled => "已启用",
        PluginLifecycleState::Disabled => "已禁用",
        PluginLifecycleState::Failed => "失败",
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
        let initial = PluginUpdate {
            statuses: registry.statuses(),
            installed: package_manager.list(),
            output: None,
            error: None,
        };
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
                            installed: package_manager.list(),
                            output,
                            error,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .map_err(|error| format!("启动插件宿主工作线程：{error}"))?;
        Ok(Self {
            sender: Some(sender),
            replies: Some(replies),
            handle: Some(handle),
            initial: Some(initial),
        })
    }

    /// Returns the startup inventory loaded when the host started. This is
    /// delivered outside the command reply channel so an existing caller
    /// waiting for its first command reply keeps working.
    pub fn take_initial(&mut self) -> Option<PluginUpdate> {
        self.initial.take()
    }

    pub fn submit(&self, command: PluginCommand) -> Result<(), String> {
        self.sender
            .as_ref()
            .ok_or_else(|| "插件宿主已停止".to_owned())?
            .try_send(command)
            .map_err(|error| format!("插件宿主请求被拒绝：{error}"))
    }

    pub fn poll(&self) -> Result<Option<PluginUpdate>, String> {
        match self.replies.as_ref().map(Receiver::try_recv) {
            Some(Ok(update)) => Ok(Some(update)),
            Some(Err(TryRecvError::Empty)) => Ok(None),
            _ => Err("插件宿主工作线程已断开".to_owned()),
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
            let installed = package_manager
                .install_and_register(registry, &package_dir)
                .map_err(|error| error.to_string())?;
            Ok(Some(format!(
                "已安装 {} v{}.{}.{}（禁用状态）",
                installed.plugin_id,
                installed.version.major,
                installed.version.minor,
                installed.version.patch
            )))
        }
        PluginCommand::Enable { plugin_id, enabled } => {
            if !registry.is_registered(&plugin_id) {
                return Err(format!(
                    "插件 {plugin_id} 未在此宿主中注册；安装或修复后请重启插件宿主"
                ));
            }
            let lifecycle = if enabled {
                package_manager.enable(&plugin_id)
            } else {
                package_manager.disable(&plugin_id)
            };
            lifecycle.map_err(|error| error.to_string())?;
            if let Err(error) = registry.set_enabled(&plugin_id, enabled) {
                let revert = if enabled {
                    package_manager.disable(&plugin_id)
                } else {
                    package_manager.enable(&plugin_id)
                };
                if let Err(revert_error) = revert {
                    return Err(format!(
                        "{error}；恢复已持久化的插件状态失败：{revert_error}"
                    ));
                }
                return Err(error.to_string());
            }
            Ok(None)
        }
        PluginCommand::Uninstall { plugin_id } => {
            package_manager
                .uninstall(&plugin_id)
                .map_err(|error| error.to_string())?;
            let _ = registry.unregister(&plugin_id);
            Ok(Some(format!("已卸载 {plugin_id}")))
        }
        PluginCommand::Rollback { plugin_id } => {
            let rolled_back = package_manager
                .rollback(&plugin_id)
                .map_err(|error| error.to_string())?;
            package_manager
                .reload_plugin_into_registry(registry, &plugin_id)
                .map_err(|error| error.to_string())?;
            let version = format!(
                "{}.{}.{}",
                rolled_back.version.major, rolled_back.version.minor, rolled_back.version.patch
            );
            let message = if rolled_back.state == PluginLifecycleState::Enabled {
                format!(
                    "已将 {} 回滚到 v{version} 并加载所选版本",
                    rolled_back.plugin_id
                )
            } else {
                format!(
                    "已将 {} 回滚到 v{version}；启用后即可运行所选版本",
                    rolled_back.plugin_id
                )
            };
            Ok(Some(message))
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
        return Err(format!("插件 JSON 输入超过 {limit} 字节"));
    }
    serde_json::from_str(input).map_err(|error| format!("无效的插件 JSON 输入：{error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn receive(worker: &PluginWorker) -> PluginUpdate {
        worker
            .replies
            .as_ref()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
    }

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
        let update = receive(&worker);
        assert!(update.error.is_some());
        worker
            .submit(PluginCommand::Enable {
                plugin_id: "missing".to_owned(),
                enabled: true,
            })
            .unwrap();
        let update = receive(&worker);
        assert!(update.error.unwrap().contains("未在此宿主中注册"));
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

    #[test]
    fn installs_enables_reloads_and_runs_official_package() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tracelens-plugin-host-{}-{nanos}",
            std::process::id()
        ));
        let store = root.join("plugins");
        let package = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/plugins/official/disk-anomaly");
        let plugin_id = "official.disk-anomaly";

        let mut worker = PluginWorker::start_with_root(store.clone()).unwrap();
        let initial = worker.take_initial().unwrap();
        assert!(initial.installed.is_empty());
        assert!(initial.statuses.is_empty());

        worker
            .submit(PluginCommand::InstallDirectory {
                package_dir: package.to_string_lossy().into_owned(),
            })
            .unwrap();
        let update = receive(&worker);
        assert!(update.error.is_none(), "{:?}", update.error);
        assert_eq!(update.installed.len(), 1);
        assert_eq!(update.statuses.len(), 1);
        assert!(!update.statuses[0].enabled);

        worker
            .submit(PluginCommand::Enable {
                plugin_id: plugin_id.to_owned(),
                enabled: true,
            })
            .unwrap();
        let update = receive(&worker);
        assert!(update.error.is_none(), "{:?}", update.error);
        assert!(update.statuses[0].enabled);

        worker
            .submit(PluginCommand::Rule {
                plugin_id: plugin_id.to_owned(),
                input: "{}".to_owned(),
            })
            .unwrap();
        let update = receive(&worker);
        assert!(update.error.is_none(), "{:?}", update.error);
        assert!(update.output.unwrap().contains("findings"));
        drop(worker);

        // Restart: enabled package reloads from persisted state and runs again.
        let mut restarted = PluginWorker::start_with_root(store.clone()).unwrap();
        let initial = restarted.take_initial().unwrap();
        assert_eq!(initial.installed.len(), 1);
        assert_eq!(initial.installed[0].state, PluginLifecycleState::Enabled);
        assert_eq!(initial.statuses.len(), 1);
        assert!(initial.statuses[0].enabled);
        restarted
            .submit(PluginCommand::Rule {
                plugin_id: plugin_id.to_owned(),
                input: "{}".to_owned(),
            })
            .unwrap();
        let update = receive(&restarted);
        assert!(update.error.is_none(), "{:?}", update.error);
        drop(restarted);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn disabled_package_survives_restart_and_can_be_enabled() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tracelens-plugin-host-disabled-{}-{nanos}",
            std::process::id()
        ));
        let store = root.join("plugins");
        let package = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/plugins/official/system-stutter");
        let mut worker = PluginWorker::start_with_root(store.clone()).unwrap();
        let _ = worker.take_initial();
        worker
            .submit(PluginCommand::InstallDirectory {
                package_dir: package.to_string_lossy().into_owned(),
            })
            .unwrap();
        let update = receive(&worker);
        assert!(update.error.is_none(), "{:?}", update.error);
        drop(worker);

        let mut restarted = PluginWorker::start_with_root(store).unwrap();
        let initial = restarted.take_initial().unwrap();
        assert_eq!(initial.installed.len(), 1);
        assert_eq!(initial.installed[0].state, PluginLifecycleState::Disabled);
        assert_eq!(initial.statuses.len(), 1);
        assert!(!initial.statuses[0].enabled);
        restarted
            .submit(PluginCommand::Enable {
                plugin_id: "official.system-stutter".to_owned(),
                enabled: true,
            })
            .unwrap();
        let update = receive(&restarted);
        assert!(update.error.is_none(), "{:?}", update.error);
        assert!(update.statuses[0].enabled);
        drop(restarted);
        let _ = std::fs::remove_dir_all(root);
    }
}
