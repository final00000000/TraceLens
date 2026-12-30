//! Bounded background access to the local WASM registry.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::thread::{self, JoinHandle};

use eframe::egui::{Align, Label, Layout, Margin, TextEdit};
use tracelens_profiles::{
    InstalledPlugin, PluginCapability, PluginInstallPolicy, PluginLifecycleState,
    PluginPackageManager, PluginRegistry, PluginRuntimeConfig, PluginStatus,
};

use crate::plugin_repository::{PluginRepositoryIndex, RepositorySignatureStatus};
use crate::theme::{Palette, Tone};
use crate::ui_icons::IconKind;
use crate::ui_kit::{
    Card, badge, body_small, collapsible, display_text, divider, empty_state, error_banner,
    ghost_button_icon, heading, info_banner, live_dot, mono, mono_font, muted, page_header,
    pill_button, primary_button_icon, search_input, secondary_button_icon, section_label,
    warning_banner,
};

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
        let palette = Palette::for_ui(ui);
        let _ = page_header(
            ui,
            "插件管理器",
            "WASM 插件仅通过受限宿主运行。安装与仓库刷新均需显式操作。",
            |_ui| {},
        );

        if let Some(error) = self.last_error.clone() {
            error_banner(ui, error);
            ui.add_space(8.0);
        }

        // -- Plugin host --------------------------------------------------------
        let host_running = self.worker.is_some();
        let mut start_host = false;
        let mut stop_host = false;
        let _ = Card::new().show(ui, |ui| {
            ui.horizontal(|ui| {
                live_dot(ui, host_running, false);
                ui.add(Label::new(
                    display_text("插件宿主", 15.0).color(palette.text),
                ));
                badge(
                    ui,
                    if host_running {
                        "宿主运行中"
                    } else {
                        "宿主已停止"
                    },
                    if host_running {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if host_running {
                        if secondary_button_icon(ui, IconKind::Stop, "停止插件宿主").clicked()
                        {
                            stop_host = true;
                        }
                    } else if primary_button_icon(ui, IconKind::Play, "启动插件宿主").clicked()
                    {
                        start_host = true;
                    }
                });
            });
            ui.add_space(6.0);
            let host_note = if host_running {
                "宿主运行中。停止宿主后不会执行任何插件代码。"
            } else {
                "已停止。宿主停止期间不会执行任何插件代码。"
            };
            ui.add(Label::new(body_small(host_note).color(palette.text_secondary)).wrap());
        });
        if start_host {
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
        if stop_host {
            self.worker.take();
            self.statuses.clear();
        }

        // -- Install package ----------------------------------------------------
        ui.add_space(12.0);
        let mut install_requested = false;
        let _ = Card::new().show(ui, |ui| {
            ui.add(Label::new(display_text("安装包", 15.0).color(palette.text)));
            ui.add_space(4.0);
            ui.add(
                Label::new(
                    body_small(
                        "请提供一个明确指定的包目录，其中包含 manifest.json 和 plugin.wasm。",
                    )
                    .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.add(Label::new(section_label("包目录")));
                ui.add(
                    TextEdit::singleline(&mut self.package_dir)
                        .hint_text("本地包目录路径")
                        .font(mono_font(12.5))
                        .desired_width(f32::INFINITY),
                );
            });
            ui.add_space(8.0);
            let can_submit = self.worker.is_some() && !self.package_dir.trim().is_empty();
            ui.add_enabled_ui(can_submit, |ui| {
                if primary_button_icon(ui, IconKind::Upload, "校验并安装").clicked() {
                    install_requested = true;
                }
            });
            ui.add_space(6.0);
            ui.add(Label::new(muted("新插件默认以禁用状态启动。不会自动下载任何包。")).wrap());
        });
        if install_requested {
            let package_dir = self.package_dir.trim().to_owned();
            self.submit(PluginCommand::InstallDirectory { package_dir });
        }

        // -- Installed plugins --------------------------------------------------
        ui.add_space(16.0);
        ui.add(Label::new(heading("已安装插件").color(palette.text)));
        ui.add_space(8.0);
        let installed = self.installed.clone();
        let statuses = self.statuses.clone();
        if installed.is_empty() && statuses.is_empty() {
            let _ = empty_state(
                ui,
                IconKind::PluginManager,
                "暂无已安装且通过校验的插件。",
                "通过校验的 WASM 包会显示在此处。请使用上方安装包面板显式安装。",
            );
        }
        for record in &installed {
            let status = statuses
                .iter()
                .find(|status| status.manifest.plugin_id == record.plugin_id);
            let name = status
                .map(|status| status.manifest.name.clone())
                .unwrap_or_else(|| record.plugin_id.clone());
            let update_notice = if self.repository.enabled() {
                self.repository
                    .update_notices([(record.plugin_id.clone(), record.version)])
                    .into_iter()
                    .next()
            } else {
                None
            };
            let mut command = None;
            let _ = Card::new().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(
                        display_text(
                            format!(
                                "{} v{}.{}.{}",
                                name,
                                record.version.major,
                                record.version.minor,
                                record.version.patch
                            ),
                            15.0,
                        )
                        .color(palette.text),
                    ));
                    badge(
                        ui,
                        lifecycle_label(record.state),
                        lifecycle_tone(record.state),
                    );
                    if record.last_error.is_some() {
                        badge(ui, "包错误", Tone::Danger);
                    }
                    if let Some(notice) = update_notice.as_ref() {
                        let update_badge = badge(
                            ui,
                            format!(
                                "可更新 v{}.{}.{}",
                                notice.available.major,
                                notice.available.minor,
                                notice.available.patch
                            ),
                            Tone::Signal,
                        );
                        let _ = update_badge.on_hover_text(format!(
                            "仓库元数据声明版本；签名：{}",
                            notice.signature.label()
                        ));
                    }
                    ui.add(Label::new(
                        mono(record.plugin_id.clone()).color(palette.text_muted),
                    ));
                });
                ui.add_space(8.0);
                ui.add_enabled_ui(host_running, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if record.state == PluginLifecycleState::Enabled {
                            if ghost_button_icon(ui, IconKind::Close, "禁用").clicked() {
                                command = Some(PluginCommand::Enable {
                                    plugin_id: record.plugin_id.clone(),
                                    enabled: false,
                                });
                            }
                        } else if ghost_button_icon(ui, IconKind::Check, "启用").clicked() {
                            command = Some(PluginCommand::Enable {
                                plugin_id: record.plugin_id.clone(),
                                enabled: true,
                            });
                        }
                        if ghost_button_icon(ui, IconKind::Trash, "卸载").clicked() {
                            command = Some(PluginCommand::Uninstall {
                                plugin_id: record.plugin_id.clone(),
                            });
                        }
                        if !record.previous_versions.is_empty()
                            && ghost_button_icon(ui, IconKind::ArrowLeft, "回滚").clicked()
                        {
                            command = Some(PluginCommand::Rollback {
                                plugin_id: record.plugin_id.clone(),
                            });
                        }
                    });
                });
                ui.add_space(8.0);
                match status {
                    Some(status) => {
                        ui.horizontal_wrapped(|ui| {
                            ui.add(Label::new(section_label("能力")));
                            for capability in &status.manifest.capabilities {
                                badge(ui, capability_label(*capability), Tone::Neutral);
                            }
                        });
                    }
                    None => {
                        ui.add(Label::new(muted("当前宿主中未加载。")));
                    }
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
                    ui.add(Label::new(muted(format!("可回滚版本：{versions}"))).wrap());
                }
                ui.add_space(4.0);
                ui.add(
                    Label::new(muted(
                        "声明的权限仅供参考。当前 ABI 不授予任何宿主权限。运行时限制由宿主强制执行，包无法提高这些限制。",
                    ))
                    .wrap(),
                );
                if let Some(error) = record.last_error.as_deref() {
                    ui.add_space(6.0);
                    error_banner(ui, format!("包错误：{error}"));
                }
            });
            if let Some(command) = command {
                self.submit(command);
            }
            ui.add_space(8.0);
        }
        for status in statuses.iter().filter(|status| {
            !installed
                .iter()
                .any(|record| record.plugin_id == status.manifest.plugin_id)
        }) {
            let mut command = None;
            let _ = Card::new().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(
                        display_text(
                            format!(
                                "{} v{}.{}.{}",
                                status.manifest.name,
                                status.manifest.version.major,
                                status.manifest.version.minor,
                                status.manifest.version.patch
                            ),
                            15.0,
                        )
                        .color(palette.text),
                    ));
                    badge(
                        ui,
                        if status.enabled {
                            "已启用"
                        } else {
                            "已禁用"
                        },
                        if status.enabled {
                            Tone::Success
                        } else {
                            Tone::Neutral
                        },
                    );
                    ui.add(Label::new(
                        mono(status.manifest.plugin_id.clone()).color(palette.text_muted),
                    ));
                });
                ui.add_space(8.0);
                ui.add_enabled_ui(host_running, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let icon = if status.enabled {
                            IconKind::Close
                        } else {
                            IconKind::Check
                        };
                        let label = if status.enabled { "禁用" } else { "启用" };
                        if ghost_button_icon(ui, icon, label).clicked() {
                            command = Some(PluginCommand::Enable {
                                plugin_id: status.manifest.plugin_id.clone(),
                                enabled: !status.enabled,
                            });
                        }
                    });
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(section_label("能力")));
                    for capability in &status.manifest.capabilities {
                        badge(ui, capability_label(*capability), Tone::Neutral);
                    }
                });
            });
            if let Some(command) = command {
                self.submit(command);
            }
            ui.add_space(8.0);
        }

        // -- Execute plugin -----------------------------------------------------
        ui.add_space(8.0);
        let mut invoke_command = None;
        let _ = Card::new().show(ui, |ui| {
            ui.add(Label::new(display_text("执行插件", 15.0).color(palette.text)));
            ui.add_space(4.0);
            ui.add(
                Label::new(
                    body_small(
                        "使用显式 JSON 输入运行已启用插件导出的规则或解析器。不会自动提供任何宿主数据。",
                    )
                    .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            ui.add(Label::new(section_label("插件 ID")));
            ui.add_space(4.0);
            ui.add(
                TextEdit::singleline(&mut self.invoke_plugin_id)
                    .hint_text("official.disk-anomaly")
                    .font(mono_font(13.0))
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(8.0);
            ui.add(Label::new(section_label("输入 JSON")));
            ui.add_space(4.0);
            ui.add(
                TextEdit::multiline(&mut self.invoke_input)
                    .hint_text("{\"key\": \"value\"}")
                    .font(mono_font(12.5))
                    .desired_rows(2)
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(10.0);
            let can_submit = self.worker.is_some()
                && !self.invoke_plugin_id.trim().is_empty()
                && !self.invoke_input.trim().is_empty();
            ui.add_enabled_ui(can_submit, |ui| {
                ui.horizontal(|ui| {
                    if primary_button_icon(ui, IconKind::Play, "运行规则").clicked() {
                        invoke_command = Some(PluginCommand::Rule {
                            plugin_id: self.invoke_plugin_id.trim().to_owned(),
                            input: self.invoke_input.clone(),
                        });
                    }
                    if secondary_button_icon(ui, IconKind::Play, "运行解析器").clicked() {
                        invoke_command = Some(PluginCommand::Parse {
                            plugin_id: self.invoke_plugin_id.trim().to_owned(),
                            input: self.invoke_input.clone(),
                        });
                    }
                });
            });
        });
        if let Some(command) = invoke_command {
            self.submit(command);
        }

        // -- Repository ---------------------------------------------------------
        ui.add_space(12.0);
        let _ = Card::new().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(Label::new(display_text("插件仓库", 15.0).color(palette.text)));
                let enabled = self.repository.enabled();
                badge(
                    ui,
                    if enabled {
                        "元数据已启用"
                    } else {
                        "元数据已禁用"
                    },
                    if enabled {
                        Tone::Accent
                    } else {
                        Tone::Neutral
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if pill_button(ui, "启用仓库元数据", enabled).clicked() {
                        self.repository.set_enabled(!enabled);
                    }
                });
            });
            ui.add_space(10.0);
            warning_banner(ui, "仓库索引仅为本地元数据。网络刷新和包下载保持禁用。");
            ui.add_space(8.0);
            info_banner(
                ui,
                "仓库条目的签名声明未经密码学验证，不能作为信任依据；下载地址必须使用精确的 https:// 协议。",
            );
            ui.add_space(10.0);
            ui.add(Label::new(section_label("搜索")));
            ui.add_space(4.0);
            let _ = search_input(
                ui,
                "plugin_repository_search",
                &mut self.repository_query,
                "搜索插件名称、ID、描述或作者…",
            );
            ui.add_space(10.0);
            if !self.repository.enabled() {
                ui.horizontal(|ui| {
                    crate::ui_icons::paint_icon(ui, IconKind::Info, 16.0, palette.text_muted);
                    ui.add(
                        Label::new(body_small("仓库已禁用").color(palette.text_secondary)),
                    );
                });
                ui.add_space(4.0);
                ui.add(
                    Label::new(muted("启用仓库元数据后才能查看本地索引条目。")).wrap(),
                );
            } else {
                let entries = self.repository.search(&self.repository_query);
                if entries.is_empty() {
                    let message = if self.repository.entries().is_empty() {
                        "暂无已索引插件。需要显式授权的索引刷新。"
                    } else {
                        "没有匹配当前搜索的仓库条目。"
                    };
                    ui.horizontal(|ui| {
                        crate::ui_icons::paint_icon(ui, IconKind::Info, 16.0, palette.text_muted);
                        ui.add(
                            Label::new(body_small(message).color(palette.text_secondary)).wrap(),
                        );
                    });
                } else {
                    for (index, entry) in entries.iter().enumerate() {
                        if index > 0 {
                            let _ = divider(ui);
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.add(Label::new(
                                body_small(format!(
                                    "{} v{}.{}.{}",
                                    entry.name,
                                    entry.version.major,
                                    entry.version.minor,
                                    entry.version.patch
                                ))
                                .color(palette.text),
                            ));
                            ui.add(Label::new(muted("签名")));
                            let _ = badge(
                                ui,
                                entry.signature.label(),
                                repository_signature_tone(&entry.signature),
                            );
                            ui.add(Label::new(
                                mono(entry.plugin_id.clone()).color(palette.text_secondary),
                            ));
                        });
                        ui.add_space(4.0);
                        ui.add(Label::new(muted(entry.description.clone())).wrap());
                        ui.add_space(2.0);
                        ui.add(Label::new(muted(format!("作者 {}", entry.author))).wrap());
                        let url = entry.download_url.clone();
                        let _ = ui
                            .add(
                                Label::new(
                                    mono(format!("下载地址 {url}")).color(palette.text_muted),
                                )
                                .truncate(),
                            )
                            .on_hover_text(url);
                    }
                }
            }
        });

        // -- Last output --------------------------------------------------------
        if let Some(output) = self.last_output.clone() {
            ui.add_space(12.0);
            let _ = collapsible(ui, "plugin_last_output", "上次插件输出", true, |ui| {
                let _ = Card::new()
                    .fill(palette.code_bg)
                    .padding(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        eframe::egui::ScrollArea::vertical()
                            .id_salt("plugin_output_scroll")
                            .max_height(220.0)
                            .show(ui, |ui| {
                                ui.add(Label::new(mono(output.clone()).color(palette.text)).wrap());
                            });
                    });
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

fn lifecycle_tone(state: PluginLifecycleState) -> Tone {
    match state {
        PluginLifecycleState::Installed => Tone::Neutral,
        PluginLifecycleState::Enabled => Tone::Success,
        PluginLifecycleState::Disabled => Tone::Neutral,
        PluginLifecycleState::Failed => Tone::Danger,
    }
}

fn capability_label(capability: PluginCapability) -> &'static str {
    match capability {
        PluginCapability::RuleExtension => "规则扩展",
        PluginCapability::DataParser => "数据解析器",
    }
}

fn repository_signature_tone(status: &RepositorySignatureStatus) -> Tone {
    match status {
        RepositorySignatureStatus::Claimed => Tone::Warning,
        RepositorySignatureStatus::Missing | RepositorySignatureStatus::Invalid => Tone::Danger,
        RepositorySignatureStatus::Unknown => Tone::Neutral,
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
    #[allow(clippy::field_reassign_with_default)]
    fn plugin_manager_renders_installed_repository_and_output_states() {
        use crate::plugin_repository::{RepositoryEntry, RepositorySignatureStatus};
        use crate::theme::{ACCENT_ION, ThemeMode};
        use eframe::egui::{self, Rect, pos2, vec2};
        use tracelens_profiles::{HOST_PLUGIN_ABI, PluginManifest, PluginVersion};

        let manifest = PluginManifest {
            plugin_id: "official.disk-anomaly".to_owned(),
            name: "磁盘异常检测".to_owned(),
            description: "基于规则检测磁盘异常。".to_owned(),
            version: PluginVersion {
                major: 1,
                minor: 2,
                patch: 0,
            },
            abi_version: HOST_PLUGIN_ABI,
            capabilities: vec![
                PluginCapability::RuleExtension,
                PluginCapability::DataParser,
            ],
        };
        let mut center = PluginManagerCenter::default();
        center.installed = vec![
            InstalledPlugin {
                plugin_id: manifest.plugin_id.clone(),
                version: manifest.version,
                install_directory: PathBuf::from("plugins/official.disk-anomaly"),
                state: PluginLifecycleState::Enabled,
                last_error: None,
                previous_versions: vec![PluginVersion {
                    major: 1,
                    minor: 1,
                    patch: 0,
                }],
            },
            InstalledPlugin {
                plugin_id: "official.broken".to_owned(),
                version: PluginVersion {
                    major: 0,
                    minor: 1,
                    patch: 0,
                },
                install_directory: PathBuf::from("plugins/official.broken"),
                state: PluginLifecycleState::Failed,
                last_error: Some("签名校验失败".to_owned()),
                previous_versions: Vec::new(),
            },
        ];
        center.statuses = vec![PluginStatus {
            manifest: manifest.clone(),
            enabled: true,
        }];
        center.package_dir = "examples/plugins/official/disk-anomaly".to_owned();
        center.invoke_plugin_id = manifest.plugin_id.clone();
        center.invoke_input = "{\"limit\": 5}".to_owned();
        center.last_output = Some("RuleOutput { findings: [] }".to_owned());
        center.last_error = Some("插件宿主请求被拒绝：full".to_owned());
        center.repository.set_enabled(true);
        center.repository_query = "disk".to_owned();
        center
            .repository
            .replace_entries(vec![RepositoryEntry {
                plugin_id: manifest.plugin_id.clone(),
                name: manifest.name.clone(),
                description: manifest.description.clone(),
                author: "TraceLens".to_owned(),
                version: PluginVersion {
                    major: 1,
                    minor: 3,
                    patch: 0,
                },
                api_version: HOST_PLUGIN_ABI,
                minimum_tracelens_version: PluginVersion {
                    major: 0,
                    minor: 1,
                    patch: 0,
                },
                sha256: "a".repeat(64),
                signature: RepositorySignatureStatus::Claimed,
                download_url: "https://example.invalid/plugin.tlp".to_owned(),
            }])
            .unwrap();

        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            for reduced in [false, true] {
                let ctx = egui::Context::default();
                mode.apply_with_options(&ctx, ACCENT_ION, reduced);
                let input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1120.0, 2800.0))),
                    ..Default::default()
                };
                let output = ctx.run_ui(input, |ui| {
                    center.render(ui);
                });
                assert!(
                    !output.shapes.is_empty(),
                    "plugin manager should paint in {mode:?} reduced={reduced}"
                );
                output.drop_without_applying_deltas();
            }
        }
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
