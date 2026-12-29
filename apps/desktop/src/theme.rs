use eframe::egui;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeSettings {
    pub mode: ThemeMode,
    pub accent_rgb: [u8; 3],
}

impl Default for ThemeSettings {
    fn default() -> Self {
        Self {
            mode: ThemeMode::Dark,
            accent_rgb: [82, 164, 255],
        }
    }
}

impl ThemeMode {
    pub fn apply(self, context: &egui::Context, accent_rgb: [u8; 3]) {
        let mut visuals = match self {
            Self::Dark => egui::Visuals::dark(),
            Self::Light => egui::Visuals::light(),
        };
        let accent = egui::Color32::from_rgb(accent_rgb[0], accent_rgb[1], accent_rgb[2]);
        visuals.selection.bg_fill = accent.gamma_multiply(0.42);
        visuals.hyperlink_color = accent;
        visuals.widgets.active.bg_fill = accent.gamma_multiply(0.5);
        visuals.widgets.hovered.bg_fill = accent.gamma_multiply(0.28);
        context.set_visuals(visuals);
    }
}
