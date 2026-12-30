//! Theme tokens and egui style installation for the TraceLens
//! "夜航仪表 / Night-Watch Instrument" redesign.
//!
//! The palette is intentionally cool, low-glare, and instrument-like: a deep
//! blue-black canvas, layered panels, ion-cyan action colour, and amber/green/
//! red reserved for real system state. Dark and light are designed as peers;
//! both use the same semantic tokens and accent override path.
//!
//! Stage 1 keeps some helpers unused until the page restyle lands.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use eframe::egui::{
    self, Color32, CornerRadius, CursorIcon, Margin, Shadow, Stroke, TextStyle, Theme,
    ThemePreference,
    style::{CodeVisuals, GridStyle, ScrollStyle, Selection, WidgetVisuals, Widgets},
};
use serde::{Deserialize, Serialize};

use crate::ui_font::{body_font, display_font, mono_font};

/// Default accent: ion cyan (`#5BC8D6`) from the Night-Watch Instrument palette.
pub const ACCENT_ION: [u8; 3] = [0x5B, 0xC8, 0xD6];

/// Default accent used by builds before the Night-Watch redesign. Existing
/// preferences carrying this value are migrated to [`ACCENT_ION`].
pub const LEGACY_DEFAULT_ACCENT: [u8; 3] = [82, 164, 255];

/// Curated accent overrides shown in settings. No purple/indigo/violet presets.
pub const ACCENT_PRESETS: &[(&str, [u8; 3])] = &[
    ("离子青", ACCENT_ION),
    ("信号琥珀", [0xE7, 0xA3, 0x5A]),
    ("潮汐蓝", [0x60, 0xA4, 0xE2]),
    ("松石绿", [0x4F, 0xD1, 0xA1]),
];

const STYLE_SIGNATURE_ID: &str = "tracelens.theme.signature";
const REDUCE_MOTION_ID: &str = "tracelens.reduce_motion";
const ACCENT_ID: &str = "tracelens.accent_rgb";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeMode {
    #[default]
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeSettings {
    pub mode: ThemeMode,
    pub accent_rgb: [u8; 3],
}

impl Default for ThemeSettings {
    fn default() -> Self {
        Self {
            mode: ThemeMode::Light,
            accent_rgb: ACCENT_ION,
        }
    }
}

/// Semantic colour intent shared by badges, buttons, meters, stat tiles,
/// banners and icon accents. `Neutral` falls back to ordinary surface colours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tone {
    #[default]
    Neutral,
    Accent,
    Signal,
    Success,
    Warning,
    Danger,
}

/// Resolved colour tokens for one theme mode plus an accent override.
///
/// Use [`Palette::for_ui`] inside components; it reads the active mode from
/// `ui.visuals()` and the accent selected by [`install_style`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// Whether this is the dark variant.
    pub dark: bool,

    // Surfaces
    pub canvas: Color32,
    pub panel: Color32,
    pub raised: Color32,
    pub hover: Color32,
    pub sidebar: Color32,
    pub header: Color32,
    pub code_bg: Color32,

    // Lines and structure
    pub border: Color32,
    pub border_strong: Color32,
    pub highlight: Color32,
    pub grid_line: Color32,
    pub grid_line_major: Color32,

    // Text
    pub text: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,

    // Accent (overridable)
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_pressed: Color32,
    pub accent_fg: Color32,
    pub accent_soft: Color32,
    pub accent_soft_strong: Color32,
    pub accent_border: Color32,

    // Semantics
    pub signal: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
    pub signal_soft: Color32,
    pub success_soft: Color32,
    pub warning_soft: Color32,
    pub danger_soft: Color32,
    pub neutral_soft: Color32,

    // Chrome
    pub overlay: Color32,
    pub shadow: Color32,
}

impl Default for Palette {
    fn default() -> Self {
        Self::for_mode(ThemeMode::Dark, ACCENT_ION)
    }
}

impl Palette {
    /// Dark palette with the brief's default ion-cyan accent.
    #[allow(dead_code)]
    pub fn dark() -> Self {
        Self::for_mode(ThemeMode::Dark, ACCENT_ION)
    }

    /// Light palette with the brief's default teal accent.
    #[allow(dead_code)]
    pub fn light() -> Self {
        Self::for_mode(ThemeMode::Light, ACCENT_ION)
    }

    /// Palette for an explicit mode and accent override.
    pub fn for_mode(mode: ThemeMode, accent_rgb: [u8; 3]) -> Self {
        let dark = matches!(mode, ThemeMode::Dark);

        let (
            canvas,
            panel,
            raised,
            hover,
            sidebar,
            header,
            code_bg,
            border,
            border_strong,
            text,
            text_secondary,
            text_muted,
            signal,
            success,
            warning,
            danger,
        ) = if dark {
            (
                hex(0x0A0F15),
                hex(0x111A24),
                hex(0x172432),
                hex(0x1B2B3B),
                hex(0x0C141D),
                hex(0x0C131B),
                hex(0x0D151E),
                hex(0x243447),
                hex(0x33495F),
                hex(0xE9F1F8),
                hex(0xA7B6C7),
                hex(0x73859A),
                hex(0xE7A35A),
                hex(0x4FD1A1),
                hex(0xE8B65A),
                hex(0xF07A7A),
            )
        } else {
            (
                hex(0xEEF2F6),
                hex(0xF8FAFC),
                hex(0xFFFFFF),
                hex(0xF1F5F9),
                hex(0xF3F6FA),
                hex(0xF8FAFC),
                hex(0xE8EEF4),
                hex(0xD5DEE8),
                hex(0xB9C6D4),
                hex(0x14202B),
                hex(0x47586A),
                hex(0x6E7F91),
                hex(0xB96A1E),
                hex(0x15805F),
                hex(0x9A6A12),
                hex(0xB8433F),
            )
        };

        // In light mode, bright accent overrides are pulled toward a darker,
        // readable teal so accent text and thin strokes keep contrast. The
        // default ion-cyan override maps to the brief's light accent #0E7C88.
        let accent = if dark {
            Color32::from_rgb(accent_rgb[0], accent_rgb[1], accent_rgb[2])
        } else if accent_rgb == ACCENT_ION {
            hex(0x0E7C88)
        } else if relative_luminance(accent_rgb) > 0.22 {
            let lum = relative_luminance(accent_rgb);
            let depth = if lum > 0.45 { 0.52 } else { 0.36 };
            mix(
                Color32::from_rgb(accent_rgb[0], accent_rgb[1], accent_rgb[2]),
                hex(0x0B1C22),
                depth,
            )
        } else {
            Color32::from_rgb(accent_rgb[0], accent_rgb[1], accent_rgb[2])
        };

        let accent_lum = relative_luminance(color_to_rgb(accent));
        let accent_fg = if accent_lum > 0.32 {
            hex(0x07161B)
        } else {
            Color32::WHITE
        };
        let (accent_hover, accent_pressed) = if accent_lum > 0.32 {
            (
                mix(accent, Color32::WHITE, 0.14),
                mix(accent, Color32::WHITE, 0.24),
            )
        } else {
            (
                mix(accent, Color32::BLACK, 0.12),
                mix(accent, Color32::BLACK, 0.24),
            )
        };

        let soft_alpha = if dark { 34 } else { 26 };
        let strong_alpha = if dark { 64 } else { 48 };
        let border_alpha = if dark { 110 } else { 96 };

        Self {
            dark,
            canvas,
            panel,
            raised,
            hover,
            sidebar,
            header,
            code_bg,
            border,
            border_strong,
            highlight: if dark {
                Color32::from_rgba_unmultiplied(255, 255, 255, 18)
            } else {
                Color32::from_rgba_unmultiplied(255, 255, 255, 215)
            },
            grid_line: if dark {
                mix(canvas, border, 0.36)
            } else {
                mix(canvas, border, 0.46)
            },
            grid_line_major: if dark {
                mix(canvas, border, 0.68)
            } else {
                mix(canvas, border, 0.86)
            },
            text,
            text_secondary,
            text_muted,
            accent,
            accent_hover,
            accent_pressed,
            accent_fg,
            accent_soft: with_alpha(accent, soft_alpha),
            accent_soft_strong: with_alpha(accent, strong_alpha),
            accent_border: with_alpha(accent, border_alpha),
            signal,
            success,
            warning,
            danger,
            signal_soft: with_alpha(signal, soft_alpha),
            success_soft: with_alpha(success, soft_alpha),
            warning_soft: with_alpha(warning, soft_alpha),
            danger_soft: with_alpha(danger, soft_alpha),
            neutral_soft: hover,
            overlay: if dark {
                Color32::from_rgba_unmultiplied(3, 7, 11, 190)
            } else {
                Color32::from_rgba_unmultiplied(20, 32, 43, 90)
            },
            shadow: if dark {
                Color32::from_rgba_unmultiplied(0, 0, 0, 110)
            } else {
                Color32::from_rgba_unmultiplied(20, 32, 43, 32)
            },
        }
    }

    /// Resolve the palette for a `Ui` from the installed visual style.
    pub fn for_ui(ui: &egui::Ui) -> Self {
        let mode = if ui.visuals().dark_mode {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        };
        Self::for_mode(mode, active_accent(ui.ctx()))
    }

    /// Resolve the palette for a `Context`.
    pub fn for_ctx(ctx: &egui::Context) -> Self {
        let mode = match ctx.theme() {
            Theme::Dark => ThemeMode::Dark,
            Theme::Light => ThemeMode::Light,
        };
        Self::for_mode(mode, active_accent(ctx))
    }

    /// Rebuild this palette with another accent override.
    #[allow(dead_code)]
    pub fn with_accent(self, accent_rgb: [u8; 3]) -> Self {
        Self::for_mode(
            if self.dark {
                ThemeMode::Dark
            } else {
                ThemeMode::Light
            },
            accent_rgb,
        )
    }

    /// Foreground colour for a semantic tone.
    pub fn tone_fg(&self, tone: Tone) -> Color32 {
        match tone {
            Tone::Neutral => self.text_secondary,
            Tone::Accent => self.accent,
            Tone::Signal => self.signal,
            Tone::Success => self.success,
            Tone::Warning => self.warning,
            Tone::Danger => self.danger,
        }
    }

    /// Soft tinted background for chips, banners and subtle indicators.
    pub fn tone_soft(&self, tone: Tone) -> Color32 {
        let alpha = if self.dark { 34 } else { 26 };
        match tone {
            Tone::Neutral => self.hover,
            _ => with_alpha(self.tone_fg(tone), alpha),
        }
    }

    /// Hairline border matching a semantic tone.
    pub fn tone_border(&self, tone: Tone) -> Color32 {
        match tone {
            Tone::Neutral => self.border,
            _ => with_alpha(self.tone_fg(tone), if self.dark { 96 } else { 84 }),
        }
    }

    /// Colour for large semantic values (stat tiles). Neutral values use the
    /// primary text colour so numbers stay quiet unless state demands colour.
    pub fn tone_value(&self, tone: Tone) -> Color32 {
        match tone {
            Tone::Neutral => self.text,
            _ => self.tone_fg(tone),
        }
    }
}

impl ThemeMode {
    /// Whether this mode is dark.
    #[allow(dead_code)]
    pub fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }

    /// Palette for this mode with the supplied accent override.
    #[allow(dead_code)]
    pub fn palette(self, accent_rgb: [u8; 3]) -> Palette {
        Palette::for_mode(self, accent_rgb)
    }

    /// Backwards-compatible entry point used by existing `app.rs` callers.
    ///
    /// Installs the full Night-Watch style system. If a previous call set a
    /// reduce-motion preference via [`Self::apply_with_options`], that setting
    /// is preserved; otherwise the `TRACELENS_REDUCE_MOTION` environment
    /// variable is consulted.
    #[allow(dead_code)]
    pub fn apply(self, context: &egui::Context, accent_rgb: [u8; 3]) {
        let reduce_motion = context
            .data(|data| data.get_temp::<bool>(egui::Id::unique(REDUCE_MOTION_ID)))
            .unwrap_or_else(prefers_reduced_motion);
        install_style(context, self, accent_rgb, reduce_motion);
    }

    /// Apply the theme and an explicit reduce-motion preference.
    ///
    /// Stage 2 should call this from `TraceLensApp::ui` with its motion pref
    /// (or `Motion::for_ui(ui)` will still pick up the flag stored here).
    pub fn apply_with_options(
        self,
        context: &egui::Context,
        accent_rgb: [u8; 3],
        reduce_motion: bool,
    ) {
        install_style(context, self, accent_rgb, reduce_motion);
    }

    /// Install this mode's style with explicit reduce-motion handling.
    #[allow(dead_code)]
    pub fn install_style(self, context: &egui::Context, accent_rgb: [u8; 3], reduce_motion: bool) {
        install_style(context, self, accent_rgb, reduce_motion);
    }
}

/// Install the full egui `Style` for `theme`, accent and motion preference.
///
/// Sets typography, spacing, radii (12 px cards / 8 px controls / 6 px chips),
/// widget state colours, selection, scrollbars, panel fills and dialog
/// shadows. Both dark and light styles are installed so egui popups stay in
/// sync; the active theme preference is switched immediately.
///
/// Calling this every frame is cheap: the work is skipped when the mode,
/// accent and motion flag are unchanged.
pub fn install_style(
    context: &egui::Context,
    theme: ThemeMode,
    accent_rgb: [u8; 3],
    reduce_motion: bool,
) {
    let reduced = reduce_motion || prefers_reduced_motion();
    context.data_mut(|data| {
        data.insert_temp(egui::Id::unique(REDUCE_MOTION_ID), reduced);
        data.insert_temp(egui::Id::unique(ACCENT_ID), accent_rgb);
    });

    let signature = style_signature(theme, accent_rgb, reduced);
    let target_theme = match theme {
        ThemeMode::Dark => Theme::Dark,
        ThemeMode::Light => Theme::Light,
    };
    let current_matches = context.theme() == target_theme;
    if current_matches
        && context.data(|data| data.get_temp::<u64>(egui::Id::unique(STYLE_SIGNATURE_ID)))
            == Some(signature)
    {
        return;
    }
    context.data_mut(|data| {
        data.insert_temp(egui::Id::unique(STYLE_SIGNATURE_ID), signature);
    });

    context.set_theme(ThemePreference::from(target_theme));
    let dark_style = build_style(ThemeMode::Dark, accent_rgb, reduced);
    let light_style = build_style(ThemeMode::Light, accent_rgb, reduced);
    context.set_style_of(Theme::Dark, dark_style);
    context.set_style_of(Theme::Light, light_style);
}

/// Whether reduced motion is active for `context` (stored flag or env override).
pub fn reduce_motion(context: &egui::Context) -> bool {
    context
        .data(|data| data.get_temp::<bool>(egui::Id::unique(REDUCE_MOTION_ID)))
        .unwrap_or_else(prefers_reduced_motion)
}

/// Process-level motion preference from `TRACELENS_REDUCE_MOTION`.
///
/// `1`, `true`, `yes` or `on` (case-insensitive) request reduced motion. This
/// gives Stage 1 a working reduce-motion path before the preference UI lands;
/// Stage 2 should pass the user-facing flag to [`ThemeMode::apply_with_options`].
pub fn prefers_reduced_motion() -> bool {
    static ENV: OnceLock<bool> = OnceLock::new();
    *ENV.get_or_init(|| {
        std::env::var("TRACELENS_REDUCE_MOTION")
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
            .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "yes" | "on"))
    })
}

/// Accent currently active in `context`, falling back to [`ACCENT_ION`].
pub fn active_accent(context: &egui::Context) -> [u8; 3] {
    context
        .data(|data| data.get_temp::<[u8; 3]>(egui::Id::unique(ACCENT_ID)))
        .unwrap_or(ACCENT_ION)
}

/// Linear sRGB blend between two `Color32` values (`t = 0` → `a`, `t = 1` → `b`).
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let [ar, ag, ab, aa] = a.to_srgba_unmultiplied();
    let [br, bg, bb, ba] = b.to_srgba_unmultiplied();
    let lerp = |x: u8, y: u8| -> u8 {
        (x as f32 + (y as f32 - x as f32) * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color32::from_rgba_unmultiplied(lerp(ar, br), lerp(ag, bg), lerp(ab, bb), lerp(aa, ba))
}

/// Replace a colour's alpha channel while keeping its RGB value.
pub fn with_alpha(color: Color32, alpha: u8) -> Color32 {
    let [r, g, b, _] = color.to_srgba_unmultiplied();
    Color32::from_rgba_unmultiplied(r, g, b, alpha)
}

fn hex(rgb: u32) -> Color32 {
    Color32::from_rgb(
        ((rgb >> 16) & 0xFF) as u8,
        ((rgb >> 8) & 0xFF) as u8,
        (rgb & 0xFF) as u8,
    )
}

fn color_to_rgb(color: Color32) -> [u8; 3] {
    let [r, g, b, _] = color.to_srgba_unmultiplied();
    [r, g, b]
}

fn relative_luminance([r, g, b]: [u8; 3]) -> f32 {
    fn channel(value: u8) -> f32 {
        let c = value as f32 / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
}

fn style_signature(theme: ThemeMode, accent_rgb: [u8; 3], reduced: bool) -> u64 {
    let mode = match theme {
        ThemeMode::Dark => 0_u64,
        ThemeMode::Light => 1_u64,
    };
    (mode << 40)
        | ((accent_rgb[0] as u64) << 32)
        | ((accent_rgb[1] as u64) << 24)
        | ((accent_rgb[2] as u64) << 16)
        | (reduced as u64)
}

#[allow(clippy::field_reassign_with_default)]
fn build_style(theme: ThemeMode, accent_rgb: [u8; 3], reduced: bool) -> egui::Style {
    let palette = Palette::for_mode(theme, accent_rgb);
    let mut style = egui::Style::default();
    style.override_text_style = None;
    style.override_font_id = None;
    style.wrap_mode = None;
    style.animation_time = if reduced { 0.0 } else { 0.16 };
    style.drag_value_text_style = TextStyle::Monospace;

    let mut text_styles = BTreeMap::new();
    text_styles.insert(TextStyle::Heading, display_font(24.0));
    text_styles.insert(TextStyle::Body, body_font(14.0));
    text_styles.insert(TextStyle::Button, body_font(13.5));
    text_styles.insert(TextStyle::Small, body_font(12.0));
    text_styles.insert(TextStyle::Monospace, mono_font(13.0));
    style.text_styles = text_styles;

    style.spacing = build_spacing();
    style.visuals = build_visuals(&palette, reduced);
    style
}

#[allow(clippy::field_reassign_with_default)]
fn build_spacing() -> egui::Spacing {
    let mut spacing = egui::Spacing::default();
    spacing.item_spacing = egui::vec2(8.0, 6.0);
    spacing.window_margin = Margin::same(16);
    spacing.menu_margin = Margin::same(8);
    spacing.button_padding = egui::vec2(12.0, 6.0);
    spacing.indent = 16.0;
    spacing.interact_size = egui::vec2(40.0, 32.0);
    spacing.slider_width = 140.0;
    spacing.slider_rail_height = 6.0;
    spacing.combo_width = 120.0;
    spacing.text_edit_width = 240.0;
    spacing.extra_text_line_spacing = 2.0;
    spacing.icon_width = 16.0;
    spacing.icon_width_inner = 9.0;
    spacing.icon_spacing = 6.0;
    spacing.tooltip_width = 340.0;
    spacing.menu_width = 280.0;
    spacing.indent_ends_with_horizontal_line = false;

    let mut scroll = ScrollStyle::floating();
    scroll.floating = true;
    scroll.foreground_color = false;
    scroll.bar_width = 9.0;
    scroll.floating_width = 3.0;
    scroll.floating_allocated_width = 0.0;
    scroll.bar_inner_margin = 2.0;
    scroll.bar_outer_margin = 2.0;
    scroll.handle_min_length = 28.0;
    scroll.dormant_background_opacity = 0.0;
    scroll.active_background_opacity = 0.0;
    scroll.interact_background_opacity = 0.45;
    scroll.dormant_handle_opacity = 0.0;
    scroll.active_handle_opacity = 0.55;
    scroll.interact_handle_opacity = 0.9;
    spacing.scroll = scroll;
    spacing
}

fn build_visuals(palette: &Palette, reduced: bool) -> egui::Visuals {
    let mut visuals = if palette.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    let faint = if palette.dark {
        mix(palette.canvas, palette.panel, 0.7)
    } else {
        mix(palette.canvas, palette.panel, 0.55)
    };

    visuals.dark_mode = palette.dark;
    visuals.panel_fill = palette.canvas;
    visuals.window_fill = palette.panel;
    visuals.window_stroke = Stroke::new(1.0, palette.border);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.menu_corner_radius = CornerRadius::same(12);
    visuals.window_shadow = Shadow {
        offset: [0, 10],
        blur: if palette.dark { 28 } else { 24 },
        spread: 0,
        color: palette.shadow,
    };
    visuals.popup_shadow = Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: palette.shadow,
    };
    visuals.window_highlight_topmost = false;

    visuals.override_text_color = Some(palette.text);
    visuals.weak_text_color = Some(palette.text_secondary);
    visuals.weak_text_alpha = 0.78;
    visuals.hyperlink_color = palette.accent;
    visuals.warn_fg_color = palette.warning;
    visuals.error_fg_color = palette.danger;
    visuals.faint_bg_color = faint;
    visuals.extreme_bg_color = palette.code_bg;
    visuals.text_edit_bg_color = Some(palette.code_bg);

    visuals.selection = Selection {
        bg_fill: palette.accent_soft_strong,
        stroke: Stroke::new(1.0, palette.text),
    };
    visuals.code = CodeVisuals {
        bg_color: palette.code_bg,
        stroke: Stroke::new(1.0, palette.border),
        text_color: Some(palette.text),
        corner_radius: CornerRadius::same(6),
        margin: Margin::symmetric(6, 2),
    };
    visuals.text_cursor.stroke = Stroke::new(2.0, palette.accent);
    visuals.text_cursor.blink = !reduced;

    // `inactive.bg_fill` doubles as the scrollbar handle colour when
    // `foreground_color` is false, so it uses border_strong rather than the
    // button fill (`weak_bg_fill`, which is `raised`).
    visuals.widgets = Widgets {
        noninteractive: widget_visuals(
            palette.panel,
            palette.panel,
            palette.border,
            palette.text,
            12,
        ),
        inactive: widget_visuals(
            palette.border_strong,
            palette.raised,
            palette.border,
            palette.text,
            8,
        ),
        hovered: widget_visuals(
            mix(palette.border_strong, palette.accent, 0.35),
            palette.hover,
            palette.border_strong,
            palette.text,
            8,
        ),
        active: widget_visuals(
            palette.accent,
            palette.accent_soft_strong,
            palette.accent_border,
            palette.text,
            8,
        ),
        open: widget_visuals(
            palette.hover,
            palette.hover,
            palette.border_strong,
            palette.text,
            8,
        ),
    };

    visuals.interact_cursor = Some(CursorIcon::PointingHand);
    visuals.disabled_alpha = 0.45;
    visuals.slider_trailing_fill = true;
    visuals.indent_has_left_vline = false;
    visuals.collapsing_header_frame = false;
    visuals.button_frame = true;
    visuals.grid = GridStyle {
        striped: true,
        stripe_fill: Some(faint),
    };
    visuals
}

fn widget_visuals(
    bg_fill: Color32,
    weak_bg_fill: Color32,
    border: Color32,
    fg: Color32,
    corner_radius: u8,
) -> WidgetVisuals {
    WidgetVisuals {
        bg_fill,
        weak_bg_fill,
        bg_stroke: Stroke::new(1.0, border),
        corner_radius: CornerRadius::same(corner_radius),
        fg_stroke: Stroke::new(1.0, fg),
        expansion: 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ACCENT_ION, Palette, ThemeMode, ThemeSettings, Tone, install_style, mix,
        prefers_reduced_motion, relative_luminance,
    };
    use crate::ui_font::display_family;
    use eframe::egui::{self, Color32, TextStyle};

    fn contrast(a: Color32, b: Color32) -> f32 {
        let [ar, ag, ab, _] = a.to_srgba_unmultiplied();
        let [br, bg, bb, _] = b.to_srgba_unmultiplied();
        let la = relative_luminance([ar, ag, ab]);
        let lb = relative_luminance([br, bg, bb]);
        let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn new_preferences_default_to_light_theme() {
        assert_eq!(ThemeMode::default(), ThemeMode::Light);
        assert_eq!(ThemeSettings::default().mode, ThemeMode::Light);
        assert_eq!(ThemeSettings::default().accent_rgb, ACCENT_ION);
    }

    #[test]
    fn dark_palette_matches_night_watch_tokens() {
        let p = Palette::dark();
        assert!(p.dark);
        assert_eq!(p.canvas, Color32::from_rgb(0x0A, 0x0F, 0x15));
        assert_eq!(p.panel, Color32::from_rgb(0x11, 0x1A, 0x24));
        assert_eq!(p.raised, Color32::from_rgb(0x17, 0x24, 0x32));
        assert_eq!(p.hover, Color32::from_rgb(0x1B, 0x2B, 0x3B));
        assert_eq!(p.border, Color32::from_rgb(0x24, 0x34, 0x47));
        assert_eq!(p.border_strong, Color32::from_rgb(0x33, 0x49, 0x5F));
        assert_eq!(p.text, Color32::from_rgb(0xE9, 0xF1, 0xF8));
        assert_eq!(p.text_secondary, Color32::from_rgb(0xA7, 0xB6, 0xC7));
        assert_eq!(p.text_muted, Color32::from_rgb(0x73, 0x85, 0x9A));
        assert_eq!(p.accent, Color32::from_rgb(0x5B, 0xC8, 0xD6));
        assert_eq!(p.signal, Color32::from_rgb(0xE7, 0xA3, 0x5A));
        assert_eq!(p.success, Color32::from_rgb(0x4F, 0xD1, 0xA1));
        assert_eq!(p.warning, Color32::from_rgb(0xE8, 0xB6, 0x5A));
        assert_eq!(p.danger, Color32::from_rgb(0xF0, 0x7A, 0x7A));
        assert_eq!(p.code_bg, Color32::from_rgb(0x0D, 0x15, 0x1E));
    }

    #[test]
    fn light_palette_matches_night_watch_tokens() {
        let p = Palette::light();
        assert!(!p.dark);
        assert_eq!(p.canvas, Color32::from_rgb(0xEE, 0xF2, 0xF6));
        assert_eq!(p.panel, Color32::from_rgb(0xF8, 0xFA, 0xFC));
        assert_eq!(p.raised, Color32::from_rgb(0xFF, 0xFF, 0xFF));
        assert_eq!(p.hover, Color32::from_rgb(0xF1, 0xF5, 0xF9));
        assert_eq!(p.border, Color32::from_rgb(0xD5, 0xDE, 0xE8));
        assert_eq!(p.border_strong, Color32::from_rgb(0xB9, 0xC6, 0xD4));
        assert_eq!(p.text, Color32::from_rgb(0x14, 0x20, 0x2B));
        assert_eq!(p.text_secondary, Color32::from_rgb(0x47, 0x58, 0x6A));
        assert_eq!(p.text_muted, Color32::from_rgb(0x6E, 0x7F, 0x91));
        assert_eq!(p.accent, Color32::from_rgb(0x0E, 0x7C, 0x88));
        assert_eq!(p.signal, Color32::from_rgb(0xB9, 0x6A, 0x1E));
        assert_eq!(p.success, Color32::from_rgb(0x15, 0x80, 0x5F));
        assert_eq!(p.warning, Color32::from_rgb(0x9A, 0x6A, 0x12));
        assert_eq!(p.danger, Color32::from_rgb(0xB8, 0x43, 0x3F));
        assert_eq!(p.code_bg, Color32::from_rgb(0xE8, 0xEE, 0xF4));
    }

    #[test]
    fn palettes_keep_readable_text_and_accent_contrast() {
        for p in [Palette::dark(), Palette::light()] {
            assert!(contrast(p.text, p.panel) >= 7.0, "primary text contrast");
            assert!(
                contrast(p.text_secondary, p.panel) >= 4.5,
                "secondary text contrast"
            );
            assert!(contrast(p.accent, p.panel) >= 4.5, "accent contrast");
            assert!(
                contrast(p.accent_fg, p.accent) >= 4.5,
                "accent foreground contrast"
            );
        }
    }

    #[test]
    fn accent_override_recolors_semantic_accent_tokens() {
        let amber = Palette::for_mode(ThemeMode::Dark, [0xE7, 0xA3, 0x5A]);
        assert_eq!(amber.accent, Color32::from_rgb(0xE7, 0xA3, 0x5A));
        assert_ne!(amber.accent_soft, Palette::dark().accent_soft);
        // Signal amber is bright enough to need dark ink on top.
        assert_eq!(amber.accent_fg, Color32::from_rgb(0x07, 0x16, 0x1B));

        // Light mode darkens bright overrides for legible accent text.
        let light_cyan = Palette::for_mode(ThemeMode::Light, ACCENT_ION);
        assert_eq!(light_cyan.accent, Color32::from_rgb(0x0E, 0x7C, 0x88));
        let light_amber = Palette::for_mode(ThemeMode::Light, [0xE7, 0xA3, 0x5A]);
        assert!(
            relative_luminance([
                light_amber.accent.r(),
                light_amber.accent.g(),
                light_amber.accent.b()
            ]) < 0.42
        );
    }

    #[test]
    fn tone_helpers_map_to_semantic_tokens() {
        let p = Palette::dark();
        assert_eq!(p.tone_fg(Tone::Accent), p.accent);
        assert_eq!(p.tone_fg(Tone::Success), p.success);
        assert_eq!(p.tone_fg(Tone::Warning), p.warning);
        assert_eq!(p.tone_fg(Tone::Danger), p.danger);
        assert_eq!(p.tone_fg(Tone::Signal), p.signal);
        assert_eq!(p.tone_value(Tone::Neutral), p.text);
        assert_eq!(p.tone_soft(Tone::Neutral), p.hover);
        assert_eq!(p.tone_soft(Tone::Accent), p.accent_soft);
    }

    #[test]
    fn mix_and_alpha_behave() {
        let a = Color32::from_rgb(10, 20, 30);
        let b = Color32::from_rgb(110, 120, 130);
        assert_eq!(mix(a, b, 0.0), a);
        assert_eq!(mix(a, b, 1.0), b);
        assert_eq!(mix(a, b, 0.5), Color32::from_rgb(60, 70, 80));
    }

    #[test]
    fn apply_sets_dark_and_light_styles_and_display_typography() {
        let ctx = egui::Context::default();
        ThemeMode::Dark.apply(&ctx, ACCENT_ION);
        assert_eq!(ctx.theme(), egui::Theme::Dark);
        assert_eq!(
            ctx.global_style().visuals.panel_fill,
            Palette::dark().canvas
        );
        assert_eq!(
            ctx.global_style()
                .text_styles
                .get(&TextStyle::Heading)
                .map(|f| f.family.clone()),
            Some(display_family())
        );

        ThemeMode::Light.apply(&ctx, ACCENT_ION);
        assert_eq!(ctx.theme(), egui::Theme::Light);
        assert_eq!(
            ctx.global_style().visuals.panel_fill,
            Palette::light().canvas
        );
        if !prefers_reduced_motion() {
            assert!(ctx.global_style().animation_time > 0.0);
        }
    }

    #[test]
    fn apply_with_options_honors_reduce_motion() {
        let ctx = egui::Context::default();
        ThemeMode::Dark.apply_with_options(&ctx, ACCENT_ION, true);
        assert_eq!(ctx.global_style().animation_time, 0.0);
        assert!(super::reduce_motion(&ctx));

        // The legacy `apply` path keeps a previously configured reduce-motion
        // preference instead of resetting it to false.
        ThemeMode::Dark.apply(&ctx, ACCENT_ION);
        assert_eq!(ctx.global_style().animation_time, 0.0);
        assert!(super::reduce_motion(&ctx));

        ThemeMode::Dark.apply_with_options(&ctx, ACCENT_ION, false);
        if !prefers_reduced_motion() {
            assert!(ctx.global_style().animation_time > 0.0);
            assert!(!super::reduce_motion(&ctx));
        }
    }

    #[test]
    fn install_style_is_idempotent_across_frames() {
        let ctx = egui::Context::default();
        install_style(&ctx, ThemeMode::Dark, ACCENT_ION, false);
        let first = ctx.global_style().clone();
        install_style(&ctx, ThemeMode::Dark, ACCENT_ION, false);
        let second = ctx.global_style().clone();
        assert_eq!(first.visuals.panel_fill, second.visuals.panel_fill);
        assert_eq!(first.animation_time, second.animation_time);
    }
}
