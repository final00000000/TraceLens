//! The TraceLens "夜航仪表 / Night-Watch Instrument" UI kit.
//!
//! A small, reusable component library built on egui 0.38 and `egui_animation`
//! for the desktop redesign. It owns:
//!
//! * resolved palette tokens ([`Palette`], [`Tone`]),
//! * typography helpers (Bahnschrift display, Segoe UI body, Cascadia mono, with
//!   Microsoft YaHei / Noto Sans SC fallback for Chinese),
//! * surfaces, buttons, badges, keycaps, search, stat tiles, meters, live
//!   indicators, empty/loading/error states, banners, navigation items and an
//!   animated collapsible,
//! * a motion abstraction that respects reduced motion, a single orchestrated
//!   page-enter transition, animated numbers/meters and the telemetry backdrop.
//!
//! Everything here is presentation only: no component invents data or runs
//! background work. All Chinese copy matches the existing TraceLens voice.

use std::hash::Hash;
use std::time::Duration;

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, Direction, Id, InnerResponse, Label,
    Layout, Margin, Mesh, Pos2, Rect, Response, RichText, Role, Sense, Shape, Stroke, StrokeKind,
    Ui, Vec2, WidgetInfo, pos2, vec2,
};

use crate::theme;
#[allow(unused_imports)]
pub use crate::theme::{ACCENT_ION, ACCENT_PRESETS, Palette, ThemeMode, Tone, mix, with_alpha};
pub use crate::ui_font::{body_font, display_font, mono_font};
pub use crate::ui_icons::IconKind;
use crate::ui_icons::{paint_icon_at, paint_icon_rotated_at};

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

/// Corner radius for cards and panels (12 px).
pub const RADIUS_CARD: u8 = 12;
/// Corner radius for controls: buttons, inputs, banners, nav items (8 px).
pub const RADIUS_CONTROL: u8 = 8;
/// Corner radius for chips, badges, keycaps (6 px).
pub const RADIUS_CHIP: u8 = 6;

/// Standard control height for primary/secondary/ghost buttons (34 px).
pub const CONTROL_HEIGHT: f32 = 34.0;
/// Default inner padding of a panel/card (16 px).
pub const CARD_PADDING: i8 = 16;
/// Recommended horizontal page gutter for the central panel (24 px).
pub const PAGE_GUTTER: f32 = 24.0;

// ---------------------------------------------------------------------------
// Typography
// ---------------------------------------------------------------------------

/// Display / heading text in the `"display"` family (Bahnschrift with CJK
/// fallback) at an explicit size. Color is inherited from the widget style
/// unless overridden with `.color(...)`.
///
/// Never apply `to_uppercase()` to Latin micro-labels; the design system avoids
/// tracked all-caps eyebrows.
pub fn display_text(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(display_font(size))
}

/// Page title: display family, 26 px, primary text colour.
pub fn page_title(text: impl Into<String>) -> RichText {
    display_text(text, 26.0).strong()
}

/// Section heading: display family, 18 px, primary text colour.
pub fn heading(text: impl Into<String>) -> RichText {
    display_text(text, 18.0).strong()
}

/// Quiet label above a group of metadata (display family, 12.5 px, secondary
/// colour). Sentence case only — do not uppercase.
pub fn section_label(text: impl Into<String>) -> RichText {
    display_text(text, 12.5).weak()
}

/// Body text: Segoe UI 14 px.
pub fn body(text: impl Into<String>) -> RichText {
    RichText::new(text).font(body_font(14.0))
}

/// Secondary body text: Segoe UI 13.5 px.
pub fn body_small(text: impl Into<String>) -> RichText {
    RichText::new(text).font(body_font(13.5))
}

/// Muted helper text: Segoe UI 12 px, weak colour.
pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text).font(body_font(12.0)).weak()
}

/// Data / code text: Cascadia Mono 13 px.
pub fn mono(text: impl Into<String>) -> RichText {
    RichText::new(text).font(mono_font(13.0)).monospace()
}

/// Large telemetry number: display family, 28 px.
pub fn stat_number(text: impl Into<String>) -> RichText {
    display_text(text, 28.0).strong()
}

// ---------------------------------------------------------------------------
// Surfaces
// ---------------------------------------------------------------------------

/// Builder for the two surface levels of the instrument:
///
/// * `Card::new()` / `Card::panel()` — panel fill for primary content regions.
/// * `Card::raised()` — raised fill for emphasis or nested evidence blocks.
///
/// Every surface has a 12 px radius, a 1 px hairline border and a 1 px top
/// highlight that catches the dark canvas. Call `.hoverable(true)` for cards
/// that are purely navigational/selectable (hover only animates the fill and
/// border; it never lifts or scales). Cards do not intercept child clicks, so
/// buttons inside them keep working.
#[derive(Debug, Clone, Copy)]
pub struct Card {
    fill: Option<Color32>,
    raised: bool,
    padding: Margin,
    radius: u8,
    hoverable: bool,
    highlight: bool,
}

impl Default for Card {
    fn default() -> Self {
        Self::new()
    }
}

impl Card {
    /// Panel surface (fill: `Palette::panel`).
    pub fn new() -> Self {
        Self {
            fill: None,
            raised: false,
            padding: Margin::same(CARD_PADDING),
            radius: RADIUS_CARD,
            hoverable: false,
            highlight: true,
        }
    }

    /// Alias for [`Self::new`]: primary panel surface.
    #[allow(dead_code)]
    pub fn panel() -> Self {
        Self::new()
    }

    /// Raised surface (fill: `Palette::raised`).
    #[allow(dead_code)]
    pub fn raised() -> Self {
        Self {
            raised: true,
            ..Self::new()
        }
    }

    /// Override the inner padding (default 16 px).
    pub fn padding(mut self, padding: impl Into<Margin>) -> Self {
        self.padding = padding.into();
        self
    }

    /// Override the corner radius (default 12 px).
    #[allow(dead_code)]
    pub fn radius(mut self, radius: u8) -> Self {
        self.radius = radius;
        self
    }

    /// Enable restrained hover feedback (animated fill + border; no lift).
    #[allow(dead_code)]
    pub fn hoverable(mut self, hoverable: bool) -> Self {
        self.hoverable = hoverable;
        self
    }

    /// Override the fill colour (e.g. `palette.sidebar` or a semantic soft tint).
    pub fn fill(mut self, fill: Color32) -> Self {
        self.fill = Some(fill);
        self
    }

    /// Disable the 1 px top highlight.
    #[allow(dead_code)]
    pub fn highlight(mut self, highlight: bool) -> Self {
        self.highlight = highlight;
        self
    }

    /// Show the surface around `add_contents`.
    ///
    /// The returned [`InnerResponse::response`] is the frame's hover response
    /// (useful for `.hovered()` state); use buttons inside the closure for
    /// click actions.
    pub fn show<R>(self, ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
        let palette = Palette::for_ui(ui);
        let motion = Motion::for_ui(ui);
        let bg_idx = ui.painter().add(Shape::Noop);
        let highlight_idx = ui.painter().add(Shape::Noop);

        let frame = egui::Frame::new()
            .inner_margin(self.padding)
            .fill(Color32::TRANSPARENT);
        let out = frame.show(ui, add_contents);
        let rect = out.response.rect;

        let hover_t = if self.hoverable && ui.is_enabled() {
            motion.hover(
                ui,
                out.response.id.with("card-hover"),
                out.response.hovered(),
            )
        } else {
            0.0
        };

        let base_fill = self.fill.unwrap_or(if self.raised {
            palette.raised
        } else {
            palette.panel
        });
        let fill = mix(base_fill, palette.hover, hover_t * 0.9);
        let stroke_color = mix(palette.border, palette.border_strong, hover_t);
        let radius = CornerRadius::same(self.radius);
        ui.painter().set(
            bg_idx,
            Shape::Rect(egui::epaint::RectShape::new(
                rect,
                radius,
                fill,
                Stroke::new(1.0, stroke_color),
                StrokeKind::Inside,
            )),
        );

        let radius_f = self.radius as f32;
        if self.highlight && rect.width() > radius_f * 2.0 + 8.0 && rect.height() > 6.0 {
            let y = rect.top() + 1.5;
            let stroke = Stroke::new(1.0, palette.highlight);
            ui.painter().set(
                highlight_idx,
                Shape::line_segment(
                    [
                        pos2(rect.left() + radius_f, y),
                        pos2(rect.right() - radius_f, y),
                    ],
                    stroke,
                ),
            );
        } else {
            ui.painter().set(highlight_idx, Shape::Noop);
        }

        out
    }
}

/// Draw a panel surface around page content (fill: `Palette::panel`, 16 px
/// padding, 12 px radius, hairline border + top highlight).
pub fn panel<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    Card::new().show(ui, add_contents)
}

/// Draw a raised card surface around emphasized content (fill:
/// `Palette::raised`, 16 px padding, 12 px radius).
#[allow(dead_code)]
pub fn card<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    Card::raised().show(ui, add_contents)
}

/// Full-width hairline divider with 8 px breathing room above and below.
pub fn divider(ui: &mut Ui) -> Response {
    let palette = Palette::for_ui(ui);
    let width = ui.available_width().max(1.0);
    ui.add_space(8.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 1.0), Sense::hover());
    let y = rect.center().y;
    ui.painter().line_segment(
        [pos2(rect.left(), y), pos2(rect.right(), y)],
        Stroke::new(1.0, palette.border),
    );
    ui.add_space(8.0);
    response
}

// ---------------------------------------------------------------------------
// Page header & sections
// ---------------------------------------------------------------------------

/// Standard page header: 26 px display title, optional muted subtitle, and
/// right-aligned actions. Adds 16 px of space below so pages keep a consistent
/// rhythm.
///
/// `actions` is laid out right-to-left (standard egui convention): the first
/// control you add appears rightmost.
///
/// ```ignore
/// page_header(ui, "系统监控", "实时采集 CPU、内存与 GPU 指标。", |ui| {
///     if secondary_button_icon(ui, IconKind::Refresh, "刷新").clicked() {
///         self.refresh();
///     }
/// });
/// ```
pub fn page_header(
    ui: &mut Ui,
    title: impl Into<String>,
    subtitle: impl Into<String>,
    actions: impl FnOnce(&mut Ui),
) -> Response {
    let palette = Palette::for_ui(ui);
    let subtitle = subtitle.into();
    let total_width = ui.available_width().max(240.0);
    // Reserve room on the right for actions so a long subtitle wraps inside
    // the left column instead of pushing controls off the row.
    let actions_reserve = (total_width * 0.38).clamp(170.0, 380.0);
    let left_width = (total_width - actions_reserve - 12.0).max(180.0);
    let response = ui
        .allocate_ui_with_layout(
            vec2(total_width, 0.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.allocate_ui_with_layout(
                    vec2(left_width, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.add(Label::new(page_title(title)).extend());
                        if !subtitle.is_empty() {
                            ui.add_space(2.0);
                            ui.add(
                                Label::new(body(subtitle).size(13.5).color(palette.text_secondary))
                                    .wrap(),
                            );
                        }
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    actions(ui);
                });
            },
        )
        .response;
    ui.add_space(16.0);
    response
}

/// Section heading (18 px display) followed by content and a 16 px trailing
/// gap. Use it to group evidence inside or between cards; do not wrap every
/// section in an identical card.
pub fn section<R>(
    ui: &mut Ui,
    title: impl Into<String>,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R> {
    let palette = Palette::for_ui(ui);
    let title = title.into();
    if !title.is_empty() {
        ui.add(Label::new(heading(title).color(palette.text)));
        ui.add_space(8.0);
    }
    let out = ui.scope(add_contents);
    ui.add_space(16.0);
    out
}

// ---------------------------------------------------------------------------
// Stat tile
// ---------------------------------------------------------------------------

/// Telemetry stat tile: quiet label with a semantic dot, large display value
/// and an explanatory hint.
///
/// * In a top-down layout (or `ui.columns`) the tile fills the available width.
/// * In a horizontal row it keeps a 156 px minimum width so tiles sit side by
///   side without stretching.
/// * `Tone::Neutral` keeps the value in the primary text colour; semantic
///   tones tint the dot and the value.
///
/// For changing numeric values, compute the string with [`animated_count`] or
/// [`animated_value`] before calling this function.
pub fn stat_tile(
    ui: &mut Ui,
    label: impl Into<String>,
    value: impl Into<String>,
    hint: impl Into<String>,
    tone: Tone,
) -> Response {
    let palette = Palette::for_ui(ui);
    let label = label.into();
    let value = value.into();
    let hint = hint.into();
    let fill_width = matches!(ui.layout().main_dir(), Direction::TopDown);

    let out = Card::new()
        .padding(Margin::symmetric(16, 14))
        .show(ui, |ui| {
            if fill_width {
                ui.set_min_width(ui.available_width());
            } else {
                ui.set_min_width(156.0);
                ui.set_max_width(280.0);
            }
            ui.set_min_height(58.0);

            ui.horizontal(|ui| {
                let (dot_rect, _) = ui.allocate_exact_size(vec2(8.0, 8.0), Sense::hover());
                ui.painter()
                    .circle_filled(dot_rect.center(), 3.0, palette.tone_fg(tone));
                ui.add(
                    Label::new(body(label.clone()).size(12.5).color(palette.text_secondary))
                        .extend(),
                );
            });
            ui.add_space(8.0);
            ui.add(Label::new(stat_number(value.clone()).color(palette.tone_value(tone))).extend());
            if !hint.is_empty() {
                ui.add_space(4.0);
                ui.add(Label::new(body(hint.clone()).size(12.0).color(palette.text_muted)).wrap());
            }
        });

    out.response
        .widget_info(|| WidgetInfo::labeled(Role::Label, true, format!("{label}：{value}")));
    out.response
}

// ---------------------------------------------------------------------------
// Badge
// ---------------------------------------------------------------------------

/// Status chip (6 px radius, 22 px high) with a soft semantic tint, hairline
/// border and semantic text colour. Use for session states, availability and
/// compact metadata — never for primary actions.
pub fn badge(ui: &mut Ui, text: impl Into<String>, tone: Tone) -> Response {
    let palette = Palette::for_ui(ui);
    let text = text.into();
    let fill = palette.tone_soft(tone);
    let border = palette.tone_border(tone);
    let fg = palette.tone_fg(tone);
    let galley = ui
        .painter()
        .layout_no_wrap(text.clone(), body_font(11.5), fg);
    let width = (galley.size().x + 16.0).max(30.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 22.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(RADIUS_CHIP), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(RADIUS_CHIP),
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    painter.galley(
        pos2(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        fg,
    );
    response.widget_info(|| WidgetInfo::labeled(Role::Label, true, &text));
    response
}

// ---------------------------------------------------------------------------
// Buttons
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum ButtonKind {
    Primary,
    Secondary,
    Ghost,
    Pill(bool),
}

fn paint_button(ui: &mut Ui, text: String, icon: Option<IconKind>, kind: ButtonKind) -> Response {
    let palette = Palette::for_ui(ui);
    let motion = Motion::for_ui(ui);
    let enabled = ui.is_enabled();

    let (height, pad_x, font_size, radius) = match kind {
        ButtonKind::Primary | ButtonKind::Secondary | ButtonKind::Ghost => (
            CONTROL_HEIGHT,
            if matches!(kind, ButtonKind::Ghost) {
                10.0
            } else {
                14.0
            },
            13.5,
            RADIUS_CONTROL,
        ),
        ButtonKind::Pill(_) => (28.0, 12.0, 12.5, 14),
    };
    let font = body_font(font_size);
    let measure = ui
        .painter()
        .layout_no_wrap(text.clone(), font.clone(), palette.text);
    let icon_side = 15.0;
    let icon_gap = 7.0;
    let width = (pad_x * 2.0
        + measure.size().x
        + if icon.is_some() {
            icon_side + icon_gap
        } else {
            0.0
        })
    .max(height);
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), Sense::click());

    let hovered = enabled && response.hovered();
    let pressed = enabled && response.is_pointer_button_down_on();
    let focused = enabled && response.has_focus();
    let hover_t = motion.hover(ui, response.id.with("hover"), hovered);
    let press_t = motion.bool(ui, response.id.with("press"), pressed, 0.08);

    let (bg_idle, bg_hover, bg_press, fg_idle, fg_hover, border_idle, border_hover) = match kind {
        ButtonKind::Primary => (
            palette.accent,
            palette.accent_hover,
            palette.accent_pressed,
            palette.accent_fg,
            palette.accent_fg,
            palette.accent_hover,
            palette.accent_hover,
        ),
        ButtonKind::Secondary => (
            palette.raised,
            palette.hover,
            mix(palette.hover, palette.border_strong, 0.55),
            palette.text,
            palette.text,
            palette.border,
            palette.border_strong,
        ),
        ButtonKind::Ghost => (
            Color32::TRANSPARENT,
            palette.hover,
            palette.hover,
            palette.text_secondary,
            palette.text,
            Color32::TRANSPARENT,
            Color32::TRANSPARENT,
        ),
        ButtonKind::Pill(true) => {
            let strong = if palette.dark { 80 } else { 60 };
            (
                palette.accent_soft_strong,
                with_alpha(palette.accent, strong),
                with_alpha(palette.accent, strong + 20),
                palette.accent,
                palette.accent,
                palette.accent_border,
                palette.accent,
            )
        }
        ButtonKind::Pill(false) => (
            palette.raised,
            palette.hover,
            palette.hover,
            palette.text_secondary,
            palette.text,
            palette.border,
            palette.border_strong,
        ),
    };

    let hovered_fill = if bg_idle == Color32::TRANSPARENT {
        with_alpha(bg_hover, (hover_t * 255.0).round().clamp(0.0, 255.0) as u8)
    } else {
        mix(bg_idle, bg_hover, hover_t)
    };
    let mut fill = if press_t > 0.0 {
        mix(hovered_fill, bg_press, press_t)
    } else {
        hovered_fill
    };
    let mut fg = mix(fg_idle, fg_hover, hover_t);
    let mut border = mix(border_idle, border_hover, hover_t);
    let mut has_border = !matches!(kind, ButtonKind::Ghost);

    if !enabled {
        fill = if matches!(kind, ButtonKind::Ghost) {
            Color32::TRANSPARENT
        } else {
            mix(palette.raised, palette.panel, 0.35)
        };
        fg = palette.text_muted;
        border = if has_border {
            palette.border
        } else {
            Color32::TRANSPARENT
        };
        has_border = has_border && !matches!(kind, ButtonKind::Ghost);
    }

    let painter = ui.painter();
    if fill.to_srgba_unmultiplied()[3] > 0 || (has_border && border.to_srgba_unmultiplied()[3] > 0)
    {
        painter.add(Shape::Rect(egui::epaint::RectShape::new(
            rect,
            CornerRadius::same(radius),
            fill,
            if has_border {
                Stroke::new(1.0, border)
            } else {
                Stroke::NONE
            },
            StrokeKind::Inside,
        )));
    }
    if matches!(kind, ButtonKind::Primary) && enabled {
        // A single 1 px machined highlight along the top edge; no glow/shadow.
        let y = rect.top() + 1.2;
        let x0 = rect.left() + radius as f32 + 1.0;
        let x1 = rect.right() - radius as f32 - 1.0;
        if x1 > x0 {
            painter.line_segment(
                [pos2(x0, y), pos2(x1, y)],
                Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 255, 255, 38)),
            );
        }
    }

    let content_w = measure.size().x
        + if icon.is_some() {
            icon_side + icon_gap
        } else {
            0.0
        };
    let start_x = rect.center().x - content_w * 0.5;
    if let Some(icon) = icon {
        let icon_rect = Rect::from_min_size(
            pos2(start_x, rect.center().y - icon_side * 0.5),
            Vec2::splat(icon_side),
        );
        paint_icon_at(painter, icon_rect, icon, fg);
    }
    let text_x = start_x
        + if icon.is_some() {
            icon_side + icon_gap
        } else {
            0.0
        };
    painter.text(
        pos2(text_x, rect.center().y),
        Align2::LEFT_CENTER,
        &text,
        font,
        fg,
    );

    if focused {
        painter.rect_stroke(
            rect.expand(2.0),
            CornerRadius::same(radius.saturating_add(2)),
            Stroke::new(1.5, palette.accent),
            StrokeKind::Middle,
        );
    }

    let selected = matches!(kind, ButtonKind::Pill(true));
    let is_pill = matches!(kind, ButtonKind::Pill(_));
    let info_label = text.clone();
    response.widget_info(move || {
        if is_pill {
            WidgetInfo::selected(Role::Button, enabled, selected, &info_label)
        } else {
            WidgetInfo::labeled(Role::Button, enabled, &info_label)
        }
    });
    response.on_hover_cursor(CursorIcon::PointingHand)
}

/// Primary action button: ion-cyan fill, dark ink (or white when the override
/// accent is dark), 34 px high, 8 px radius. Wrap in `ui.add_enabled_ui` to
/// disable; the component reads `ui.is_enabled()`.
#[allow(dead_code)]
pub fn primary_button(ui: &mut Ui, text: impl Into<String>) -> Response {
    paint_button(ui, text.into(), None, ButtonKind::Primary)
}

/// Primary action button with a leading vector icon.
pub fn primary_button_icon(ui: &mut Ui, icon: IconKind, text: impl Into<String>) -> Response {
    paint_button(ui, text.into(), Some(icon), ButtonKind::Primary)
}

/// Secondary action button: raised fill, hairline border, primary text.
pub fn secondary_button(ui: &mut Ui, text: impl Into<String>) -> Response {
    paint_button(ui, text.into(), None, ButtonKind::Secondary)
}

/// Secondary action button with a leading vector icon.
pub fn secondary_button_icon(ui: &mut Ui, icon: IconKind, text: impl Into<String>) -> Response {
    paint_button(ui, text.into(), Some(icon), ButtonKind::Secondary)
}

/// Quiet action button: no fill at rest, hover tint, secondary text. Use for
/// tertiary actions such as "清除筛选" or row-level controls.
pub fn ghost_button(ui: &mut Ui, text: impl Into<String>) -> Response {
    paint_button(ui, text.into(), None, ButtonKind::Ghost)
}

/// Quiet action button with a leading vector icon.
pub fn ghost_button_icon(ui: &mut Ui, icon: IconKind, text: impl Into<String>) -> Response {
    paint_button(ui, text.into(), Some(icon), ButtonKind::Ghost)
}

/// Pill toggle (28 px high, fully rounded): selected uses a soft accent fill,
/// accent border and accent text. Use for theme, accent and filter toggles.
pub fn pill_button(ui: &mut Ui, text: impl Into<String>, selected: bool) -> Response {
    paint_button(ui, text.into(), None, ButtonKind::Pill(selected))
}

/// Square icon-only ghost button (30×30) with a Chinese tooltip. The tooltip
/// doubles as the accessibility label.
pub fn icon_button(ui: &mut Ui, icon: IconKind, tooltip: impl Into<String>) -> Response {
    let tooltip = tooltip.into();
    let label = if tooltip.is_empty() {
        icon.label().to_owned()
    } else {
        tooltip
    };
    let palette = Palette::for_ui(ui);
    let motion = Motion::for_ui(ui);
    let enabled = ui.is_enabled();
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::click());
    let hover_t = motion.hover(ui, response.id.with("hover"), enabled && response.hovered());
    let press_t = motion.bool(
        ui,
        response.id.with("press"),
        enabled && response.is_pointer_button_down_on(),
        0.08,
    );
    let fill = if enabled {
        let alpha = if press_t > 0.5 {
            255.0
        } else {
            hover_t * 255.0
        };
        with_alpha(palette.hover, alpha.round().clamp(0.0, 255.0) as u8)
    } else {
        Color32::TRANSPARENT
    };
    let color = if enabled {
        mix(palette.text_secondary, palette.text, hover_t)
    } else {
        palette.text_muted
    };
    let painter = ui.painter();
    if fill.to_srgba_unmultiplied()[3] > 0 {
        painter.rect_filled(rect, CornerRadius::same(RADIUS_CONTROL), fill);
    }
    paint_icon_at(
        painter,
        Rect::from_center_size(rect.center(), Vec2::splat(16.0)),
        icon,
        color,
    );
    if enabled && response.has_focus() {
        painter.rect_stroke(
            rect.expand(2.0),
            CornerRadius::same(RADIUS_CONTROL + 2),
            Stroke::new(1.5, palette.accent),
            StrokeKind::Middle,
        );
    }
    let info_label = label.clone();
    response.widget_info(move || WidgetInfo::labeled(Role::Button, enabled, &info_label));
    let response = response.on_hover_text(label);
    response.on_hover_cursor(CursorIcon::PointingHand)
}

// ---------------------------------------------------------------------------
// Keycap
// ---------------------------------------------------------------------------

/// Small keyboard keycap (6 px radius, 20 px high, mono 11.5 px) for shortcut
/// hints such as `Ctrl` `K`. Uses the code background with a machined bottom
/// key line — no emoji or icon font.
pub fn keycap(ui: &mut Ui, label: impl Into<String>) -> Response {
    let palette = Palette::for_ui(ui);
    let label = label.into();
    let galley =
        ui.painter()
            .layout_no_wrap(label.clone(), mono_font(11.5), palette.text_secondary);
    let width = (galley.size().x + 12.0).max(22.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 20.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(RADIUS_CHIP), palette.code_bg);
    painter.rect_stroke(
        rect,
        CornerRadius::same(RADIUS_CHIP),
        Stroke::new(1.0, palette.border),
        StrokeKind::Inside,
    );
    let key_line_y = rect.bottom() - 2.5;
    if rect.width() > 12.0 {
        painter.line_segment(
            [
                pos2(rect.left() + 5.0, key_line_y),
                pos2(rect.right() - 5.0, key_line_y),
            ],
            Stroke::new(1.0, palette.border_strong),
        );
    }
    painter.galley(
        pos2(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5 - 0.5,
        ),
        galley,
        palette.text_secondary,
    );
    response.widget_info(|| WidgetInfo::labeled(Role::Label, true, &label));
    response
}

// ---------------------------------------------------------------------------
// Search input
// ---------------------------------------------------------------------------

/// Styled single-line search field: leading vector search glyph, code-tinted
/// fill, 8 px radius and an animated accent focus ring. Returns the underlying
/// [`egui::TextEdit`] response, so `.changed()`, `.lost_focus()` and
/// `.has_focus()` behave as usual.
///
/// `id_salt` must be unique within the page (e.g. `"events_search"`).
///
/// ```ignore
/// let response = search_input(
///     ui,
///     "events_search",
///     &mut self.search,
///     "搜索事件、进程或映像…",
/// );
/// if response.changed() {
///     self.apply_filter();
/// }
/// ```
pub fn search_input(
    ui: &mut Ui,
    id_salt: impl Hash + std::fmt::Debug,
    query: &mut String,
    hint: impl Into<String>,
) -> Response {
    let palette = Palette::for_ui(ui);
    let motion = Motion::for_ui(ui);
    let enabled = ui.is_enabled();
    let hint = hint.into();
    let bg_idx = ui.painter().add(Shape::Noop);
    let focus_idx = ui.painter().add(Shape::Noop);

    let frame = egui::Frame::new()
        .inner_margin(Margin::symmetric(10, 4))
        .fill(Color32::TRANSPARENT);
    let out = frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            let (icon_rect, _) = ui.allocate_exact_size(vec2(16.0, 20.0), Sense::hover());
            paint_icon_at(
                ui.painter(),
                icon_rect.shrink(1.0),
                IconKind::Search,
                palette.text_muted,
            );
            ui.add_space(4.0);
            ui.add(
                egui::TextEdit::singleline(query)
                    .id_salt(id_salt)
                    .frame(egui::Frame::NONE)
                    .margin(Margin::symmetric(0, 3))
                    .hint_text(hint)
                    .font(body_font(13.5))
                    .text_color(palette.text)
                    .desired_width(f32::INFINITY),
            )
        })
        .inner
    });
    let text_response = out.inner;
    let frame_response = out.response;
    let focused = enabled && text_response.has_focus();
    let hovered = enabled && frame_response.hovered();
    let hover_t = motion.hover(ui, frame_response.id.with("search-hover"), hovered);
    let focus_t = motion.hover(ui, frame_response.id.with("search-focus"), focused);

    let fill = mix(palette.code_bg, palette.raised, hover_t * 0.5);
    let base_border = mix(palette.border, palette.border_strong, hover_t);
    let stroke_color = mix(base_border, palette.accent, focus_t);
    let stroke = Stroke::new(1.0 + 0.5 * focus_t, stroke_color);
    let rect = frame_response.rect;
    let painter = ui.painter();
    painter.set(
        bg_idx,
        Shape::Rect(egui::epaint::RectShape::new(
            rect,
            CornerRadius::same(RADIUS_CONTROL),
            fill,
            stroke,
            StrokeKind::Inside,
        )),
    );
    if focus_t > 0.01 {
        painter.set(
            focus_idx,
            Shape::Rect(egui::epaint::RectShape::new(
                rect.expand(2.0),
                CornerRadius::same(RADIUS_CONTROL + 2),
                Color32::TRANSPARENT,
                Stroke::new(1.5, with_alpha(palette.accent, (focus_t * 155.0) as u8)),
                StrokeKind::Middle,
            )),
        );
    } else {
        painter.set(focus_idx, Shape::Noop);
    }
    text_response
}

// ---------------------------------------------------------------------------
// Live indicators
// ---------------------------------------------------------------------------

/// Status dot for capture state. When `active && !reduced`, a single soft ring
/// pulses outward on a 1.8 s cycle; when reduced, the active dot is static with
/// a fixed halo. Inactive is a hollow muted dot with no animation/repaint.
///
/// The pulse is state-driven: it only runs while a live capture is active.
pub fn live_dot(ui: &mut Ui, active: bool, reduce_motion: bool) -> Response {
    let palette = Palette::for_ui(ui);
    let motion = Motion::resolve(ui, reduce_motion);
    let (rect, response) = ui.allocate_exact_size(vec2(14.0, 14.0), Sense::hover());
    let center = rect.center();
    let pulse_t = if active && !motion.is_reduced() {
        Some(motion.continuous(ui, Duration::from_millis(1800), 0.0))
    } else {
        None
    };
    let painter = ui.painter();

    if active {
        let color = palette.success;
        if let Some(t) = pulse_t {
            let ring_radius = 3.4 + 4.6 * t;
            let alpha = ((1.0 - t).powf(1.5) * 115.0) as u8;
            painter.circle_stroke(
                center,
                ring_radius,
                Stroke::new(1.2, with_alpha(color, alpha)),
            );
        } else {
            painter.circle_stroke(center, 6.0, Stroke::new(1.0, with_alpha(color, 70)));
        }
        painter.circle_filled(center, 3.5, color);
        painter.circle_filled(
            pos2(center.x - 0.8, center.y - 0.8),
            1.0,
            Color32::from_rgba_unmultiplied(255, 255, 255, 140),
        );
    } else {
        painter.circle_stroke(center, 3.2, Stroke::new(1.3, palette.text_muted));
    }

    response.widget_info(|| {
        WidgetInfo::labeled(
            Role::Status,
            true,
            if active { "实时采集中" } else { "空闲" },
        )
    });
    response
}

/// Slim six-bar live signal for the sidebar (36×14). Only animates while
/// `active` and motion is allowed; otherwise it renders a static active trace
/// or a flat muted baseline. Never animates when idle.
pub fn live_signal(ui: &mut Ui, active: bool, reduce_motion: bool) -> Response {
    let palette = Palette::for_ui(ui);
    let motion = Motion::resolve(ui, reduce_motion);
    let (rect, response) = ui.allocate_exact_size(vec2(36.0, 14.0), Sense::hover());
    let painter = ui.painter();
    let bars = 6;
    let bar_w = 2.4;
    let gap = 3.2;
    let total_w = bars as f32 * bar_w + (bars - 1) as f32 * gap;
    let start_x = rect.center().x - total_w * 0.5;
    let time = if active && !motion.is_reduced() {
        ui.ctx().request_repaint();
        ui.input(|input| input.time as f32)
    } else {
        0.0
    };
    for index in 0..bars {
        let height = if !active {
            2.0
        } else if motion.is_reduced() {
            3.5 + ((index * 3) % 5) as f32
        } else {
            let wave = (time * 4.6 + index as f32 * 0.85).sin() * 0.5 + 0.5;
            let envelope = (time * 1.7 + index as f32 * 0.4).sin() * 0.5 + 0.5;
            3.0 + 7.5 * wave * (0.35 + 0.65 * envelope)
        };
        let x = start_x + index as f32 * (bar_w + gap);
        let bar = Rect::from_min_max(
            pos2(x, rect.center().y - height * 0.5),
            pos2(x + bar_w, rect.center().y + height * 0.5),
        );
        let color = if active {
            with_alpha(palette.success, if motion.is_reduced() { 170 } else { 215 })
        } else {
            with_alpha(palette.text_muted, 100)
        };
        painter.rect_filled(bar, CornerRadius::same(2), color);
    }
    response.widget_info(|| {
        WidgetInfo::labeled(
            Role::Status,
            true,
            if active {
                "实时信号活动"
            } else {
                "实时信号空闲"
            },
        )
    });
    response
}

// ---------------------------------------------------------------------------
// Meter
// ---------------------------------------------------------------------------

/// Slim animated meter (6 px high, capsule ends) for a normalised `0.0..=1.0`
/// value. Uses the accent colour. Tracks the previous value stored in egui
/// memory, so changes tween over 0.4 s (instant under reduced motion).
#[allow(dead_code)]
pub fn meter(ui: &mut Ui, value: f32) -> Response {
    meter_tone(ui, value, Tone::Accent)
}

/// Animated meter with a semantic tone. `Neutral` and `Accent` use the accent
/// colour; semantic tones use their own colour.
pub fn meter_tone(ui: &mut Ui, value: f32, tone: Tone) -> Response {
    let palette = Palette::for_ui(ui);
    let motion = Motion::for_ui(ui);
    let target = value.clamp(0.0, 1.0);
    let width = ui.available_width().max(40.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 6.0), Sense::hover());
    let current = motion.value(ui, response.id.with("meter-value"), target, 0.4);
    let color = match tone {
        Tone::Neutral | Tone::Accent => palette.accent,
        other => palette.tone_fg(other),
    };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(3), palette.code_bg);
    if current > 0.001 {
        let fill_width = (rect.width() * current).clamp(4.0, rect.width());
        let fill_rect = Rect::from_min_size(rect.min, vec2(fill_width, rect.height()));
        painter.rect_filled(fill_rect, CornerRadius::same(3), color);
        if fill_width > 8.0 {
            painter.line_segment(
                [
                    pos2(fill_rect.left() + 3.0, fill_rect.top() + 1.2),
                    pos2(fill_rect.right() - 3.0, fill_rect.top() + 1.2),
                ],
                Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 255, 255, 42)),
            );
        }
    }
    let info_value = target as f64;
    response.widget_info(move || {
        let mut info = WidgetInfo::new(Role::ProgressIndicator);
        info.label = Some("占用比例".to_owned());
        info.value = Some(info_value);
        info
    });
    response
}

// ---------------------------------------------------------------------------
// Empty / loading / error states
// ---------------------------------------------------------------------------

fn state_surface(
    ui: &mut Ui,
    icon: IconKind,
    icon_fg: Color32,
    icon_bg: Color32,
    title: &str,
    description: &str,
    action: Option<&mut dyn FnMut(&mut Ui)>,
) -> Response {
    let palette = Palette::for_ui(ui);
    let out = Card::new()
        .padding(Margin::symmetric(24, 26))
        .show(ui, |ui| {
            let outer_width = ui.available_width().max(120.0);
            ui.set_min_width(outer_width);
            let inner_width = outer_width.min(460.0);
            let side = (outer_width - inner_width) * 0.5;
            ui.horizontal(|ui| {
                if side > 0.5 {
                    ui.add_space(side);
                }
                ui.allocate_ui_with_layout(
                    vec2(inner_width, 0.0),
                    Layout::top_down(Align::Center),
                    |ui| {
                        let (icon_rect, _) =
                            ui.allocate_exact_size(vec2(46.0, 46.0), Sense::hover());
                        let painter = ui.painter();
                        painter.rect_filled(icon_rect, CornerRadius::same(RADIUS_CARD), icon_bg);
                        painter.rect_stroke(
                            icon_rect,
                            CornerRadius::same(RADIUS_CARD),
                            Stroke::new(1.0, palette.border),
                            StrokeKind::Inside,
                        );
                        paint_icon_at(painter, icon_rect.shrink(12.0), icon, icon_fg);
                        ui.add_space(12.0);
                        ui.add(Label::new(
                            display_text(title.to_owned(), 16.0).color(palette.text),
                        ));
                        if !description.is_empty() {
                            ui.add_space(4.0);
                            ui.add(
                                Label::new(
                                    body(description.to_owned())
                                        .size(12.5)
                                        .color(palette.text_muted),
                                )
                                .wrap(),
                            );
                        }
                        if let Some(action) = action {
                            ui.add_space(14.0);
                            action(ui);
                        }
                    },
                );
            });
        });
    out.response
}

/// Bordered, centred empty state inside a panel surface. `icon` should name the
/// missing object (e.g. `IconKind::Sessions`); `description` should explain
/// whether data is absent or filtered out. Pair with
/// [`empty_state_with_action`] when the user can start the missing flow.
pub fn empty_state(
    ui: &mut Ui,
    icon: IconKind,
    title: impl Into<String>,
    description: impl Into<String>,
) -> Response {
    let palette = Palette::for_ui(ui);
    let title = title.into();
    let description = description.into();
    state_surface(
        ui,
        icon,
        palette.accent,
        palette.accent_soft,
        &title,
        &description,
        None,
    )
}

/// Empty state with a call to action (typically a [`primary_button`]).
pub fn empty_state_with_action(
    ui: &mut Ui,
    icon: IconKind,
    title: impl Into<String>,
    description: impl Into<String>,
    action: impl FnOnce(&mut Ui),
) -> Response {
    let palette = Palette::for_ui(ui);
    let title = title.into();
    let description = description.into();
    let mut action = Some(action);
    let mut run = |ui: &mut Ui| {
        if let Some(action) = action.take() {
            action(ui);
        }
    };
    state_surface(
        ui,
        icon,
        palette.accent,
        palette.accent_soft,
        &title,
        &description,
        Some(&mut run),
    )
}

/// Bordered error state. Explain what failed and keep the original error text
/// intact; do not say "Oops" or apologize. Use [`error_state_with_action`] to
/// offer a retry.
pub fn error_state(ui: &mut Ui, title: impl Into<String>, detail: impl Into<String>) -> Response {
    let palette = Palette::for_ui(ui);
    let title = title.into();
    let detail = detail.into();
    state_surface(
        ui,
        IconKind::Warning,
        palette.danger,
        palette.danger_soft,
        &title,
        &detail,
        None,
    )
}

/// Error state with a recovery action such as "重试".
pub fn error_state_with_action(
    ui: &mut Ui,
    title: impl Into<String>,
    detail: impl Into<String>,
    action: impl FnOnce(&mut Ui),
) -> Response {
    let palette = Palette::for_ui(ui);
    let title = title.into();
    let detail = detail.into();
    let mut action = Some(action);
    let mut run = |ui: &mut Ui| {
        if let Some(action) = action.take() {
            action(ui);
        }
    };
    state_surface(
        ui,
        IconKind::Warning,
        palette.danger,
        palette.danger_soft,
        &title,
        &detail,
        Some(&mut run),
    )
}

/// Loading indicator with a rotating accent arc and one short Chinese status
/// line ("正在读取会话…"). Only animates while this function is called; the
/// arc stays static when reduced motion is active.
pub fn loading_state(ui: &mut Ui, message: impl Into<String>) -> Response {
    let palette = Palette::for_ui(ui);
    let motion = Motion::for_ui(ui);
    let message = message.into();
    let width = ui.available_width().max(80.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 72.0), Sense::hover());
    let painter = ui.painter();
    let center = pos2(rect.center().x, rect.center().y - 10.0);
    painter.circle_stroke(
        center,
        9.0,
        Stroke::new(2.0, with_alpha(palette.accent, 40)),
    );
    let start = if motion.is_reduced() {
        0.0
    } else {
        ui.ctx().request_repaint();
        (ui.input(|input| input.time) as f32) * 3.4
    };
    let arc: Vec<Pos2> = (0..=20)
        .map(|index| {
            let angle = start + index as f32 / 20.0 * 4.6;
            pos2(center.x + 9.0 * angle.cos(), center.y + 9.0 * angle.sin())
        })
        .collect();
    painter.add(Shape::line(arc, Stroke::new(2.0, palette.accent)));
    painter.text(
        pos2(rect.center().x, rect.center().y + 16.0),
        Align2::CENTER_CENTER,
        &message,
        body_font(12.5),
        palette.text_secondary,
    );
    let info_label = message.clone();
    response.widget_info(move || WidgetInfo::labeled(Role::Status, true, &info_label));
    response
}

// ---------------------------------------------------------------------------
// Banners
// ---------------------------------------------------------------------------

/// Inline status banner (8 px radius, soft tone fill, 1 px tone border, leading
/// vector icon). Use for page-level messages that must stay visible until the
/// state changes; use [`badge`] for compact row metadata. The banner adds the
/// icon/tone for you, so the message should not repeat "错误 ·" or emoji.
pub fn banner(ui: &mut Ui, tone: Tone, message: impl Into<String>) -> Response {
    let palette = Palette::for_ui(ui);
    let message = message.into();
    let (icon, tone) = match tone {
        Tone::Accent => (IconKind::Info, Tone::Accent),
        Tone::Signal => (IconKind::Info, Tone::Signal),
        Tone::Success => (IconKind::Check, Tone::Success),
        Tone::Warning => (IconKind::Warning, Tone::Warning),
        Tone::Danger => (IconKind::Warning, Tone::Danger),
        Tone::Neutral => (IconKind::Info, Tone::Neutral),
    };
    let fill = palette.tone_soft(tone);
    let border = palette.tone_border(tone);
    let icon_color = palette.tone_fg(tone);
    let out = egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(RADIUS_CONTROL))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                crate::ui_icons::paint_icon(ui, icon, 16.0, icon_color);
                ui.add(Label::new(body(message.clone()).color(palette.text)).wrap());
            });
        });
    let info_label = message.clone();
    let role = if matches!(tone, Tone::Warning | Tone::Danger) {
        Role::Alert
    } else {
        Role::Status
    };
    out.response
        .widget_info(move || WidgetInfo::labeled(role, true, &info_label));
    out.response
}

/// Informational banner (accent tint, info icon).
pub fn info_banner(ui: &mut Ui, message: impl Into<String>) -> Response {
    banner(ui, Tone::Accent, message)
}

/// Warning banner (amber tint, warning icon).
pub fn warning_banner(ui: &mut Ui, message: impl Into<String>) -> Response {
    banner(ui, Tone::Warning, message)
}

/// Error banner (danger tint, warning icon).
pub fn error_banner(ui: &mut Ui, message: impl Into<String>) -> Response {
    banner(ui, Tone::Danger, message)
}

/// Success banner (success tint, check icon).
pub fn success_banner(ui: &mut Ui, message: impl Into<String>) -> Response {
    banner(ui, Tone::Success, message)
}

// ---------------------------------------------------------------------------
// Navigation
// ---------------------------------------------------------------------------

/// Sidebar navigation item: 36 px tall, 8 px radius, 17 px vector icon,
/// 13.5 px Chinese label and a 2.5 px ion-cyan active rail. Hover and active
/// fills cross-fade over 0.12 s / 0.18 s (instant when `reduce_motion` is true
/// or the theme reduce-motion flag is set). The first control added in a
/// sidebar group should be the first [`nav_item`].
///
/// Returns the click response; keyboard Tab/Enter/Space works through
/// `Sense::click()` and focus is shown with a 1.5 px accent ring.
pub fn nav_item(
    ui: &mut Ui,
    icon: IconKind,
    label: impl Into<String>,
    active: bool,
    reduce_motion: bool,
) -> Response {
    let label = label.into();
    let palette = Palette::for_ui(ui);
    let motion = Motion::resolve(ui, reduce_motion);
    let enabled = ui.is_enabled();
    let width = ui.available_width().max(120.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 28.0), Sense::click());

    let hovered = enabled && response.hovered();
    let focused = enabled && response.has_focus();
    let hover_t = motion.hover(ui, response.id.with("hover"), hovered);
    let active_t = motion.select(ui, response.id.with("active"), active);

    let hover_fill = with_alpha(
        palette.hover,
        (hover_t * 255.0).round().clamp(0.0, 255.0) as u8,
    );
    let active_hover = with_alpha(palette.accent, if palette.dark { 68 } else { 50 });
    let active_fill = mix(palette.accent_soft, active_hover, hover_t);
    let fill = if active_t > 0.0 {
        mix(hover_fill, active_fill, active_t)
    } else {
        hover_fill
    };

    let icon_rect =
        Rect::from_center_size(pos2(rect.left() + 19.0, rect.center().y), Vec2::splat(15.0));
    let base_icon = mix(palette.text_secondary, palette.accent, active_t);
    let icon_color = if active {
        palette.accent
    } else {
        mix(base_icon, palette.text, hover_t)
    };
    let label_color = if active {
        palette.accent
    } else {
        mix(palette.text_secondary, palette.text, hover_t)
    };

    let painter = ui.painter().with_clip_rect(rect);
    if fill.to_srgba_unmultiplied()[3] > 0 {
        painter.rect_filled(rect, CornerRadius::same(RADIUS_CONTROL), fill);
    }
    if active_t > 0.01 {
        let rail = Rect::from_min_size(
            pos2(rect.left() + 2.0, rect.center().y - 6.0),
            vec2(2.5, 12.0),
        );
        painter.rect_filled(
            rail,
            CornerRadius::same(2),
            with_alpha(
                palette.accent,
                (active_t * 255.0).round().clamp(0.0, 255.0) as u8,
            ),
        );
    }
    paint_icon_at(&painter, icon_rect, icon, icon_color);
    painter.text(
        pos2(rect.left() + 36.0, rect.center().y),
        Align2::LEFT_CENTER,
        &label,
        body_font(13.0),
        label_color,
    );
    if focused {
        ui.painter().rect_stroke(
            rect.expand(2.0),
            CornerRadius::same(RADIUS_CONTROL + 2),
            Stroke::new(1.5, palette.accent),
            StrokeKind::Middle,
        );
    }

    response.widget_info(|| WidgetInfo::selected(Role::Tab, enabled, active, &label));
    response.on_hover_cursor(CursorIcon::PointingHand)
}

// ---------------------------------------------------------------------------
// Collapsible
// ---------------------------------------------------------------------------

/// Animated disclosure section. The header is a 32 px clickable row with a
/// smoothly rotating chevron; the body expands/collapses with
/// `egui_animation::Collapse` over 0.18 s. Under reduced motion the body snaps
/// open/closed without animation.
///
/// Open state is persisted in egui temp memory keyed by `id_salt`; `default_open`
/// only applies the first time. Use for bounded detail groups (metadata, raw
/// evidence, advanced filters) rather than large virtualized tables.
pub fn collapsible(
    ui: &mut Ui,
    id_salt: impl Hash + std::fmt::Debug,
    title: impl Into<String>,
    default_open: bool,
    add_contents: impl FnOnce(&mut Ui),
) -> Response {
    let palette = Palette::for_ui(ui);
    let motion = Motion::for_ui(ui);
    let title = title.into();
    let id = ui.make_persistent_id(("tracelens.collapsible", &id_salt));
    let mut open = ui
        .ctx()
        .data(|data| data.get_temp::<bool>(id))
        .unwrap_or(default_open);

    let enabled = ui.is_enabled();
    let width = ui.available_width().max(120.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 32.0), Sense::click());
    let hovered = enabled && response.hovered();
    let focused = enabled && response.has_focus();
    let hover_t = motion.hover(ui, response.id.with("hover"), hovered);
    let open_t = motion.select(ui, response.id.with("open"), open);

    let painter = ui.painter();
    if hover_t > 0.01 {
        painter.rect_filled(
            rect,
            CornerRadius::same(RADIUS_CHIP),
            with_alpha(
                palette.hover,
                (hover_t * 255.0).round().clamp(0.0, 255.0) as u8,
            ),
        );
    }
    let chevron_rect =
        Rect::from_center_size(pos2(rect.left() + 16.0, rect.center().y), Vec2::splat(16.0));
    let chevron_color = mix(
        palette.text_secondary,
        palette.text,
        hover_t.max(open_t * 0.6),
    );
    paint_icon_rotated_at(
        painter,
        chevron_rect,
        IconKind::ChevronRight,
        chevron_color,
        open_t * std::f32::consts::FRAC_PI_2,
    );
    painter.text(
        pos2(rect.left() + 32.0, rect.center().y),
        Align2::LEFT_CENTER,
        &title,
        body_font(13.5),
        mix(palette.text_secondary, palette.text, hover_t.max(open_t)),
    );
    if focused {
        painter.rect_stroke(
            rect.expand(2.0),
            CornerRadius::same(RADIUS_CHIP + 2),
            Stroke::new(1.5, palette.accent),
            StrokeKind::Middle,
        );
    }
    response.widget_info(|| WidgetInfo::selected(Role::Button, enabled, open, &title));
    let response = response.on_hover_cursor(CursorIcon::PointingHand);

    if response.clicked() {
        open = !open;
        ui.ctx().data_mut(|data| {
            data.insert_temp(id, open);
        });
    }

    if motion.is_reduced() {
        if open {
            ui.add_space(4.0);
            ui.scope(add_contents);
        }
    } else {
        egui_animation::Collapse::vertical(id.with("body"), open)
            .with_animation_time(0.18)
            .ui(ui, |ui| {
                ui.add_space(6.0);
                add_contents(ui);
            });
    }

    response
}

// ---------------------------------------------------------------------------
// Motion
// ---------------------------------------------------------------------------

/// Hover/cross-fade duration for buttons, cards, nav items and inputs.
pub const HOVER_SECONDS: f32 = 0.12;
/// Selection cross-fade for nav items and disclosure chevrons.
pub const SELECT_SECONDS: f32 = 0.18;
/// One orchestrated page-enter transition (fade + 5 px settle).
pub const PAGE_ENTER_SECONDS: f64 = 0.24;
/// Animated counter / meter tween.
pub const VALUE_SECONDS: f32 = 0.45;

/// Motion preference wrapper around `egui_animation` and egui's animate APIs.
///
/// Every animation in the kit goes through this type. When reduced motion is
/// requested, transitions snap to their target, pulses stop, spinners stop and
/// page entry renders immediately. The reduce-motion flag comes from
/// `theme::install_style` (passed through `apply_with_options` or
/// `TRACELENS_REDUCE_MOTION`) ORed with any explicit per-call flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Motion {
    reduced: bool,
}

impl Motion {
    /// Full motion.
    #[allow(dead_code)]
    pub const FULL: Self = Self { reduced: false };
    /// Reduced motion: all transitions snap, pulses/spinners are static.
    #[allow(dead_code)]
    pub const REDUCED: Self = Self { reduced: true };

    /// From an explicit flag (also honors the process reduce-motion env).
    #[allow(dead_code)]
    pub fn from_flag(reduce_motion: bool) -> Self {
        Self {
            reduced: reduce_motion || theme::prefers_reduced_motion(),
        }
    }

    /// Read the reduce-motion setting stored on the context by `install_style`.
    pub fn for_ui(ui: &Ui) -> Self {
        Self {
            reduced: theme::reduce_motion(ui.ctx()),
        }
    }

    /// Combine an explicit per-component flag with the global setting.
    pub fn resolve(ui: &Ui, reduce_motion: bool) -> Self {
        Self {
            reduced: reduce_motion || theme::reduce_motion(ui.ctx()),
        }
    }

    /// Whether motion is reduced.
    pub fn is_reduced(self) -> bool {
        self.reduced
    }

    /// Animate a boolean with `cubic_out`. Returns 0..=1 (snaps when reduced).
    pub fn bool(self, ui: &Ui, id: Id, target: bool, duration: f32) -> f32 {
        if self.reduced {
            return if target { 1.0 } else { 0.0 };
        }
        egui_animation::animate_bool_eased(
            ui.ctx(),
            id,
            target,
            egui_animation::easing::cubic_out,
            duration,
        )
    }

    /// Animate an f32 toward `target` with `cubic_out` (snaps when reduced).
    /// The first call initializes at the target, so numbers never fake a
    /// count-up from zero.
    pub fn value(self, ui: &Ui, id: Id, target: f32, duration: f32) -> f32 {
        if self.reduced {
            return target;
        }
        egui_animation::animate_eased(
            ui.ctx(),
            id,
            target,
            duration,
            egui_animation::easing::cubic_out,
        )
    }

    /// Hover cross-fade (0.12 s). Use for fill/border/text transitions.
    pub fn hover(self, ui: &Ui, id: Id, hovered: bool) -> f32 {
        self.bool(ui, id, hovered, HOVER_SECONDS)
    }

    /// Selection cross-fade (0.18 s). Use for active nav items, pills, chevrons.
    pub fn select(self, ui: &Ui, id: Id, active: bool) -> f32 {
        self.bool(ui, id, active, SELECT_SECONDS)
    }

    /// Continuous eased round-trip 0→1→0; requests repaint while running.
    /// Returns 0.0 under reduced motion (callers must not depend on it).
    pub fn continuous(self, ui: &mut Ui, duration: Duration, offset: f32) -> f32 {
        if self.reduced {
            return 0.0;
        }
        egui_animation::animate_continuous(ui, egui_animation::easing::cubic_out, duration, offset)
    }

    /// Linear repeating 0→1; requests repaint while running.
    /// Returns 0.0 under reduced motion.
    #[allow(dead_code)]
    pub fn repeating(self, ui: &mut Ui, duration: Duration, offset: f32) -> f32 {
        if self.reduced {
            return 0.0;
        }
        egui_animation::animate_repeating(ui, egui_animation::easing::linear, duration, offset)
    }
}

#[derive(Debug, Clone, Copy)]
struct PageEnterState {
    key: u64,
    started_at: f64,
}

/// One orchestrated page transition: a 0.24 s fade (from 25% to 100% opacity)
/// paired with a 5 px settle. Wrap the whole page body once, e.g.
///
/// ```ignore
/// page_enter(ui, self.page.label(), reduce_motion, |ui| self.render_page(ui))
/// ```
///
/// Do **not** call this per section or card: the design system uses one page
/// transition, not scroll-triggered fade-ups. Under reduced motion the content
/// is rendered immediately with no opacity or offset and no repaint request.
pub fn page_enter<R>(
    ui: &mut Ui,
    page_key: impl Hash + std::fmt::Debug,
    reduce_motion: bool,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R> {
    let motion = Motion::resolve(ui, reduce_motion);
    if motion.is_reduced() {
        return ui.scope(add_contents);
    }

    let key = Id::unique(page_key).value();
    let now = ui.input(|input| input.time);
    let elapsed = ui.ctx().data_mut(|data| {
        let slot = Id::unique("tracelens.page_enter.current");
        let state = data.get_temp_mut_or_insert_with(slot, || PageEnterState {
            key,
            started_at: now,
        });
        if state.key != key {
            state.key = key;
            state.started_at = now;
        }
        now - state.started_at
    });

    let progress = (elapsed.max(0.0) / PAGE_ENTER_SECONDS).clamp(0.0, 1.0) as f32;
    let eased = egui_animation::easing::cubic_out(progress);
    if progress < 1.0 {
        ui.ctx().request_repaint();
    }
    let alpha = 0.25 + 0.75 * eased;
    let offset = (1.0 - eased) * 5.0;
    ui.scope(|ui| {
        if offset > 0.05 {
            ui.add_space(offset);
        }
        ui.set_opacity(alpha);
        add_contents(ui)
    })
}

/// Tween a numeric value with the animated-counter curve (0.45 s, snaps under
/// reduced motion). First call returns `value` directly.
#[allow(dead_code)]
pub fn animated_value(ui: &Ui, id: Id, value: f32) -> f32 {
    Motion::for_ui(ui).value(ui, id.with("animated-value"), value, VALUE_SECONDS)
}

/// Format an integer count with thousands separators (`1234567` →
/// `"1,234,567"`), tweening from the previous value when motion is allowed.
///
/// The first call shows the real value immediately (no fake count-up from 0).
/// Values above 2^24 render statically to avoid f32 rounding drift.
pub fn animated_count(ui: &Ui, id: Id, value: u64) -> String {
    let motion = Motion::for_ui(ui);
    if motion.is_reduced() || value > 16_777_216 {
        return format_count(value);
    }
    let current = motion.value(ui, id.with("animated-count"), value as f32, VALUE_SECONDS);
    format_count(current.round().max(0.0) as u64)
}

/// Format an integer with `,` thousands separators.
pub fn format_count(value: u64) -> String {
    let raw = value.to_string();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    let first = raw.len() % 3;
    if first > 0 {
        out.push_str(&raw[..first]);
    }
    for (index, chunk) in raw.as_bytes()[first..].chunks(3).enumerate() {
        if first > 0 || index > 0 {
            out.push(',');
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

// ---------------------------------------------------------------------------
// Backdrop
// ---------------------------------------------------------------------------

/// Paint the Night-Watch telemetry backdrop onto the current panel: a quiet
/// cool ambient gradient plus a 36 px instrument grid (every fourth line
/// slightly stronger). No aurora blobs, no glowing orbs, no noise.
///
/// Call once at the top of the central panel, before the page's scroll area,
/// using the floating viewport rect:
///
/// ```ignore
/// egui::CentralPanel::default()
///     .frame(egui::Frame::NONE.fill(palette.canvas))
///     .show(ui, |ui| {
///         let palette = Palette::for_ui(ui);
///         paint_backdrop(ui, &palette);
///         egui::ScrollArea::vertical().show(ui, |ui| {
///             page_enter(ui, page_key, reduce_motion, |ui| { /* page body */ });
///         });
///     });
/// ```
pub fn paint_backdrop(ui: &Ui, palette: &Palette) {
    let rect = ui.max_rect().intersect(ui.clip_rect());
    if !rect.is_positive() {
        return;
    }
    let painter = ui.painter_at(rect);

    let (tl, tr, bl, br) = if palette.dark {
        (
            mix(palette.canvas, palette.accent, 0.055),
            mix(palette.canvas, palette.panel, 0.55),
            mix(palette.canvas, palette.panel, 0.30),
            mix(palette.canvas, Color32::BLACK, 0.22),
        )
    } else {
        (
            mix(palette.canvas, palette.accent, 0.035),
            mix(palette.canvas, palette.raised, 0.75),
            mix(palette.canvas, palette.panel, 0.55),
            mix(palette.canvas, palette.border, 0.18),
        )
    };

    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), tl);
    mesh.colored_vertex(rect.right_top(), tr);
    mesh.colored_vertex(rect.left_bottom(), bl);
    mesh.colored_vertex(rect.right_bottom(), br);
    mesh.indices.extend_from_slice(&[0, 1, 2, 2, 1, 3]);
    painter.add(Shape::mesh(mesh));

    const CELL: f32 = 36.0;
    let mut index = 0usize;
    let mut x = rect.left();
    while x <= rect.right() && index < 400 {
        let color = if index.is_multiple_of(4) {
            palette.grid_line_major
        } else {
            palette.grid_line
        };
        painter.line_segment(
            [pos2(x, rect.top()), pos2(x, rect.bottom())],
            Stroke::new(1.0, color),
        );
        index += 1;
        x += CELL;
    }
    index = 0;
    let mut y = rect.top();
    while y <= rect.bottom() && index < 400 {
        let color = if index.is_multiple_of(4) {
            palette.grid_line_major
        } else {
            palette.grid_line
        };
        painter.line_segment(
            [pos2(rect.left(), y), pos2(rect.right(), y)],
            Stroke::new(1.0, color),
        );
        index += 1;
        y += CELL;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ACCENT_ION, Card, IconKind, Motion, animated_count, animated_value, badge, card,
        collapsible, divider, empty_state, empty_state_with_action, error_banner,
        error_state_with_action, format_count, ghost_button, icon_button, info_banner, keycap,
        live_dot, live_signal, loading_state, meter, meter_tone, nav_item, page_enter, page_header,
        paint_backdrop, panel, pill_button, primary_button, primary_button_icon, search_input,
        secondary_button, secondary_button_icon, section, stat_tile, success_banner,
        warning_banner,
    };
    use crate::theme::{Palette, ThemeMode, Tone};
    use eframe::egui::{self, Id, Rect, pos2, vec2};

    #[test]
    fn format_count_groups_thousands() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(42), "42");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_000), "1,000");
        assert_eq!(format_count(1_234_567), "1,234,567");
    }

    #[test]
    fn reduced_motion_snaps_targets_and_disables_continuous() {
        let ctx = egui::Context::default();
        ThemeMode::Dark.apply_with_options(&ctx, ACCENT_ION, true);
        let output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let motion = Motion::for_ui(ui);
            assert!(motion.is_reduced());
            assert_eq!(motion.bool(ui, Id::unique("b"), true, 0.2), 1.0);
            assert_eq!(motion.bool(ui, Id::unique("b2"), false, 0.2), 0.0);
            assert_eq!(motion.value(ui, Id::unique("v"), 0.7, 0.3), 0.7);
            assert_eq!(
                motion.continuous(ui, std::time::Duration::from_millis(900), 0.0),
                0.0
            );
            assert_eq!(animated_value(ui, Id::unique("av"), 3.5), 3.5);
            assert_eq!(animated_count(ui, Id::unique("ac"), 1_234), "1,234");
        });
        output.drop_without_applying_deltas();
    }

    #[test]
    fn full_motion_initializes_at_current_value() {
        let ctx = egui::Context::default();
        ThemeMode::Dark.apply_with_options(&ctx, ACCENT_ION, false);
        let output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let motion = Motion::for_ui(ui);
            if motion.is_reduced() {
                return;
            }
            // First call never invents a ramp from zero: it reports the value.
            assert!((animated_value(ui, Id::unique("init"), 12.0) - 12.0).abs() < 0.001);
            assert_eq!(animated_count(ui, Id::unique("init-count"), 7), "7");
        });
        output.drop_without_applying_deltas();
    }

    fn demo_page(ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        paint_backdrop(ui, &palette);
        ui.set_max_width(900.0);
        let _ = page_header(
            ui,
            "仪表盘",
            "进程追踪与已存储会话的实时概览。",
            |ui| {
                let _ = secondary_button_icon(ui, IconKind::Refresh, "刷新");
                let _ = primary_button_icon(ui, IconKind::Play, "开始实时采集");
            },
        );
        let count = animated_count(ui, Id::unique("demo-count"), 1_284);
        ui.columns(2, |columns| {
            let _ = stat_tile(
                &mut columns[0],
                "已加载会话",
                count.clone(),
                "来自本地 SQLite 追踪历史",
                Tone::Neutral,
            );
            let _ = stat_tile(
                &mut columns[1],
                "采集状态",
                "录制中",
                "实时 Windows ETW",
                Tone::Success,
            );
        });
        ui.add_space(12.0);
        let _ = section(ui, "最近会话", |ui| {
            ui.horizontal_wrapped(|ui| {
                let _ = badge(ui, "录制中", Tone::Success);
                let _ = badge(ui, "已中断", Tone::Warning);
                let _ = badge(ui, "失败", Tone::Danger);
                let _ = badge(ui, "已完成", Tone::Accent);
                let _ = badge(ui, "空闲", Tone::Neutral);
                let _ = keycap(ui, "Ctrl");
                let _ = keycap(ui, "K");
            });
            let _ = live_dot(ui, true, false);
            let _ = live_dot(ui, false, false);
            let _ = live_signal(ui, true, false);
            let _ = live_signal(ui, false, false);
            let _ = meter(ui, 0.62);
            let _ = meter_tone(ui, 0.86, Tone::Warning);
            let mut query = "会话".to_owned();
            let _ = search_input(ui, "demo_search", &mut query, "搜索会话、进程或事件…");
            let _ = primary_button(ui, "开始采集");
            let _ = secondary_button(ui, "取消");
            let _ = ghost_button(ui, "清除筛选");
            let _ = pill_button(ui, "深色", true);
            let _ = pill_button(ui, "浅色", false);
            let _ = icon_button(ui, IconKind::Copy, "复制");
            let _ = nav_item(ui, IconKind::Dashboard, "仪表盘", true, false);
            let _ = nav_item(ui, IconKind::Sessions, "会话", false, false);
            let _ = collapsible(ui, "demo_collapse", "高级信息", true, |ui| {
                let _ = info_banner(ui, "这是提示信息。");
                let _ = warning_banner(ui, "这是警告信息。");
                let _ = error_banner(ui, "这是错误信息。");
                let _ = success_banner(ui, "这是成功信息。");
            });
            let _ = divider(ui);
            let _ = panel(ui, |ui| {
                ui.label("面板内容");
            });
            let _ = card(ui, |ui| {
                ui.label("浮起卡片内容");
            });
            let _ = Card::new().hoverable(true).show(ui, |ui| {
                ui.label("可悬停卡片");
            });
            let _ = empty_state(
                ui,
                IconKind::Sessions,
                "暂无会话",
                "开始实时采集以创建真实的 ETW 追踪，或切换时间窗口。",
            );
            let _ = empty_state_with_action(
                ui,
                IconKind::Sessions,
                "暂无会话",
                "开始实时采集以创建真实的 ETW 追踪。",
                |ui| {
                    let _ = primary_button(ui, "开始实时采集");
                },
            );
            let _ = error_state_with_action(
                ui,
                "存储不可用",
                "无法打开本地追踪数据库，请检查路径权限。",
                |ui| {
                    let _ = secondary_button(ui, "重试");
                },
            );
            let _ = loading_state(ui, "正在读取会话…");
            ui.add_enabled_ui(false, |ui| {
                let response = primary_button(ui, "禁用按钮");
                assert!(!response.enabled(), "禁用 ui 内按钮应不可交互");
                let response = secondary_button(ui, "禁用次要按钮");
                assert!(!response.enabled());
            });
        });
    }

    #[test]
    fn components_render_in_both_themes_and_motion_modes() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            for reduced in [false, true] {
                let ctx = egui::Context::default();
                mode.apply_with_options(&ctx, ACCENT_ION, reduced);
                for _ in 0..2 {
                    let input = egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(
                            pos2(0.0, 0.0),
                            vec2(1100.0, 2400.0),
                        )),
                        ..Default::default()
                    };
                    let output = ctx.run_ui(input, demo_page);
                    assert!(
                        !output.shapes.is_empty(),
                        "components should paint in {mode:?} reduced={reduced}"
                    );
                    output.drop_without_applying_deltas();
                }
            }
        }
    }

    #[test]
    fn palette_for_ui_tracks_installed_theme_and_accent() {
        let ctx = egui::Context::default();
        ThemeMode::Light.apply_with_options(&ctx, [0xE7, 0xA3, 0x5A], false);
        let output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let palette = Palette::for_ui(ui);
            assert!(!palette.dark);
            assert_eq!(palette.canvas, Palette::light().canvas);
            assert_ne!(palette.accent, Palette::light().accent);
        });
        output.drop_without_applying_deltas();
    }

    #[test]
    fn page_enter_fades_in_and_resets_on_page_change() {
        let ctx = egui::Context::default();
        ThemeMode::Dark.apply_with_options(&ctx, ACCENT_ION, false);
        let run = |time: f64, key: &str| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(800.0, 600.0))),
                time: Some(time),
                ..Default::default()
            };
            let output = ctx.run_ui(input, |ui| {
                page_enter(ui, key, false, |ui| {
                    ui.label("页面内容");
                });
            });
            output.drop_without_applying_deltas();
        };
        // Fresh page starts transparent-ish and settles over the transition.
        run(1.0, "dashboard");
        run(1.1, "dashboard");
        // Switching page resets the animation state; no panic and content still paints.
        run(1.2, "sessions");
        run(1.3, "sessions");
    }

    #[test]
    fn page_enter_skips_animation_when_reduced() {
        let ctx = egui::Context::default();
        ThemeMode::Dark.apply_with_options(&ctx, ACCENT_ION, true);
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(800.0, 600.0))),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| {
            page_enter(ui, "dashboard", false, |ui| {
                ui.label("直接显示");
            });
        });
        assert!(!output.shapes.is_empty());
        output.drop_without_applying_deltas();
    }
}
