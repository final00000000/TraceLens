# TraceLens UI 重设计 · 夜航仪表 / Night-Watch Instrument

**Status:** Stage 1 foundation complete (tokens, fonts, theme, `ui_kit`, `ui_icons`).
Stage 2 (the page-restyle swarm) consumes this document and restyles `app.rs` and the
17 page renderers without changing data logic, storage boundaries or Chinese copy voice.

**Product:** TraceLens — a Windows ETW system observability and diagnostics instrument.
**Audience:** developers, performance engineers and IT power users.
**Primary job:** read live signals, investigate evidence, trust the data.

The previous flat default-egui look was rejected. The new direction is a precision
telemetry desk — an instrument panel you sit in front of during an incident — not a
generic SaaS dashboard, not a dark AI-template landing page, and not a recolour of the
old theme.

---

## 1. Design principles

1. **The signal is the decoration.** The most expressive element is the dashboard's live
   capture hero: a large honest state readout, a live pulse that only moves when capture
   is active, and animated counters/meters that only move when the underlying value
   changes. Everything around it stays quiet.
2. **Instrument, not dashboard.** Thin hairline borders, a machined 1 px top highlight,
   a 36 px telemetry grid in the canvas, layered surfaces (`canvas → panel → raised`) and
   a 4 px spacing rhythm. No glow, no glass, no floating blobs.
3. **One bold moment, one transition.** Spend boldness on the dashboard signal hero and
   live-state motion. Use exactly one orchestrated page-enter transition; do not fade
   sections in on scroll.
4. **Honest state.** Never invent data, never show a pulsing "live" indicator unless a
   capture is running, never animate a number from zero on first paint, never decorate a
   failure. Empty, loading, error and unavailable states are explicit and actionable.
5. **Chinese-native, technical where required.** All copy is Simplified Chinese; product
   name TraceLens and technical abbreviations (ETW, USN, CPU, GPU, PID, QPC, SQLite, WASM,
   JSON, …) stay as-is. Values and identifiers use the mono face.
6. **Dark and light are peers.** Both themes use the same semantic tokens and structure.
   Light is not an inverted afterthought: soft fills, borders and white top highlights are
   tuned separately.
7. **Restrained interaction.** Hover changes fill/border/text over 0.12 s; selection
   cross-fades over 0.18 s. No hover-scale, no lift shadows, no bounce, no parallax.
   Keyboard focus is always visible (1.5 px ion-cyan ring).

### Explicitly forbidden (from brief + taste filter)

- purple / indigo / violet accents or purple-to-blue gradients
- aurora blobs, glowing colored shadows, identical glow on every card
- glassmorphism blur on every surface, cream page backgrounds
- one border radius on everything (use 12 / 8 / 6 by role)
- identical 3-card grids, bento-for-everything, cards nested inside cards
- left-border accent cards, colored border on a rounded element
- tracked ALL-CAPS micro-eyebrows above sections
- emoji as icons, icon fonts, or tofu glyphs
- `hover:scale`, lift-on-hover, fade-up/slide-up on every section
- motion that ignores reduced motion, or self-generating motion unrelated to state
- a `→` appended to every button/link label, meta strings joined with `·` for decoration
- fake data or visual claims that mislead about capture/storage state

---

## 2. Colour system

Tokens live in `apps/desktop/src/theme.rs` and resolve to a `Palette` for the current
`Ui` and accent override. Use `Palette::for_ui(ui)` in every component; read fields
directly instead of hardcoding `Color32` literals in pages.

### 2.1 Dark palette — "night watch"

| Token | Hex | Use |
| --- | --- | --- |
| `canvas` | `#0A0F15` | Central panel canvas behind the telemetry grid |
| `panel` | `#111A24` | Primary card / panel surface |
| `raised` | `#172432` | Raised surface, secondary buttons, search hover lift |
| `hover` | `#1B2B3B` | Hover fill for rows, ghost buttons, nav items |
| `sidebar` | `#0C141D` | Navigation rail (derived, deeper than panel) |
| `header` | `#0C131B` | Top status bar (derived) |
| `border` | `#243447` | 1 px hairline on cards, inputs, badges |
| `border_strong` | `#33495F` | Hover borders, active separators, scroll handle |
| `text` | `#E9F1F8` | Primary text and values |
| `text_secondary` | `#A7B6C7` | Subtitles, labels, inactive nav |
| `text_muted` | `#73859A` | Hints, timestamps, disabled text |
| `accent` | `#5BC8D6` | Ion cyan: primary action, selection, focus ring, active nav |
| `signal` | `#E7A35A` | Signal amber: replay/secondary alert/attention metadata |
| `success` | `#4FD1A1` | Live capture, healthy, completed |
| `warning` | `#E8B65A` | Degraded, interrupted, partial, waiting |
| `danger` | `#F07A7A` | Failed, errors, destructive emphasis |
| `code_bg` | `#0D151E` | Inputs, keycaps, code, meter track |

### 2.2 Light palette — "daylight desk"

| Token | Hex | Use |
| --- | --- | --- |
| `canvas` | `#EEF2F6` | Central canvas |
| `panel` | `#F8FAFC` | Primary card / panel surface |
| `raised` | `#FFFFFF` | Raised surface, secondary buttons |
| `hover` | `#F1F5F9` | Hover fill |
| `sidebar` | `#F3F6FA` | Navigation rail (derived) |
| `header` | `#F8FAFC` | Top status bar |
| `border` | `#D5DEE8` | Hairline |
| `border_strong` | `#B9C6D4` | Hover border / separator |
| `text` | `#14202B` | Primary text |
| `text_secondary` | `#47586A` | Subtitles / labels |
| `text_muted` | `#6E7F91` | Hints / timestamps |
| `accent` | `#0E7C88` | Deep teal, readable on white |
| `signal` | `#B96A1E` | Signal amber |
| `success` | `#15805F` | Live / healthy |
| `warning` | `#9A6A12` | Warning |
| `danger` | `#B8433F` | Danger |
| `code_bg` | `#E8EEF4` | Inputs, keycaps, code, meter track |

### 2.3 Derived tokens

| Field | Meaning |
| --- | --- |
| `accent_hover`, `accent_pressed` | Hover/pressed fill for the primary button |
| `accent_fg` | Text/icon colour on accent fill (dark ink for bright accents, white for dark) |
| `accent_soft` | 34/26 alpha tint for active nav, soft chips |
| `accent_soft_strong` | 64/48 alpha tint for selected pills and selection |
| `accent_border` | 110/96 alpha accent hairline |
| `signal_soft`, `success_soft`, `warning_soft`, `danger_soft` | Soft banner/badge tints |
| `neutral_soft` | `hover` (for neutral chips) |
| `highlight` | 1 px top-edge highlight used by `Card` (white 18 alpha dark / 215 light) |
| `grid_line`, `grid_line_major` | Telemetry backdrop lines (36 px grid, major every 4th) |
| `overlay` | Modal scrim |
| `shadow` | Dialog/popup shadow colour only (never glow) |

### 2.4 Accent overrides

`ThemeSettings::default()` is `ThemeMode::Light` + `ACCENT_ION` (`#5BC8D6`, `[0x5B, 0xC8, 0xD6]`).
Unversioned preferences from earlier builds migrate to the light default once (via `UiPreferences.schema_version`); explicit theme choices saved afterward are preserved.
Curated presets are exported as `ACCENT_PRESETS`:

```rust
pub const ACCENT_PRESETS: &[(&str, [u8; 3])] = &[
    ("离子青", ACCENT_ION),
    ("信号琥珀", [0xE7, 0xA3, 0x5A]),
    ("潮汐蓝", [0x60, 0xA4, 0xE2]),
    ("松石绿", [0x4F, 0xD1, 0xA1]),
];
```

**Stage 2 settings change:** replace the old four colour buttons in `render_settings`
with `ACCENT_PRESETS` using `pill_button` (or swatches + `palette.accent`). **Remove the
purple preset** `[164, 126, 240]` — it violates the direction. Round-trip persisted
preferences still work because `ThemeSettings` keeps `{ mode, accent_rgb }`.

Override rules in `Palette::for_mode`:

- Dark keeps the chosen RGB exactly.
- Light maps `ACCENT_ION` to `#0E7C88`; other bright accents are deepened toward dark ink
  so accent text/strokes keep contrast on light surfaces.
- `accent_fg` is computed from the final accent luminance (dark ink when luminance > 0.32).

### 2.5 Semantic tones

`Tone` (re-exported by `ui_kit`) drives badges, banners, stat tiles, meters and icon
accents:

```rust
pub enum Tone { Neutral, Accent, Signal, Success, Warning, Danger }
```

Helpers on `Palette`:

```rust
pub fn tone_fg(&self, tone: Tone) -> Color32;      // text/icon colour
pub fn tone_soft(&self, tone: Tone) -> Color32;    // soft background tint
pub fn tone_border(&self, tone: Tone) -> Color32;  // hairline border
pub fn tone_value(&self, tone: Tone) -> Color32;   // stat value (Neutral → text)
```

**Meaning mapping (keep consistent across all 17 pages):**

| State | Tone | Example copy |
| --- | --- | --- |
| Active live capture / healthy | `Success` | 录制中、可用 |
| Completed / neutral info | `Accent` | 已完成、已加载 |
| Interrupted / partial / waiting / degraded | `Warning` | 已中断、部分可用 |
| Failed / error | `Danger` | 失败、存储不可用 |
| Signal amber metadata (replay/edge attention) | `Signal` | 重传、需要关注 |
| Idle / unknown / no data | `Neutral` | 空闲、暂无数据 |

Never rely on colour alone: always pair a tone with a Chinese label or vector icon.

### 2.6 Palette API

```rust
impl Palette {
    pub fn dark() -> Self;                              // dark + ion cyan
    pub fn light() -> Self;                             // light + teal
    pub fn for_mode(mode: ThemeMode, accent_rgb: [u8; 3]) -> Self;
    pub fn for_ui(ui: &egui::Ui) -> Self;               // preferred in components
    pub fn for_ctx(ctx: &egui::Context) -> Self;
    pub fn with_accent(self, accent_rgb: [u8; 3]) -> Self;
    pub fn tone_fg(&self, tone: Tone) -> Color32;
    pub fn tone_soft(&self, tone: Tone) -> Color32;
    pub fn tone_border(&self, tone: Tone) -> Color32;
    pub fn tone_value(&self, tone: Tone) -> Color32;
}
```

Usage in custom charts (PerformanceLab, SystemMonitor, NetworkLab, timeline):

```rust
let p = Palette::for_ui(ui);
let series = [p.accent, p.signal, p.success, p.warning, p.danger];
painter.line_segment([a, b], Stroke::new(1.6, series[0]));
painter.add(Shape::line(points, series[1]));
painter.rect_filled(track, CornerRadius::same(3), p.code_bg);
```

Helper utilities re-exported by `ui_kit` (and available on `theme`):

```rust
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32;      // sRGB blend, t=0→a, t=1→b
pub fn with_alpha(color: Color32, alpha: u8) -> Color32;    // keep RGB, set alpha
```

---

## 3. Typography

All fonts load from `C:/Windows/Fonts` in `ui_font::install_fonts(ctx)` (called once in
`main.rs`). Missing/unreadable/non-font files are skipped; built-in egui fonts stay at the
end of every chain; nothing panics.

| Role | egui family | Primary face | Fallback chain |
| --- | --- | --- | --- |
| Display / headings | `FontFamily::Name("display")` | `bahnschrift.ttf` pinned to `wght=600` | Segoe UI Semibold → Segoe UI → CJK → `Ubuntu-Light` → `egui-icons` |
| Body | `Proportional` | `segoeui.ttf` | Segoe UI Semilight → CJK → `Ubuntu-Light` → `egui-icons` |
| Data / mono | `Monospace` | `CascadiaMono.ttf` | Cascadia Code → Consolas → CJK → `Hack` → `Ubuntu-Light` → `egui-icons` |
| Chinese fallback | all families | `msyh.ttc` (Microsoft YaHei) | `msyh.ttf` → `NotoSansSC-VF.ttf` → `Deng.ttf` → `simhei.ttf` → `simsun.ttc` → `simsun.ttf` → `msyhbd.ttc` |

`FontReport` records what loaded (`display`, `body`, `mono`, `cjk` paths) and prints a
Chinese summary at startup. `install_cjk_font` remains as a compatibility wrapper.

### 3.1 Type scale

| Helper / use | Family | Size | Colour | Notes |
| --- | --- | --- | --- | --- |
| `page_title(text)` | display | 26 px | text | One per page header |
| `heading(text)` | display | 18 px | text | Section title |
| `section_label(text)` | display | 12.5 px | secondary | Quiet group label; **sentence case, never uppercase** |
| `body(text)` | body | 14 px | inherited | Main prose / labels |
| `body_small(text)` | body | 13.5 px | inherited | Dense rows, button text, nav |
| `muted(text)` | body | 12 px | secondary (`weak`) | Hints, timestamps |
| `mono(text)` | mono | 13 px | inherited | IDs, filenames, PIDs, JSON |
| `stat_number(text)` | display | 28 px | inherited | Stat tile value; hero may use `display_text(..., 40..48)` |
| `display_text(text, size)` | display | any | inherited | Hero readouts, chart numerals |
| `badge` text | body | 11.5 px | tone | Chips |
| `keycap` text | mono | 11.5 px | secondary | Keyboard hints |

Font helpers (re-exported by `ui_kit`):

```rust
pub fn display_font(size: f32) -> FontId;
pub fn body_font(size: f32) -> FontId;
pub fn mono_font(size: f32) -> FontId;
```

Rules:

- Do not use `to_uppercase()` or letter-spacing for labels. Chinese has no case; Latin
  metadata labels stay in sentence case.
- Title weight comes from Bahnschrift's semibold variation axis and size, not from a
  second display typeface. Egui has no synthetic bold; `RichText::strong()` only selects
  the strong text colour.
- Chinese glyphs automatically fall back to Microsoft YaHei inside `display` and `mono`;
  no page needs to branch on script.
- Data values (counters, rates, durations, IDs) use `mono` or `stat_number`; prose uses
  body/display.
- Keep body line length under ~80 characters (max-width helper blocks at 460 px in states).

Example:

```rust
let palette = Palette::for_ui(ui);
ui.add(Label::new(page_title("系统监控")));
ui.add(Label::new(
    body("实时采集 CPU、内存与 GPU 指标。")
        .size(13.5)
        .color(palette.text_secondary),
));
```

---

## 4. Layout, spacing and surfaces

### 4.1 Tokens

| Token | Value | Use |
| --- | --- | --- |
| `SPACE_1` | 4 px | Icon/label gap, chip internals |
| `SPACE_2` | 8 px | Standard control gap, section heading gap |
| `SPACE_3` | 12 px | Card-to-card gap in rows |
| `SPACE_4` | 16 px | Card padding default, section trailing gap |
| `SPACE_5` | 24 px | Page gutter, large blocks |
| `SPACE_6` | 32 px | Hero separation, empty state padding |
| `RADIUS_CARD` | 12 px | `Card`, stats, empty states, dialogs |
| `RADIUS_CONTROL` | 8 px | Buttons, inputs, banners, nav items, panels |
| `RADIUS_CHIP` | 6 px | Badges, keycaps, collapsible header hover |
| Pill | 14 px (height/2) | `pill_button` toggle only |
| `CONTROL_HEIGHT` | 34 px | Primary/secondary/ghost buttons |
| `PAGE_GUTTER` | 24 px | Central panel horizontal padding |

Spacing follows a 4 px base with an 8/12/16/24 rhythm. Do not invent one-off paddings.

### 4.2 Application shell

```
┌────────────────────────────────────────────────────────────────────────────────────┐
│ Top bar 56–60 px  header fill · hairline bottom border                             │
│  TraceLens wordmark (display)  ·  live dot + 状态文案 (pulse only when live)   [停止采集] │
├───────────────┬────────────────────────────────────────────────────────────────────┤
│ Sidebar       │ Canvas #0A0F15 + 36 px telemetry grid + ambient gradient            │
│ 224 px        │                                                                    │
│ (190–280)     │  Page gutter 24 px                                                 │
│ sidebar fill  │  ┌─ Page header ───────────────────────────────────────────────┐   │
│               │  │ 页面标题 26px                [次要操作] [主要操作]          │   │
│ 概览          │  │ 一句话说明 13.5px secondary                                 │   │
│  ▸ 仪表盘     │  └─────────────────────────────────────────────────────────────┘   │
│  ▸ 系统监控   │  Page-specific content: asymmetric columns, cards, tables, charts   │
│ 探索          │                                                                    │
│  ▸ …          │  (single page_enter transition wraps the body)                     │
│ ...           │                                                                    │
│ 实时信号 ▂▅▃▇ │                                                                    │
│ 追踪源 文案   │                                                                    │
└───────────────┴────────────────────────────────────────────────────────────────────┘
```

Configuration guidance for `app.rs`:

- **Sidebar:** dark fill `palette.sidebar`; 1 px right border `palette.border`; default
  224 px (min 190, max 280); 12 px horizontal padding; group labels use `display_text(..., 12.5)` /
  `section_label` in `palette.text_muted`, **not uppercase**; items use `nav_item`; brand
  block at top (display 18–20 px "TraceLens" + small `section_label("系统可观测性与诊断")`).
  Bottom block: `live_signal(ui, live, reduce_motion)` + "实时信号" / "追踪源" summary.
- **Top bar:** `palette.header` fill + bottom hairline; left: brand/context; status uses
  `live_dot(active, reduce_motion)` + `body_small(status)`; right: primary/secondary
  capture buttons (`primary_button_icon(ui, IconKind::Play, "开始实时采集")` or
  `secondary_button_icon(ui, IconKind::Stop, "停止采集")`); command-palette hint uses
  `keycap("Ctrl")` + `keycap("K")`.
- **Central panel:** `egui::Frame::NONE.fill(palette.canvas)`; call
  `paint_backdrop(ui, &palette)` on the full viewport before adding padding/scroll; wrap
  content in an inner `Frame::NONE.inner_margin(Margin::symmetric(24, 14))` (24 px gutter,
  14 px vertical); wrap the page body in one `page_enter`.
- **Page header:** `page_header` adds 16 px below. Do not repeat the page title inside the
  body.
- **Recent pages:** keep the existing bounded 5-item model; render as a quiet row of
  `ghost_button` / small pills under the header or in the top bar. Do not turn it into a
  card grid.
- **Command palette:** keep `Ctrl+K`; style the modal with `palette.panel`, 12 px radius,
  `palette.border`, 1 px shadow, and `search_input`-like field. `keycap` for shortcuts.

### 4.3 Content composition rules

- **Asymmetry over equal grids.** Dashboard hero spans full width (or 2/3 + 1/3 evidence
  rail); stat rows may be 2–4 tiles but vary emphasis: one primary signal + supporting
  metrics. Never repeat the same "3 identical cards with icon + title + text" pattern.
- **Cards are bounded evidence regions**, not wrapping paper. A page can open with a
  header and a table/split view without a card around the whole page. Avoid cards inside
  cards; if you need a grouped sub-block inside a card, use `divider` or a raised section,
  not another `Card`.
- **Page-level layouts** should prefer: master/detail split (list + detail pane),
  data table + inspector, chart + legend + summary tiles, timeline + selected event.
  Use `ui.columns` or `ui.horizontal` with explicit widths. Let tables be dense: 32–36 px
  rows, hairline separators, mono for IDs/PIDs, hover fill `palette.hover`, selected row
  `palette.accent_soft_strong`.
- **Tables:** header row uses `section_label` or `body_small` in `text_secondary`; no
  uppercase. Row hover uses `palette.hover`; selected row uses `palette.accent_soft_strong`
  with `palette.text`. Keep existing virtualization/bounded pagination — do not replace
  with `ScrollArea::show_rows`-unaware loops.
- **Charts:** label time window and source/availability as you already do. Draw axes/grid
  with `palette.border`/`palette.grid_line`, series with `palette.accent`, `palette.signal`,
  `palette.success`, `palette.warning`, `palette.danger`. Never fake a series when no
  samples exist — show `empty_state` or an explicit "此时间窗口内没有可用样本。" line.
- **Line length:** prose blocks and state descriptions cap around 460 px (helper states do
  this); detail panels can be wider but avoid full-width paragraphs on 1320 px windows.
- **Recent window sizes:** app min size stays 920×620; the shell must remain usable at
  that size (sidebar collapsible/resizable, header actions fit, page header reserves
  ~170–380 px for actions).

---

## 5. Motion specification

Motion lives in `ui_kit::Motion` and uses `egui_animation` 0.15.0 plus egui's
`animate_*` APIs. Everything respects reduced motion.

| Event | Implementation | Duration / curve | Reduced motion |
| --- | --- | --- | --- |
| Hover (button, card, nav, input) | `Motion::hover` | 0.12 s `cubic_out` | Snap to target |
| Selection (nav active, pill, chevron) | `Motion::select` | 0.18 s `cubic_out` | Snap |
| Press feedback | `Motion::bool(..., 0.08)` | 0.08 s `cubic_out` | Snap |
| Page enter | `page_enter` | 0.24 s `cubic_out`, alpha 25%→100%, 5 px settle | Render immediately |
| Collapsible | `egui_animation::Collapse` | 0.18 s `cubic_in_out` | Snap open/closed |
| Meter fill | `Motion::value` | 0.40 s `cubic_out` | Snap |
| Animated number | `animated_value` / `animated_count` | 0.45 s `cubic_out` | Exact value |
| Live dot pulse | `animate_continuous` | 1.8 s round-trip, only while live | Static halo |
| Live sidebar signal | time-driven bars, only while live | 6 bars, repaint only while active | Static bars |
| Loading spinner | time-driven arc, only while loading | 3.4 rad/s, repaint only while rendering | Static arc |

**Reduce-motion path**

- Stage 1: `TRACELENS_REDUCE_MOTION=1|true|yes|on` is honored by
  `ThemeMode::apply(ctx, accent)` and `install_style`; `install_style` stores the flag in
  context temp data and sets `style.animation_time = 0.0`.
- Stage 2: add `reduce_motion: bool` (serde default false) to `UiPreferences` or an app
  field, expose a pill toggle in 设置 ("减少动态效果"), and call
  `self.theme.apply_with_options(ui.ctx(), self.accent_rgb, self.reduce_motion)`.
- Components that accept an explicit `reduce_motion` (`live_dot`, `live_signal`,
  `nav_item`, `page_enter`) OR it with the stored global flag. Others read
  `Motion::for_ui(ui)`.
- Reduced motion must never change layout or hide information; it only removes/shortens
  motion.

**Rules**

- Exactly one page transition: wrap `render_page` (or the page body once). Never wrap
  individual cards/sections.
- Live motion is state-driven: pulse/signal animate only while `active`; stop repaint when
  idle. `live_dot(ui, false, …)` and `live_signal(ui, false, …)` never request repaints.
- Animated counters initialize at the real value and only tween when the value changes.
  For values above `2^24`, `animated_count` renders statically.
- No hover-scale, no translate on hover, no looping ambient animation, no confetti.

---

## 6. UI kit API reference

Import once per page:

```rust
use crate::theme::Palette;
use crate::ui_icons::IconKind;
use crate::ui_kit::{
    self, body, body_small, badge, card, collapsible, divider, display_text,
    empty_state, empty_state_with_action, error_banner, error_state,
    error_state_with_action, ghost_button, ghost_button_icon, heading, icon_button,
    info_banner, keycap, live_dot, live_signal, loading_state, meter, meter_tone,
    mono, muted, nav_item, page_enter, page_header, paint_backdrop, panel,
    pill_button, primary_button, primary_button_icon, search_input, secondary_button,
    secondary_button_icon, section, section_label, stat_number, stat_tile,
    success_banner, warning_banner, Card, Motion, Tone,
};
```

`ui_kit` also re-exports `Palette`, `Tone`, `ThemeMode`, `ACCENT_ION`, `ACCENT_PRESETS`,
`mix`, `with_alpha`, `IconKind`, and `body_font` / `display_font` / `mono_font`.

### 6.1 Typography helpers

```rust
pub fn display_text(text: impl Into<String>, size: f32) -> RichText;
pub fn page_title(text: impl Into<String>) -> RichText;     // 26 display strong
pub fn heading(text: impl Into<String>) -> RichText;        // 18 display strong
pub fn section_label(text: impl Into<String>) -> RichText;  // 12.5 display weak
pub fn body(text: impl Into<String>) -> RichText;           // 14 body
pub fn body_small(text: impl Into<String>) -> RichText;     // 13.5 body
pub fn muted(text: impl Into<String>) -> RichText;          // 12 body weak
pub fn mono(text: impl Into<String>) -> RichText;           // 13 mono
pub fn stat_number(text: impl Into<String>) -> RichText;    // 28 display strong
```

`RichText` composes with `.color(palette.x)`, `.size(...)`, `.strong()`. Colours are not
baked into these helpers so they inherit the active theme unless overridden.

```rust
ui.add(Label::new(section_label("实时采集健康状况")));
ui.add(Label::new(body(format!("会话 {} · {}", session.session_id, session.name))));
ui.add(Label::new(mono(file_name)));
```

### 6.2 Surfaces

```rust
pub struct Card { /* private */ }

impl Card {
    pub fn new() -> Self;                               // panel fill, padding 16, radius 12, highlight
    pub fn panel() -> Self;                             // alias of new
    pub fn raised() -> Self;                            // raised fill
    pub fn padding(mut self, padding: impl Into<Margin>) -> Self;
    pub fn radius(mut self, radius: u8) -> Self;
    pub fn hoverable(mut self, hoverable: bool) -> Self; // animated fill + border hover
    pub fn fill(mut self, fill: Color32) -> Self;
    pub fn highlight(mut self, highlight: bool) -> Self; // 1 px top highlight
    pub fn show<R>(
        self,
        ui: &mut Ui,
        add_contents: impl FnOnce(&mut Ui) -> R,
    ) -> InnerResponse<R>;
}

pub fn panel<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R>;
pub fn card<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R>;
pub fn divider(ui: &mut Ui) -> Response;
```

- `panel` = panel surface; `card` = raised surface. Both return `InnerResponse<R>`.
- `Card::hoverable(true)` animates fill→`hover` and border→`border_strong`; it is hover
  only and never blocks child buttons. Use for selectable/navigable blocks, not everything.
- `Card::show` response is the frame hover response; clicks come from buttons inside.
- `divider` draws a hairline with 8 px space above/below.

```rust
let _ = card(ui, |ui| {
    ui.add(Label::new(section_label("会话完整性与丢失情况")));
    ui.add_space(8.0);
    // rows / metrics
});
```

### 6.3 Page header and section

```rust
pub fn page_header(
    ui: &mut Ui,
    title: impl Into<String>,
    subtitle: impl Into<String>,
    actions: impl FnOnce(&mut Ui),
) -> Response;

pub fn section<R>(
    ui: &mut Ui,
    title: impl Into<String>,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R>;
```

- `page_header` renders title 26 px + subtitle 13.5 px secondary and right-aligned actions,
  then adds 16 px below. `actions` is laid out right-to-left: **first control added is
  rightmost**. Actions get a reserved 170–380 px so long subtitles wrap on the left.
  Pass `|_ui| {}` when there are no actions.
- `section` renders an 18 px heading, 8 px gap, content, then 16 px trailing gap.

```rust
page_header(ui, "系统监控", "实时采集 CPU、内存与 GPU 指标。", |ui| {
    if secondary_button_icon(ui, IconKind::Refresh, "刷新").clicked() {
        self.request_metrics();
    }
    if primary_button_icon(ui, IconKind::Play, "开始监控").clicked() {
        self.start_monitor();
    }
});
```

### 6.4 Stat tile

```rust
pub fn stat_tile(
    ui: &mut Ui,
    label: impl Into<String>,
    value: impl Into<String>,
    hint: impl Into<String>,
    tone: Tone,
) -> Response;
```

- Top-down/`ui.columns`: fills the available width; horizontal row: 156 px minimum content (≈190 px outer) and 280 px max content so hints wrap instead of stretching the row.
- Quiet label + semantic dot, 28 px value (`tone_value`), hint.
- Pass an animated string for changing numbers; pass real values only.
- Replace `metric_card` and most `small_stat` usages with this.

```rust
let persisted = ui_kit::animated_count(ui, ui.make_persistent_id("stats_persisted"), self.stats.persisted_events);
ui.columns(3, |cols| {
    stat_tile(&mut cols[0], "采集状态", if active.is_some() { "录制中" } else { "空闲" },
              if active.is_some() { "实时 Windows ETW" } else { "等待开始采集" },
              if active.is_some() { Tone::Success } else { Tone::Neutral });
    stat_tile(&mut cols[1], "已加载会话", self.sessions.len().to_string(), "本地追踪历史", Tone::Neutral);
    stat_tile(&mut cols[2], "本次运行已持久化", persisted, "统计写入 SQLite 的事件", Tone::Neutral);
});
```

### 6.5 Badge

```rust
pub fn badge(ui: &mut Ui, text: impl Into<String>, tone: Tone) -> Response;
```

22 px chip, 6 px radius, soft tint, hairline border, semantic text. Replaces `state_pill`
and `state_action_pill`:

```rust
badge(ui, state_text(session.state), match session.state {
    SessionState::Recording => Tone::Success,
    SessionState::Completed => Tone::Accent,
    SessionState::Interrupted => Tone::Warning,
    SessionState::Failed => Tone::Danger,
});
```

For live capture rows, place `live_dot(ui, active, reduce_motion)` immediately before the
badge or status text.

### 6.6 Buttons

```rust
pub fn primary_button(ui: &mut Ui, text: impl Into<String>) -> Response;
pub fn primary_button_icon(ui: &mut Ui, icon: IconKind, text: impl Into<String>) -> Response;
pub fn secondary_button(ui: &mut Ui, text: impl Into<String>) -> Response;
pub fn secondary_button_icon(ui: &mut Ui, icon: IconKind, text: impl Into<String>) -> Response;
pub fn ghost_button(ui: &mut Ui, text: impl Into<String>) -> Response;
pub fn ghost_button_icon(ui: &mut Ui, icon: IconKind, text: impl Into<String>) -> Response;
pub fn pill_button(ui: &mut Ui, text: impl Into<String>, selected: bool) -> Response;
pub fn icon_button(ui: &mut Ui, icon: IconKind, tooltip: impl Into<String>) -> Response;
```

- **Primary:** ion-cyan fill + machined top highlight; one primary action per page/region
  (start capture, apply analysis, save report).
- **Secondary:** raised fill + hairline border; paired actions (stop, refresh, export,
  open).
- **Ghost:** quiet; tertiary/clear/row actions. Hover tint only.
- **Pill:** 28 px toggle for theme, accent, filters, segmented choices.
- **Icon-only:** 30×30 ghost button; `tooltip` is required Chinese copy and doubles as the
  accessibility label.
- Disabled: wrap in `ui.add_enabled_ui(condition, |ui| { … })`; the button reads
  `ui.is_enabled()`, paints muted neutral and is inert. Keyboard Tab/Enter/Space works;
  focus shows a 1.5 px accent ring.
- Returns `Response`; check `.clicked()`.

```rust
let can_stop = self.session_action_reply.is_none();
if ui.add_enabled_ui(self.has_service() && can_stop, |ui| {
    primary_button_icon(ui, IconKind::Play, "开始实时采集")
}).inner.clicked() {
    self.start_live();
}
```

Card action rows:

```rust
ui.horizontal(|ui| {
    if secondary_button_icon(ui, IconKind::Refresh, "刷新").clicked() { self.request_sessions(); }
    if ghost_button(ui, "清除筛选").clicked() { self.clear_filters(); }
});
```

### 6.7 Keycap, search, live indicators, meter

```rust
pub fn keycap(ui: &mut Ui, label: impl Into<String>) -> Response;

pub fn search_input(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    query: &mut String,
    hint: impl Into<String>,
) -> Response;

pub fn live_dot(ui: &mut Ui, active: bool, reduce_motion: bool) -> Response;
pub fn live_signal(ui: &mut Ui, active: bool, reduce_motion: bool) -> Response;

pub fn meter(ui: &mut Ui, value: f32) -> Response;
pub fn meter_tone(ui: &mut Ui, value: f32, tone: Tone) -> Response;
```

- `keycap`: 20 px mono keycap; use for `Ctrl` `K`, `Enter`, etc. Combine in
  `ui.horizontal(|ui| { keycap(ui, "Ctrl"); keycap(ui, "K"); })`.
- `search_input`: styled single-line search with vector glyph and animated focus ring.
  Returns the `TextEdit` response (`.changed()`, `.lost_focus()` work). Use a unique
  `id_salt` (`"events_search"`). For non-search text inputs, continue using `TextEdit`
  inside a `Card`-less 8 px field; the theme already styles `TextEdit` backgrounds,
  borders, selection and cursor, and `ui_kit::search_input` is the reference for focus
  treatment.
- `live_dot` / `live_signal`: only animate when `active`; stop repaint when idle.
- `meter`: value clamped 0..=1; animates changes over 0.4 s. `meter_tone` accepts a
  semantic tone (e.g. `Tone::Warning` above 85% usage, `Tone::Danger` above 95% if the page
  defines thresholds); `Tone::Neutral | Tone::Accent` use accent. Replace
  `egui::ProgressBar` with `meter` or `meter_tone`; show the numeric value with `mono` or
  `stat_number` beside it.

```rust
let _ = meter_tone(ui, (usage_percent / 100.0).clamp(0.0, 1.0),
                   if usage_percent >= 90.0 { Tone::Danger } else if usage_percent >= 75.0 { Tone::Warning } else { Tone::Accent });
```

### 6.8 Empty, loading, error states and banners

```rust
pub fn empty_state(ui: &mut Ui, icon: IconKind, title: impl Into<String>, description: impl Into<String>) -> Response;
pub fn empty_state_with_action(
    ui: &mut Ui, icon: IconKind, title: impl Into<String>, description: impl Into<String>,
    action: impl FnOnce(&mut Ui),
) -> Response;
pub fn error_state(ui: &mut Ui, title: impl Into<String>, detail: impl Into<String>) -> Response;
pub fn error_state_with_action(
    ui: &mut Ui, title: impl Into<String>, detail: impl Into<String>,
    action: impl FnOnce(&mut Ui),
) -> Response;
pub fn loading_state(ui: &mut Ui, message: impl Into<String>) -> Response;

pub fn banner(ui: &mut Ui, tone: Tone, message: impl Into<String>) -> Response;
pub fn info_banner(ui: &mut Ui, message: impl Into<String>) -> Response;
pub fn warning_banner(ui: &mut Ui, message: impl Into<String>) -> Response;
pub fn error_banner(ui: &mut Ui, message: impl Into<String>) -> Response;
pub fn success_banner(ui: &mut Ui, message: impl Into<String>) -> Response;
```

- States are panel surfaces with a 46 px icon tile, centred 16 px title, description and
  optional action. Place them directly in the page/content column — do not nest them in a
  `Card`.
- Explain **why** the state exists: "此时间窗口内没有可用样本。" / "尚未加载测试数据。" /
  "当前筛选条件排除了全部事件。" Empty states invite the next action.
- Errors keep the original error detail and offer retry via
  `error_state_with_action(ui, "存储不可用", error, |ui| …)`; `error_banner` is for inline
  page-level errors that do not replace the whole view.
- Banner copy should not repeat "错误 ·" or include emoji; the icon and tone carry the
  severity.
- `loading_state` is for a panel awaiting an async query; for button-level busy state,
  disable the button and change its label (e.g. "查询中…").
- Respect existing honesty rules: do not display loading/empty states for data already
  loaded; a failed query is an error, not an empty result.

```rust
if self.sessions.is_empty() && self.has_service() {
    empty_state_with_action(
        ui, IconKind::Sessions, "暂无会话",
        "开始实时采集以创建真实的 ETW 追踪，或检查本地追踪存储。",
        |ui| { if primary_button_icon(ui, IconKind::Play, "开始实时采集").clicked() { … } },
    );
}
```

```rust
if let Some(error) = &self.startup_error {
    error_banner(ui, format!("存储不可用 · {error}"));
}
if let Some(info) = self.info_message.take() {
    info_banner(ui, info);
}
```

### 6.9 Navigation and collapsible

```rust
pub fn nav_item(
    ui: &mut Ui,
    icon: IconKind,
    label: impl Into<String>,
    active: bool,
    reduce_motion: bool,
) -> Response;

pub fn collapsible(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    title: impl Into<String>,
    default_open: bool,
    add_contents: impl FnOnce(&mut Ui),
) -> Response;
```

- `nav_item`: 36 px item, icon + label, active fill + 2.5 px accent rail, animated
  hover/active, keyboard accessible (Tab + Enter/Space). Use for all 17 pages; pass
  `self.page == page` and `reduce_motion`.
- Sidebar group labels: use `display_text(group, 12.5).color(palette.text_muted)` or
  `section_label`; **do not `to_uppercase()`**.
- `collapsible`: 32 px header + rotating chevron + animated body; state persists by
  `id_salt` in egui memory. Use for bounded detail groups (raw evidence, advanced
  filters, extended metadata). For large tables keep existing bounded rendering; do not
  wrap an entire virtualized table in a closed collapsible.

```rust
for (group, pages) in Page::GROUPS {
    ui.add(Label::new(section_label(group)));
    ui.add_space(4.0);
    for &(page, label, _) in pages {
        let icon = page_icon(page);
        if nav_item(ui, icon, label, self.page == page, reduce_motion).clicked() {
            self.navigate_to(page);
        }
    }
    ui.add_space(12.0);
}
```

```rust
collapsible(ui, "event_detail_extra", "扩展字段", false, |ui| {
    // key/value grid, mono JSON, etc.
});
```

### 6.10 Motion, page transition, counters

```rust
pub struct Motion { /* private */ }

impl Motion {
    pub const FULL: Self;
    pub const REDUCED: Self;
    pub fn from_flag(reduce_motion: bool) -> Self;
    pub fn for_ui(ui: &Ui) -> Self;                       // reads stored theme flag
    pub fn resolve(ui: &Ui, reduce_motion: bool) -> Self; // flag OR stored flag
    pub fn is_reduced(self) -> bool;
    pub fn bool(self, ui: &Ui, id: Id, target: bool, duration: f32) -> f32;
    pub fn value(self, ui: &Ui, id: Id, target: f32, duration: f32) -> f32;
    pub fn hover(self, ui: &Ui, id: Id, hovered: bool) -> f32;     // 0.12 s
    pub fn select(self, ui: &Ui, id: Id, active: bool) -> f32;     // 0.18 s
    pub fn continuous(self, ui: &mut Ui, duration: Duration, offset: f32) -> f32;
    pub fn repeating(self, ui: &mut Ui, duration: Duration, offset: f32) -> f32;
}

pub fn page_enter<R>(
    ui: &mut Ui,
    page_key: impl std::hash::Hash + std::fmt::Debug,
    reduce_motion: bool,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R>;

pub fn animated_value(ui: &Ui, id: Id, value: f32) -> f32;
pub fn animated_count(ui: &Ui, id: Id, value: u64) -> String;
pub fn format_count(value: u64) -> String;

pub const HOVER_SECONDS: f32 = 0.12;
pub const SELECT_SECONDS: f32 = 0.18;
pub const PAGE_ENTER_SECONDS: f64 = 0.24;
pub const VALUE_SECONDS: f32 = 0.45;
```

Wire the page transition once in `app.rs` inside the central `ScrollArea`:

```rust
let reduce_motion = self.reduce_motion;
egui::ScrollArea::vertical()
    .id_salt(("main_page_scroll", self.page.label()))
    .auto_shrink([false, false])
    .show(ui, |ui| {
        let out = page_enter(ui, self.page, reduce_motion, |ui| {
            self.render_page(ui)
        });
        assistant_navigation = out.inner;
    });
```

`page_enter` handles page changes itself by tracking the key in context memory; it starts
at 25% opacity + 5 px offset and settles in 0.24 s, requesting repaint only while
animating. Under reduced motion it simply scopes the content.

Animated counters/meters:

```rust
let events = ui_kit::animated_count(ui, ui.make_persistent_id(("events", session_id)), session.event_count);
ui.add(Label::new(stat_number(events)));
```

For custom motion (e.g. a chart reveal or hover crosshair), use `Motion::for_ui(ui)` so the
reduced-motion flag is always honored. `ui_kit` components use `Motion::hover/select/value`.

```rust
let motion = Motion::for_ui(ui);
let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 180.0), Sense::hover());
let reveal = motion.select(ui, response.id.with("chart-reveal"), has_samples); // 0..1, snaps if reduced
// Draw only real samples; fade/clip with `reveal` — never synthesize points.
```

### 6.11 Backdrop

```rust
pub fn paint_backdrop(ui: &Ui, palette: &Palette);
```

Paints the canvas fill, a quiet cool ambient gradient (top-left accent breath → neutral
bottom-right) and a 36 px telemetry grid with every fourth line stronger. No aurora blobs,
no glowing orbs. Call once at the top of the central panel before the scroll area:

```rust
egui::CentralPanel::default()
    .frame(egui::Frame::NONE.fill(palette.canvas))
    .show(ui, |ui| {
        let palette = Palette::for_ui(ui);
        // Paint on the full viewport before adding margins or the scroll area.
        paint_backdrop(ui, &palette);
        egui::Frame::NONE
            .inner_margin(egui::Margin::symmetric(PAGE_GUTTER as i8, 14))
            .show(ui, |ui| {
                // messages, recent row, ScrollArea with page_enter
            });
    });
```

Do not call `paint_backdrop` inside a `ScrollArea` (it would paint over scrolled content);
call it once on the floating viewport before the scroll area.

---

## 7. Icons (`ui_icons`)

Custom vector icons painted with `egui::Painter` on a 24×24 grid, 1.75 px optical stroke
scaled to size (clamped 1.15–2.4 px), no icon font, no emoji, no tofu. Every `IconKind`
has a Simplified Chinese `label()` used for accessibility.

```rust
pub enum IconKind { /* … */ }

impl IconKind {
    pub const ALL: &'static [IconKind];
    pub fn label(self) -> &'static str; // Simplified Chinese accessibility label
}

pub fn paint_icon(ui: &mut Ui, kind: IconKind, size: f32, color: Color32) -> Response;
pub fn paint_icon_at(painter: &egui::Painter, rect: Rect, kind: IconKind, color: Color32);
pub fn paint_icon_rotated_at(
    painter: &egui::Painter,
    rect: Rect,
    kind: IconKind,
    color: Color32,
    angle_radians: f32,
);
```

`paint_icon` allocates a square `size × size` hover-sense response; `paint_icon_at` paints
into an exact rect (used inside buttons, badges, banners, states, nav). Use `paint_icon_at`
inside custom painter code; use `paint_icon` when placing a standalone icon in a layout.

```rust
let p = Palette::for_ui(ui);
// Standalone icon in a layout:
paint_icon(ui, IconKind::Clock, 16.0, p.text_secondary);
// Inside custom painter code (e.g. a table row or chart legend):
let rect = Rect::from_center_size(anchor, Vec2::splat(16.0));
ui_icons::paint_icon_at(ui.painter(), rect, IconKind::Warning, p.warning);
```

### 7.1 Page icon map (all 17 pages)

| `Page` enum | Label | `IconKind` | Visual |
| --- | --- | --- | --- |
| `Dashboard` | 仪表盘 | `Dashboard` | speedometer arc + needle |
| `SystemMonitor` | 系统监控 | `SystemMonitor` | monitor with pulse trace |
| `Timeline` | 时间线 | `Timeline` | axis with event pins |
| `EventExplorer` | 事件浏览器 | `EventExplorer` | three event rows |
| `ProcessExplorer` | 进程浏览器 | `ProcessExplorer` | process hierarchy tree |
| `FileSystem` | 文件系统 | `FileSystem` | folder |
| `NetworkLab` | 网络实验台 | `NetworkLab` | connected network nodes |
| `Sessions` | 会话 | `Sessions` | stacked recording cards |
| `Diagnostics` | 诊断 | `Diagnostics` | shield with check |
| `PerformanceLab` | 性能实验室 | `PerformanceLab` | ascending bar chart |
| `AdvancedProfiler` | 高级剖析器 | `AdvancedProfiler` | stacked flame frames |
| `AdvancedAnalysis` | 高级分析 | `AdvancedAnalysis` | magnifier over evidence nodes |
| `PluginManager` | 插件管理器 | `PluginManager` | hexagonal module |
| `AiAssistant` | AI 助手 | `AiAssistant` | sparkle cluster |
| `KnowledgeBase` | 知识库 | `KnowledgeBase` | open book |
| `DataSources` | 数据源 | `DataSources` | database cylinder |
| `Settings` | 设置 | `Settings` | three calibration sliders |

Map `Page` to `IconKind` in `app.rs` with a small `fn page_icon(page: Page) -> IconKind`
(exhaustive match) and use it in the sidebar and recent-pages row.

### 7.2 Action icons

`Search`, `Play`, `Stop`, `Refresh`, `Close`, `Check`, `Warning`, `Info`, `ArrowRight`,
`ArrowLeft`, `ArrowUp`, `ArrowDown`, `ChevronRight`, `ChevronDown`, `Copy`, `Trash`,
`Archive`, `Download`, `Upload`, `Plus`, `Minus`, `Sparkles`, `Filter`, `ExternalLink`,
`MoreHorizontal`, `Clock`, `Activity`, `Shield`, `Database`.

Common mappings: 刷新 `Refresh`; 开始采集 `Play`; 停止 `Stop`; 复制 `Copy`; 删除 `Trash`;
导出/归档 `Archive`; 下载 `Download`; 重试 `Refresh`; 关闭/清除 `Close`; 新增 `Plus`;
智能/生成 `Sparkles`; 筛选 `Filter`; 打开外部位置 `ExternalLink`; 警告 `Warning`;
提示 `Info`; 完成 `Check`.

Icons are decorative/supportive; the adjacent Chinese label carries the action. For
icon-only controls use `icon_button(ui, IconKind::Refresh, "刷新")` so a tooltip and
accessibility label exist.

---

## 8. Theme installation and reduce motion

`theme.rs` exposes:

```rust
pub const ACCENT_ION: [u8; 3] = [0x5B, 0xC8, 0xD6];
pub const ACCENT_PRESETS: &[(&str, [u8; 3])];

pub struct ThemeSettings { pub mode: ThemeMode, pub accent_rgb: [u8; 3] } // Default: Light + ion cyan
impl Default for ThemeSettings { /* Light, ACCENT_ION */ }

impl ThemeMode {
    pub fn apply(self, context: &egui::Context, accent_rgb: [u8; 3]); // backward compatible
    pub fn apply_with_options(self, context: &egui::Context, accent_rgb: [u8; 3], reduce_motion: bool);
    pub fn install_style(self, context: &egui::Context, accent_rgb: [u8; 3], reduce_motion: bool);
    pub fn is_dark(self) -> bool;
    pub fn palette(self, accent_rgb: [u8; 3]) -> Palette;
}

pub fn install_style(context: &egui::Context, theme: ThemeMode, accent_rgb: [u8; 3], reduce_motion: bool);
pub fn reduce_motion(context: &egui::Context) -> bool;
pub fn prefers_reduced_motion() -> bool; // TRACELENS_REDUCE_MOTION env
pub fn active_accent(context: &egui::Context) -> [u8; 3];
```

`install_style` installs full styles for both dark and light (so popups/windows stay in
sync), switches the active theme preference, sets typography (`Heading` → display 24,
`Body` → 14, `Button` → 13.5, `Small` → 12, `Monospace` → 13), spacing, radii, widget
states, selection, text cursor, scrollbars (thin floating, hover-only), code visuals,
panel/canvas fills, dialog shadows, warning/error colours and `animation_time` (0.0 when
reduced). It stores the accent and reduce-motion flag on the context for `Palette::for_ui`
and `Motion::for_ui`. Repeated calls with identical inputs are skipped (cheap per-frame).

Stage 1 `main.rs` calls `ui_font::install_fonts(&ctx)` at startup and prints
`FontReport::summary()`. `ThemeMode::apply` still works for existing `app.rs` callers and
preserves a previously configured reduce-motion flag; `TRACELENS_REDUCE_MOTION=1` forces
reduction globally for testing.

Stage 2 should:

1. Add a `reduce_motion` preference (e.g. `#[serde(default)] reduce_motion: bool` in
   `UiPreferences`, or an app field) and a 设置 toggle "减少动态效果".
2. Replace `self.theme.apply(ui.ctx(), self.accent_rgb)` with
   `self.theme.apply_with_options(ui.ctx(), self.accent_rgb, self.reduce_motion)`.
3. Pass `self.reduce_motion` (or `ui_kit::Motion::for_ui(ui).is_reduced()`) to
   `page_enter`, `live_dot`, `live_signal`, `nav_item`.
4. Optionally add an "跟随系统" note; environment override remains for automated checks.

---

## 9. Stage 2 migration guide (app.rs + 17 pages)

This stage did **not** touch `app.rs` or page renderers. Stage 2 should restyle them while
preserving every query, pagination bound, polling cadence, storage boundary, error string,
evidence navigation and test expectation.

### 9.1 Shell changes in `app.rs`

- Imports: `use crate::ui_kit::{...}; use crate::ui_icons::IconKind; use crate::theme::Palette;`
- `fn page_icon(page: Page) -> IconKind` exhaustive map (§7.1).
- `render_header`: use `palette.header`, hairline bottom border, brand/context, `live_dot`,
  `body_small` status, primary/secondary buttons, `keycap` hint. Keep capture start/stop
  logic and disabled conditions identical.
- `render_sidebar`: `palette.sidebar`; group labels without uppercase; `nav_item`;
  bottom `live_signal` + "追踪源" copy (use `live_dot`/`live_signal` only when
  `self.live_session().is_some()`). Keep `Ctrl+K` command palette and recent pages.
- `render_messages`: map `error_message` / `startup_error` → `error_banner`; `info_message`
  → `info_banner`; keep exact error text (no emoji, no "错误 ·" duplication if already
  prefixed — normalize to a single voice).
- Central panel: `Frame::NONE.fill(palette.canvas)`, `paint_backdrop`, `PAGE_GUTTER`,
  `page_enter` around `render_page`. Keep `ScrollArea::vertical()` id and auto_shrink.
- Command palette modal: style with `palette.panel`/border/shadow, `search_input`-like
  field, `keycap` shortcut hints; keep filtering logic.
- `render_recent_pages`: quiet `ghost_button`/pill row with page icons; remain bounded to 5.
- Settings: `pill_button` for Dark/Light and accent presets (remove purple); add reduce
  motion toggle; keep persistence and all existing copy about local storage/privacy.

### 9.2 Recurring replacements

| Old pattern | New pattern |
| --- | --- |
| `ui.heading("仪表盘"); ui.label("…")` | `page_header(ui, "仪表盘", "…", \|ui\| { … });` |
| `ui.group(\|ui\| …)` | `card(ui, \|ui\| …)` or `panel(ui, \|ui\| …)` (do not nest) |
| `metric_card(ui, label, value)` | `stat_tile(ui, label, value, hint, Tone::…)` in `columns` |
| `small_stat(ui, label, value)` | compact `stat_tile` or `Label::new(mono(format!("{label} · {value}")))` |
| `state_pill` / `state_action_pill` | `badge(ui, text, Tone::…)` (+ `live_dot` when live) |
| `egui::Button::new("开始实时采集")` | `primary_button_icon(ui, IconKind::Play, "开始实时采集")` |
| `egui::Button::new("刷新")` | `secondary_button_icon(ui, IconKind::Refresh, "刷新")` |
| `ui.small_button("打开")` | `ghost_button(ui, "打开")` / `icon_button` |
| `ui.colored_label(LIGHT_RED, error)` | `error_banner(ui, error)` / `error_state` |
| `ui.label("暂无会话…")` | `empty_state` / `empty_state_with_action` |
| `egui::ProgressBar::new(v)` | `meter` / `meter_tone` + `mono` value |
| `TextEdit::singleline` search | `search_input(ui, "…", &mut query, "搜索…")` |
| `CollapsingHeader` | `collapsible(ui, "…", "…", false, \|ui\| …)` |
| hardcoded `Color32::from_rgb(...)` | `Palette::for_ui(ui)` semantic fields |
| `ui.label(RichText::new(...).small().strong())` group labels | `section_label` / `display_text` |

Keep all `ui.add_enabled(...)` conditions; replace with `ui.add_enabled_ui(...)` around
`ui_kit` buttons.

### 9.3 Page-by-page direction (17 pages)

1. **Dashboard (`render_dashboard`) — the one bold moment.** Full-width signal hero card:
   `live_dot(active, reduce_motion)` + large `display_text(if active {"录制中"} else {"待机"}, 44)` +
   honest status line; animated counters (`animated_count`) for persisted/dropped events;
   a `meter` for session health or loss ratio only when real denominators exist; right side
   or below: live health evidence as stat tiles / rows, and the recent sessions list using
   `badge` + ghost actions. Do not show a loss-rate meter when no events were submitted.
2. **System Monitor:** header + run selector; stat strip (`stat_tile`) for CPU/memory/GPU/
   network when samples exist; charts use palette series; replace progress bars with `meter`.
   Keep sample limits, error/partial status copy and availability messages.
3. **Network Lab:** session/run/time controls; visual separation between trace events,
   connections and anomalies; badges for confidence/status; charts/lists with palette.
4. **Performance Lab:** run/time controls; asymmetric chart + evidence layout; bar/line
   charts with series palette; summary tiles only for real metrics; keep missing-data copy.
5. **Advanced Profiler:** runs list + sample/call-tree views; flame/call-tree colour can
   use accent/signal ramps within palette; keep empty/unsupported explanations.
6. **Advanced Analysis:** process instances, relations, bursts, unmatched exits; collapse
   secondary evidence with `collapsible`; topology canvases use palette borders/nodes;
   keep pagination and "不可用" states explicit.
7. **Event Explorer:** filters row (session/time/process/search) in a compact panel; event
   list as dense rows with mono PID/time and `badge` for action; detail pane uses `card`;
   keep bounded page/lookback copy.
8. **Process Explorer:** process list + detail; `badge` for started/exited; mono PID/image;
   keep pagination.
9. **Timeline:** timeline canvas uses canvas/code background and palette event colours;
   keep real event mapping and legend; selected marker consistent with hover/focus.
10. **File System:** search + type/process filters; file activity table with mono path;
    USN/observed evidence grouped; keep cap and "加载更早观测" copy.
11. **Sessions:** session list with state badges and real event counts; start/stop live
    session actions; keep load-more and state semantics.
12. **Diagnostics:** rule/task workflow; results use cards, badges, collapsible evidence;
    keep explicit unsupported/limitation copy; error banners for failed tasks.
13. **Knowledge Base:** cases/history/reports; tabs or segmented `pill_button`; report
    viewer with `mono`/code blocks; export actions; keep comparison and validation states.
14. **AI Assistant:** conversation + evidence navigation; keep capability/limitations
    banners, provider status, retry/stop actions; evidence references styled as secondary
    buttons/links with icons.
15. **Plugin Manager:** repository/plugins lists, explicit JSON input and run actions;
    security warnings via `warning_banner`; install/update states with badges; keep
    signature/HTTPS validation messages intact.
16. **Data Sources:** presets/collectors with status badges, stats tiles and actions;
    keep start/stop preset semantics and navigation to System Monitor/File System.
17. **Settings:** appearance section with `pill_button` Dark/Light, accent `ACCENT_PRESETS`
    swatches/pills (no purple), reduce motion toggle; storage paths in mono inside `card`;
    ingestion health `stat_tile`s; query limits; keep all existing persistence copy.

### 9.4 Copy and evidence invariants

- Never replace real counts with decorative numbers; never show "live" unless
  `live_session().is_some()`; never imply upload/cloud when data is local.
- Preserve existing Chinese strings for errors, limitations, privacy and unavailable
  states unless the change is purely removing a redundant "错误 ·" prefix.
- Empty states: say whether data was never collected, filtered out, or unsupported.
- Buttons use the same verb as the resulting toast/status ("开始实时采集" → "实时采集已开始").
- Technical abbreviations and product name stay untranslated; use ASCII spaces around
  Latin tokens where the existing UI does.

### 9.5 Definition of done for Stage 2

- `cargo check -p tracelens-desktop` and `cargo test -p tracelens-desktop` pass.
- No hardcoded palette colours remain in `app.rs` or page renderers (except semantic
  series arrays derived from `Palette`).
- All 17 pages render in dark and light, at 920×620 and 1320×840, with no clipping or
  overlapping header actions.
- Reduced motion (`TRACELENS_REDUCE_MOTION=1` and the settings toggle) disables page
  transition, pulses, spinners, counters and meter tweens; content still renders.
- Live-only motion stops when idle (no perpetual repaint); keyboard focus is visible on
  buttons, nav items, pills, icon buttons, search, collapsible and command palette.
- Every page has explicit empty/loading/error/unavailable handling using `ui_kit` states
  or banners; no `ui.group`/default egui buttons remain.
- No purple accents, emoji icons, all-caps eyebrows, identical 3-card grids, hover-scale
  or per-section fade-ups.
- Remove the `#![allow(dead_code)]` lines from `ui_kit.rs` / `ui_icons.rs` (and the temporary
  allowances in `theme.rs` / `ui_font.rs`) once the pages consume the new API and
  `cargo check` stays warning-free.

---

## 10. Verification commands

```bash
# Type-check (Stage 1 baseline is clean)
cargo check -p tracelens-desktop

# Unit + integration tests (134 passing at end of Stage 1)
cargo test -p tracelens-desktop

# Focused UI-system tests
cargo test -p tracelens-desktop ui_
cargo test -p tracelens-desktop theme::tests

# Exercise the reduced-motion path
TRACELENS_REDUCE_MOTION=1 cargo test -p tracelens-desktop ui_
```

Stage 1 implementation files:

- `Cargo.toml`, `apps/desktop/Cargo.toml` — `egui_animation = "=0.15.0"`
- `apps/desktop/src/theme.rs` — palette tokens, `Tone`, `install_style`, motion flag
- `apps/desktop/src/ui_font.rs` — display/body/mono/CJK font installation and tests
- `apps/desktop/src/ui_kit.rs` — component + motion + backdrop library
- `apps/desktop/src/ui_icons.rs` — vector icon set
- `apps/desktop/src/main.rs` — module declarations + `install_fonts` (shutdown/tests intact)
- `docs/design/UI_REDESIGN.md` — this document
