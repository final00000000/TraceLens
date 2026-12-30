//! Font installation for the TraceLens "夜航仪表 / Night-Watch Instrument"
//! design system.
//!
//! Four roles are installed from local Windows font files, with graceful
//! fallbacks when a file is missing:
//!
//! | Role | Primary face | Fallbacks |
//! | --- | --- | --- |
//! | Display / headings (`"display"`) | Bahnschrift (wght 600) | Segoe UI Semibold, Segoe UI |
//! | Body (`Proportional`) | Segoe UI | built-in egui proportional face |
//! | Data / mono (`Monospace`) | Cascadia Mono | Cascadia Code, Consolas, Hack |
//! | Chinese fallback (all families) | Microsoft YaHei | Noto Sans SC, DengXian, SimHei, SimSun |
//!
//! Nothing here panics: missing, unreadable, empty, or non-font files are
//! skipped. The built-in egui fonts stay at the end of every chain so Latin
//! text still renders even when no Windows font can be loaded.
//!
//! Stage 1 keeps backwards-compatible helpers until the page restyle lands.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use eframe::egui::{
    self, FontData, FontDefinitions, FontFamily, FontId, FontTweak, epaint::text::VariationCoords,
};

/// Named egui font family used for display and heading typography.
pub const DISPLAY_FAMILY: &str = "display";

/// Display/heading candidates, ordered by preference. Bahnschrift gives the
/// instrument its DIN-style, industrial display voice; Segoe UI Semibold and
/// Segoe UI are calmer fallbacks on systems without Bahnschrift.
pub const DISPLAY_FONT_CANDIDATES: &[&str] = &[
    "C:/Windows/Fonts/bahnschrift.ttf",
    "C:/Windows/Fonts/seguisb.ttf",
    "C:/Windows/Fonts/segoeui.ttf",
];

/// Body Latin candidates, ordered by preference (Segoe UI static).
pub const BODY_FONT_CANDIDATES: &[&str] = &[
    "C:/Windows/Fonts/segoeui.ttf",
    "C:/Windows/Fonts/segoeuisl.ttf",
];

/// Data / monospace candidates, ordered by preference.
pub const MONO_FONT_CANDIDATES: &[&str] = &[
    "C:/Windows/Fonts/CascadiaMono.ttf",
    "C:/Windows/Fonts/CascadiaCode.ttf",
    "C:/Windows/Fonts/consola.ttf",
];

/// Windows system CJK font candidates, ordered by preference.
///
/// `msyh.ttc` (Microsoft YaHei) is tried first, followed by other common
/// Simplified Chinese fonts. `.ttc` collections use face index 0 via
/// [`FontData::from_owned`].
pub const CJK_FONT_CANDIDATES: &[&str] = &[
    "C:/Windows/Fonts/msyh.ttc",
    "C:/Windows/Fonts/msyh.ttf",
    "C:/Windows/Fonts/NotoSansSC-VF.ttf",
    "C:/Windows/Fonts/Deng.ttf",
    "C:/Windows/Fonts/simhei.ttf",
    "C:/Windows/Fonts/simsun.ttc",
    "C:/Windows/Fonts/simsun.ttf",
    "C:/Windows/Fonts/msyhbd.ttc",
];

/// A `FontId` in the named `"display"` family (Bahnschrift with CJK fallback).
pub fn display_font(size: f32) -> FontId {
    FontId::new(size, display_family())
}

/// The named `"display"` [`FontFamily`].
pub fn display_family() -> FontFamily {
    FontFamily::Name(Arc::from(DISPLAY_FAMILY))
}

/// A `FontId` in the body (`Proportional`) family (Segoe UI with CJK fallback).
pub fn body_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

/// A `FontId` in the monospace family (Cascadia Mono / Consolas with CJK fallback).
pub fn mono_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

/// Which local font files were installed for each typographic role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FontReport {
    /// Path of the face chosen for the `"display"` family, if any.
    pub display: Option<String>,
    /// Path of the face chosen for the body (`Proportional`) family.
    pub body: Option<String>,
    /// Path of the face chosen for the `Monospace` family.
    pub mono: Option<String>,
    /// Path of the CJK fallback face shared by every family.
    pub cjk: Option<String>,
}

impl FontReport {
    /// Whether a Chinese-capable fallback face was resolved.
    #[allow(dead_code)]
    pub fn cjk_installed(&self) -> bool {
        self.cjk.is_some()
    }

    /// Human-readable Simplified Chinese summary suitable for startup logs.
    pub fn summary(&self) -> String {
        let display = self
            .display
            .as_deref()
            .map(font_display_name)
            .unwrap_or("系统回退");
        let body = self
            .body
            .as_deref()
            .map(font_display_name)
            .unwrap_or("系统回退");
        let mono = self
            .mono
            .as_deref()
            .map(font_display_name)
            .unwrap_or("系统回退");
        let cjk = self
            .cjk
            .as_deref()
            .map(font_display_name)
            .unwrap_or("未找到中文字体");
        format!("界面字体 · 显示 {display} · 正文 {body} · 等宽 {mono} · 中文 {cjk}")
    }
}

/// Install the full TraceLens typographic system on `ctx`.
///
/// Registers the named `"display"` family plus overrides for `Proportional`
/// and `Monospace`, then appends a local CJK face to every family. Safe to
/// call once during app creation; missing files are skipped and never panic.
pub fn install_fonts(ctx: &egui::Context) -> FontReport {
    install_fonts_with(
        ctx,
        DISPLAY_FONT_CANDIDATES,
        BODY_FONT_CANDIDATES,
        MONO_FONT_CANDIDATES,
        CJK_FONT_CANDIDATES,
    )
}

/// Backwards-compatible entry point: installs the full font system and returns
/// a Chinese status line when a CJK fallback face was loaded.
///
/// Prefer [`install_fonts`] when you want the full [`FontReport`].
#[allow(dead_code)]
pub fn install_cjk_font(ctx: &egui::Context) -> Option<String> {
    let report = install_fonts(ctx);
    report.cjk.map(|path| format!("已加载中文字体: {path}"))
}

/// CJK-only helper kept for tests and callers that only care about Han glyphs.
/// It still installs the complete family system so text layout stays coherent.
#[allow(dead_code)]
fn install_cjk_font_from(ctx: &egui::Context, candidates: &[&str]) -> Option<String> {
    let report = install_fonts_with(
        ctx,
        DISPLAY_FONT_CANDIDATES,
        BODY_FONT_CANDIDATES,
        MONO_FONT_CANDIDATES,
        candidates,
    );
    report.cjk.map(|path| format!("已加载中文字体: {path}"))
}

fn install_fonts_with(
    ctx: &egui::Context,
    display_candidates: &[&str],
    body_candidates: &[&str],
    mono_candidates: &[&str],
    cjk_candidates: &[&str],
) -> FontReport {
    let mut definitions = FontDefinitions::default();
    let mut faces: BTreeMap<String, Arc<FontData>> = BTreeMap::new();
    let mut loaded: HashMap<String, String> = HashMap::new();

    // Load body first so a display fallback that reuses Segoe UI shares the
    // same parsed face instead of duplicating memory.
    let body = load_face(body_candidates, "body", &mut faces, &mut loaded, no_tweak);
    let display = load_face(
        display_candidates,
        "display",
        &mut faces,
        &mut loaded,
        display_tweak_for,
    );
    let mono = load_face(mono_candidates, "mono", &mut faces, &mut loaded, no_tweak);
    let cjk = load_face(cjk_candidates, "cjk", &mut faces, &mut loaded, no_tweak);

    for (name, data) in faces {
        definitions.font_data.insert(name, data);
    }

    let default_prop = builtin_names(&definitions, &["Ubuntu-Light", "egui-icons"]);
    let default_mono = builtin_names(&definitions, &["Hack", "Ubuntu-Light", "egui-icons"]);

    let mut display_chain = Vec::new();
    push_unique(
        &mut display_chain,
        display.as_ref().map(|face| face.name.as_str()),
    );
    push_unique(
        &mut display_chain,
        body.as_ref().map(|face| face.name.as_str()),
    );
    push_unique(
        &mut display_chain,
        cjk.as_ref().map(|face| face.name.as_str()),
    );
    for name in &default_prop {
        push_unique(&mut display_chain, Some(name.as_str()));
    }

    let mut body_chain = Vec::new();
    push_unique(
        &mut body_chain,
        body.as_ref().map(|face| face.name.as_str()),
    );
    push_unique(&mut body_chain, cjk.as_ref().map(|face| face.name.as_str()));
    for name in &default_prop {
        push_unique(&mut body_chain, Some(name.as_str()));
    }

    let mut mono_chain = Vec::new();
    push_unique(
        &mut mono_chain,
        mono.as_ref().map(|face| face.name.as_str()),
    );
    push_unique(&mut mono_chain, cjk.as_ref().map(|face| face.name.as_str()));
    for name in &default_mono {
        push_unique(&mut mono_chain, Some(name.as_str()));
    }

    definitions.families.insert(display_family(), display_chain);
    definitions
        .families
        .insert(FontFamily::Proportional, body_chain);
    definitions
        .families
        .insert(FontFamily::Monospace, mono_chain);

    ctx.set_fonts(definitions);

    FontReport {
        display: display.map(|face| face.path),
        body: body.map(|face| face.path),
        mono: mono.map(|face| face.path),
        cjk: cjk.map(|face| face.path),
    }
}

struct LoadedFace {
    name: String,
    path: String,
}

fn load_face(
    candidates: &[&str],
    prefix: &str,
    faces: &mut BTreeMap<String, Arc<FontData>>,
    loaded: &mut HashMap<String, String>,
    tweak: fn(&str) -> Option<FontTweak>,
) -> Option<LoadedFace> {
    for candidate in candidates {
        let path = Path::new(candidate);
        if !path.is_file() {
            continue;
        }
        let key = candidate.to_ascii_lowercase();
        if let Some(existing) = loaded.get(&key) {
            return Some(LoadedFace {
                name: existing.clone(),
                path: (*candidate).to_owned(),
            });
        }
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        if !looks_like_font(&bytes) {
            continue;
        }
        let mut data = FontData::from_owned(bytes);
        if let Some(tweak) = tweak(candidate) {
            data = data.tweak(tweak);
        }
        let name = format!("tracelens:{prefix}:{}", faces.len());
        faces.insert(name.clone(), Arc::new(data));
        loaded.insert(key, name.clone());
        return Some(LoadedFace {
            name,
            path: (*candidate).to_owned(),
        });
    }
    None
}

/// Bahnschrift is a variable font with a `wght` axis; pin it to a semibold cut
/// so display headings carry more authority than body text. Other candidates
/// stay at their native default.
fn no_tweak(_path: &str) -> Option<FontTweak> {
    None
}

fn display_tweak_for(path: &str) -> Option<FontTweak> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with("bahnschrift.ttf") {
        Some(FontTweak {
            coords: VariationCoords::new([("wght", 600.0)]),
            ..Default::default()
        })
    } else {
        None
    }
}

fn builtin_names(definitions: &FontDefinitions, candidates: &[&str]) -> Vec<String> {
    candidates
        .iter()
        .filter(|name| definitions.font_data.contains_key(**name))
        .map(|name| (*name).to_owned())
        .collect()
}

fn push_unique(chain: &mut Vec<String>, name: Option<&str>) {
    let Some(name) = name else {
        return;
    };
    if !chain.iter().any(|existing| existing == name) {
        chain.push(name.to_owned());
    }
}

/// Basic SFNT container check, so accidentally selected non-font files are
/// skipped before egui tries to parse them.
fn looks_like_font(bytes: &[u8]) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    matches!(
        &bytes[0..4],
        b"\x00\x01\x00\x00" | b"OTTO" | b"true" | b"ttcf" | b"typ1"
    )
}

fn font_display_name(path: &str) -> &str {
    let file = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path)
        .to_ascii_lowercase();
    match file.as_str() {
        "bahnschrift.ttf" => "Bahnschrift",
        "segoeui.ttf" | "segoeuisl.ttf" => "Segoe UI",
        "seguisb.ttf" => "Segoe UI Semibold",
        "cascadiamono.ttf" => "Cascadia Mono",
        "cascadiacode.ttf" => "Cascadia Code",
        "consola.ttf" => "Consolas",
        "msyh.ttc" | "msyh.ttf" | "msyhbd.ttc" => "Microsoft YaHei",
        "notosanssc-vf.ttf" => "Noto Sans SC",
        "deng.ttf" => "DengXian",
        "simhei.ttf" => "SimHei",
        "simsun.ttc" | "simsun.ttf" => "SimSun",
        _ => "本地字体",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BODY_FONT_CANDIDATES, CJK_FONT_CANDIDATES, DISPLAY_FONT_CANDIDATES, MONO_FONT_CANDIDATES,
        display_font, install_cjk_font, install_fonts, install_fonts_with,
    };
    use eframe::egui;
    use std::path::Path;

    #[test]
    fn cjk_font_candidates_are_ordered_and_non_empty() {
        assert!(!CJK_FONT_CANDIDATES.is_empty());
        assert_eq!(CJK_FONT_CANDIDATES[0], "C:/Windows/Fonts/msyh.ttc");
        assert!(CJK_FONT_CANDIDATES.iter().all(|path| {
            let lower = path.to_ascii_lowercase();
            lower.ends_with(".ttc") || lower.ends_with(".ttf")
        }));
    }

    #[test]
    fn role_candidates_prefer_the_agreed_typefaces() {
        assert_eq!(
            DISPLAY_FONT_CANDIDATES[0],
            "C:/Windows/Fonts/bahnschrift.ttf"
        );
        assert_eq!(BODY_FONT_CANDIDATES[0], "C:/Windows/Fonts/segoeui.ttf");
        assert_eq!(MONO_FONT_CANDIDATES[0], "C:/Windows/Fonts/CascadiaMono.ttf");
        for list in [
            DISPLAY_FONT_CANDIDATES,
            BODY_FONT_CANDIDATES,
            MONO_FONT_CANDIDATES,
            CJK_FONT_CANDIDATES,
        ] {
            assert!(!list.is_empty());
            assert!(list.iter().all(|path| {
                let lower = path.to_ascii_lowercase();
                lower.ends_with(".ttc") || lower.ends_with(".ttf")
            }));
        }
    }

    #[test]
    fn install_cjk_font_skips_missing_candidates_without_panicking() {
        let ctx = egui::Context::default();
        let status = super::install_cjk_font_from(
            &ctx,
            &["C:/Windows/Fonts/__tracelens_missing_cjk_font__.ttc"],
        );
        assert!(status.is_none());

        // A pass with only fallback fonts must still lay out Chinese copy
        // without panicking (missing glyphs render as placeholder boxes).
        let output = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.label("中文界面字体测试");
        });
        output.drop_without_applying_deltas();
    }

    #[test]
    fn install_fonts_gracefully_falls_back_when_no_system_font_exists() {
        let ctx = egui::Context::default();
        let missing = &["C:/Windows/Fonts/__tracelens_missing__.ttf"];
        let report = install_fonts_with(&ctx, missing, missing, missing, missing);
        assert!(report.display.is_none());
        assert!(report.body.is_none());
        assert!(report.mono.is_none());
        assert!(report.cjk.is_none());
        assert!(!report.cjk_installed());

        let output = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.label("fallback latin 中文");
        });
        output.drop_without_applying_deltas();

        // Built-in egui faces remain reachable through every family, so Latin
        // text never disappears even without any local Windows fonts.
        assert!(
            ctx.fonts_mut(|fonts| fonts.has_glyph(&egui::FontId::proportional(14.0), 'A')),
            "正文回退字体应包含拉丁字形"
        );
        assert!(
            ctx.fonts_mut(|fonts| fonts.has_glyph(&display_font(14.0), 'T')),
            "显示家族应回退到内置字体"
        );
        assert!(
            ctx.fonts_mut(|fonts| fonts.has_glyph(&egui::FontId::monospace(14.0), '0')),
            "等宽家族应回退到内置字体"
        );
    }

    #[test]
    fn install_cjk_font_uses_available_system_font() {
        let Some(candidate) = CJK_FONT_CANDIDATES
            .iter()
            .find(|candidate| Path::new(candidate).is_file())
        else {
            // No local Windows CJK font (e.g. headless CI): skip rather than fail.
            return;
        };
        let bytes = std::fs::read(candidate).expect("read system CJK font");
        assert!(!bytes.is_empty(), "系统字体文件不应为空: {candidate}");

        let ctx = egui::Context::default();
        let status = install_cjk_font(&ctx);
        assert!(status.is_some(), "应成功安装系统字体: {candidate}");

        // Run one UI pass so egui parses the inserted font face and lays out
        // Chinese text; this must not panic.
        let output = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.label("中文界面字体测试");
        });
        output.drop_without_applying_deltas();

        assert!(
            ctx.fonts_mut(|fonts| fonts.has_glyph(&egui::FontId::proportional(14.0), '中')),
            "回退字体应包含汉字字形: {candidate}"
        );
        assert!(
            ctx.fonts_mut(|fonts| fonts.has_glyph(&egui::FontId::monospace(14.0), '文')),
            "等宽回退字体应包含汉字字形: {candidate}"
        );
    }

    #[test]
    fn install_fonts_resolves_display_body_mono_and_cjk_glyphs() {
        let has_cjk = CJK_FONT_CANDIDATES
            .iter()
            .any(|candidate| Path::new(candidate).is_file());
        if !has_cjk {
            // No local Windows CJK font (e.g. headless CI): skip rather than fail.
            return;
        }
        let ctx = egui::Context::default();
        let report = install_fonts(&ctx);
        assert!(report.cjk_installed(), "应加载中文字体回退面");
        assert!(report.body.is_some(), "应加载正文西文字体");
        assert!(
            report.summary().contains("中文"),
            "字体摘要应使用中文状态文案: {}",
            report.summary()
        );

        let output = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.label("夜航仪表 · Night-Watch Instrument · 1234");
        });
        output.drop_without_applying_deltas();

        for (label, font_id, glyph) in [
            ("proportional 中", egui::FontId::proportional(14.0), '中'),
            ("display 中", display_font(26.0), '中'),
            ("display N", display_font(26.0), 'N'),
            ("monospace 中", egui::FontId::monospace(13.0), '中'),
            ("monospace 文", egui::FontId::monospace(13.0), '文'),
            ("monospace 0", egui::FontId::monospace(13.0), '0'),
        ] {
            assert!(
                ctx.fonts_mut(|fonts| fonts.has_glyph(&font_id, glyph)),
                "{label} 应包含字形 {glyph}"
            );
        }

        if DISPLAY_FONT_CANDIDATES
            .iter()
            .any(|candidate| Path::new(candidate).is_file())
        {
            assert!(
                report.display.is_some(),
                "存在本地显示字体时应加载显示家族主字体"
            );
        }
    }
}
