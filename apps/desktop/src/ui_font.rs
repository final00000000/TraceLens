//! Install a local CJK fallback font for egui so Chinese UI text renders
//! instead of missing-glyph boxes.

use std::path::Path;

use eframe::egui::{self, FontData, FontFamily, FontInsert, FontPriority, InsertFontFamily};

/// Windows system font candidates, ordered by preference.
///
/// `msyh.ttc` (Microsoft YaHei) is tried first, followed by other common
/// Simplified Chinese fonts. `.ttc` collections use face index 0 via
/// [`FontData::from_owned`].
pub const CJK_FONT_CANDIDATES: &[&str] = &[
    "C:/Windows/Fonts/msyh.ttc",
    "C:/Windows/Fonts/msyh.ttf",
    "C:/Windows/Fonts/simhei.ttf",
    "C:/Windows/Fonts/simsun.ttc",
    "C:/Windows/Fonts/simsun.ttf",
    "C:/Windows/Fonts/msyhbd.ttc",
];

const FONT_NAME_PREFIX: &str = "tracelens-cjk";

/// Read the first available local CJK font and register it as the lowest
/// priority fallback for both the `Proportional` and `Monospace` families.
///
/// Missing or unreadable candidates are silently skipped. Returns `Some`
/// with a status description when a font was installed, or `None` when no
/// candidate could be loaded. Never panics.
pub fn install_cjk_font(ctx: &egui::Context) -> Option<String> {
    install_cjk_font_from(ctx, CJK_FONT_CANDIDATES)
}

fn install_cjk_font_from(ctx: &egui::Context, candidates: &[&str]) -> Option<String> {
    for candidate in candidates {
        let path = Path::new(candidate);
        if !path.is_file() {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        install_font_bytes(ctx, candidate, bytes);
        return Some(format!("已加载中文字体: {candidate}"));
    }
    None
}

fn install_font_bytes(ctx: &egui::Context, source: &str, bytes: Vec<u8>) {
    let font = FontInsert::new(
        &format!("{FONT_NAME_PREFIX}:{source}"),
        FontData::from_owned(bytes),
        vec![
            InsertFontFamily {
                family: FontFamily::Proportional,
                priority: FontPriority::Lowest,
            },
            InsertFontFamily {
                family: FontFamily::Monospace,
                priority: FontPriority::Lowest,
            },
        ],
    );
    ctx.add_font(font);
}

#[cfg(test)]
mod tests {
    use super::{CJK_FONT_CANDIDATES, install_cjk_font};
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
    fn install_cjk_font_skips_missing_candidates_without_panicking() {
        let ctx = egui::Context::default();
        let status = super::install_cjk_font_from(
            &ctx,
            &["C:/Windows/Fonts/__tracelens_missing_cjk_font__.ttc"],
        );
        assert!(status.is_none());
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
}
