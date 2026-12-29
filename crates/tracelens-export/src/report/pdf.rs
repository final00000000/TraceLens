use std::{fs, path::PathBuf};

use krilla::{
    Data, Document,
    color::rgb,
    geom::Point,
    page::PageSettings,
    paint::Fill,
    text::{Font, TextDirection},
};
use skrifa::{FontRef, MetadataProvider, instance::Size, raw::TableProvider};

use super::ReportError;

const WIDTH: f32 = 595.0;
const HEIGHT: f32 = 842.0;
const INSET: f32 = 50.0;
const BOTTOM: f32 = HEIGHT - 58.0;

pub(super) fn render(sections: &[(String, Vec<String>)]) -> Result<Vec<u8>, ReportError> {
    let lines = sections
        .iter()
        .enumerate()
        .flat_map(|(index, (heading, rows))| {
            let style = if index == 0 {
                Style::Title
            } else {
                Style::Heading
            };
            std::iter::once((style, heading.as_str()))
                .chain(rows.iter().map(|row| (Style::Body, row.as_str())))
        })
        .flat_map(|(style, text)| text.split('\n').map(move |text| (style, clean_line(text))))
        .collect::<Vec<_>>();

    let (font, layout) = font_candidates().into_iter().find_map(|path| {
        let data: Data = fs::read(path).ok()?.into();
        let font_ref = FontRef::from_index(data.as_ref(), 0).ok()?;
        // Embed only fonts that permit preview/print embedding and subsetting.
        if font_ref.os2().ok()?.fs_type() & (0x0002 | 0x0100 | 0x0200) != 0 {
            return None;
        }
        let charmap = font_ref.charmap();
        if lines
            .iter()
            .flat_map(|(_, text)| text.chars())
            .any(|c| charmap.map(c).is_none_or(|glyph| glyph.to_u32() == 0))
        {
            return None;
        }
        let layout = layout(&font_ref, &lines)?;
        Some((Font::new(data, 0)?, layout))
    }).ok_or_else(|| ReportError::Pdf(
        "no supported local font can render every report character. Edit the report text or choose HTML, Markdown, or JSON".to_owned()
    ))?;

    let settings = || PageSettings::from_wh(WIDTH, HEIGHT).expect("fixed A4 dimensions");
    let mut document = Document::new();
    for (index, lines) in layout.iter().enumerate() {
        let mut page = document.start_page_with(settings());
        let mut surface = page.surface();
        for line in lines {
            surface.set_fill(Some(Fill {
                paint: line.style.color().into(),
                ..Default::default()
            }));
            surface.draw_text(
                Point::from_xy(INSET, line.y),
                font.clone(),
                line.style.size(),
                &line.text,
                false,
                TextDirection::Auto,
            );
        }
        surface.set_fill(Some(Fill {
            paint: Style::Heading.color().into(),
            ..Default::default()
        }));
        surface.draw_text(
            Point::from_xy(INSET, HEIGHT - 30.0),
            font.clone(),
            9.0,
            &format!("TraceLens  |  {} / {}", index + 1, layout.len()),
            false,
            TextDirection::Auto,
        );
        surface.finish();
        page.finish();
    }
    document
        .finish()
        .map_err(|error| ReportError::Pdf(format!("{error:?}")))
}

fn font_candidates() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let root =
            std::env::var_os("WINDIR").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        [
            "segoeui.ttf",
            "msyh.ttc",
            "YuGothR.ttc",
            "malgun.ttf",
            "arial.ttf",
            "ARIALUNI.TTF",
        ]
        .iter()
        .map(|name| root.join("Fonts").join(name))
        .collect()
    }
    #[cfg(not(windows))]
    {
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
        ]
        .iter()
        .map(PathBuf::from)
        .collect()
    }
}

fn clean_line(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '\t' | '\r' => ' ',
            _ => character,
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Style {
    Title,
    Heading,
    Body,
}

impl Style {
    const fn size(self) -> f32 {
        match self {
            Self::Title => 22.0,
            Self::Heading => 14.0,
            Self::Body => 10.5,
        }
    }

    fn color(self) -> rgb::Color {
        match self {
            Self::Title => rgb::Color::new(19, 49, 78),
            Self::Heading => rgb::Color::new(32, 79, 119),
            Self::Body => rgb::Color::new(29, 40, 52),
        }
    }
}

struct Line {
    style: Style,
    text: String,
    y: f32,
}

fn layout(font: &FontRef<'_>, lines: &[(Style, String)]) -> Option<Vec<Vec<Line>>> {
    let mut pages: Vec<Vec<Line>> = Vec::new();
    let mut page = Vec::new();
    let mut y = INSET;
    let charmap = font.charmap();
    for (style, text) in lines {
        let size = style.size();
        let metrics = font.glyph_metrics(Size::new(size), skrifa::instance::LocationRef::default());
        let width = |c| metrics.advance_width(charmap.map(c)?);
        let mut start = 0;
        let mut last_space = 0;
        let mut advance = 0.0;
        let mut wrapped = Vec::new();
        for (index, c) in text.char_indices() {
            let char_width = width(c)?;
            if advance + char_width > WIDTH - 2.0 * INSET - 8.0 && index > start {
                let split = if last_space > start {
                    last_space
                } else {
                    index
                };
                wrapped.push(text[start..split].trim().to_owned());
                advance = text[split..index].chars().map(width).sum::<Option<f32>>()?;
                start = split;
            }
            if c.is_whitespace() {
                last_space = index + c.len_utf8();
            }
            advance += char_width;
        }
        wrapped.push(text[start..].trim().to_owned());
        let height = size * 1.45;
        if matches!(style, Style::Heading) {
            y += 8.0;
            if y + height + Style::Body.size() * 1.45 > BOTTOM {
                pages.push(std::mem::take(&mut page));
                y = INSET;
            }
        }
        for text in wrapped {
            if y + height > BOTTOM {
                pages.push(std::mem::take(&mut page));
                y = INSET;
            }
            y += height;
            page.push(Line {
                style: *style,
                text,
                y,
            });
        }
    }
    pages.push(page);
    Some(pages)
}
