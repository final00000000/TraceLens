//! Custom vector icon painter for the "夜航仪表 / Night-Watch Instrument" UI.
//!
//! Every icon is drawn with [`egui::Painter`] primitives on a 24×24 grid:
//! no icon font, no emoji, no tofu when a system font is missing. Icons use a
//! consistent 1.75 px optical stroke (scaled to the requested size), round
//! geometry and a calm mechanical vocabulary that matches the instrument
//! direction. Each `IconKind` carries a Simplified Chinese accessibility label.

use eframe::egui::{
    self, Color32, CornerRadius, Pos2, Rect, Response, Role, Sense, Shape, Stroke, StrokeKind, Ui,
    Vec2, WidgetInfo, vec2,
};

/// Every icon available to TraceLens, covering all 17 pages plus shared
/// actions, status and chrome glyphs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code)]
pub enum IconKind {
    // --- 17 page icons ---
    /// 仪表盘 — speedometer / telemetry gauge.
    Dashboard,
    /// 进程浏览器 — process hierarchy tree.
    ProcessExplorer,
    /// 事件浏览器 — event stream rows.
    EventExplorer,
    /// 时间线 — event pins on a timeline axis.
    Timeline,
    /// 会话 — stacked recording cards.
    Sessions,
    /// 系统监控 — monitor with a live pulse trace.
    SystemMonitor,
    /// 网络实验台 — connected network nodes.
    NetworkLab,
    /// 性能实验室 — ascending bar chart.
    PerformanceLab,
    /// 高级剖析器 — stacked flame / call-stack frames.
    AdvancedProfiler,
    /// 高级分析 — magnifier over correlated evidence nodes.
    AdvancedAnalysis,
    /// 文件系统 — folder.
    FileSystem,
    /// 数据源 — database cylinder.
    DataSources,
    /// 诊断 — shield with a check mark.
    Diagnostics,
    /// 知识库 — open book.
    KnowledgeBase,
    /// AI 助手 — sparkle cluster.
    AiAssistant,
    /// 插件管理器 — hexagonal module.
    PluginManager,
    /// 设置 — three calibration sliders.
    Settings,

    // --- actions & chrome ---
    Search,
    Play,
    Stop,
    Refresh,
    Close,
    Check,
    Warning,
    Info,
    ArrowRight,
    ArrowLeft,
    ArrowUp,
    ArrowDown,
    ChevronRight,
    ChevronDown,
    Copy,
    Trash,
    Archive,
    Download,
    Upload,
    Plus,
    Minus,
    Sparkles,
    Filter,
    ExternalLink,
    MoreHorizontal,
    Clock,
    Activity,
    Shield,
    Database,
}

impl IconKind {
    /// Every icon, used by tests and icon gallery tooling.
    #[allow(dead_code)]
    pub const ALL: &'static [IconKind] = &[
        Self::Dashboard,
        Self::ProcessExplorer,
        Self::EventExplorer,
        Self::Timeline,
        Self::Sessions,
        Self::SystemMonitor,
        Self::NetworkLab,
        Self::PerformanceLab,
        Self::AdvancedProfiler,
        Self::AdvancedAnalysis,
        Self::FileSystem,
        Self::DataSources,
        Self::Diagnostics,
        Self::KnowledgeBase,
        Self::AiAssistant,
        Self::PluginManager,
        Self::Settings,
        Self::Search,
        Self::Play,
        Self::Stop,
        Self::Refresh,
        Self::Close,
        Self::Check,
        Self::Warning,
        Self::Info,
        Self::ArrowRight,
        Self::ArrowLeft,
        Self::ArrowUp,
        Self::ArrowDown,
        Self::ChevronRight,
        Self::ChevronDown,
        Self::Copy,
        Self::Trash,
        Self::Archive,
        Self::Download,
        Self::Upload,
        Self::Plus,
        Self::Minus,
        Self::Sparkles,
        Self::Filter,
        Self::ExternalLink,
        Self::MoreHorizontal,
        Self::Clock,
        Self::Activity,
        Self::Shield,
        Self::Database,
    ];

    /// Simplified Chinese label for accessibility and icon-only tooltips.
    pub fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "仪表盘",
            Self::ProcessExplorer => "进程浏览器",
            Self::EventExplorer => "事件浏览器",
            Self::Timeline => "时间线",
            Self::Sessions => "会话",
            Self::SystemMonitor => "系统监控",
            Self::NetworkLab => "网络实验台",
            Self::PerformanceLab => "性能实验室",
            Self::AdvancedProfiler => "高级剖析器",
            Self::AdvancedAnalysis => "高级分析",
            Self::FileSystem => "文件系统",
            Self::DataSources => "数据源",
            Self::Diagnostics => "诊断",
            Self::KnowledgeBase => "知识库",
            Self::AiAssistant => "AI 助手",
            Self::PluginManager => "插件管理器",
            Self::Settings => "设置",
            Self::Search => "搜索",
            Self::Play => "开始",
            Self::Stop => "停止",
            Self::Refresh => "刷新",
            Self::Close => "关闭",
            Self::Check => "完成",
            Self::Warning => "警告",
            Self::Info => "信息",
            Self::ArrowRight => "向右",
            Self::ArrowLeft => "向左",
            Self::ArrowUp => "向上",
            Self::ArrowDown => "向下",
            Self::ChevronRight => "展开",
            Self::ChevronDown => "收起",
            Self::Copy => "复制",
            Self::Trash => "删除",
            Self::Archive => "归档",
            Self::Download => "下载",
            Self::Upload => "上传",
            Self::Plus => "添加",
            Self::Minus => "减少",
            Self::Sparkles => "智能",
            Self::Filter => "筛选",
            Self::ExternalLink => "打开外部位置",
            Self::MoreHorizontal => "更多操作",
            Self::Clock => "时间",
            Self::Activity => "活动",
            Self::Shield => "防护",
            Self::Database => "存储",
        }
    }
}

/// Paint `kind` inside a square `size × size` allocation in the current layout.
///
/// Returns a hover-sense [`Response`] carrying the icon's accessibility label.
/// For icon buttons use [`crate::ui_kit::icon_button`], which owns the hit area.
pub fn paint_icon(ui: &mut Ui, kind: IconKind, size: f32, color: Color32) -> Response {
    let side = size.max(1.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(side), Sense::hover());
    paint_icon_at(ui.painter(), rect, kind, color);
    response.widget_info(|| WidgetInfo::labeled(Role::Image, true, kind.label()));
    response
}

/// Paint `kind` to fill `rect` (centred, preserving a square aspect ratio).
pub fn paint_icon_at(painter: &egui::Painter, rect: Rect, kind: IconKind, color: Color32) {
    paint_icon_rotated_at(painter, rect, kind, color, 0.0);
}

/// Paint `kind` rotated clockwise by `angle_radians` around its centre.
///
/// Useful for animated chevrons and disclosure controls. Stroke-based icons
/// rotate cleanly at any angle; filled bars rotate as polygons.
pub fn paint_icon_rotated_at(
    painter: &egui::Painter,
    rect: Rect,
    kind: IconKind,
    color: Color32,
    angle_radians: f32,
) {
    if !rect.is_positive() {
        return;
    }
    let side = rect.width().min(rect.height());
    if side <= 0.0 {
        return;
    }
    let unit = side / 24.0;
    let stroke = (1.75 * unit).clamp(1.15, 2.4);
    let pen = Pen {
        painter,
        center: rect.center(),
        unit,
        color,
        stroke,
        angle: angle_radians,
    };
    draw_icon(&pen, kind);
}

/// The pen renders normalized 24×24 icon coordinates into screen space and
/// applies the optional rotation.
struct Pen<'a> {
    painter: &'a egui::Painter,
    center: Pos2,
    unit: f32,
    color: Color32,
    stroke: f32,
    angle: f32,
}

impl Pen<'_> {
    fn map(&self, x: f32, y: f32) -> Pos2 {
        let dx = x - 12.0;
        let dy = y - 12.0;
        let (sin, cos) = self.angle.sin_cos();
        let rx = dx * cos - dy * sin;
        let ry = dx * sin + dy * cos;
        self.center + vec2(rx * self.unit, ry * self.unit)
    }

    fn mapped(&self, points: &[(f32, f32)]) -> Vec<Pos2> {
        points.iter().map(|&(x, y)| self.map(x, y)).collect()
    }

    fn line(&self, points: &[(f32, f32)]) {
        if points.len() < 2 {
            return;
        }
        self.painter.add(Shape::line(
            self.mapped(points),
            Stroke::new(self.stroke, self.color),
        ));
    }

    fn closed(&self, points: &[(f32, f32)]) {
        if points.len() < 3 {
            return;
        }
        self.painter.add(Shape::closed_line(
            self.mapped(points),
            Stroke::new(self.stroke, self.color),
        ));
    }

    fn fill(&self, points: &[(f32, f32)]) {
        if points.len() < 3 {
            return;
        }
        self.painter.add(Shape::convex_polygon(
            self.mapped(points),
            self.color,
            Stroke::NONE,
        ));
    }

    fn dot(&self, x: f32, y: f32, radius: f32) {
        self.painter
            .circle_filled(self.map(x, y), radius * self.unit, self.color);
    }

    fn circle(&self, x: f32, y: f32, radius: f32, filled: bool) {
        let center = self.map(x, y);
        let r = radius * self.unit;
        if filled {
            self.painter.circle_filled(center, r, self.color);
        } else {
            self.painter
                .circle_stroke(center, r, Stroke::new(self.stroke, self.color));
        }
    }

    fn arc(&self, cx: f32, cy: f32, radius: f32, start_deg: f32, end_deg: f32, segments: usize) {
        let pts = ellipse_points(cx, cy, radius, radius, start_deg, end_deg, segments);
        self.line(&pts);
    }

    fn ellipse(&self, cx: f32, cy: f32, rx: f32, ry: f32) {
        let pts = ellipse_points(cx, cy, rx, ry, 0.0, 360.0, 32);
        self.closed(&pts);
    }

    #[allow(clippy::too_many_arguments)]
    fn ellipse_arc(
        &self,
        cx: f32,
        cy: f32,
        rx: f32,
        ry: f32,
        start_deg: f32,
        end_deg: f32,
        segments: usize,
    ) {
        let pts = ellipse_points(cx, cy, rx, ry, start_deg, end_deg, segments);
        self.line(&pts);
    }

    fn round_rect(&self, x0: f32, y0: f32, x1: f32, y1: f32, radius: f32, fill: bool) {
        let pts = rounded_rect_points(x0, y0, x1, y1, radius);
        if fill {
            self.fill(&pts);
        } else {
            self.closed(&pts);
        }
    }

    /// A four-point sparkle built from two overlapping convex diamonds, so it
    /// fills correctly with epaint's convex-path tessellator.
    fn sparkle(&self, cx: f32, cy: f32, long: f32, width: f32) {
        self.fill(&[
            (cx, cy - long),
            (cx + width, cy),
            (cx, cy + long),
            (cx - width, cy),
        ]);
        self.fill(&[
            (cx - long, cy),
            (cx, cy - width),
            (cx + long, cy),
            (cx, cy + width),
        ]);
    }
}

fn ellipse_points(
    cx: f32,
    cy: f32,
    rx: f32,
    ry: f32,
    start_deg: f32,
    end_deg: f32,
    segments: usize,
) -> Vec<(f32, f32)> {
    let segments = segments.max(2);
    let mut points = Vec::with_capacity(segments + 1);
    for index in 0..=segments {
        let t = index as f32 / segments as f32;
        let angle = (start_deg + (end_deg - start_deg) * t).to_radians();
        points.push((cx + rx * angle.cos(), cy + ry * angle.sin()));
    }
    points
}

fn rounded_rect_points(x0: f32, y0: f32, x1: f32, y1: f32, radius: f32) -> Vec<(f32, f32)> {
    let r = radius.max(0.0).min((x1 - x0) * 0.5).min((y1 - y0) * 0.5);
    if r <= 0.01 {
        return vec![(x0, y0), (x1, y0), (x1, y1), (x0, y1)];
    }
    let mut points = Vec::with_capacity(20);
    // corners in clockwise order on screen (y grows downward)
    let corners = [
        (x1 - r, y0 + r, -90.0_f32, 0.0_f32),
        (x1 - r, y1 - r, 0.0, 90.0),
        (x0 + r, y1 - r, 90.0, 180.0),
        (x0 + r, y0 + r, 180.0, 270.0),
    ];
    for (cx, cy, start, end) in corners {
        for step in 0..=4 {
            let t = step as f32 / 4.0;
            let angle = (start + (end - start) * t).to_radians();
            points.push((cx + r * angle.cos(), cy + r * angle.sin()));
        }
    }
    points
}

fn draw_shield(pen: &Pen<'_>) {
    pen.closed(&[
        (12.0, 3.4),
        (19.2, 6.0),
        (19.2, 11.2),
        (17.6, 15.6),
        (12.0, 20.6),
        (6.4, 15.6),
        (4.8, 11.2),
        (4.8, 6.0),
    ]);
}

fn draw_database(pen: &Pen<'_>) {
    pen.ellipse(12.0, 6.0, 7.4, 2.7);
    pen.line(&[(4.6, 6.0), (4.6, 18.0)]);
    pen.line(&[(19.4, 6.0), (19.4, 18.0)]);
    pen.ellipse_arc(12.0, 18.0, 7.4, 2.7, 0.0, 180.0, 16);
    pen.ellipse_arc(12.0, 12.0, 7.4, 2.7, 0.0, 180.0, 16);
}

fn draw_icon(pen: &Pen<'_>, kind: IconKind) {
    match kind {
        IconKind::Dashboard => {
            pen.arc(12.0, 13.6, 7.6, 150.0, 390.0, 32);
            pen.line(&[(12.0, 13.6), (16.3, 10.0)]);
            pen.dot(12.0, 13.6, 1.5);
        }
        IconKind::ProcessExplorer => {
            pen.round_rect(8.4, 3.0, 15.6, 6.8, 1.5, false);
            pen.line(&[(12.0, 6.8), (12.0, 9.8)]);
            pen.line(&[(6.0, 9.8), (18.0, 9.8)]);
            pen.line(&[(6.0, 9.8), (6.0, 12.2)]);
            pen.line(&[(18.0, 9.8), (18.0, 12.2)]);
            pen.round_rect(3.0, 12.2, 9.0, 16.6, 1.5, false);
            pen.round_rect(15.0, 12.2, 21.0, 16.6, 1.5, false);
        }
        IconKind::EventExplorer => {
            for (y, x_end) in [(6.0, 20.2), (12.0, 17.2), (18.0, 20.2)] {
                pen.dot(4.8, y, 1.25);
                pen.line(&[(8.2, y), (x_end, y)]);
            }
        }
        IconKind::Timeline => {
            pen.line(&[(3.2, 18.8), (20.8, 18.8)]);
            for (x, top) in [(6.2, 5.2), (12.0, 8.2), (17.8, 10.8)] {
                pen.line(&[(x, top), (x, 18.8)]);
                pen.dot(x, top, 1.25);
            }
        }
        IconKind::Sessions => {
            pen.round_rect(7.0, 4.0, 19.2, 12.6, 2.0, false);
            pen.round_rect(4.2, 8.4, 16.4, 19.4, 2.0, false);
            pen.line(&[(7.2, 14.0), (13.4, 14.0)]);
        }
        IconKind::SystemMonitor => {
            pen.round_rect(3.0, 4.4, 21.0, 16.0, 2.0, false);
            pen.line(&[(12.0, 16.0), (12.0, 19.2)]);
            pen.line(&[(8.2, 19.2), (15.8, 19.2)]);
            pen.line(&[
                (5.4, 10.6),
                (8.2, 10.6),
                (9.8, 7.8),
                (12.4, 13.4),
                (14.2, 9.8),
                (15.8, 10.6),
                (18.6, 10.6),
            ]);
        }
        IconKind::NetworkLab => {
            pen.line(&[(12.0, 7.1), (6.2, 14.9)]);
            pen.line(&[(12.0, 7.1), (17.8, 14.9)]);
            pen.line(&[(7.8, 17.0), (16.2, 17.0)]);
            pen.circle(12.0, 5.2, 2.2, false);
            pen.circle(5.2, 17.0, 2.2, false);
            pen.circle(18.8, 17.0, 2.2, false);
        }
        IconKind::PerformanceLab => {
            pen.round_rect(5.0, 12.2, 8.2, 19.0, 1.0, true);
            pen.round_rect(10.4, 8.0, 13.6, 19.0, 1.0, true);
            pen.round_rect(15.8, 4.2, 19.0, 19.0, 1.0, true);
            pen.line(&[(3.4, 19.4), (20.6, 19.4)]);
        }
        IconKind::AdvancedProfiler => {
            pen.round_rect(8.0, 3.2, 16.0, 6.4, 1.3, true);
            pen.round_rect(5.0, 7.8, 19.0, 11.0, 1.3, true);
            pen.round_rect(3.0, 12.4, 21.0, 15.6, 1.3, true);
            pen.round_rect(3.0, 17.0, 10.8, 20.2, 1.3, true);
            pen.round_rect(13.2, 17.0, 21.0, 20.2, 1.3, true);
        }
        IconKind::AdvancedAnalysis => {
            pen.circle(10.4, 10.4, 6.2, false);
            pen.line(&[(15.0, 15.0), (20.2, 20.2)]);
            pen.line(&[(8.4, 11.8), (12.4, 9.0)]);
            pen.dot(8.4, 11.8, 1.0);
            pen.dot(12.4, 9.0, 1.0);
        }
        IconKind::FileSystem => {
            pen.closed(&[
                (3.6, 19.0),
                (3.6, 6.4),
                (6.4, 6.4),
                (8.6, 9.2),
                (20.4, 9.2),
                (20.4, 19.0),
            ]);
        }
        IconKind::DataSources => draw_database(pen),
        IconKind::Diagnostics => {
            draw_shield(pen);
            pen.line(&[(8.6, 11.8), (11.1, 14.3), (15.6, 9.2)]);
        }
        IconKind::KnowledgeBase => {
            pen.line(&[
                (12.0, 6.6),
                (8.0, 5.4),
                (3.8, 6.4),
                (3.8, 18.2),
                (8.0, 17.2),
                (12.0, 18.6),
            ]);
            pen.line(&[
                (12.0, 6.6),
                (16.0, 5.4),
                (20.2, 6.4),
                (20.2, 18.2),
                (16.0, 17.2),
                (12.0, 18.6),
            ]);
            pen.line(&[(12.0, 6.6), (12.0, 18.6)]);
        }
        IconKind::AiAssistant | IconKind::Sparkles => {
            pen.sparkle(10.6, 11.6, 6.6, 1.9);
            pen.sparkle(18.0, 5.8, 3.0, 0.9);
            pen.sparkle(18.4, 17.8, 2.4, 0.75);
        }
        IconKind::PluginManager => {
            let hexagon: Vec<(f32, f32)> = (0..6)
                .map(|index| {
                    let angle = (index as f32 * 60.0 - 90.0).to_radians();
                    (12.0 + 8.2 * angle.cos(), 12.0 + 8.2 * angle.sin())
                })
                .collect();
            pen.closed(&hexagon);
            pen.circle(12.0, 12.0, 3.0, false);
            pen.dot(12.0, 12.0, 1.1);
        }
        IconKind::Settings => {
            for (y, knob_x) in [(6.6, 9.0), (12.0, 15.2), (17.4, 7.6)] {
                pen.line(&[(4.0, y), (knob_x - 3.4, y)]);
                pen.line(&[(knob_x + 3.4, y), (20.0, y)]);
                pen.circle(knob_x, y, 2.1, true);
            }
        }
        IconKind::Search => {
            pen.circle(10.4, 10.4, 6.2, false);
            pen.line(&[(15.0, 15.0), (20.2, 20.2)]);
        }
        IconKind::Play => {
            pen.fill(&[(8.2, 5.2), (18.8, 12.0), (8.2, 18.8)]);
        }
        IconKind::Stop => {
            pen.round_rect(6.0, 6.0, 18.0, 18.0, 2.2, true);
        }
        IconKind::Refresh => {
            let start = 40.0_f32;
            let end = 320.0_f32;
            pen.arc(12.0, 12.0, 7.4, start, end, 36);
            let angle = end.to_radians();
            let (sin, cos) = angle.sin_cos();
            let ex = 12.0 + 7.4 * cos;
            let ey = 12.0 + 7.4 * sin;
            // Tangents of the clockwise arc at its end point.
            let tx = -sin;
            let ty = cos;
            let (px, py) = (-ty, tx);
            let back = 3.8;
            let half = 2.5;
            pen.line(&[
                (ex - tx * back + px * half, ey - ty * back + py * half),
                (ex, ey),
                (ex - tx * back - px * half, ey - ty * back - py * half),
            ]);
        }
        IconKind::Close => {
            pen.line(&[(6.0, 6.0), (18.0, 18.0)]);
            pen.line(&[(18.0, 6.0), (6.0, 18.0)]);
        }
        IconKind::Check => {
            pen.line(&[(5.0, 12.5), (10.0, 17.5), (19.0, 7.0)]);
        }
        IconKind::Warning => {
            pen.closed(&[(12.0, 4.0), (21.0, 19.6), (3.0, 19.6)]);
            pen.line(&[(12.0, 9.4), (12.0, 14.6)]);
            pen.dot(12.0, 17.2, 1.05);
        }
        IconKind::Info => {
            pen.circle(12.0, 12.0, 8.3, false);
            pen.dot(12.0, 7.8, 1.15);
            pen.line(&[(12.0, 10.8), (12.0, 16.4)]);
        }
        IconKind::ArrowRight => {
            pen.line(&[(4.2, 12.0), (19.2, 12.0)]);
            pen.line(&[(14.4, 7.2), (19.2, 12.0), (14.4, 16.8)]);
        }
        IconKind::ArrowLeft => {
            pen.line(&[(19.8, 12.0), (4.8, 12.0)]);
            pen.line(&[(9.6, 7.2), (4.8, 12.0), (9.6, 16.8)]);
        }
        IconKind::ArrowUp => {
            pen.line(&[(12.0, 19.8), (12.0, 4.8)]);
            pen.line(&[(7.2, 9.6), (12.0, 4.8), (16.8, 9.6)]);
        }
        IconKind::ArrowDown => {
            pen.line(&[(12.0, 4.2), (12.0, 19.2)]);
            pen.line(&[(7.2, 14.4), (12.0, 19.2), (16.8, 14.4)]);
        }
        IconKind::ChevronRight => {
            pen.line(&[(9.0, 5.8), (15.2, 12.0), (9.0, 18.2)]);
        }
        IconKind::ChevronDown => {
            pen.line(&[(5.8, 9.0), (12.0, 15.2), (18.2, 9.0)]);
        }
        IconKind::Copy => {
            pen.round_rect(10.8, 10.8, 20.2, 20.2, 2.0, false);
            pen.round_rect(3.8, 3.8, 13.2, 13.2, 2.0, false);
        }
        IconKind::Trash => {
            pen.line(&[(4.0, 7.0), (20.0, 7.0)]);
            pen.line(&[(9.0, 7.0), (9.0, 4.8), (15.0, 4.8), (15.0, 7.0)]);
            pen.line(&[(6.2, 7.0), (7.2, 19.6), (16.8, 19.6), (17.8, 7.0)]);
            pen.line(&[(10.2, 10.4), (10.2, 16.6)]);
            pen.line(&[(13.8, 10.4), (13.8, 16.6)]);
        }
        IconKind::Archive => {
            pen.round_rect(3.6, 4.2, 20.4, 8.6, 1.4, false);
            pen.line(&[(5.2, 8.6), (5.8, 19.4), (18.2, 19.4), (18.8, 8.6)]);
            pen.line(&[(9.6, 12.6), (14.4, 12.6)]);
        }
        IconKind::Download => {
            pen.line(&[(12.0, 4.0), (12.0, 14.8)]);
            pen.line(&[(7.6, 10.6), (12.0, 14.8), (16.4, 10.6)]);
            pen.line(&[(4.0, 16.4), (4.0, 19.4), (20.0, 19.4), (20.0, 16.4)]);
        }
        IconKind::Upload => {
            pen.line(&[(12.0, 15.0), (12.0, 4.2)]);
            pen.line(&[(7.6, 8.6), (12.0, 4.2), (16.4, 8.6)]);
            pen.line(&[(4.0, 16.4), (4.0, 19.4), (20.0, 19.4), (20.0, 16.4)]);
        }
        IconKind::Plus => {
            pen.line(&[(12.0, 5.0), (12.0, 19.0)]);
            pen.line(&[(5.0, 12.0), (19.0, 12.0)]);
        }
        IconKind::Minus => {
            pen.line(&[(5.0, 12.0), (19.0, 12.0)]);
        }
        IconKind::Filter => {
            pen.closed(&[
                (4.0, 5.0),
                (20.0, 5.0),
                (13.8, 12.2),
                (13.8, 20.2),
                (10.2, 20.2),
                (10.2, 12.2),
            ]);
        }
        IconKind::ExternalLink => {
            pen.line(&[
                (11.0, 5.0),
                (5.0, 5.0),
                (5.0, 19.0),
                (19.0, 19.0),
                (19.0, 13.0),
            ]);
            pen.line(&[(11.8, 12.2), (19.6, 4.4)]);
            pen.line(&[(14.6, 4.4), (19.6, 4.4), (19.6, 9.4)]);
        }
        IconKind::MoreHorizontal => {
            pen.dot(6.0, 12.0, 1.45);
            pen.dot(12.0, 12.0, 1.45);
            pen.dot(18.0, 12.0, 1.45);
        }
        IconKind::Clock => {
            pen.circle(12.0, 12.0, 8.2, false);
            pen.line(&[(12.0, 6.8), (12.0, 12.2), (15.8, 14.4)]);
        }
        IconKind::Activity => {
            pen.line(&[
                (3.0, 12.6),
                (7.4, 12.6),
                (9.8, 6.2),
                (12.8, 18.6),
                (15.4, 12.6),
                (21.0, 12.6),
            ]);
        }
        IconKind::Shield => draw_shield(pen),
        IconKind::Database => draw_database(pen),
    }
}

/// Small helper for painting a plain rounded rectangle directly on a painter,
/// shared with tests and external callers that need a simple background box.
#[allow(dead_code)]
pub fn paint_rounded_box(
    painter: &egui::Painter,
    rect: Rect,
    radius: u8,
    fill: Color32,
    stroke: Stroke,
) {
    painter.add(Shape::Rect(egui::epaint::RectShape::new(
        rect,
        CornerRadius::same(radius),
        fill,
        stroke,
        StrokeKind::Inside,
    )));
}

#[cfg(test)]
mod tests {
    use super::{IconKind, paint_icon, paint_icon_at, paint_icon_rotated_at};
    use eframe::egui::{self, Color32, Rect, pos2, vec2};

    #[test]
    fn every_icon_has_a_chinese_label_and_is_listed_once() {
        for kind in IconKind::ALL {
            assert!(!kind.label().is_empty(), "{kind:?} 应有中文标签");
        }
        for (index, kind) in IconKind::ALL.iter().enumerate() {
            assert!(
                !IconKind::ALL[..index].contains(kind),
                "{kind:?} 在 ALL 中重复"
            );
        }
        assert_eq!(IconKind::ALL.len(), 46);
    }

    #[test]
    fn every_icon_paints_shapes_at_multiple_sizes() {
        for &kind in IconKind::ALL {
            let ctx = egui::Context::default();
            let output = ctx.run_ui(egui::RawInput::default(), |ui| {
                ui.horizontal(|ui| {
                    let a = paint_icon(ui, kind, 16.0, Color32::WHITE);
                    let b = paint_icon(ui, kind, 24.0, Color32::WHITE);
                    assert!(a.rect.width() == 16.0);
                    assert!(b.rect.width() == 24.0);
                });
            });
            assert!(
                !output.shapes.is_empty(),
                "图标 {kind:?} 应至少绘制一个图元"
            );
            output.drop_without_applying_deltas();
        }
    }

    #[test]
    fn rotated_and_tiny_icons_do_not_panic() {
        let ctx = egui::Context::default();
        let output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let painter = ui.painter().clone();
            let rect = Rect::from_min_size(pos2(10.0, 10.0), vec2(12.0, 12.0));
            paint_icon_rotated_at(
                &painter,
                rect,
                IconKind::ChevronRight,
                Color32::WHITE,
                std::f32::consts::FRAC_PI_2,
            );
            paint_icon_at(
                &painter,
                Rect::from_min_size(pos2(30.0, 10.0), vec2(8.0, 8.0)),
                IconKind::Search,
                Color32::WHITE,
            );
            // Degenerate rects are ignored instead of panicking.
            paint_icon_at(
                &painter,
                Rect::from_min_size(pos2(0.0, 0.0), vec2(0.0, 0.0)),
                IconKind::Play,
                Color32::WHITE,
            );
        });
        assert!(!output.shapes.is_empty());
        output.drop_without_applying_deltas();
    }
}
