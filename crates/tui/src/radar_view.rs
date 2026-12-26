use berth_core::radar::{RadarReport, RadarUiSessionInfo};
use chrono::Utc;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

pub const CYBER_RED: Color = Color::Rgb(225, 29, 72);
pub const CYBER_RED_DIM: Color = Color::DarkGray;
pub const CYBER_KEV: Color = Color::Rgb(251, 146, 60);
pub const CYBER_AMBER: Color = Color::Rgb(251, 191, 36);
pub const CYBER_CLEAR: Color = Color::Rgb(52, 211, 153);
pub const CYBER_ROW_BG: Color = Color::Rgb(30, 36, 48);

pub fn render_radar_tab(
    frame: &mut Frame,
    area: Rect,
    project: Option<&str>,
    report: Option<&RadarReport>,
    ui_session: Option<&RadarUiSessionInfo>,
    selected_advisory: usize,
) {
    let Some(proj_name) = project else {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "BERTH // RADAR — NO TARGET SELECTED",
                Style::default().fg(CYBER_RED).add_modifier(Modifier::BOLD),
            )),
            Line::from(
                "Register a project with [a] to enable continuous production CVE telemetry.",
            ),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CYBER_RED_DIM))
                .title(Span::styled(
                    " RADAR // TELEMETRY ",
                    Style::default().fg(CYBER_RED).add_modifier(Modifier::BOLD),
                )),
        );
        frame.render_widget(empty, area);
        return;
    };

    let has_warnings =
        report.is_some_and(|r| !r.scanner_warnings.is_empty() || !r.expired_ignores.is_empty());
    let has_grace =
        report.is_some_and(|r| r.maintenance_grace_until.is_some() && !r.maintenance_active);

    let mut constraints = vec![Constraint::Length(if has_grace { 7 } else { 6 })];
    constraints.push(Constraint::Min(6));
    if has_warnings {
        constraints.push(Constraint::Length(4));
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    // 1. Cyber-red HUD telemetry header
    let mut hud_lines = Vec::new();
    if let Some(r) = report {
        let threat_label = if r.has_kev {
            ("EXPLOITED KEV", CYBER_KEV)
        } else if r.max_score >= 9.0 {
            ("CRITICAL", CYBER_RED)
        } else if r.max_score >= 7.0 {
            ("HIGH", CYBER_AMBER)
        } else {
            ("CLEAR", CYBER_CLEAR)
        };

        hud_lines.push(Line::from(vec![
            Span::styled("TARGET: ", Style::default().fg(CYBER_RED_DIM)),
            Span::styled(
                proj_name,
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled("THREAT: ", Style::default().fg(CYBER_RED_DIM)),
            Span::styled(
                format!(" {} ", threat_label.0),
                Style::default()
                    .fg(Color::Black)
                    .bg(threat_label.1)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled("MAX CVSS: ", Style::default().fg(CYBER_RED_DIM)),
            Span::styled(
                format!("{:.1}", r.max_score),
                Style::default()
                    .fg(threat_label.1)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "   ACTIVE: {}   IGNORED: {}",
                r.advisories.len(),
                r.ignored_count
            )),
        ]));

        hud_lines.push(Line::from(vec![
            Span::styled("CADDY 503: ", Style::default().fg(CYBER_RED_DIM)),
            if r.maintenance_active {
                Span::styled(
                    format!(
                        "ACTIVE ({})",
                        r.maintenance_reason
                            .as_deref()
                            .unwrap_or("Security maintenance")
                    ),
                    Style::default()
                        .fg(CYBER_AMBER)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled("OFF (live traffic)", Style::default().fg(CYBER_CLEAR))
            },
            Span::raw("   "),
            Span::styled("LAST SCAN: ", Style::default().fg(CYBER_RED_DIM)),
            Span::raw(r.checked_at.format("%Y-%m-%d %H:%M UTC").to_string()),
        ]));

        if let Some(until) = r.maintenance_grace_until.filter(|_| !r.maintenance_active) {
            let rem_secs = (until - Utc::now()).num_seconds().max(0);
            let mins = rem_secs / 60;
            let secs = rem_secs % 60;
            hud_lines.push(Line::from(vec![
                Span::styled(
                    format!(
                        " ! KEV AUTO-MAINTENANCE COUNTDOWN: {:02}:{:02} remaining — press [x] to CANCEL ! ",
                        mins, secs
                    ),
                    Style::default()
                        .fg(Color::White)
                        .bg(CYBER_RED)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
        }
    } else {
        hud_lines.push(Line::from(vec![
            Span::styled("TARGET: ", Style::default().fg(CYBER_RED_DIM)),
            Span::styled(proj_name, Style::default().add_modifier(Modifier::BOLD)),
            Span::raw("   "),
            Span::styled(
                "No Radar scan recorded yet — press [r] to run scan now",
                Style::default().fg(CYBER_AMBER),
            ),
        ]));
    }

    hud_lines.push(Line::from(vec![
        Span::styled("WEB HUD: ", Style::default().fg(CYBER_RED_DIM)),
        match ui_session {
            Some(sess) => {
                let rem = (sess.expires_at - Utc::now()).num_minutes().max(0);
                Span::styled(
                    format!(
                        "ACTIVE {} ({}m left) | {}  [w:Stop]",
                        sess.url, rem, sess.ssh_tunnel_hint
                    ),
                    Style::default().fg(CYBER_RED).add_modifier(Modifier::BOLD),
                )
            }
            None => Span::styled(
                "DISABLED (default) — press [w] to open ephemeral 127.0.0.1 cyber-red dashboard",
                Style::default().fg(Color::DarkGray),
            ),
        },
    ]));

    hud_lines.push(Line::from(Span::styled(
        "[r] Scan Now   [m] Toggle Caddy 503 Maintenance   [x] Cancel KEV Countdown   [w] Start/Stop Web HUD",
        Style::default().fg(Color::DarkGray),
    )));

    let hud_box = Paragraph::new(hud_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(Span::styled(
                    " Berth Radar ",
                    Style::default().fg(CYBER_RED).add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(hud_box, chunks[0]);

    // 2. Advisories table
    let advisories = report.map(|r| r.advisories.as_slice()).unwrap_or(&[]);
    let rows: Vec<Row> = if advisories.is_empty() {
        vec![Row::new(vec![
            Cell::from("—"),
            Cell::from("0.0").style(Style::default().fg(CYBER_CLEAR)),
            Cell::from("—"),
            Cell::from("—"),
            Cell::from("No active high/critical production advisories")
                .style(Style::default().fg(CYBER_CLEAR)),
            Cell::from("—"),
            Cell::from(""),
        ])]
    } else {
        advisories
            .iter()
            .map(|a| {
                let score_style = if a.kev {
                    Style::default().fg(CYBER_KEV).add_modifier(Modifier::BOLD)
                } else if a.score >= 9.0 {
                    Style::default().fg(CYBER_RED).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(CYBER_AMBER)
                };
                let pkg = match &a.fixed_in {
                    Some(fix) => format!("{}@{} -> {}", a.package, a.version, fix),
                    None => format!("{}@{}", a.package, a.version),
                };
                let epss = a
                    .epss
                    .map(|e| format!("{:.1}%", e * 100.0))
                    .unwrap_or_else(|| "—".into());
                Row::new(vec![
                    Cell::from(a.id.clone()).style(Style::default().fg(Color::White)),
                    Cell::from(format!("{:.1}", a.score)).style(score_style),
                    Cell::from(if a.kev { "KEV" } else { "-" }).style(if a.kev {
                        Style::default().fg(CYBER_KEV).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::DarkGray)
                    }),
                    Cell::from(epss),
                    Cell::from(pkg),
                    Cell::from(a.source.clone()).style(Style::default().fg(Color::DarkGray)),
                    Cell::from(a.title.clone().unwrap_or_default()),
                ])
            })
            .collect()
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(19),
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Length(7),
            Constraint::Length(28),
            Constraint::Length(16),
            Constraint::Min(14),
        ],
    )
    .header(
        Row::new(vec![
            "ADVISORY",
            "CVSS",
            "KEV",
            "EPSS",
            "PACKAGE -> FIX",
            "SOURCE",
            "TITLE",
        ])
        .style(
            Style::default()
                .fg(Color::Gray)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                format!(" Active Production Advisories ({}) ", advisories.len()),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            )),
    )
    .row_highlight_style(
        Style::default()
            .bg(CYBER_ROW_BG)
            .add_modifier(Modifier::BOLD),
    );

    let mut ts = TableState::default();
    if !advisories.is_empty() {
        ts.select(Some(selected_advisory.min(advisories.len() - 1)));
    }
    frame.render_stateful_widget(table, chunks[1], &mut ts);

    // 3. Warnings & expired ignores drawer
    if has_warnings {
        if let Some(r) = report {
            let mut w_lines = Vec::new();
            for w in r.scanner_warnings.iter().take(2) {
                w_lines.push(Line::from(Span::styled(
                    format!("! {}", w),
                    Style::default().fg(CYBER_AMBER),
                )));
            }
            for ex in r.expired_ignores.iter().take(2) {
                w_lines.push(Line::from(Span::styled(
                    format!("! Expired ignore: {} (expired {})", ex.id, ex.expires_at),
                    Style::default().fg(CYBER_RED),
                )));
            }
            let warn_box = Paragraph::new(w_lines)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(CYBER_AMBER))
                        .title(" Warnings & Expired Ignores "),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(warn_box, chunks[2]);
        }
    }
}
