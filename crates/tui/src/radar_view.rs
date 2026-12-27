use berth_core::radar::{RadarReport, RadarUiSessionInfo};
use chrono::Utc;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

pub const CYBER_RED: Color = Color::Rgb(225, 29, 72);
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
                "  No project selected.",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                "  Press [a] to add a repository and enable production CVE monitoring.",
                Style::default().fg(Color::Gray),
            )),
        ])
        .block(Block::default().borders(Borders::ALL).title(" Radar "));
        frame.render_widget(empty, area);
        return;
    };

    let grace_until =
        report.and_then(|r| r.maintenance_grace_until.filter(|_| !r.maintenance_active));
    let has_warnings =
        report.is_some_and(|r| !r.scanner_warnings.is_empty() || !r.expired_ignores.is_empty());

    let top_height = if ui_session.is_some() { 11 } else { 9 };
    let mut constraints = vec![Constraint::Length(top_height)];
    if grace_until.is_some() {
        constraints.push(Constraint::Length(3));
    }
    constraints.push(Constraint::Min(6));

    let warning_count = report
        .map(|r| r.scanner_warnings.len().min(3) + r.expired_ignores.len().min(3))
        .unwrap_or(0);
    if has_warnings {
        constraints.push(Constraint::Length((warning_count.clamp(1, 5) + 2) as u16));
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    let mut chunk_idx = 0;

    // 1. Top two-column split: Radar Status | Actions (matches Dashboard layout)
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(chunks[chunk_idx]);
    chunk_idx += 1;

    render_status_card(frame, top_cols[0], proj_name, report, ui_session);
    render_actions_card(
        frame,
        top_cols[1],
        report.is_some_and(|r| r.maintenance_active),
        grace_until.is_some(),
        ui_session.is_some(),
    );

    // 2. Optional KEV auto-maintenance countdown banner
    if let Some(until) = grace_until {
        let rem_secs = (until - Utc::now()).num_seconds().max(0);
        let mins = rem_secs / 60;
        let secs = rem_secs % 60;
        let banner = Paragraph::new(Line::from(vec![Span::styled(
            format!(
                " ! KEV AUTO-MAINTENANCE COUNTDOWN: {:02}:{:02} remaining — press [x] to CANCEL ! ",
                mins, secs
            ),
            Style::default()
                .fg(Color::White)
                .bg(CYBER_RED)
                .add_modifier(Modifier::BOLD),
        )]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CYBER_RED)),
        );
        frame.render_widget(banner, chunks[chunk_idx]);
        chunk_idx += 1;
    }

    // 3. Advisories table (or clean full-width empty state)
    render_advisories_panel(
        frame,
        chunks[chunk_idx],
        proj_name,
        report,
        selected_advisory,
    );
    chunk_idx += 1;

    // 4. Optional warnings & expired ignores drawer
    if has_warnings {
        if let Some(r) = report {
            let mut w_lines = Vec::new();
            for w in r.scanner_warnings.iter().take(3) {
                w_lines.push(Line::from(Span::styled(
                    format!("  ! {}", w),
                    Style::default().fg(CYBER_AMBER),
                )));
            }
            for ex in r.expired_ignores.iter().take(3) {
                w_lines.push(Line::from(Span::styled(
                    format!("  ! Expired ignore: {} (expired {})", ex.id, ex.expires_at),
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
            frame.render_widget(warn_box, chunks[chunk_idx]);
        }
    }
}

fn render_status_card(
    frame: &mut Frame,
    area: Rect,
    proj_name: &str,
    report: Option<&RadarReport>,
    ui_session: Option<&RadarUiSessionInfo>,
) {
    let mut lines = Vec::new();

    lines.push(Line::from(vec![
        Span::styled("Project:   ", Style::default().fg(Color::Cyan)),
        Span::styled(
            proj_name,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    if let Some(r) = report {
        let (threat_label, threat_color) = if r.has_kev {
            ("EXPLOITED KEV", CYBER_KEV)
        } else if r.max_score >= 9.0 {
            ("CRITICAL", CYBER_RED)
        } else if r.max_score >= 7.0 {
            ("HIGH", CYBER_AMBER)
        } else {
            ("CLEAR", CYBER_CLEAR)
        };

        lines.push(Line::from(vec![
            Span::styled("Threat:    ", Style::default().fg(Color::Cyan)),
            Span::styled(
                format!(" {} ", threat_label),
                Style::default()
                    .fg(Color::Black)
                    .bg(threat_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("   Max CVSS: ", Style::default().fg(Color::Gray)),
            Span::styled(
                format!("{:.1}", r.max_score),
                Style::default()
                    .fg(threat_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));

        let active_color = if r.advisories.is_empty() {
            CYBER_CLEAR
        } else {
            threat_color
        };
        lines.push(Line::from(vec![
            Span::styled("Findings:  ", Style::default().fg(Color::Cyan)),
            Span::styled(
                format!("{} active", r.advisories.len()),
                Style::default()
                    .fg(active_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  ·  {} ignored", r.ignored_count),
                Style::default().fg(Color::Gray),
            ),
        ]));

        lines.push(Line::from(vec![
            Span::styled("Caddy 503: ", Style::default().fg(Color::Cyan)),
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
        ]));

        lines.push(Line::from(vec![
            Span::styled("Last Scan: ", Style::default().fg(Color::Cyan)),
            Span::raw(r.checked_at.format("%Y-%m-%d %H:%M UTC").to_string()),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled("Threat:    ", Style::default().fg(Color::Cyan)),
            Span::styled(
                "Not scanned yet — press [r]",
                Style::default().fg(CYBER_AMBER),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Caddy 503: ", Style::default().fg(Color::Cyan)),
            Span::styled("OFF (live traffic)", Style::default().fg(CYBER_CLEAR)),
        ]));
    }

    match ui_session {
        Some(sess) => {
            let rem = (sess.expires_at - Utc::now()).num_minutes().max(0);
            let open_url = sess.launch_url.as_deref().unwrap_or(&sess.url);
            lines.push(Line::from(vec![
                Span::styled("Web HUD:   ", Style::default().fg(Color::Cyan)),
                Span::styled(
                    format!("ACTIVE ({}m left)", rem),
                    Style::default()
                        .fg(CYBER_CLEAR)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            lines.push(Line::from(vec![
                Span::styled("  URL: ", Style::default().fg(Color::Gray)),
                Span::styled(open_url, Style::default().fg(Color::White)),
            ]));
            lines.push(Line::from(vec![
                Span::styled("  SSH: ", Style::default().fg(Color::Gray)),
                Span::styled(&sess.ssh_tunnel_hint, Style::default().fg(Color::Gray)),
            ]));
        }
        None => {
            lines.push(Line::from(vec![
                Span::styled("Web HUD:   ", Style::default().fg(Color::Cyan)),
                Span::styled(
                    "Stopped (press [w] to open on 127.0.0.1)",
                    Style::default().fg(Color::Gray),
                ),
            ]));
        }
    }

    let card = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Radar Status "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(card, area);
}

fn render_actions_card(
    frame: &mut Frame,
    area: Rect,
    maintenance_active: bool,
    grace_active: bool,
    web_hud_active: bool,
) {
    let mut lines = vec![
        Line::from(Span::styled(
            "Controls",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  [r] Run Trivy + KEV scan now"),
        Line::from(if web_hud_active {
            "  [w] Stop ephemeral Web HUD"
        } else {
            "  [w] Start Web HUD (127.0.0.1)"
        }),
        Line::from(if maintenance_active {
            "  [m] Disable Caddy 503 maintenance"
        } else {
            "  [m] Enable Caddy 503 maintenance"
        }),
        Line::from(Span::styled(
            "  [x] Cancel KEV maintenance countdown",
            if grace_active {
                Style::default()
                    .fg(CYBER_AMBER)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            },
        )),
        Line::from("  [j/k] Select advisory"),
    ];

    if web_hud_active {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Forward the SSH tunnel from your laptop,",
            Style::default().fg(Color::Gray),
        )));
        lines.push(Line::from(Span::styled(
            "then open the URL in your browser.",
            Style::default().fg(Color::Gray),
        )));
    }

    let card = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Actions "))
        .wrap(Wrap { trim: false });
    frame.render_widget(card, area);
}

fn render_advisories_panel(
    frame: &mut Frame,
    area: Rect,
    proj_name: &str,
    report: Option<&RadarReport>,
    selected_advisory: usize,
) {
    let advisories = report.map(|r| r.advisories.as_slice()).unwrap_or(&[]);
    let title = format!(" Active Production Advisories ({}) ", advisories.len());

    if advisories.is_empty() {
        let mut lines = vec![Line::from("")];
        if let Some(r) = report {
            lines.push(Line::from(vec![
                Span::styled(
                    "  ✓  ",
                    Style::default()
                        .fg(CYBER_CLEAR)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "All clear — no active high or critical production advisories.",
                    Style::default()
                        .fg(CYBER_CLEAR)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            if r.ignored_count > 0 {
                lines.push(Line::from(Span::styled(
                    format!(
                        "     {} advisory(ies) currently suppressed by ignore file.",
                        r.ignored_count
                    ),
                    Style::default().fg(Color::Gray),
                )));
            }
            lines.push(Line::from(Span::styled(
                format!(
                    "     Last scanned {} · Press [r] to re-scan or [w] for the Web HUD.",
                    r.checked_at.format("%Y-%m-%d %H:%M UTC")
                ),
                Style::default().fg(Color::Gray),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                format!("  No Radar scan recorded for '{}' yet.", proj_name),
                Style::default()
                    .fg(CYBER_AMBER)
                    .add_modifier(Modifier::BOLD),
            )));
            lines.push(Line::from(Span::styled(
                "  Press [r] to run a production-only Trivy + CISA KEV/EPSS scan.",
                Style::default().fg(Color::Gray),
            )));
        }

        let empty = Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(title))
            .wrap(Wrap { trim: false });
        frame.render_widget(empty, area);
        return;
    }

    let rows: Vec<Row> = advisories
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
                    Style::default().fg(Color::Gray)
                }),
                Cell::from(epss),
                Cell::from(pkg),
                Cell::from(a.source.clone()).style(Style::default().fg(Color::Gray)),
                Cell::from(a.title.clone().unwrap_or_default()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(17),
            Constraint::Length(5),
            Constraint::Length(4),
            Constraint::Length(6),
            Constraint::Percentage(28),
            Constraint::Length(14),
            Constraint::Min(16),
        ],
    )
    .column_spacing(2)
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
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(Block::default().borders(Borders::ALL).title(title))
    .row_highlight_style(
        Style::default()
            .bg(CYBER_ROW_BG)
            .add_modifier(Modifier::BOLD),
    );

    let mut ts = TableState::default();
    ts.select(Some(selected_advisory.min(advisories.len() - 1)));
    frame.render_stateful_widget(table, area, &mut ts);
}
