use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Result;
use berth_core::radar::{RadarReport, RadarUiSessionInfo};
use berth_core::rpc::*;
use berth_daemon::client::DaemonClient;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyModifiers,
    MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState,
    Tabs, Wrap,
};
use ratatui::{Frame, Terminal};
use tokio::sync::mpsc;

use crate::env_editor::{centered_rect, EnvEditorState, EnvModal};
use crate::log_view::LogViewerState;
use crate::onboard::OnboardWizardState;
use crate::radar_view::{render_radar_tab, CYBER_AMBER, CYBER_KEV, CYBER_RED};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainTab {
    Dashboard,
    Logs,
    Env,
    Jobs,
    Ops,
    Radar,
}

impl MainTab {
    fn index(self) -> usize {
        match self {
            Self::Dashboard => 0,
            Self::Logs => 1,
            Self::Env => 2,
            Self::Jobs => 3,
            Self::Ops => 4,
            Self::Radar => 5,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ConfirmAction {
    Update {
        project: String,
        force: bool,
        plan: Option<Box<UpdatePlan>>,
    },
    Apply {
        project: String,
    },
    Rollback {
        project: String,
        tag: Option<String>,
    },
    Backup {
        project: String,
        volumes: bool,
        offsite: bool,
    },
    Restore {
        project: String,
        filename: String,
    },
    RemoveProject {
        project: String,
    },
    SetMaintenance {
        project: String,
        enabled: bool,
    },
}

#[derive(Debug, Clone)]
pub enum InputPrompt {
    CertDir {
        project: String,
        buffer: String,
    },
    RunTask {
        project: String,
        task: String,
        buffer: String,
    },
}

pub struct AppState {
    pub server_status: Option<ServerStatusInfo>,
    pub projects: Vec<ProjectSummary>,
    pub selected_project: usize,
    pub detail: Option<ProjectDetail>,
    pub tab: MainTab,
    pub log_view: LogViewerState,
    pub env_editor: EnvEditorState,
    pub onboard: OnboardWizardState,
    pub jobs: Vec<JobRecord>,
    pub selected_job: usize,
    pub backups: Vec<BackupEntry>,
    pub selected_backup: usize,
    pub rollback_tags: Vec<RollbackTagInfo>,
    pub tasks: Vec<TaskSummary>,
    pub steps: Vec<StepStatusEntry>,
    pub radar_reports: Vec<RadarReport>,
    pub radar_ui: Option<RadarUiSessionInfo>,
    pub selected_advisory: usize,
    pub confirm: Option<ConfirmAction>,
    pub prompt: Option<InputPrompt>,
    pub toast: String,
    pub should_quit: bool,
    pub last_sidebar_rect: Rect,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            server_status: None,
            projects: Vec::new(),
            selected_project: 0,
            detail: None,
            tab: MainTab::Dashboard,
            log_view: LogViewerState::default(),
            env_editor: EnvEditorState::default(),
            onboard: OnboardWizardState::default(),
            jobs: Vec::new(),
            selected_job: 0,
            backups: Vec::new(),
            selected_backup: 0,
            rollback_tags: Vec::new(),
            tasks: Vec::new(),
            steps: Vec::new(),
            radar_reports: Vec::new(),
            radar_ui: None,
            selected_advisory: 0,
            confirm: None,
            prompt: None,
            toast: "Connected to berth-deploy daemon. Press [a] to add a project or [?] for keys."
                .into(),
            should_quit: false,
            last_sidebar_rect: Rect::default(),
        }
    }
}

impl AppState {
    pub fn current_project_name(&self) -> Option<String> {
        self.projects
            .get(self.selected_project)
            .map(|p| p.name.clone())
    }

    fn has_active_kev_countdown(&self) -> bool {
        if self.tab != MainTab::Radar {
            return false;
        }
        let Some(proj) = self.current_project_name() else {
            return false;
        };
        self.radar_reports
            .iter()
            .find(|r| r.project == proj)
            .is_some_and(|r| r.maintenance_grace_until.is_some() && !r.maintenance_active)
    }

    fn radar_tab_line(&self) -> Line<'static> {
        let has_kev = self.projects.iter().any(|p| p.radar_has_kev)
            || self.radar_reports.iter().any(|r| r.has_kev);
        let max_score = self
            .projects
            .iter()
            .filter_map(|p| p.radar_max_score)
            .chain(self.radar_reports.iter().map(|r| r.max_score))
            .fold(0.0_f32, f32::max);

        if has_kev {
            Line::from(vec![
                Span::raw(" 6:Radar "),
                Span::styled(
                    "KEV ",
                    Style::default().fg(CYBER_KEV).add_modifier(Modifier::BOLD),
                ),
            ])
        } else if max_score >= 9.0 {
            Line::from(vec![
                Span::raw(" 6:Radar "),
                Span::styled(
                    "! ",
                    Style::default().fg(CYBER_RED).add_modifier(Modifier::BOLD),
                ),
            ])
        } else if max_score >= 7.0 {
            Line::from(vec![
                Span::raw(" 6:Radar "),
                Span::styled(
                    "! ",
                    Style::default()
                        .fg(CYBER_AMBER)
                        .add_modifier(Modifier::BOLD),
                ),
            ])
        } else {
            Line::from(" 6:Radar ")
        }
    }

    pub fn render(&mut self, frame: &mut Frame) {
        let size = frame.area();
        let root = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(2),
            ])
            .split(size);

        self.render_header(frame, root[0]);

        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(26), Constraint::Min(40)])
            .split(root[1]);

        self.last_sidebar_rect = body[0];
        self.render_sidebar(frame, body[0]);

        let right = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(8)])
            .split(body[1]);

        let tab_titles = vec![
            Line::from(" 1:Dashboard "),
            Line::from(" 2:Logs "),
            Line::from(" 3:.env "),
            Line::from(" 4:Jobs "),
            Line::from(" 5:Backups & Ops "),
            self.radar_tab_line(),
        ];
        let tabs = Tabs::new(tab_titles)
            .block(Block::default().borders(Borders::ALL).title(" View "))
            .select(self.tab.index())
            .highlight_style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            );
        frame.render_widget(tabs, right[0]);

        match self.tab {
            MainTab::Dashboard => self.render_dashboard(frame, right[1]),
            MainTab::Logs => self.log_view.render(frame, right[1]),
            MainTab::Env => self.env_editor.render(frame, right[1]),
            MainTab::Jobs => self.render_jobs(frame, right[1]),
            MainTab::Ops => self.render_ops(frame, right[1]),
            MainTab::Radar => {
                let proj = self.current_project_name();
                let report = proj
                    .as_deref()
                    .and_then(|name| self.radar_reports.iter().find(|r| r.project == name));
                render_radar_tab(
                    frame,
                    right[1],
                    proj.as_deref(),
                    report,
                    self.radar_ui.as_ref(),
                    self.selected_advisory,
                );
            }
        }

        self.render_footer(frame, root[2]);

        // Overlays
        self.onboard.render(frame, size);
        self.render_confirm_modal(frame, size);
        self.render_prompt_modal(frame, size);
    }

    fn render_header(&self, frame: &mut Frame, area: Rect) {
        let mut spans = vec![
            Span::styled(
                " berth-deploy ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
        ];
        if let Some(st) = &self.server_status {
            spans.push(Span::styled(
                if st.edge_caddy_running {
                    "Edge Caddy: UP"
                } else {
                    "Edge Caddy: IDLE"
                },
                Style::default().fg(if st.edge_caddy_running {
                    Color::Green
                } else {
                    Color::Yellow
                }),
            ));
            spans.push(Span::raw("  |  "));
            if let Some(disk) = st.disk_used_percent {
                spans.push(Span::styled(
                    format!("Disk: {}%", disk),
                    Style::default().fg(if disk >= 85 { Color::Red } else { Color::Green }),
                ));
                spans.push(Span::raw("  |  "));
            }
            spans.push(Span::raw(format!(
                "Projects: {}  Jobs running: {}",
                st.project_count, st.running_jobs
            )));
        } else {
            spans.push(Span::styled(
                "Connecting to daemon...",
                Style::default().fg(Color::Yellow),
            ));
        }

        let header =
            Paragraph::new(Line::from(spans)).block(Block::default().borders(Borders::ALL));
        frame.render_widget(header, area);
    }

    fn render_sidebar(&self, frame: &mut Frame, area: Rect) {
        let mut items: Vec<ListItem> = self
            .projects
            .iter()
            .map(|p| {
                let (dot, color) = if p.running_job_id.is_some() {
                    ("●", Color::Yellow)
                } else if p.env_errors > 0 || p.health_checks.iter().any(|h| !h.ok) {
                    ("●", Color::Red)
                } else if !p.services.is_empty() && p.services.iter().all(|s| s.state == "running")
                {
                    ("●", Color::Green)
                } else {
                    ("○", Color::DarkGray)
                };
                let mut suffix = String::new();
                if p.env_apply_needed {
                    suffix.push_str(" *");
                }
                if p.pending_steps > 0 {
                    suffix.push_str(&format!(" +{}s", p.pending_steps));
                }
                let mut spans = vec![
                    Span::styled(format!("{} ", dot), Style::default().fg(color)),
                    Span::raw(format!("{}{}", p.name, suffix)),
                ];
                if p.maintenance_active {
                    spans.push(Span::styled(
                        " [503]",
                        Style::default()
                            .fg(CYBER_AMBER)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                if p.radar_has_kev {
                    spans.push(Span::styled(
                        " [KEV]",
                        Style::default().fg(CYBER_KEV).add_modifier(Modifier::BOLD),
                    ));
                } else if let Some(score) = p.radar_max_score {
                    if score >= 9.0 {
                        spans.push(Span::styled(
                            format!(" [!{:.1}]", score),
                            Style::default().fg(CYBER_RED).add_modifier(Modifier::BOLD),
                        ));
                    } else if score >= 7.0 {
                        spans.push(Span::styled(
                            format!(" [!{:.1}]", score),
                            Style::default().fg(CYBER_AMBER),
                        ));
                    }
                }
                ListItem::new(Line::from(spans))
            })
            .collect();

        if items.is_empty() {
            items.push(ListItem::new(Span::styled(
                "(no projects yet)",
                Style::default().fg(Color::DarkGray),
            )));
        }

        let list = List::new(items)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Projects [a:+] "),
            )
            .highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▶ ");

        let mut st = ListState::default();
        if !self.projects.is_empty() {
            st.select(Some(self.selected_project));
        }
        frame.render_stateful_widget(list, area, &mut st);
    }

    fn render_dashboard(&self, frame: &mut Frame, area: Rect) {
        let Some(p) = self.projects.get(self.selected_project) else {
            let empty = Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(
                    "Welcome to berth-deploy!",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from("No projects are registered on this server yet."),
                Line::from("Press [a] to onboard a compatible Git repository (with deploy.jsonc)."),
            ])
            .block(Block::default().borders(Borders::ALL).title(" Dashboard "));
            frame.render_widget(empty, area);
            return;
        };

        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);

        // Left: Project status & services
        let mut left_lines = vec![
            Line::from(vec![
                Span::styled("Project: ", Style::default().fg(Color::Cyan)),
                Span::styled(&p.name, Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(format!(
                    "   branch: {}   deployed: {}",
                    p.branch,
                    p.deployed_sha.as_deref().unwrap_or("none")
                )),
                if p.incoming_commits > 0 {
                    Span::styled(
                        format!(" ({} behind)", p.incoming_commits),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::raw("")
                },
            ]),
            Line::from(vec![
                Span::styled("Config:  ", Style::default().fg(Color::Cyan)),
                Span::styled(
                    if p.env_errors > 0 {
                        format!("{} .env error(s)!", p.env_errors)
                    } else if p.env_apply_needed {
                        "Apply needed (.env changed)".into()
                    } else {
                        "OK (applied)".into()
                    },
                    Style::default().fg(if p.env_errors > 0 {
                        Color::Red
                    } else if p.env_apply_needed {
                        Color::Yellow
                    } else {
                        Color::Green
                    }),
                ),
            ]),
            Line::from(vec![
                Span::styled("Steps:   ", Style::default().fg(Color::Cyan)),
                Span::styled(
                    if p.pending_steps > 0 {
                        format!("{} pending deploy step(s)", p.pending_steps)
                    } else {
                        "All steps applied".into()
                    },
                    Style::default().fg(if p.pending_steps > 0 {
                        Color::Yellow
                    } else {
                        Color::Green
                    }),
                ),
            ]),
            Line::from(vec![
                Span::styled("Backup:  ", Style::default().fg(Color::Cyan)),
                Span::raw(
                    p.last_backup_at
                        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
                        .unwrap_or_else(|| "never".into()),
                ),
                Span::raw("   Verify: "),
                Span::styled(
                    match p.last_verify_ok {
                        Some(true) => "PASS",
                        Some(false) => "FAIL",
                        None => "-",
                    },
                    Style::default().fg(match p.last_verify_ok {
                        Some(true) => Color::Green,
                        Some(false) => Color::Red,
                        None => Color::DarkGray,
                    }),
                ),
            ]),
        ];

        if let Some(days) = p.cert_days_remaining {
            left_lines.push(Line::from(vec![
                Span::styled("TLS Cert:", Style::default().fg(Color::Cyan)),
                Span::styled(
                    format!(" {} days remaining", days),
                    Style::default().fg(if days < 30 {
                        Color::Yellow
                    } else {
                        Color::Green
                    }),
                ),
            ]));
        }

        if let Some(url) = &p.pgweb_url {
            left_lines.push(Line::from(vec![
                Span::styled("pgweb:   ", Style::default().fg(Color::Cyan)),
                Span::styled(url, Style::default().fg(Color::Magenta)),
            ]));
        }

        left_lines.push(Line::from(""));
        left_lines.push(Line::from(Span::styled(
            "Services:",
            Style::default().add_modifier(Modifier::BOLD),
        )));
        if p.services.is_empty() {
            left_lines.push(Line::from(Span::styled(
                "  (not deployed yet)",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            for svc in &p.services {
                let col = if svc.state == "running" && svc.health != "unhealthy" {
                    Color::Green
                } else {
                    Color::Red
                };
                left_lines.push(Line::from(vec![
                    Span::styled(format!("  ● {:<16}", svc.name), Style::default().fg(col)),
                    Span::raw(format!(
                        "{} {}",
                        svc.state,
                        if svc.health.is_empty() {
                            String::new()
                        } else {
                            format!("({})", svc.health)
                        }
                    )),
                ]));
            }
        }

        if !p.health_checks.is_empty() {
            left_lines.push(Line::from(""));
            left_lines.push(Line::from(Span::styled(
                "Health Checks:",
                Style::default().add_modifier(Modifier::BOLD),
            )));
            for hc in &p.health_checks {
                left_lines.push(Line::from(vec![
                    Span::styled(
                        if hc.ok { "  ✓ " } else { "  ✗ " },
                        Style::default().fg(if hc.ok { Color::Green } else { Color::Red }),
                    ),
                    Span::raw(format!("{} — {}", hc.name, hc.url)),
                ]));
            }
        }

        let left_card = Paragraph::new(left_lines)
            .block(Block::default().borders(Borders::ALL).title(" Status "))
            .wrap(Wrap { trim: false });
        frame.render_widget(left_card, cols[0]);

        // Right: Quick actions
        let actions = vec![
            Line::from(Span::styled(
                "Deploy & Config",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from("  [p] Plan Update (fetch & preview commits/env/steps)"),
            Line::from("  [u] Update (preview plan + build + zero-downtime rollout)"),
            Line::from("  [U] Force Rebuild Update (--no-cache)"),
            Line::from("  [A] Apply (.env & shared edge Caddy sync)"),
            Line::from("  [3] Edit .env (built-in schema editor)"),
            Line::from("  [R] Rollback to previous image tag"),
            Line::from(""),
            Line::from(Span::styled(
                "Data & Operations",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from("  [b] Backup (Postgres + volumes + off-site S3)"),
            Line::from("  [V] Verify latest DB backup in temp DB"),
            Line::from("  [S] Run pending deploy steps"),
            Line::from("  [C] Install TLS certificates from directory"),
            Line::from("  [P] Open / Close ephemeral pgweb"),
            Line::from("  [c] Reload shared edge Caddy"),
            Line::from("  [r] Refresh status"),
            Line::from("  [X] Remove project"),
        ];
        let right_card = Paragraph::new(actions)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Quick Actions "),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(right_card, cols[1]);
    }

    fn render_jobs(&self, frame: &mut Frame, area: Rect) {
        let rows: Vec<Row> = self
            .jobs
            .iter()
            .map(|j| {
                let status_style = match j.status {
                    JobStatus::Running => Style::default().fg(Color::Yellow),
                    JobStatus::Succeeded => Style::default().fg(Color::Green),
                    JobStatus::Failed => Style::default().fg(Color::Red),
                };
                Row::new(vec![
                    Cell::from(format!("#{}", j.id)),
                    Cell::from(j.action.clone()),
                    Cell::from(j.status.to_string()).style(status_style),
                    Cell::from(j.started_at.format("%Y-%m-%d %H:%M").to_string()),
                    Cell::from(j.summary.clone()),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(6),
                Constraint::Length(14),
                Constraint::Length(11),
                Constraint::Length(17),
                Constraint::Min(20),
            ],
        )
        .header(
            Row::new(vec!["ID", "Action", "Status", "Started (UTC)", "Summary"]).style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Job History (Enter=Inspect Log) "),
        )
        .row_highlight_style(Style::default().bg(Color::DarkGray));

        let mut ts = TableState::default();
        if !self.jobs.is_empty() {
            ts.select(Some(self.selected_job));
        }
        frame.render_stateful_widget(table, area, &mut ts);
    }

    fn render_ops(&self, frame: &mut Frame, area: Rect) {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);

        let bkp_items: Vec<ListItem> = if self.backups.is_empty() {
            vec![ListItem::new(Span::styled(
                "(no local backups yet — press [b] to run backup)",
                Style::default().fg(Color::DarkGray),
            ))]
        } else {
            self.backups
                .iter()
                .map(|b| {
                    ListItem::new(format!(
                        "{:<34} {:>8} KB  [{}]",
                        b.filename,
                        (b.size_bytes / 1024).max(1),
                        b.kind
                    ))
                })
                .collect()
        };
        let bkp_list = List::new(bkp_items)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Backups (Enter=Restore, V=Verify) "),
            )
            .highlight_style(Style::default().bg(Color::DarkGray))
            .highlight_symbol("▶ ");
        let mut ls = ListState::default();
        if !self.backups.is_empty() {
            ls.select(Some(self.selected_backup));
        }
        frame.render_stateful_widget(bkp_list, cols[0], &mut ls);

        let mut right_lines = vec![Line::from(Span::styled(
            "Rollback Tags:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ))];
        if self.rollback_tags.is_empty() {
            right_lines.push(Line::from("  (none yet)"));
        } else {
            for t in &self.rollback_tags {
                right_lines.push(Line::from(format!(
                    "  {} ({}){}",
                    t.tag,
                    t.created,
                    if t.current { " [current]" } else { "" }
                )));
            }
        }
        right_lines.push(Line::from(""));
        right_lines.push(Line::from(Span::styled(
            "Deploy Steps:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        if self.steps.is_empty() {
            right_lines.push(Line::from("  (no deploy/steps/*.jsonc)"));
        } else {
            for s in &self.steps {
                let mark = if s.applied_at.is_some() { "✓" } else { "○" };
                right_lines.push(Line::from(format!(
                    "  {} {} — {}",
                    mark, s.name, s.description
                )));
            }
        }
        right_lines.push(Line::from(""));
        right_lines.push(Line::from(Span::styled(
            "Recent Deployments:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        let deps = self
            .detail
            .as_ref()
            .map(|d| d.recent_deployments.as_slice())
            .unwrap_or(&[]);
        if deps.is_empty() {
            right_lines.push(Line::from("  (none yet)"));
        } else {
            for d in deps.iter().take(6) {
                let from_s = d
                    .from_sha
                    .as_deref()
                    .map(|s| s.chars().take(7).collect::<String>())
                    .unwrap_or_else(|| "none".into());
                let to_s: String = if d.action == "rollback" {
                    d.to_sha.clone()
                } else {
                    d.to_sha.chars().take(7).collect()
                };
                right_lines.push(Line::from(format!(
                    "  {}  {}  {} -> {}",
                    d.deployed_at.format("%m-%d %H:%M"),
                    d.action,
                    from_s,
                    to_s
                )));
            }
        }
        right_lines.push(Line::from(""));
        right_lines.push(Line::from(Span::styled(
            "Declared Tasks:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        for t in &self.tasks {
            right_lines.push(Line::from(format!("  {} — {}", t.name, t.description)));
        }

        let right_box = Paragraph::new(right_lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Rollback Tags, Steps & Tasks "),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(right_box, cols[1]);
    }

    fn render_footer(&self, frame: &mut Frame, area: Rect) {
        let hints = match self.tab {
            MainTab::Logs => {
                "Wheel/j/k/PgUp/PgDn:Scroll  G:Follow  g:Top  /:Search  w:Wrap  y:Copy(OSC52)  m:ToggleMouse  q:Quit"
            }
            MainTab::Env => {
                "j/k:Move  Enter:Edit/Cycle  g:GenSecret  v:Reveal  p:BulkPaste  s:Save&Diff  q:Quit"
            }
            MainTab::Radar => {
                "j/k:SelectCVE  r:ScanNow  m:Toggle503Maint  x:CancelKEVTimer  w:ToggleWebHUD  1-6:Tabs  q:Quit"
            }
            _ => "1-6:Tabs  [/]:SwitchProject  a:AddProject  u:Update  A:Apply  b:Backup  r:Refresh  q:Quit",
        };
        let p = Paragraph::new(vec![
            Line::from(Span::styled(
                &self.toast,
                Style::default().fg(Color::Yellow),
            )),
            Line::from(Span::styled(hints, Style::default().fg(Color::DarkGray))),
        ]);
        frame.render_widget(p, area);
    }

    fn render_confirm_modal(&self, frame: &mut Frame, area: Rect) {
        let Some(action) = &self.confirm else {
            return;
        };
        if let ConfirmAction::Update {
            project,
            force,
            plan: Some(plan),
        } = action
        {
            let mut lines = vec![
                Line::from(vec![
                    Span::styled(
                        format!(
                            "Update '{}'{}",
                            project,
                            if *force { " (--no-cache)" } else { "" }
                        ),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(
                        "   {} -> {} ({})",
                        plan.deployed_sha.as_deref().unwrap_or("none"),
                        plan.target_sha,
                        plan.target_ref
                    )),
                ]),
                Line::from(""),
            ];

            if plan.commits.is_empty() {
                lines.push(Line::from(Span::styled(
                    "Commits: already up to date with target.",
                    Style::default().fg(Color::Green),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    format!("Incoming Commits ({}):", plan.commits.len()),
                    Style::default().add_modifier(Modifier::BOLD),
                )));
                for c in plan.commits.iter().take(6) {
                    lines.push(Line::from(format!("  {}  {}", c.short_sha, c.subject)));
                }
                if plan.commits.len() > 6 {
                    lines.push(Line::from(Span::styled(
                        format!("  ... and {} more", plan.commits.len() - 6),
                        Style::default().fg(Color::DarkGray),
                    )));
                }
            }

            let mut flags = Vec::new();
            if plan.migrations_changed {
                flags.push("migrations");
            }
            if plan.compose_changed {
                flags.push("compose/Dockerfile");
            }
            if plan.caddy_changed {
                flags.push("Caddyfile");
            }
            if plan.manifest_changed {
                flags.push("deploy.jsonc");
            }
            if !flags.is_empty() {
                lines.push(Line::from(vec![
                    Span::styled("Changed: ", Style::default().fg(Color::Cyan)),
                    Span::raw(flags.join(", ")),
                ]));
            }

            if !plan.env_changes.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    ".env Changes:",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )));
                for ec in plan.env_changes.iter().take(5) {
                    let col = if ec.change == "missing_required" {
                        Color::Red
                    } else {
                        Color::Yellow
                    };
                    lines.push(Line::from(Span::styled(
                        format!("  [{}] {}", ec.change, ec.key),
                        Style::default().fg(col),
                    )));
                }
            }

            if !plan.env_validation_errors.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!(
                        "! {} .env validation error(s) — fix in [3:.env] before deploying!",
                        plan.env_validation_errors.len()
                    ),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )));
            }

            if !plan.pending_steps.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!("Pending Deploy Steps ({}):", plan.pending_steps.len()),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )));
                for s in plan.pending_steps.iter().take(4) {
                    let col = if s.has_replace_flag {
                        Color::Red
                    } else {
                        Color::White
                    };
                    lines.push(Line::from(Span::styled(
                        format!(
                            "  - {}{} — {}",
                            s.name,
                            if s.has_replace_flag {
                                " [replace=true]"
                            } else {
                                ""
                            },
                            s.description
                        ),
                        Style::default().fg(col),
                    )));
                }
            }

            for w in &plan.warnings {
                lines.push(Line::from(Span::styled(
                    format!("WARNING: {}", w),
                    Style::default().fg(Color::Yellow),
                )));
            }

            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "[y / Enter] Confirm Deploy    [n / Esc] Cancel",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            )));

            let popup = centered_rect(80, 72, area);
            frame.render_widget(Clear, popup);
            let p = Paragraph::new(lines)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Update Plan & Confirm ")
                        .border_style(Style::default().fg(Color::Yellow)),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(p, popup);
            return;
        }

        let msg = match action {
            ConfirmAction::Update { project, force, .. } => format!(
                "Deploy latest commits for '{}'{}?",
                project,
                if *force { " (--no-cache)" } else { "" }
            ),
            ConfirmAction::Apply { project } => {
                format!("Apply .env & reload shared edge Caddy for '{}'?", project)
            }
            ConfirmAction::Rollback { project, tag } => format!(
                "Rollback '{}' to tag {}?",
                project,
                tag.as_deref().unwrap_or("(previous)")
            ),
            ConfirmAction::Backup {
                project,
                volumes,
                offsite,
            } => format!(
                "Run backup for '{}' (volumes={}, offsite={})?",
                project, volumes, offsite
            ),
            ConfirmAction::Restore { project, filename } => format!(
                "RESTORE '{}' from '{}'? This replaces live data (a pre-restore safety backup will be taken first).",
                project, filename
            ),
            ConfirmAction::RemoveProject { project } => format!(
                "Remove '{}' from berth-deploy (stops Compose stack and removes Caddy route)?",
                project
            ),
            ConfirmAction::SetMaintenance { project, enabled } => {
                if *enabled {
                    format!(
                        "Enable Caddy 503 maintenance mode for '{}'? Public visitors will receive HTTP 503 while containers stay running.",
                        project
                    )
                } else {
                    format!(
                        "Disable Caddy 503 maintenance mode for '{}' and restore live traffic?",
                        project
                    )
                }
            }
        };
        let popup = centered_rect(65, 28, area);
        frame.render_widget(Clear, popup);
        let p = Paragraph::new(vec![
            Line::from(msg),
            Line::from(""),
            Line::from(Span::styled(
                "[y / Enter] Confirm    [n / Esc] Cancel",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            )),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm Action ")
                .border_style(Style::default().fg(Color::Yellow)),
        )
        .wrap(Wrap { trim: false });
        frame.render_widget(p, popup);
    }

    fn render_prompt_modal(&self, frame: &mut Frame, area: Rect) {
        let Some(pr) = &self.prompt else {
            return;
        };
        let (title, label, buf) = match pr {
            InputPrompt::CertDir { project, buffer } => (
                " Install TLS Certificates ",
                format!("Directory containing PEM cert + key for '{}':", project),
                buffer,
            ),
            InputPrompt::RunTask {
                project,
                task,
                buffer,
            } => (
                " Run Task ",
                format!("Args JSON for '{}' task '{}' (or empty):", project, task),
                buffer,
            ),
        };
        let popup = centered_rect(70, 28, area);
        frame.render_widget(Clear, popup);
        let p = Paragraph::new(vec![
            Line::from(label),
            Line::from(""),
            Line::from(format!("{}_", buf)),
            Line::from(""),
            Line::from(Span::styled(
                "[Enter] Submit   [Esc] Cancel",
                Style::default().fg(Color::DarkGray),
            )),
        ])
        .block(Block::default().borders(Borders::ALL).title(title))
        .wrap(Wrap { trim: false });
        frame.render_widget(p, popup);
    }
}

enum RefreshCmd {
    Light,
    Full {
        project: Option<String>,
        include_env: bool,
        select_project: Option<String>,
        notify_toast: bool,
    },
    ProjectOnly {
        project: String,
        include_env: bool,
    },
}

struct ProjectSnapshot {
    project: String,
    detail: Option<ProjectDetail>,
    env: Option<EnvSnapshot>,
    jobs: Option<Vec<JobRecord>>,
    backups: Option<Vec<BackupEntry>>,
    rollback_tags: Option<Vec<RollbackTagInfo>>,
    tasks: Option<Vec<TaskSummary>>,
    steps: Option<Vec<StepStatusEntry>>,
}

enum BgUpdate {
    Light {
        server_status: Option<ServerStatusInfo>,
        projects: Option<Vec<ProjectSummary>>,
        radar_reports: Option<Vec<RadarReport>>,
        radar_ui: Option<Option<RadarUiSessionInfo>>,
    },
    Full {
        server_status: Option<ServerStatusInfo>,
        projects: Option<Vec<ProjectSummary>>,
        radar_reports: Option<Vec<RadarReport>>,
        radar_ui: Option<Option<RadarUiSessionInfo>>,
        project_data: Option<ProjectSnapshot>,
        select_project: Option<String>,
        notify_toast: bool,
    },
    Project {
        project_data: ProjectSnapshot,
        radar_reports: Option<Vec<RadarReport>>,
        radar_ui: Option<Option<RadarUiSessionInfo>>,
    },
}

fn merge_refresh_cmd(current: RefreshCmd, next: RefreshCmd) -> RefreshCmd {
    match (current, next) {
        (
            RefreshCmd::Full {
                select_project: s1,
                notify_toast: n1,
                ..
            },
            RefreshCmd::Full {
                project,
                include_env,
                select_project: s2,
                notify_toast: n2,
            },
        ) => RefreshCmd::Full {
            project,
            include_env,
            select_project: s2.or(s1),
            notify_toast: n1 || n2,
        },
        (
            RefreshCmd::Full {
                project: p1,
                include_env: e1,
                select_project,
                notify_toast,
            },
            RefreshCmd::ProjectOnly {
                project: p2,
                include_env: e2,
            },
        ) => RefreshCmd::Full {
            project: Some(p2).or(p1),
            include_env: e1 || e2,
            select_project,
            notify_toast,
        },
        (full @ RefreshCmd::Full { .. }, RefreshCmd::Light) => full,
        (
            RefreshCmd::Light,
            RefreshCmd::ProjectOnly {
                project,
                include_env,
            },
        )
        | (
            RefreshCmd::ProjectOnly {
                project,
                include_env,
            },
            RefreshCmd::Light,
        ) => RefreshCmd::Full {
            project: Some(project),
            include_env,
            select_project: None,
            notify_toast: false,
        },
        (_, latest) => latest,
    }
}

async fn fetch_project_snapshot(
    rpc: &mut DaemonClient,
    project: String,
    include_env: bool,
) -> ProjectSnapshot {
    let detail = match rpc
        .call(RpcRequest::GetProject {
            project: project.clone(),
        })
        .await
    {
        Ok(RpcResponse::ProjectDetail(d)) => Some(*d),
        _ => None,
    };
    let env = if include_env {
        match rpc
            .call(RpcRequest::GetEnv {
                project: project.clone(),
            })
            .await
        {
            Ok(RpcResponse::EnvSnapshot(snap)) => Some(snap),
            _ => None,
        }
    } else {
        None
    };
    let jobs = match rpc
        .call(RpcRequest::ListJobs {
            project: Some(project.clone()),
            limit: 50,
        })
        .await
    {
        Ok(RpcResponse::Jobs(jobs)) => Some(jobs),
        _ => None,
    };
    let backups = match rpc
        .call(RpcRequest::ListBackups {
            project: project.clone(),
        })
        .await
    {
        Ok(RpcResponse::Backups(bkps)) => Some(bkps),
        _ => None,
    };
    let rollback_tags = match rpc
        .call(RpcRequest::ListRollbackTags {
            project: project.clone(),
        })
        .await
    {
        Ok(RpcResponse::RollbackTags(tags)) => Some(tags),
        _ => None,
    };
    let tasks = match rpc
        .call(RpcRequest::ListTasks {
            project: project.clone(),
        })
        .await
    {
        Ok(RpcResponse::Tasks(tasks)) => Some(tasks),
        _ => None,
    };
    let steps = match rpc
        .call(RpcRequest::ListSteps {
            project: project.clone(),
        })
        .await
    {
        Ok(RpcResponse::Steps(steps)) => Some(steps),
        _ => None,
    };

    ProjectSnapshot {
        project,
        detail,
        env,
        jobs,
        backups,
        rollback_tags,
        tasks,
        steps,
    }
}

fn spawn_refresh_worker(
    socket_path: PathBuf,
    mut cmd_rx: mpsc::UnboundedReceiver<RefreshCmd>,
    update_tx: mpsc::UnboundedSender<BgUpdate>,
) {
    tokio::spawn(async move {
        let mut bg_rpc: Option<DaemonClient> = DaemonClient::connect(&socket_path).await.ok();

        while let Some(mut cmd) = cmd_rx.recv().await {
            while let Ok(next) = cmd_rx.try_recv() {
                cmd = merge_refresh_cmd(cmd, next);
            }

            if bg_rpc.is_none() {
                bg_rpc = DaemonClient::connect(&socket_path).await.ok();
            }
            let Some(rpc) = bg_rpc.as_mut() else {
                continue;
            };

            let mut any_err = false;
            let update = match cmd {
                RefreshCmd::Light => {
                    let server_status = match rpc.call(RpcRequest::ServerStatus).await {
                        Ok(RpcResponse::ServerStatus(st)) => Some(st),
                        Err(_) => {
                            any_err = true;
                            None
                        }
                        _ => None,
                    };
                    let projects = match rpc.call(RpcRequest::ListProjects).await {
                        Ok(RpcResponse::Projects(p)) => Some(p),
                        Err(_) => {
                            any_err = true;
                            None
                        }
                        _ => None,
                    };
                    let radar_reports =
                        match rpc.call(RpcRequest::GetRadarStatus { project: None }).await {
                            Ok(RpcResponse::RadarStatus(r)) => Some(r),
                            _ => None,
                        };
                    let radar_ui = match rpc.call(RpcRequest::GetRadarUiStatus).await {
                        Ok(RpcResponse::RadarUiStatus(ui)) => Some(ui),
                        _ => None,
                    };
                    BgUpdate::Light {
                        server_status,
                        projects,
                        radar_reports,
                        radar_ui,
                    }
                }
                RefreshCmd::Full {
                    project,
                    include_env,
                    select_project,
                    notify_toast,
                } => {
                    let server_status = match rpc.call(RpcRequest::ServerStatus).await {
                        Ok(RpcResponse::ServerStatus(st)) => Some(st),
                        Err(_) => {
                            any_err = true;
                            None
                        }
                        _ => None,
                    };
                    let projects = match rpc.call(RpcRequest::ListProjects).await {
                        Ok(RpcResponse::Projects(p)) => Some(p),
                        Err(_) => {
                            any_err = true;
                            None
                        }
                        _ => None,
                    };
                    let target_project = select_project.clone().or(project).or_else(|| {
                        projects
                            .as_ref()
                            .and_then(|list| list.first().map(|p| p.name.clone()))
                    });
                    let project_data = match target_project {
                        Some(proj) => Some(fetch_project_snapshot(rpc, proj, include_env).await),
                        None => None,
                    };
                    let radar_reports =
                        match rpc.call(RpcRequest::GetRadarStatus { project: None }).await {
                            Ok(RpcResponse::RadarStatus(r)) => Some(r),
                            _ => None,
                        };
                    let radar_ui = match rpc.call(RpcRequest::GetRadarUiStatus).await {
                        Ok(RpcResponse::RadarUiStatus(ui)) => Some(ui),
                        _ => None,
                    };
                    BgUpdate::Full {
                        server_status,
                        projects,
                        radar_reports,
                        radar_ui,
                        project_data,
                        select_project,
                        notify_toast,
                    }
                }
                RefreshCmd::ProjectOnly {
                    project,
                    include_env,
                } => {
                    let project_data = fetch_project_snapshot(rpc, project, include_env).await;
                    let radar_reports =
                        match rpc.call(RpcRequest::GetRadarStatus { project: None }).await {
                            Ok(RpcResponse::RadarStatus(r)) => Some(r),
                            _ => None,
                        };
                    let radar_ui = match rpc.call(RpcRequest::GetRadarUiStatus).await {
                        Ok(RpcResponse::RadarUiStatus(ui)) => Some(ui),
                        _ => None,
                    };
                    BgUpdate::Project {
                        project_data,
                        radar_reports,
                        radar_ui,
                    }
                }
            };

            if any_err {
                bg_rpc = None;
            }
            if update_tx.send(update).is_err() {
                break;
            }
        }
    });
}

fn merge_radar_ui(existing: &mut Option<RadarUiSessionInfo>, incoming: Option<RadarUiSessionInfo>) {
    match (&existing, incoming) {
        (Some(prev), Some(mut next))
            if prev.port == next.port && prev.expires_at == next.expires_at =>
        {
            if next.launch_url.is_none() {
                next.launch_url = prev.launch_url.clone();
            }
            *existing = Some(next);
        }
        (_, next) => {
            *existing = next;
        }
    }
}

fn apply_project_snapshot(app: &mut AppState, snap: ProjectSnapshot) {
    if app.current_project_name().as_deref() != Some(snap.project.as_str()) {
        return;
    }
    if let Some(d) = snap.detail {
        app.detail = Some(d);
    }
    if !app.env_editor.dirty {
        if let Some(env) = snap.env {
            app.env_editor.load(env);
        }
    }
    if let Some(jobs) = snap.jobs {
        app.jobs = jobs;
        app.selected_job = app.selected_job.min(app.jobs.len().saturating_sub(1));
    }
    if let Some(bkps) = snap.backups {
        app.backups = bkps;
        app.selected_backup = app.selected_backup.min(app.backups.len().saturating_sub(1));
    }
    if let Some(tags) = snap.rollback_tags {
        app.rollback_tags = tags;
    }
    if let Some(tasks) = snap.tasks {
        app.tasks = tasks;
    }
    if let Some(steps) = snap.steps {
        app.steps = steps;
    }
}

fn apply_bg_update(app: &mut AppState, update: BgUpdate) {
    match update {
        BgUpdate::Light {
            server_status,
            projects,
            radar_reports,
            radar_ui,
        } => {
            if let Some(st) = server_status {
                app.server_status = Some(st);
            }
            if let Some(projs) = projects {
                app.projects = projs;
                if app.selected_project >= app.projects.len() {
                    app.selected_project = app.projects.len().saturating_sub(1);
                }
            }
            if let Some(reports) = radar_reports {
                app.radar_reports = reports;
            }
            if let Some(ui) = radar_ui {
                merge_radar_ui(&mut app.radar_ui, ui);
            }
        }
        BgUpdate::Full {
            server_status,
            projects,
            radar_reports,
            radar_ui,
            project_data,
            select_project,
            notify_toast,
        } => {
            if let Some(st) = server_status {
                app.server_status = Some(st);
            }
            if let Some(projs) = projects {
                app.projects = projs;
                if let Some(target_name) = select_project {
                    if let Some(idx) = app.projects.iter().position(|p| p.name == target_name) {
                        app.selected_project = idx;
                    }
                }
                if app.selected_project >= app.projects.len() {
                    app.selected_project = app.projects.len().saturating_sub(1);
                }
            }
            if app.projects.is_empty() {
                app.detail = None;
                app.jobs.clear();
                app.backups.clear();
            } else if let Some(snap) = project_data {
                apply_project_snapshot(app, snap);
            }
            if let Some(reports) = radar_reports {
                app.radar_reports = reports;
            }
            if let Some(ui) = radar_ui {
                merge_radar_ui(&mut app.radar_ui, ui);
            }
            if notify_toast {
                app.toast = "Refreshed status.".into();
            }
        }
        BgUpdate::Project {
            project_data,
            radar_reports,
            radar_ui,
        } => {
            apply_project_snapshot(app, project_data);
            if let Some(reports) = radar_reports {
                app.radar_reports = reports;
            }
            if let Some(ui) = radar_ui {
                merge_radar_ui(&mut app.radar_ui, ui);
            }
        }
    }
}

fn queue_full_refresh(
    refresh_tx: &mpsc::UnboundedSender<RefreshCmd>,
    app: &AppState,
    select_project: Option<String>,
    notify_toast: bool,
) {
    let _ = refresh_tx.send(RefreshCmd::Full {
        project: app.current_project_name(),
        include_env: !app.env_editor.dirty,
        select_project,
        notify_toast,
    });
}

fn queue_project_refresh(refresh_tx: &mpsc::UnboundedSender<RefreshCmd>, app: &AppState) {
    if let Some(project) = app.current_project_name() {
        let _ = refresh_tx.send(RefreshCmd::ProjectOnly {
            project,
            include_env: !app.env_editor.dirty,
        });
    }
}

/// Run the interactive Ratatui TUI connected to the daemon Unix socket.
pub async fn run_tui(socket_path: PathBuf) -> Result<()> {
    let mut rpc = DaemonClient::connect(&socket_path).await?;
    let mut ev_client = DaemonClient::connect(&socket_path).await?;
    let _ = ev_client.call(RpcRequest::SubscribeEvents).await;

    // Dedicated daemon event listener task so the main loop never stalls waiting on frames.
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<RpcEvent>();
    tokio::spawn(async move {
        while let Ok(Some(frame)) = ev_client.next_frame().await {
            if let ServerFrame::Event(ev) = frame {
                if ev_tx.send(ev).is_err() {
                    break;
                }
            }
        }
    });

    // Dedicated background refresh worker so periodic & on-demand status RPCs never block input.
    let (refresh_tx, refresh_rx) = mpsc::unbounded_channel::<RefreshCmd>();
    let (update_tx, mut update_rx) = mpsc::unbounded_channel::<BgUpdate>();
    spawn_refresh_worker(socket_path, refresh_rx, update_tx);

    // Install panic hook to restore terminal cleanly
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture);
        orig_hook(info);
    }));

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = AppState::default();
    queue_full_refresh(&refresh_tx, &app, None, false);

    let mut initial_reattach_done = false;
    let mut last_light_refresh = Instant::now();
    let mut last_countdown_tick = Instant::now();
    let mut mouse_enabled = true;
    let mut dirty = true;

    loop {
        if dirty {
            terminal.draw(|f| app.render(f))?;
            dirty = false;
        }
        if app.should_quit {
            break;
        }

        // Wait briefly for input, then drain every queued terminal event before redrawing once.
        if event::poll(Duration::from_millis(16))? {
            loop {
                match event::read()? {
                    Event::Key(key) => {
                        handle_key(&mut rpc, &refresh_tx, &mut app, key, &mut mouse_enabled).await;
                        dirty = true;
                    }
                    Event::Mouse(mouse) => {
                        if handle_mouse(&refresh_tx, &mut app, mouse) {
                            dirty = true;
                        }
                    }
                    Event::Resize(_, _) => {
                        dirty = true;
                    }
                    _ => {}
                }
                if app.should_quit || !event::poll(Duration::from_millis(0))? {
                    break;
                }
            }
        }

        // Drain any live daemon events immediately (non-blocking).
        while let Ok(ev) = ev_rx.try_recv() {
            match ev {
                RpcEvent::JobLogLine { job_id, line, .. } => {
                    if app.log_view.job_id == Some(job_id) {
                        app.log_view.push_line(line);
                        dirty = true;
                    }
                }
                RpcEvent::JobFinished {
                    job_id,
                    project,
                    status,
                    summary,
                } => {
                    if app.log_view.job_id == Some(job_id) {
                        app.log_view.finished = true;
                    }
                    app.toast = format!("Job #{} on '{}' {}: {}", job_id, project, status, summary);
                    queue_full_refresh(&refresh_tx, &app, None, false);
                    dirty = true;
                }
                RpcEvent::ProjectStatusUpdated(_) => {
                    queue_full_refresh(&refresh_tx, &app, None, false);
                }
            }
        }

        // Apply any completed background refresh snapshots.
        while let Ok(update) = update_rx.try_recv() {
            apply_bg_update(&mut app, update);
            dirty = true;

            // Auto-reattach once on initial load if selected project already has a running job.
            if !initial_reattach_done && !app.projects.is_empty() {
                initial_reattach_done = true;
                if let Some(p) = app.projects.get(app.selected_project).cloned() {
                    if let Some(jid) = p.running_job_id {
                        attach_job_log(&mut rpc, &mut app, jid).await;
                        app.tab = MainTab::Logs;
                        app.toast = format!("Reattached to running job #{} on '{}'", jid, p.name);
                        dirty = true;
                    }
                }
            }
        }

        // Queue a non-blocking background status poll every 5 seconds.
        if last_light_refresh.elapsed() >= Duration::from_secs(5) {
            last_light_refresh = Instant::now();
            let _ = refresh_tx.send(RefreshCmd::Light);
        }

        // Keep live KEV countdown timer ticking once per second when visible.
        if app.has_active_kev_countdown() && last_countdown_tick.elapsed() >= Duration::from_secs(1)
        {
            last_countdown_tick = Instant::now();
            dirty = true;
        }
    }

    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;
    Ok(())
}

async fn attach_job_log(rpc: &mut DaemonClient, app: &mut AppState, job_id: i64) {
    if let Ok(RpcResponse::JobLog { job, lines }) = rpc.call(RpcRequest::GetJobLog { job_id }).await
    {
        app.log_view.reset(
            format!("Job #{} ({} — {})", job.id, job.action, job.project),
            Some(job.id),
            job.status != JobStatus::Running,
        );
        app.log_view.set_lines(lines);
    }
}

fn handle_mouse(
    refresh_tx: &mpsc::UnboundedSender<RefreshCmd>,
    app: &mut AppState,
    mouse: MouseEvent,
) -> bool {
    match mouse.kind {
        MouseEventKind::ScrollUp => match app.tab {
            MainTab::Logs => {
                app.log_view.scroll_up(3);
                true
            }
            MainTab::Env => {
                app.env_editor.select_prev();
                true
            }
            MainTab::Jobs => {
                app.selected_job = app.selected_job.saturating_sub(1);
                true
            }
            MainTab::Ops => {
                app.selected_backup = app.selected_backup.saturating_sub(1);
                true
            }
            MainTab::Radar => {
                app.selected_advisory = app.selected_advisory.saturating_sub(1);
                true
            }
            _ => false,
        },
        MouseEventKind::ScrollDown => match app.tab {
            MainTab::Logs => {
                app.log_view.scroll_down(3);
                true
            }
            MainTab::Env => {
                app.env_editor.select_next();
                true
            }
            MainTab::Jobs if !app.jobs.is_empty() => {
                app.selected_job = (app.selected_job + 1).min(app.jobs.len() - 1);
                true
            }
            MainTab::Ops if !app.backups.is_empty() => {
                app.selected_backup = (app.selected_backup + 1).min(app.backups.len() - 1);
                true
            }
            MainTab::Radar => {
                let count = app
                    .current_project_name()
                    .and_then(|proj| app.radar_reports.iter().find(|r| r.project == proj))
                    .map(|r| r.advisories.len())
                    .unwrap_or(0);
                if count > 0 {
                    app.selected_advisory = (app.selected_advisory + 1).min(count - 1);
                    true
                } else {
                    false
                }
            }
            _ => false,
        },
        MouseEventKind::Down(crossterm::event::MouseButton::Left) => {
            let r = app.last_sidebar_rect;
            if mouse.column >= r.x
                && mouse.column < r.x + r.width
                && mouse.row > r.y
                && mouse.row < r.y + r.height.saturating_sub(1)
            {
                let idx = (mouse.row - r.y - 1) as usize;
                if idx < app.projects.len() && idx != app.selected_project {
                    app.selected_project = idx;
                    app.selected_advisory = 0;
                    app.env_editor.dirty = false;
                    queue_project_refresh(refresh_tx, app);
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

async fn handle_key(
    rpc: &mut DaemonClient,
    refresh_tx: &mpsc::UnboundedSender<RefreshCmd>,
    app: &mut AppState,
    key: KeyEvent,
    mouse_enabled: &mut bool,
) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }

    // 1. Onboard wizard modal
    if app.onboard.active {
        handle_onboard_key(rpc, refresh_tx, app, key).await;
        return;
    }

    // 2. Confirmation modal
    if let Some(action) = app.confirm.clone() {
        match key.code {
            KeyCode::Char('y') | KeyCode::Enter => {
                app.confirm = None;
                execute_confirmed_action(rpc, refresh_tx, app, action).await;
            }
            KeyCode::Char('n') | KeyCode::Esc => {
                app.confirm = None;
            }
            _ => {}
        }
        return;
    }

    // 3. Input prompt modal
    if let Some(prompt) = app.prompt.clone() {
        match key.code {
            KeyCode::Esc => {
                app.prompt = None;
            }
            KeyCode::Backspace => {
                if let Some(
                    InputPrompt::CertDir { buffer, .. } | InputPrompt::RunTask { buffer, .. },
                ) = app.prompt.as_mut()
                {
                    buffer.pop();
                }
            }
            KeyCode::Char(c) => {
                if let Some(
                    InputPrompt::CertDir { buffer, .. } | InputPrompt::RunTask { buffer, .. },
                ) = app.prompt.as_mut()
                {
                    buffer.push(c);
                }
            }
            KeyCode::Enter => {
                app.prompt = None;
                match prompt {
                    InputPrompt::CertDir { project, buffer } => {
                        start_job_and_watch(
                            rpc,
                            app,
                            RpcRequest::StartCertInstall {
                                project,
                                source_dir: buffer.trim().to_string(),
                            },
                        )
                        .await;
                    }
                    InputPrompt::RunTask {
                        project,
                        task,
                        buffer,
                    } => {
                        let args = serde_json::from_str(&buffer).unwrap_or_default();
                        start_job_and_watch(
                            rpc,
                            app,
                            RpcRequest::StartRunTask {
                                project,
                                task,
                                args,
                                flags: Default::default(),
                            },
                        )
                        .await;
                    }
                }
            }
            _ => {}
        }
        return;
    }

    // 4. .env Editor modals
    if app.tab == MainTab::Env && app.env_editor.modal != EnvModal::None {
        handle_env_modal_key(rpc, refresh_tx, app, key).await;
        return;
    }

    // 5. Log viewer search input
    if app.tab == MainTab::Logs && app.log_view.search_active {
        match key.code {
            KeyCode::Esc => {
                app.log_view.search_active = false;
                app.log_view.search_query.clear();
                app.log_view.recompute_matches();
            }
            KeyCode::Enter => {
                app.log_view.search_active = false;
                app.log_view.next_match();
            }
            KeyCode::Backspace => {
                app.log_view.search_query.pop();
                app.log_view.recompute_matches();
            }
            KeyCode::Char(c) => {
                app.log_view.search_query.push(c);
                app.log_view.recompute_matches();
            }
            _ => {}
        }
        return;
    }

    // 6. Global keys
    match key.code {
        KeyCode::Char('q') => {
            app.should_quit = true;
            return;
        }
        KeyCode::Char('1') => {
            app.tab = MainTab::Dashboard;
            return;
        }
        KeyCode::Char('2') => {
            app.tab = MainTab::Logs;
            return;
        }
        KeyCode::Char('3') => {
            app.tab = MainTab::Env;
            return;
        }
        KeyCode::Char('4') => {
            app.tab = MainTab::Jobs;
            return;
        }
        KeyCode::Char('5') => {
            app.tab = MainTab::Ops;
            return;
        }
        KeyCode::Char('6') => {
            app.tab = MainTab::Radar;
            return;
        }
        KeyCode::Char('[') => {
            if !app.projects.is_empty() {
                app.selected_project = if app.selected_project == 0 {
                    app.projects.len() - 1
                } else {
                    app.selected_project - 1
                };
                app.selected_advisory = 0;
                app.env_editor.dirty = false;
                queue_project_refresh(refresh_tx, app);
            }
            return;
        }
        KeyCode::Char(']') => {
            if !app.projects.is_empty() {
                app.selected_project = (app.selected_project + 1) % app.projects.len();
                app.selected_advisory = 0;
                app.env_editor.dirty = false;
                queue_project_refresh(refresh_tx, app);
            }
            return;
        }
        KeyCode::Char('a') => {
            app.onboard.open();
            return;
        }
        KeyCode::Char('r') if app.tab != MainTab::Env && app.tab != MainTab::Radar => {
            app.toast = "Refreshing status...".into();
            queue_full_refresh(refresh_tx, app, None, true);
            return;
        }
        _ => {}
    }

    // 7. Tab-specific keys
    match app.tab {
        MainTab::Logs => match key.code {
            KeyCode::Up | KeyCode::Char('k') => app.log_view.scroll_up(1),
            KeyCode::Down | KeyCode::Char('j') => app.log_view.scroll_down(1),
            KeyCode::PageUp => app
                .log_view
                .scroll_up(app.log_view.last_viewport_height.max(5)),
            KeyCode::PageDown => app
                .log_view
                .scroll_down(app.log_view.last_viewport_height.max(5)),
            KeyCode::Home | KeyCode::Char('g') => app.log_view.jump_top(),
            KeyCode::End | KeyCode::Char('G') => app.log_view.jump_bottom(),
            KeyCode::Char('w') => app.log_view.toggle_wrap(),
            KeyCode::Char('/') => {
                app.log_view.search_active = true;
            }
            KeyCode::Char('n') => app.log_view.next_match(),
            KeyCode::Char('N') => app.log_view.prev_match(),
            KeyCode::Char('y') => {
                let (seq, count) = app.log_view.osc52_copy_sequence();
                let mut out = io::stdout();
                let _ = out.write_all(seq.as_bytes());
                let _ = out.flush();
                app.toast = format!("Copied {} log line(s) to clipboard via OSC 52.", count);
            }
            KeyCode::Char('m') => {
                *mouse_enabled = !*mouse_enabled;
                app.log_view.mouse_captured = *mouse_enabled;
                if *mouse_enabled {
                    let _ = execute!(io::stdout(), EnableMouseCapture);
                    app.toast = "Mouse scroll enabled.".into();
                } else {
                    let _ = execute!(io::stdout(), DisableMouseCapture);
                    app.toast = "Mouse capture paused — drag to select text natively, press [m] to re-enable.".into();
                }
            }
            _ => {}
        },
        MainTab::Env => match key.code {
            KeyCode::Up | KeyCode::Char('k') => app.env_editor.select_prev(),
            KeyCode::Down | KeyCode::Char('j') => app.env_editor.select_next(),
            KeyCode::Enter | KeyCode::Char('e') | KeyCode::Char(' ') => {
                if let Some(msg) = app.env_editor.activate_selected() {
                    app.toast = msg;
                }
            }
            KeyCode::Char('g') => {
                if let Some(msg) = app.env_editor.generate_secret_for_selected() {
                    app.toast = msg;
                }
            }
            KeyCode::Char('v') => {
                app.env_editor.reveal_secrets = !app.env_editor.reveal_secrets;
            }
            KeyCode::Char('p') => {
                app.env_editor.modal = EnvModal::BulkPaste {
                    buffer: String::new(),
                };
            }
            KeyCode::Char('s') => {
                if let Some(proj) = app.current_project_name() {
                    let values = app.env_editor.to_values_map();
                    match rpc
                        .call(RpcRequest::DiffEnv {
                            project: proj,
                            values,
                        })
                        .await
                    {
                        Ok(RpcResponse::EnvDiff { diff, errors }) => {
                            app.env_editor.modal = EnvModal::ConfirmSave {
                                diff,
                                errors: errors
                                    .into_iter()
                                    .map(|e| format!("{}: {}", e.key, e.message))
                                    .collect(),
                            };
                        }
                        Err(e) => app.toast = format!("Diff failed: {}", e),
                        _ => {}
                    }
                }
            }
            _ => {}
        },
        MainTab::Jobs => match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                app.selected_job = app.selected_job.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if !app.jobs.is_empty() {
                    app.selected_job = (app.selected_job + 1).min(app.jobs.len() - 1);
                }
            }
            KeyCode::Enter => {
                if let Some(job) = app.jobs.get(app.selected_job) {
                    attach_job_log(rpc, app, job.id).await;
                    app.tab = MainTab::Logs;
                }
            }
            _ => {}
        },
        MainTab::Ops => match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                app.selected_backup = app.selected_backup.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if !app.backups.is_empty() {
                    app.selected_backup = (app.selected_backup + 1).min(app.backups.len() - 1);
                }
            }
            KeyCode::Enter => {
                if let (Some(proj), Some(bkp)) = (
                    app.current_project_name(),
                    app.backups.get(app.selected_backup),
                ) {
                    app.confirm = Some(ConfirmAction::Restore {
                        project: proj,
                        filename: bkp.filename.clone(),
                    });
                }
            }
            KeyCode::Char('V') => {
                if let Some(proj) = app.current_project_name() {
                    let bkp = app
                        .backups
                        .get(app.selected_backup)
                        .filter(|b| b.kind == "postgres")
                        .map(|b| b.filename.clone());
                    start_job_and_watch(
                        rpc,
                        app,
                        RpcRequest::StartVerify {
                            project: proj,
                            backup_file: bkp,
                        },
                    )
                    .await;
                }
            }
            _ => {}
        },
        MainTab::Dashboard => {
            let Some(proj) = app.current_project_name() else {
                return;
            };
            match key.code {
                KeyCode::Char('p') | KeyCode::Char('u') => {
                    open_update_plan_confirm(rpc, app, proj, false).await;
                }
                KeyCode::Char('U') => {
                    open_update_plan_confirm(rpc, app, proj, true).await;
                }
                KeyCode::Char('A') => {
                    app.confirm = Some(ConfirmAction::Apply { project: proj });
                }
                KeyCode::Char('R') => {
                    app.confirm = Some(ConfirmAction::Rollback {
                        project: proj,
                        tag: None,
                    });
                }
                KeyCode::Char('b') => {
                    app.confirm = Some(ConfirmAction::Backup {
                        project: proj,
                        volumes: true,
                        offsite: true,
                    });
                }
                KeyCode::Char('V') => {
                    start_job_and_watch(
                        rpc,
                        app,
                        RpcRequest::StartVerify {
                            project: proj,
                            backup_file: None,
                        },
                    )
                    .await;
                }
                KeyCode::Char('S') => {
                    start_job_and_watch(rpc, app, RpcRequest::StartRunSteps { project: proj })
                        .await;
                }
                KeyCode::Char('C') => {
                    app.prompt = Some(InputPrompt::CertDir {
                        project: proj,
                        buffer: "/tmp/certs".into(),
                    });
                }
                KeyCode::Char('P') => {
                    let active = app
                        .projects
                        .get(app.selected_project)
                        .and_then(|p| p.pgweb_url.as_ref())
                        .is_some();
                    if active {
                        match rpc.call(RpcRequest::StopPgweb { project: proj }).await {
                            Ok(RpcResponse::Ok { message }) => {
                                app.toast = message;
                                queue_full_refresh(refresh_tx, app, None, false);
                            }
                            Err(e) => app.toast = format!("pgweb stop failed: {}", e),
                            _ => {}
                        }
                    } else {
                        start_job_and_watch(
                            rpc,
                            app,
                            RpcRequest::StartPgweb {
                                project: proj,
                                ttl_minutes: Some(60),
                                no_backup: false,
                            },
                        )
                        .await;
                    }
                }
                KeyCode::Char('c') => match rpc.call(RpcRequest::ReloadEdgeCaddy).await {
                    Ok(RpcResponse::Ok { message }) => app.toast = message,
                    Err(e) => app.toast = format!("Caddy reload failed: {}", e),
                    _ => {}
                },
                KeyCode::Char('X') => {
                    app.confirm = Some(ConfirmAction::RemoveProject { project: proj });
                }
                _ => {}
            }
        }
        MainTab::Radar => {
            let Some(proj) = app.current_project_name() else {
                return;
            };
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    app.selected_advisory = app.selected_advisory.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let count = app
                        .radar_reports
                        .iter()
                        .find(|r| r.project == proj)
                        .map(|r| r.advisories.len())
                        .unwrap_or(0);
                    if count > 0 {
                        app.selected_advisory = (app.selected_advisory + 1).min(count - 1);
                    }
                }
                KeyCode::Char('r') => {
                    start_job_and_watch(
                        rpc,
                        app,
                        RpcRequest::StartRadarScan {
                            project: proj,
                            push_webhook: true,
                        },
                    )
                    .await;
                }
                KeyCode::Char('m') => {
                    let currently_maint = app
                        .projects
                        .get(app.selected_project)
                        .is_some_and(|p| p.maintenance_active);
                    app.confirm = Some(ConfirmAction::SetMaintenance {
                        project: proj,
                        enabled: !currently_maint,
                    });
                }
                KeyCode::Char('x') => {
                    match rpc
                        .call(RpcRequest::CancelMaintenanceGrace { project: proj })
                        .await
                    {
                        Ok(RpcResponse::Ok { message }) => {
                            app.toast = message;
                            queue_full_refresh(refresh_tx, app, None, false);
                        }
                        Err(e) => app.toast = format!("Cancel failed: {}", e),
                        _ => {}
                    }
                }
                KeyCode::Char('w') => {
                    if app.radar_ui.is_some() {
                        match rpc.call(RpcRequest::StopRadarUi).await {
                            Ok(RpcResponse::Ok { message }) => {
                                app.radar_ui = None;
                                app.toast = message;
                            }
                            Err(e) => app.toast = format!("Radar UI stop failed: {}", e),
                            _ => {}
                        }
                    } else {
                        match rpc
                            .call(RpcRequest::StartRadarUi {
                                ttl_minutes: Some(60),
                            })
                            .await
                        {
                            Ok(RpcResponse::RadarUiStatus(Some(info))) => {
                                let open = info.launch_url.as_deref().unwrap_or(&info.url);
                                app.toast =
                                    format!("Radar Web HUD: {}  |  {}", open, info.ssh_tunnel_hint);
                                app.radar_ui = Some(info);
                            }
                            Err(e) => app.toast = format!("Radar UI start failed: {}", e),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

async fn handle_env_modal_key(
    rpc: &mut DaemonClient,
    refresh_tx: &mpsc::UnboundedSender<RefreshCmd>,
    app: &mut AppState,
    key: KeyEvent,
) {
    match &mut app.env_editor.modal {
        EnvModal::EditValue { buffer, .. } => match key.code {
            KeyCode::Esc => app.env_editor.modal = EnvModal::None,
            KeyCode::Enter => app.env_editor.commit_edit_modal(),
            KeyCode::Backspace => {
                buffer.pop();
            }
            KeyCode::Char(c) => buffer.push(c),
            _ => {}
        },
        EnvModal::BulkPaste { buffer } => match key.code {
            KeyCode::Esc => app.env_editor.modal = EnvModal::None,
            KeyCode::Char('s') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                let n = app.env_editor.apply_bulk_paste();
                app.toast = format!("Applied {} variable(s) from bulk paste.", n);
            }
            KeyCode::Enter => {
                if buffer.ends_with('\n') || buffer.is_empty() {
                    let n = app.env_editor.apply_bulk_paste();
                    app.toast = format!("Applied {} variable(s) from bulk paste.", n);
                } else {
                    buffer.push('\n');
                }
            }
            KeyCode::Backspace => {
                buffer.pop();
            }
            KeyCode::Char(c) => buffer.push(c),
            _ => {}
        },
        EnvModal::ConfirmSave { .. } => match key.code {
            KeyCode::Esc | KeyCode::Char('n') => app.env_editor.modal = EnvModal::None,
            KeyCode::Enter | KeyCode::Char('y') => {
                app.env_editor.modal = EnvModal::None;
                if let Some(proj) = app.current_project_name() {
                    let values = app.env_editor.to_values_map();
                    match rpc
                        .call(RpcRequest::SaveEnv {
                            project: proj,
                            values,
                        })
                        .await
                    {
                        Ok(RpcResponse::EnvSaved { apply_needed, diff }) => {
                            app.env_editor.dirty = false;
                            app.toast = format!(
                                "Saved .env ({} change(s)).{}",
                                diff.len(),
                                if apply_needed {
                                    " Press [1] then [A] to Apply."
                                } else {
                                    ""
                                }
                            );
                            queue_full_refresh(refresh_tx, app, None, false);
                        }
                        Err(e) => app.toast = format!("Failed to save .env: {}", e),
                        _ => {}
                    }
                }
            }
            _ => {}
        },
        EnvModal::None => {}
    }
}

async fn handle_onboard_key(
    rpc: &mut DaemonClient,
    refresh_tx: &mpsc::UnboundedSender<RefreshCmd>,
    app: &mut AppState,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Esc => app.onboard.close(),
        KeyCode::Tab | KeyCode::Down => {
            app.onboard.field_idx = (app.onboard.field_idx + 1) % 4;
        }
        KeyCode::BackTab | KeyCode::Up => {
            app.onboard.field_idx = if app.onboard.field_idx == 0 {
                3
            } else {
                app.onboard.field_idx - 1
            };
        }
        KeyCode::Char(' ') if app.onboard.field_idx == 3 => {
            app.onboard.generate_deploy_key = !app.onboard.generate_deploy_key;
        }
        KeyCode::Backspace => {
            if let Some(s) = app.onboard.active_text_mut() {
                s.pop();
            }
            app.onboard.preflight = None;
        }
        KeyCode::Char(c) => {
            if let Some(s) = app.onboard.active_text_mut() {
                s.push(c);
            }
            app.onboard.preflight = None;
        }
        KeyCode::Enter => {
            if app.onboard.git_url.trim().is_empty() {
                app.toast = "Please enter a Git URL first.".into();
                return;
            }
            let branch = (!app.onboard.branch.trim().is_empty())
                .then(|| app.onboard.branch.trim().to_string());
            let name_override = (!app.onboard.name_override.trim().is_empty())
                .then(|| app.onboard.name_override.trim().to_string());

            if app
                .onboard
                .preflight
                .as_ref()
                .map(|p| p.ok)
                .unwrap_or(false)
            {
                // Step 2: actually add project and jump into .env editor
                match rpc
                    .call(RpcRequest::AddProject {
                        git_url: app.onboard.git_url.trim().to_string(),
                        branch,
                        name_override,
                        generate_deploy_key: app.onboard.generate_deploy_key,
                    })
                    .await
                {
                    Ok(RpcResponse::Ok { message }) => {
                        let new_name = app
                            .onboard
                            .preflight
                            .as_ref()
                            .and_then(|p| p.project_name.clone());
                        app.onboard.close();
                        app.toast = message;
                        queue_full_refresh(refresh_tx, app, new_name, false);
                        app.tab = MainTab::Env;
                    }
                    Err(e) => app.toast = format!("Add failed: {}", e),
                    _ => {}
                }
            } else {
                // Step 1: run preflight validation
                app.onboard.checking = true;
                let res = rpc
                    .call(RpcRequest::OnboardPreflight {
                        git_url: app.onboard.git_url.trim().to_string(),
                        branch,
                        name_override,
                        generate_deploy_key: app.onboard.generate_deploy_key,
                    })
                    .await;
                app.onboard.checking = false;
                match res {
                    Ok(RpcResponse::Preflight(pf)) => {
                        app.onboard.preflight = Some(pf);
                    }
                    Err(e) => app.toast = format!("Preflight error: {}", e),
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

async fn open_update_plan_confirm(
    rpc: &mut DaemonClient,
    app: &mut AppState,
    project: String,
    force: bool,
) {
    match rpc
        .call(RpcRequest::PlanUpdate {
            project: project.clone(),
            target_ref: None,
        })
        .await
    {
        Ok(RpcResponse::UpdatePlan(plan)) => {
            app.toast = format!(
                "Plan ready for '{}': {} commit(s), {} pending step(s).",
                project,
                plan.commits.len(),
                plan.pending_steps.len()
            );
            app.confirm = Some(ConfirmAction::Update {
                project,
                force,
                plan: Some(plan),
            });
        }
        Err(e) => {
            app.toast = format!("Plan failed ({}); falling back to plain confirm.", e);
            app.confirm = Some(ConfirmAction::Update {
                project,
                force,
                plan: None,
            });
        }
        _ => {}
    }
}

async fn execute_confirmed_action(
    rpc: &mut DaemonClient,
    refresh_tx: &mpsc::UnboundedSender<RefreshCmd>,
    app: &mut AppState,
    action: ConfirmAction,
) {
    match action {
        ConfirmAction::Update { project, force, .. } => {
            start_job_and_watch(
                rpc,
                app,
                RpcRequest::StartUpdate {
                    project,
                    force_rebuild: force,
                    target_ref: None,
                    skip_radar: false,
                },
            )
            .await;
        }
        ConfirmAction::Apply { project } => {
            start_job_and_watch(rpc, app, RpcRequest::StartApply { project }).await;
        }
        ConfirmAction::Rollback { project, tag } => {
            start_job_and_watch(
                rpc,
                app,
                RpcRequest::StartRollback {
                    project,
                    target_tag: tag,
                },
            )
            .await;
        }
        ConfirmAction::Backup {
            project,
            volumes,
            offsite,
        } => {
            start_job_and_watch(
                rpc,
                app,
                RpcRequest::StartBackup {
                    project,
                    include_volumes: volumes,
                    upload_offsite: offsite,
                },
            )
            .await;
        }
        ConfirmAction::Restore { project, filename } => {
            start_job_and_watch(
                rpc,
                app,
                RpcRequest::StartRestore {
                    project,
                    backup_file: filename,
                    skip_pre_backup: false,
                },
            )
            .await;
        }
        ConfirmAction::RemoveProject { project } => {
            match rpc
                .call(RpcRequest::RemoveProject {
                    project,
                    delete_files: false,
                })
                .await
            {
                Ok(RpcResponse::Ok { message }) => {
                    app.toast = message;
                    queue_full_refresh(refresh_tx, app, None, false);
                }
                Err(e) => app.toast = format!("Remove failed: {}", e),
                _ => {}
            }
        }
        ConfirmAction::SetMaintenance { project, enabled } => {
            match rpc
                .call(RpcRequest::SetMaintenance {
                    project,
                    enabled,
                    reason: enabled.then(|| "TUI operator maintenance".into()),
                })
                .await
            {
                Ok(RpcResponse::Ok { message }) => {
                    app.toast = message;
                    queue_full_refresh(refresh_tx, app, None, false);
                }
                Err(e) => app.toast = format!("Maintenance toggle failed: {}", e),
                _ => {}
            }
        }
    }
}

async fn start_job_and_watch(rpc: &mut DaemonClient, app: &mut AppState, req: RpcRequest) {
    match rpc.call(req).await {
        Ok(RpcResponse::JobStarted {
            job_id,
            project,
            action,
        }) => {
            app.log_view.reset(
                format!("Job #{} ({} — {})", job_id, action, project),
                Some(job_id),
                false,
            );
            app.tab = MainTab::Logs;
            app.toast = format!("Started job #{} ({} on '{}')", job_id, action, project);
        }
        Err(e) => {
            app.toast = format!("Error: {}", e);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn renders_full_tui_dashboard_and_tabs() {
        let mut app = AppState {
            server_status: Some(ServerStatusInfo {
                version: "0.1.0".into(),
                edge_caddy_running: true,
                edge_network: "berth_edge".into(),
                disk_used_percent: Some(42),
                project_count: 1,
                running_jobs: 0,
            }),
            ..Default::default()
        };
        app.projects.push(ProjectSummary {
            name: "template-start-v2".into(),
            git_url: "https://github.com/tofangstz/template-start-v2.git".into(),
            branch: "main".into(),
            current_sha: Some("abc1234".into()),
            deployed_sha: Some("abc1234".into()),
            last_deployed_at: None,
            incoming_commits: 2,
            dirty_git: false,
            env_apply_needed: false,
            env_errors: 0,
            pending_steps: 0,
            running_job_id: None,
            running_action: None,
            services: vec![ServiceStatus {
                name: "app".into(),
                state: "running".into(),
                health: "healthy".into(),
            }],
            health_checks: vec![],
            last_backup_at: None,
            last_verify_ok: Some(true),
            cert_days_remaining: Some(75),
            pgweb_url: None,
            radar_max_score: Some(9.4),
            radar_has_kev: true,
            maintenance_active: false,
        });
        app.radar_reports.push(RadarReport {
            project: "template-start-v2".into(),
            checked_at: chrono::Utc::now(),
            max_score: 9.4,
            has_kev: true,
            maintenance_active: false,
            maintenance_reason: None,
            maintenance_grace_until: Some(chrono::Utc::now() + chrono::Duration::minutes(15)),
            scanner_warnings: vec![],
            advisories: vec![berth_core::radar::RadarAdvisory {
                id: "CVE-2026-9999".into(),
                package: "openssl".into(),
                version: "3.1.0".into(),
                fixed_in: Some("3.1.4".into()),
                score: 9.4,
                severity: "CRITICAL".into(),
                kev: true,
                epss: Some(0.92),
                source: "image:app".into(),
                title: Some("Remote code execution".into()),
            }],
            ignored_count: 1,
            expired_ignores: vec![],
        });

        let backend = TestBackend::new(120, 32);
        let mut term = Terminal::new(backend).unwrap();
        for tab in [
            MainTab::Dashboard,
            MainTab::Logs,
            MainTab::Env,
            MainTab::Jobs,
            MainTab::Ops,
            MainTab::Radar,
        ] {
            app.tab = tab;
            term.draw(|f| app.render(f)).unwrap();
        }
        let buf = term.backend().buffer();
        let text: String = buf.content.iter().map(|c| c.symbol()).collect();
        assert!(text.contains("template-start-v2"));
        assert!(text.contains("Edge Caddy: UP"));
        assert!(text.contains("CVE-2026-9999"));
        assert!(text.contains("KEV AUTO-MAINTENANCE COUNTDOWN"));

        // Also render the Update Plan confirm modal
        app.tab = MainTab::Dashboard;
        app.confirm = Some(ConfirmAction::Update {
            project: "template-start-v2".into(),
            force: false,
            plan: Some(Box::new(UpdatePlan {
                project: "template-start-v2".into(),
                branch: "main".into(),
                deployed_sha: Some("abc1234".into()),
                current_sha: "abc1234".into(),
                target_sha: "def5678".into(),
                target_ref: "origin/main".into(),
                commits: vec![CommitInfo {
                    sha: "def567890".into(),
                    short_sha: "def5678".into(),
                    subject: "feat: add migration and seed step".into(),
                    author: "dev".into(),
                    date: "2026-12-02T20:00:00Z".into(),
                }],
                changed_files: vec!["drizzle/0002.sql".into()],
                migrations_changed: true,
                compose_changed: false,
                caddy_changed: false,
                manifest_changed: false,
                env_changes: vec![],
                env_validation_errors: vec![],
                pending_steps: vec![PlannedStep {
                    name: "20261202-2000-seed.jsonc".into(),
                    description: "Reload notes".into(),
                    has_replace_flag: true,
                    tasks: vec!["seed:notes".into()],
                }],
                warnings: vec!["one or more pending deploy steps use replace=true".into()],
            })),
        });
        term.draw(|f| app.render(f)).unwrap();
        let modal_text: String = term
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(modal_text.contains("Update Plan & Confirm"));
        assert!(modal_text.contains("replace=true"));
    }

    #[test]
    fn renders_clean_radar_empty_state_and_active_web_hud() {
        let mut app = AppState {
            tab: MainTab::Radar,
            ..Default::default()
        };
        app.projects.push(ProjectSummary {
            name: "hut-start".into(),
            git_url: "https://example.com/hut-start.git".into(),
            branch: "main".into(),
            current_sha: Some("f1ff327".into()),
            deployed_sha: Some("f1ff327".into()),
            last_deployed_at: None,
            incoming_commits: 0,
            dirty_git: false,
            env_apply_needed: false,
            env_errors: 0,
            pending_steps: 0,
            running_job_id: None,
            running_action: None,
            services: vec![],
            health_checks: vec![],
            last_backup_at: None,
            last_verify_ok: Some(true),
            cert_days_remaining: Some(133),
            pgweb_url: None,
            radar_max_score: Some(0.0),
            radar_has_kev: false,
            maintenance_active: false,
        });
        app.radar_reports.push(RadarReport {
            project: "hut-start".into(),
            checked_at: chrono::Utc::now(),
            max_score: 0.0,
            has_kev: false,
            maintenance_active: false,
            maintenance_reason: None,
            maintenance_grace_until: None,
            scanner_warnings: vec![],
            advisories: vec![],
            ignored_count: 0,
            expired_ignores: vec![],
        });
        app.radar_ui = Some(RadarUiSessionInfo {
            url: "http://127.0.0.1:18981".into(),
            port: 18981,
            launch_url: Some("http://127.0.0.1:18981/?token=secret".into()),
            ssh_tunnel_hint: "ssh -L 18981:127.0.0.1:18981 server".into(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(55),
        });

        let backend = TestBackend::new(120, 32);
        let mut term = Terminal::new(backend).unwrap();
        term.draw(|f| app.render(f)).unwrap();

        let text: String = term
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("All clear"));
        assert!(text.contains("no active high or critical production advisories."));
        assert!(text.contains("http://127.0.0.1:18981/?token=secret"));
        assert!(text.contains("ssh -L 18981:127.0.0.1:18981 server"));
    }

    #[test]
    fn merge_radar_ui_preserves_one_time_launch_url_for_same_session() {
        let expires = chrono::Utc::now() + chrono::Duration::minutes(50);
        let mut current = Some(RadarUiSessionInfo {
            url: "http://127.0.0.1:18981".into(),
            port: 18981,
            launch_url: Some("http://127.0.0.1:18981/?token=abc".into()),
            ssh_tunnel_hint: "ssh -L 18981:127.0.0.1:18981 server".into(),
            expires_at: expires,
        });
        let poll_update = Some(RadarUiSessionInfo {
            url: "http://127.0.0.1:18981".into(),
            port: 18981,
            launch_url: None,
            ssh_tunnel_hint: "ssh -L 18981:127.0.0.1:18981 server".into(),
            expires_at: expires,
        });
        merge_radar_ui(&mut current, poll_update);
        assert_eq!(
            current.as_ref().and_then(|u| u.launch_url.as_deref()),
            Some("http://127.0.0.1:18981/?token=abc")
        );
    }
}
