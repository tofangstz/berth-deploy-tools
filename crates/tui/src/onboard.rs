use berth_core::rpc::PreflightResult;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

use crate::env_editor::centered_rect;

#[derive(Debug, Clone, Default)]
pub struct OnboardWizardState {
    pub active: bool,
    pub field_idx: usize, // 0=git_url, 1=branch, 2=name_override, 3=generate_deploy_key
    pub git_url: String,
    pub branch: String,
    pub name_override: String,
    pub generate_deploy_key: bool,
    pub checking: bool,
    pub preflight: Option<PreflightResult>,
}

impl OnboardWizardState {
    pub fn open(&mut self) {
        *self = Self {
            active: true,
            ..Default::default()
        };
    }

    pub fn close(&mut self) {
        self.active = false;
    }

    pub fn active_text_mut(&mut self) -> Option<&mut String> {
        match self.field_idx {
            0 => Some(&mut self.git_url),
            1 => Some(&mut self.branch),
            2 => Some(&mut self.name_override),
            _ => None,
        }
    }

    pub fn render(&self, frame: &mut Frame, area: Rect) {
        if !self.active {
            return;
        }
        let popup = centered_rect(80, 70, area);
        frame.render_widget(Clear, popup);

        let mark = |idx: usize| if self.field_idx == idx { "▶ " } else { "  " };
        let mut lines = vec![
            Line::from(Span::styled(
                "Add Compatible Docker Compose Project (must contain deploy.jsonc)",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(format!("{}Git URL:        {}", mark(0), self.git_url)),
            Line::from(format!(
                "{}Branch (opt):   {}",
                mark(1),
                if self.branch.is_empty() {
                    "(manifest default)"
                } else {
                    &self.branch
                }
            )),
            Line::from(format!(
                "{}Name (opt):     {}",
                mark(2),
                if self.name_override.is_empty() {
                    "(manifest name)"
                } else {
                    &self.name_override
                }
            )),
            Line::from(format!(
                "{}SSH Deploy Key: [{}] (press Space to toggle for private repos)",
                mark(3),
                if self.generate_deploy_key { "x" } else { " " }
            )),
            Line::from(""),
        ];

        if self.checking {
            lines.push(Line::from(Span::styled(
                "Cloning and running preflight validation (deploy.jsonc + steps + compose)...",
                Style::default().fg(Color::Yellow),
            )));
        } else if let Some(pf) = &self.preflight {
            if let Some(pubk) = &pf.deploy_key_pub {
                lines.push(Line::from(Span::styled(
                    "Generated SSH Deploy Key (add as read-only Deploy Key in GitHub):",
                    Style::default().fg(Color::Cyan),
                )));
                lines.push(Line::from(pubk.clone()));
                lines.push(Line::from(""));
            }
            if pf.ok {
                lines.push(Line::from(Span::styled(
                    format!(
                        "PREFLIGHT PASSED: '{}' (branch {}) is compatible!",
                        pf.project_name.as_deref().unwrap_or("?"),
                        pf.branch.as_deref().unwrap_or("main")
                    ),
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(
                    "Press [Enter] to register project & open .env editor.",
                ));
            } else {
                lines.push(Line::from(Span::styled(
                    "PREFLIGHT FAILED:",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )));
                for issue in &pf.issues {
                    lines.push(Line::from(Span::styled(
                        format!("  - {}", issue),
                        Style::default().fg(Color::Red),
                    )));
                }
                lines.push(Line::from(
                    "Fix above (or add deploy key) and press [Enter] to retry preflight.",
                ));
            }
        } else {
            lines.push(Line::from(Span::styled(
                "Tab/Up/Down: switch field   Enter: run preflight validation   Esc: cancel",
                Style::default().fg(Color::DarkGray),
            )));
        }

        let p = Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Onboard Project ")
                    .border_style(Style::default().fg(Color::Cyan)),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(p, popup);
    }
}
