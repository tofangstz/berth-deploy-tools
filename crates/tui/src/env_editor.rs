use std::collections::BTreeMap;

use berth_core::envfile::{generate_hex_secret, mask_value, parse_env, EnvDiffEntry};
use berth_core::manifest::{EnvScope, EnvVarKind};
use berth_core::rpc::{EnvFieldView, EnvSnapshot};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum EnvModal {
    #[default]
    None,
    EditValue {
        key: String,
        buffer: String,
    },
    BulkPaste {
        buffer: String,
    },
    ConfirmSave {
        diff: Vec<EnvDiffEntry>,
        errors: Vec<String>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct EnvEditorState {
    pub project: String,
    pub storage_initialized: bool,
    pub apply_needed: bool,
    pub fields: Vec<EnvFieldView>,
    pub custom_values: BTreeMap<String, String>,
    pub selected: usize,
    pub reveal_secrets: bool,
    pub dirty: bool,
    pub modal: EnvModal,
}

impl EnvEditorState {
    pub fn load(&mut self, snap: EnvSnapshot) {
        self.project = snap.project;
        self.storage_initialized = snap.storage_initialized;
        self.apply_needed = snap.apply_needed;
        self.fields = snap.fields;
        self.custom_values = snap.custom_values;
        self.selected = self.selected.min(self.fields.len().saturating_sub(1));
        self.dirty = false;
        self.modal = EnvModal::None;
    }

    pub fn select_next(&mut self) {
        if !self.fields.is_empty() {
            self.selected = (self.selected + 1) % self.fields.len();
        }
    }

    pub fn select_prev(&mut self) {
        if !self.fields.is_empty() {
            self.selected = if self.selected == 0 {
                self.fields.len() - 1
            } else {
                self.selected - 1
            };
        }
    }

    pub fn selected_field(&self) -> Option<&EnvFieldView> {
        self.fields.get(self.selected)
    }

    /// Start editing or cycle enum value for the selected field. Returns an optional status message.
    pub fn activate_selected(&mut self) -> Option<String> {
        let field = self.fields.get_mut(self.selected)?;
        if field.locked {
            return Some(format!(
                "'{}' is locked (immutableAfterInit) because storage is already initialized",
                field.key
            ));
        }
        if field.kind == EnvVarKind::Derived {
            return Some(format!(
                "'{}' is derived automatically from other variables",
                field.key
            ));
        }
        if field.kind == EnvVarKind::Enum {
            if let Some(vals) = &field.values {
                if !vals.is_empty() {
                    let pos = vals.iter().position(|v| v == &field.value).unwrap_or(0);
                    field.value = vals[(pos + 1) % vals.len()].clone();
                    self.dirty = true;
                    return Some(format!("Set {} = {}", field.key, field.value));
                }
            }
        }
        self.modal = EnvModal::EditValue {
            key: field.key.clone(),
            buffer: field.value.clone(),
        };
        None
    }

    /// Regenerate a secret value for the currently selected field (`g`).
    pub fn generate_secret_for_selected(&mut self) -> Option<String> {
        let field = self.fields.get_mut(self.selected)?;
        if field.kind != EnvVarKind::Secret {
            return Some(format!("'{}' is not a secret field", field.key));
        }
        if field.locked {
            return Some(format!(
                "Refused: '{}' is immutableAfterInit and DB volume already exists",
                field.key
            ));
        }
        field.value = generate_hex_secret(field.bytes.unwrap_or(32));
        field.error = None;
        self.dirty = true;
        Some(format!("Generated new random secret for {}", field.key))
    }

    pub fn commit_edit_modal(&mut self) {
        if let EnvModal::EditValue { key, buffer } = std::mem::take(&mut self.modal) {
            if let Some(f) = self.fields.iter_mut().find(|f| f.key == key) {
                if f.value != buffer {
                    f.value = buffer;
                    f.error = None;
                    self.dirty = true;
                }
            }
        }
    }

    pub fn apply_bulk_paste(&mut self) -> usize {
        let mut updated = 0;
        if let EnvModal::BulkPaste { buffer } = std::mem::take(&mut self.modal) {
            let parsed = parse_env(&buffer);
            for (k, v) in parsed {
                if let Some(f) = self.fields.iter_mut().find(|f| f.key == k) {
                    if !f.locked && f.kind != EnvVarKind::Derived {
                        f.value = v;
                        f.error = None;
                        self.dirty = true;
                        updated += 1;
                    }
                } else {
                    self.custom_values.insert(k, v);
                    self.dirty = true;
                    updated += 1;
                }
            }
        }
        updated
    }

    pub fn to_values_map(&self) -> BTreeMap<String, String> {
        let mut map = self.custom_values.clone();
        for f in &self.fields {
            map.insert(f.key.clone(), f.value.clone());
        }
        map
    }

    pub fn render(&self, frame: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(6)])
            .split(area);

        // Field list
        let items: Vec<ListItem> = self
            .fields
            .iter()
            .map(|f| {
                let display_val = if f.sensitive && !self.reveal_secrets {
                    mask_value(&f.value)
                } else if f.value.is_empty() {
                    "(empty)".to_string()
                } else {
                    f.value.clone()
                };

                let mut badges = Vec::new();
                if f.error.is_some() {
                    badges.push(Span::styled(" [ERR]", Style::default().fg(Color::Red)));
                }
                if f.locked {
                    badges.push(Span::styled(
                        " [LOCKED]",
                        Style::default().fg(Color::Yellow),
                    ));
                }
                if f.kind == EnvVarKind::Derived {
                    badges.push(Span::styled(" [AUTO]", Style::default().fg(Color::Cyan)));
                }
                if f.scope == EnvScope::Script {
                    badges.push(Span::styled(
                        " [SCRIPT]",
                        Style::default().fg(Color::DarkGray),
                    ));
                }

                let mut spans = vec![
                    Span::styled(
                        format!("[{:8}] ", f.group),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(
                        format!("{:<26} ", f.key),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        display_val,
                        Style::default().fg(if f.error.is_some() {
                            Color::Red
                        } else if f.sensitive {
                            Color::Magenta
                        } else {
                            Color::Green
                        }),
                    ),
                ];
                spans.extend(badges);
                ListItem::new(Line::from(spans))
            })
            .collect();

        let title = format!(
            " .env Editor — {} {}{} ",
            self.project,
            if self.dirty { "[UNSAVED] " } else { "" },
            if self.apply_needed {
                "[APPLY NEEDED]"
            } else {
                ""
            }
        );
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title(title))
            .highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▶ ");

        let mut list_state = ListState::default();
        if !self.fields.is_empty() {
            list_state.select(Some(self.selected));
        }
        frame.render_stateful_widget(list, chunks[0], &mut list_state);

        // Inspector panel
        let detail_lines = if let Some(f) = self.selected_field() {
            let mut l = vec![
                Line::from(vec![
                    Span::styled("Key: ", Style::default().fg(Color::Cyan)),
                    Span::raw(&f.key),
                    Span::raw("   "),
                    Span::styled("Kind: ", Style::default().fg(Color::Cyan)),
                    Span::raw(format!("{:?}", f.kind)),
                    Span::raw("   "),
                    Span::styled("Scope: ", Style::default().fg(Color::Cyan)),
                    Span::raw(format!("{:?}", f.scope)),
                ]),
                Line::from(
                    f.description
                        .clone()
                        .unwrap_or_else(|| "No description".into()),
                ),
            ];
            if let Some(err) = &f.error {
                l.push(Line::from(Span::styled(
                    format!("Validation error: {}", err),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )));
            } else {
                l.push(Line::from(Span::styled(
                    "Keys: Enter=Edit/Cycle  g=Generate Secret  v=Reveal  p=Bulk Paste  s=Save & Diff",
                    Style::default().fg(Color::DarkGray),
                )));
            }
            l
        } else {
            vec![Line::from(
                "No .env schema fields declared in deploy.jsonc.",
            )]
        };

        let inspector = Paragraph::new(detail_lines)
            .block(Block::default().borders(Borders::ALL).title(" Field Info "))
            .wrap(Wrap { trim: false });
        frame.render_widget(inspector, chunks[1]);

        // Modals
        match &self.modal {
            EnvModal::None => {}
            EnvModal::EditValue { key, buffer } => {
                let popup = centered_rect(70, 30, area);
                frame.render_widget(Clear, popup);
                let p = Paragraph::new(vec![
                    Line::from(Span::styled(
                        format!("Edit {}", key),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Line::from(""),
                    Line::from(format!("{}_", buffer)),
                    Line::from(""),
                    Line::from(Span::styled(
                        "Enter=Confirm  Esc=Cancel",
                        Style::default().fg(Color::DarkGray),
                    )),
                ])
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Edit Variable "),
                )
                .wrap(Wrap { trim: false });
                frame.render_widget(p, popup);
            }
            EnvModal::BulkPaste { buffer } => {
                let popup = centered_rect(80, 60, area);
                frame.render_widget(Clear, popup);
                let mut lines = vec![
                    Line::from(Span::styled(
                        "Paste KEY=VALUE lines below (Ctrl+S or Enter on empty line to apply, Esc to cancel):",
                        Style::default().fg(Color::Cyan),
                    )),
                    Line::from(""),
                ];
                for l in buffer.lines() {
                    lines.push(Line::from(l.to_string()));
                }
                lines.push(Line::from("_"));
                let p = Paragraph::new(lines)
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title(" Bulk Paste .env "),
                    )
                    .wrap(Wrap { trim: false });
                frame.render_widget(p, popup);
            }
            EnvModal::ConfirmSave { diff, errors } => {
                let popup = centered_rect(80, 65, area);
                frame.render_widget(Clear, popup);
                let mut lines = Vec::new();
                if diff.is_empty() {
                    lines.push(Line::from("No changes detected."));
                } else {
                    lines.push(Line::from(Span::styled(
                        format!("{} change(s) to write atomically to .env:", diff.len()),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )));
                    for d in diff {
                        lines.push(Line::from(format!(
                            "  {} : {} -> {}",
                            d.key,
                            d.old_display.as_deref().unwrap_or("(unset)"),
                            d.new_display.as_deref().unwrap_or("(unset)")
                        )));
                    }
                }
                if !errors.is_empty() {
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        "Validation warnings (you can still save, but deploy requires fixing):",
                        Style::default().fg(Color::Yellow),
                    )));
                    for e in errors {
                        lines.push(Line::from(Span::styled(
                            format!("  ! {}", e),
                            Style::default().fg(Color::Red),
                        )));
                    }
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "[Enter/y] Save .env   [Esc/n] Cancel",
                    Style::default().fg(Color::Green),
                )));
                let p = Paragraph::new(lines)
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title(" Confirm .env Save "),
                    )
                    .wrap(Wrap { trim: false });
                frame.render_widget(p, popup);
            }
        }
    }
}

pub fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(v[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn cycles_enum_and_blocks_locked_secret_regen() {
        let mut ed = EnvEditorState::default();
        ed.load(EnvSnapshot {
            project: "demo".into(),
            storage_initialized: true,
            apply_needed: false,
            fields: vec![
                EnvFieldView {
                    key: "TLS_MODE".into(),
                    value: "auto".into(),
                    kind: EnvVarKind::Enum,
                    scope: EnvScope::Stack,
                    group: "Core".into(),
                    description: Some("TLS mode".into()),
                    default: Some("auto".into()),
                    values: Some(vec!["auto".into(), "files".into()]),
                    bytes: None,
                    immutable_after_init: false,
                    sensitive: false,
                    locked: false,
                    error: None,
                },
                EnvFieldView {
                    key: "POSTGRES_PASSWORD".into(),
                    value: "oldsecretvalue1234".into(),
                    kind: EnvVarKind::Secret,
                    scope: EnvScope::Stack,
                    group: "Database".into(),
                    description: None,
                    default: None,
                    values: None,
                    bytes: Some(16),
                    immutable_after_init: true,
                    sensitive: true,
                    locked: true,
                    error: None,
                },
            ],
            custom_values: BTreeMap::new(),
        });

        ed.activate_selected();
        assert_eq!(ed.fields[0].value, "files");
        assert!(ed.dirty);

        ed.select_next();
        let msg = ed.generate_secret_for_selected().unwrap();
        assert!(msg.contains("Refused"));
        assert_eq!(ed.fields[1].value, "oldsecretvalue1234");

        let backend = TestBackend::new(100, 20);
        let mut term = Terminal::new(backend).unwrap();
        term.draw(|f| ed.render(f, f.area())).unwrap();
    }
}
