use base64::Engine;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Wrap,
};
use ratatui::Frame;

/// Smooth, native Ratatui log viewer with auto-follow pause/resume, search, wrap,
/// mouse-capture toggle, and OSC 52 SSH clipboard copy.
#[derive(Debug, Clone)]
pub struct LogViewerState {
    pub title: String,
    pub job_id: Option<i64>,
    pub lines: Vec<String>,
    pub scroll_y: usize,
    pub scroll_x: usize,
    pub follow_tail: bool,
    pub wrap: bool,
    pub mouse_captured: bool,
    pub search_active: bool,
    pub search_query: String,
    pub search_matches: Vec<usize>,
    pub search_cursor: usize,
    pub last_viewport_height: usize,
    pub finished: bool,
}

impl Default for LogViewerState {
    fn default() -> Self {
        Self {
            title: "Logs".into(),
            job_id: None,
            lines: Vec::new(),
            scroll_y: 0,
            scroll_x: 0,
            follow_tail: true,
            wrap: true,
            mouse_captured: true,
            search_active: false,
            search_query: String::new(),
            search_matches: Vec::new(),
            search_cursor: 0,
            last_viewport_height: 20,
            finished: false,
        }
    }
}

impl LogViewerState {
    pub fn reset(&mut self, title: String, job_id: Option<i64>, finished: bool) {
        self.title = title;
        self.job_id = job_id;
        self.lines.clear();
        self.scroll_y = 0;
        self.scroll_x = 0;
        self.follow_tail = true;
        self.finished = finished;
        self.recompute_matches();
    }

    pub fn set_lines(&mut self, lines: Vec<String>) {
        self.lines = lines;
        self.recompute_matches();
        if self.follow_tail {
            self.snap_to_bottom();
        }
    }

    pub fn push_line(&mut self, line: String) {
        let idx = self.lines.len();
        if !self.search_query.is_empty()
            && line
                .to_ascii_lowercase()
                .contains(&self.search_query.to_ascii_lowercase())
        {
            self.search_matches.push(idx);
        }
        self.lines.push(line);
        if self.follow_tail {
            self.snap_to_bottom();
        }
    }

    pub fn max_scroll(&self) -> usize {
        self.lines
            .len()
            .saturating_sub(self.last_viewport_height.max(1))
    }

    pub fn snap_to_bottom(&mut self) {
        self.scroll_y = self.max_scroll();
        self.follow_tail = true;
    }

    pub fn scroll_up(&mut self, amount: usize) {
        self.scroll_y = self.scroll_y.saturating_sub(amount);
        self.follow_tail = false;
    }

    pub fn scroll_down(&mut self, amount: usize) {
        let max = self.max_scroll();
        self.scroll_y = (self.scroll_y + amount).min(max);
        if self.scroll_y >= max {
            self.follow_tail = true;
        }
    }

    pub fn jump_top(&mut self) {
        self.scroll_y = 0;
        self.follow_tail = false;
    }

    pub fn jump_bottom(&mut self) {
        self.snap_to_bottom();
    }

    pub fn toggle_wrap(&mut self) {
        self.wrap = !self.wrap;
        if self.wrap {
            self.scroll_x = 0;
        }
    }

    pub fn recompute_matches(&mut self) {
        self.search_matches.clear();
        self.search_cursor = 0;
        if self.search_query.is_empty() {
            return;
        }
        let needle = self.search_query.to_ascii_lowercase();
        for (i, line) in self.lines.iter().enumerate() {
            if line.to_ascii_lowercase().contains(&needle) {
                self.search_matches.push(i);
            }
        }
    }

    pub fn next_match(&mut self) {
        if self.search_matches.is_empty() {
            return;
        }
        self.search_cursor = (self.search_cursor + 1) % self.search_matches.len();
        self.scroll_y = self.search_matches[self.search_cursor];
        self.follow_tail = false;
    }

    pub fn prev_match(&mut self) {
        if self.search_matches.is_empty() {
            return;
        }
        if self.search_cursor == 0 {
            self.search_cursor = self.search_matches.len() - 1;
        } else {
            self.search_cursor -= 1;
        }
        self.scroll_y = self.search_matches[self.search_cursor];
        self.follow_tail = false;
    }

    /// Build an OSC 52 escape sequence copying visible lines (or full buffer if short) to the SSH client clipboard.
    pub fn osc52_copy_sequence(&self) -> (String, usize) {
        let slice = if self.lines.len() <= 500 {
            &self.lines[..]
        } else {
            let start = self.scroll_y.min(self.lines.len());
            let end = (start + self.last_viewport_height.max(40)).min(self.lines.len());
            &self.lines[start..end]
        };
        let joined = slice.join("\n");
        let b64 = base64::engine::general_purpose::STANDARD.encode(joined.as_bytes());
        (format!("\x1b]52;c;{}\x07", b64), slice.len())
    }

    pub fn render(&mut self, frame: &mut Frame, area: Rect) {
        let inner_h = area.height.saturating_sub(2) as usize;
        self.last_viewport_height = inner_h.max(1);
        if self.follow_tail {
            self.scroll_y = self.max_scroll();
        } else {
            self.scroll_y = self.scroll_y.min(self.max_scroll());
        }

        let follow_tag = if self.follow_tail { "FOLLOW" } else { "PAUSED" };
        let mouse_tag = if self.mouse_captured {
            "MOUSE:ON"
        } else {
            "MOUSE:OFF(select)"
        };
        let wrap_tag = if self.wrap { "WRAP" } else { "NOWRAP" };
        let search_tag = if self.search_active {
            format!(
                " /{}_ ({} hits)",
                self.search_query,
                self.search_matches.len()
            )
        } else if !self.search_query.is_empty() {
            format!(
                " /{} ({} hits)",
                self.search_query,
                self.search_matches.len()
            )
        } else {
            String::new()
        };

        let title = format!(
            " {} [{}] [{}] [{}] ({}/{}){} ",
            self.title,
            follow_tag,
            mouse_tag,
            wrap_tag,
            (self.scroll_y + inner_h).min(self.lines.len()),
            self.lines.len(),
            search_tag
        );

        let needle = self.search_query.to_ascii_lowercase();
        let start = self.scroll_y.min(self.lines.len());
        let end = (start + inner_h + 2).min(self.lines.len());

        let styled_lines: Vec<Line> = if self.lines.is_empty() {
            vec![Line::from(Span::styled(
                "No log lines yet. Trigger an action or pick a job from the Jobs tab.",
                Style::default().fg(Color::DarkGray),
            ))]
        } else {
            self.lines[start..end]
                .iter()
                .map(|raw| style_log_line(raw, &needle))
                .collect()
        };

        let block = Block::default()
            .borders(Borders::ALL)
            .title(title)
            .border_style(Style::default().fg(if self.follow_tail {
                Color::Cyan
            } else {
                Color::Yellow
            }));

        let mut para = Paragraph::new(styled_lines).block(block);
        if self.wrap {
            para = para.wrap(Wrap { trim: false });
        } else {
            para = para.scroll((0, self.scroll_x as u16));
        }

        frame.render_widget(para, area);

        let mut sb_state = ScrollbarState::new(self.lines.len().max(1)).position(self.scroll_y);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight),
            area,
            &mut sb_state,
        );
    }
}

fn style_log_line(raw: &str, needle_lower: &str) -> Line<'static> {
    let lower = raw.to_ascii_lowercase();
    let is_match = !needle_lower.is_empty() && lower.contains(needle_lower);
    let base_style = if is_match {
        Style::default()
            .fg(Color::Black)
            .bg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else if raw.contains("FAILED:") || lower.contains("error") {
        Style::default().fg(Color::Red)
    } else if raw.contains("SUCCEEDED:") {
        Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD)
    } else if raw.contains("=== ") {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else if raw.contains("WARNING:") || raw.contains("HINT:") {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Gray)
    };
    Line::from(Span::styled(raw.to_string(), base_style))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn follow_tail_pauses_on_scroll_up_and_resumes_at_bottom() {
        let mut lv = LogViewerState {
            last_viewport_height: 5,
            ..Default::default()
        };
        for i in 0..20 {
            lv.push_line(format!("line {}", i));
        }
        assert!(lv.follow_tail);
        assert_eq!(lv.scroll_y, 15);

        // User scrolls up -> follow pauses
        lv.scroll_up(3);
        assert!(!lv.follow_tail);
        assert_eq!(lv.scroll_y, 12);

        // New line arrives -> viewport stays put!
        lv.push_line("line 20".into());
        assert_eq!(lv.scroll_y, 12);
        assert!(!lv.follow_tail);

        // Scroll back to bottom -> follow resumes
        lv.scroll_down(10);
        assert!(lv.follow_tail);
        assert_eq!(lv.scroll_y, 16);
    }

    #[test]
    fn renders_cleanly_in_test_backend() {
        let mut lv = LogViewerState::default();
        lv.reset("Deploy #1".into(), Some(1), false);
        lv.push_line("[12:00:00] === Building images ===".into());
        lv.push_line("[12:00:01] SUCCEEDED: deployed abc1234".into());

        let backend = TestBackend::new(80, 12);
        let mut term = Terminal::new(backend).unwrap();
        term.draw(|f| lv.render(f, f.area())).unwrap();

        let buf = term.backend().buffer();
        let content: String = buf.content.iter().map(|c| c.symbol()).collect();
        assert!(content.contains("Deploy #1"));
        assert!(content.contains("FOLLOW"));
        assert!(content.contains("SUCCEEDED"));
    }
}
