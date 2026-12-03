//! Drawing the interface from [`App`]: quiet, the terminal's own colours, one accent (the
//! selection and the one thing that matters on a screen), NO_COLOR respected. Two panes when
//! the terminal is wide, one when it is narrow, a plain notice when it is too small.

use std::time::Instant;

use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap},
};

use super::state::{App, Focus, Overlay, Shown, timeline};

/// The colours: the terminal's own, plus one accent, or none at all with NO_COLOR.
#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub color: bool,
}

impl Theme {
    /// From the environment: `NO_COLOR` set (to anything) turns colour off.
    pub fn from_env() -> Self {
        Self {
            color: std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
        }
    }

    /// The one accent: ANSI yellow, which terminals draw dark enough on a light background and
    /// bright enough on a dark one. Bold without colour.
    fn accent(self) -> Style {
        if self.color {
            Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }

    /// The selected row: reversed, so it shows on any background.
    fn selected(self) -> Style {
        Style::new().add_modifier(Modifier::REVERSED)
    }

    fn dim(self) -> Style {
        if self.color {
            Style::new().fg(Color::DarkGray)
        } else {
            Style::new().add_modifier(Modifier::DIM)
        }
    }

    fn error(self) -> Style {
        if self.color {
            Style::new().fg(Color::Red)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }
}

/// The smallest terminal the interface draws in.
pub const MIN_WIDTH: u16 = 40;
pub const MIN_HEIGHT: u16 = 10;
/// From this width on, the list and the item side by side.
const TWO_PANES: u16 = 90;

pub fn draw(frame: &mut Frame, app: &App, theme: Theme, now: Instant) {
    let area = frame.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let text = Paragraph::new("Make the terminal larger (40 × 10 at least).")
            .wrap(Wrap { trim: true })
            .alignment(Alignment::Center);
        frame.render_widget(text, area);
        return;
    }
    if app.unlock.is_some() {
        unlock_screen(frame, app, theme, area);
        return;
    }
    let [top, body, footer] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .areas(area);
    header(frame, app, theme, top);
    if area.width >= TWO_PANES {
        let [left, right] =
            Layout::horizontal([Constraint::Percentage(42), Constraint::Percentage(58)])
                .areas(body);
        list(frame, app, theme, left);
        item(frame, app, theme, right, now);
    } else if app.focus == Focus::Item && app.shown.is_some() {
        item(frame, app, theme, body, now);
    } else {
        list(frame, app, theme, body);
    }
    footer_line(frame, app, theme, footer, now);
    match &app.overlay {
        Some(Overlay::Help) => help(frame, theme, area),
        Some(Overlay::Generator(generator)) => {
            let rect = centered(area, 64, 9);
            frame.render_widget(Clear, rect);
            let kind = if generator.words {
                format!("{} words", generator.word_count)
            } else {
                format!(
                    "{} characters{}",
                    generator.length,
                    if generator.symbols { ", symbols" } else { "" }
                )
            };
            let lines = vec![
                Line::from(""),
                Line::from(Span::styled(generator.value.as_str(), theme.accent())),
                Line::from(""),
                Line::from(Span::styled(
                    format!("{kind} · about {:.0} bits", generator.bits),
                    theme.dim(),
                )),
                Line::from(Span::styled(
                    "space new · +/- length · w words · s symbols · c copy · esc close",
                    theme.dim(),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .alignment(Alignment::Center)
                    .wrap(Wrap { trim: false })
                    .block(boxed(" Generator ")),
                rect,
            );
        }
        Some(Overlay::Health(health)) => {
            let rect = centered(area, 70, 16);
            frame.render_widget(Clear, rect);
            let mut lines = vec![Line::from(format!(
                "{} logins with a password checked, here, without the network.",
                health.logins
            ))];
            lines.push(Line::from(""));
            let mut group = |name: &str, titles: &[String]| {
                let style = if titles.is_empty() {
                    theme.dim()
                } else {
                    theme.accent()
                };
                lines.push(Line::from(vec![
                    Span::styled(format!("{:>3} ", titles.len()), style),
                    Span::raw(name.to_owned()),
                ]));
                if !titles.is_empty() {
                    let mut shown = titles
                        .iter()
                        .take(4)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    if titles.len() > 4 {
                        shown.push_str(", …");
                    }
                    lines.push(Line::from(Span::styled(
                        format!("    {shown}"),
                        theme.dim(),
                    )));
                }
            };
            group("weak", &health.weak);
            group("reused", &health.reused);
            group("not changed for over a year", &health.old);
            group("expired or expiring soon", &health.expiring);
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "{} suggestions (two-step codes, passkeys, https): see the desktop app.",
                    health.advice
                ),
                theme.dim(),
            )));
            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(boxed(" Password health ")),
                rect,
            );
        }
        Some(Overlay::ItemLock {
            label,
            value,
            hello,
            ..
        }) => {
            let rect = centered(area, 63, 6);
            frame.render_widget(Clear, rect);
            let lines = vec![
                Line::from(Span::styled(label.as_str(), theme.dim())),
                Line::from(Span::styled(
                    format!("{}▏", "•".repeat(value.chars().count().min(32))),
                    theme.accent(),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    if *hello {
                        "enter Windows Hello · or type the answer · esc cancel"
                    } else {
                        "enter open · esc cancel"
                    },
                    theme.dim(),
                )),
            ];
            frame.render_widget(Paragraph::new(lines).block(boxed(" Item lock ")), rect);
        }
        None => {}
    }
}

fn boxed(title: &str) -> Block<'_> {
    Block::new()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(title)
}

/// A rectangle of at most `width` × `height` in the middle of `area`.
fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

fn unlock_screen(frame: &mut Frame, app: &App, theme: Theme, area: Rect) {
    let Some(form) = &app.unlock else { return };
    let height = (form.fields.len() as u16) * 3 + 6;
    let rect = centered(area, 60, height);
    let mut lines = vec![
        Line::from(Span::styled(app.title.as_str(), theme.dim())),
        Line::from(""),
    ];
    for (at, field) in form.fields.iter().enumerate() {
        let focused = at == form.focus;
        lines.push(Line::from(Span::styled(
            field.label,
            if focused { theme.accent() } else { theme.dim() },
        )));
        let dots = "•".repeat(field.value.chars().count().min(40));
        lines.push(Line::from(if focused {
            format!("{dots}▏")
        } else {
            dots
        }));
        lines.push(Line::from(""));
    }
    if form.busy {
        lines.push(Line::from(Span::styled("Unlocking…", theme.dim())));
    } else if let Some(error) = &form.error {
        lines.push(Line::from(Span::styled(error.as_str(), theme.error())));
    } else {
        lines.push(Line::from(Span::styled(
            "enter unlock · tab next field · esc quit",
            theme.dim(),
        )));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(boxed(" Unlock ")),
        rect,
    );
}

fn header(frame: &mut Frame, app: &App, theme: Theme, area: Rect) {
    let [title, tabs] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);
    let search = if app.focus == Focus::Search || !app.query.is_empty() {
        let cursor = if app.focus == Focus::Search {
            "▏"
        } else {
            ""
        };
        Span::styled(format!("  / {}{cursor}", app.query), theme.accent())
    } else {
        Span::styled("  / search", theme.dim())
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" vault ", theme.accent()),
            Span::styled(app.title.as_str(), theme.dim()),
            search,
        ])),
        title,
    );
    let mut spans = vec![Span::raw(" ")];
    for (at, category) in app.categories.iter().enumerate() {
        let label = category.label();
        if at == app.category {
            spans.push(Span::styled(format!("[{label}]"), theme.accent()));
        } else {
            spans.push(Span::styled(format!(" {label} "), theme.dim()));
        }
        spans.push(Span::raw(" "));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), tabs);
}

fn list(frame: &mut Frame, app: &App, theme: Theme, area: Rect) {
    let visible = app.visible();
    let block = boxed(" Items ").title_bottom(Line::from(Span::styled(
        format!(" {} ", visible.len()),
        theme.dim(),
    )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if visible.is_empty() {
        let text = if app.rows.is_empty() {
            "No items yet. Add some with `vault add` or the desktop app."
        } else {
            "Nothing matches."
        };
        frame.render_widget(
            Paragraph::new(Span::styled(text, theme.dim())).wrap(Wrap { trim: true }),
            inner,
        );
        return;
    }
    let height = inner.height as usize;
    // The selection stays in sight: the window scrolls with it.
    let first = app.selected.saturating_sub(height.saturating_sub(1));
    let width = inner.width as usize;
    let lines: Vec<Line> = visible
        .iter()
        .enumerate()
        .skip(first)
        .take(height)
        .map(|(at, row)| {
            let mark = if row.favorite { "★" } else { " " };
            let user = if row.username.is_empty() {
                String::new()
            } else {
                format!("  {}", row.username)
            };
            let title_width = width.saturating_sub(3);
            let mut text = format!("{mark} {}", row.title);
            let title_len = text.chars().count();
            let room = title_width.saturating_sub(title_len);
            let user: String = user.chars().take(room).collect();
            text = cut(&text, title_width + 2);
            if at == app.selected {
                Line::from(vec![
                    Span::styled(text, theme.selected()),
                    Span::styled(user, theme.selected()),
                ])
            } else {
                Line::from(vec![Span::raw(text), Span::styled(user, theme.dim())])
            }
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

/// `text` cut to `width` characters, with "…" where it was cut.
fn cut(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn item(frame: &mut Frame, app: &App, theme: Theme, area: Rect, now: Instant) {
    let Some(shown) = &app.shown else {
        let block = boxed(" Item ");
        let inner = block.inner(area);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new(Span::styled("enter shows the selected item", theme.dim())),
            inner,
        );
        return;
    };
    let block = boxed(" Item ");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let lines = item_lines(shown, app, theme, now, inner.width as usize);
    // Each field contributes a label and a value after the three header lines.
    // Count visual rows with the renderer's own wrapping rules, including wide glyphs.
    let selected = (3 + 2 * shown.field).min(lines.len());
    let height = usize::from(inner.height).max(1);
    let wrapped = |slice: &[Line]| {
        slice
            .iter()
            .map(|line| {
                Paragraph::new(line.clone())
                    .wrap(Wrap { trim: false })
                    .line_count(inner.width)
            })
            .sum::<usize>()
    };
    let before = wrapped(&lines[..selected]);
    let field_rows = wrapped(&lines[selected..(selected + 2).min(lines.len())]);
    shown
        .last_field_page
        .set(field_rows.saturating_sub(1) / height);
    let start = before
        .saturating_add(field_rows.min(height))
        .saturating_sub(height);
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let last = paragraph.line_count(inner.width).saturating_sub(height);
    let offset = start
        .saturating_add(
            shown
                .page
                .min(shown.last_field_page.get())
                .saturating_mul(height),
        )
        .min(last);
    frame.render_widget(
        paragraph.scroll((u16::try_from(offset).unwrap_or(u16::MAX), 0)),
        inner,
    );
}

fn item_lines<'a>(
    shown: &'a Shown,
    app: &App,
    theme: Theme,
    now: Instant,
    width: usize,
) -> Vec<Line<'a>> {
    let view = &shown.view;
    let revealed = shown.revealed(now);
    let focused = app.focus == Focus::Item;
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                view.title.as_str(),
                Style::new().add_modifier(Modifier::BOLD),
            ),
            Span::raw(if view.favorite { "  ★" } else { "" }),
        ]),
        Line::from(Span::styled(
            match &view.folder {
                Some(folder) => format!("{} · {folder}", view.kind),
                None => view.kind.clone(),
            },
            theme.dim(),
        )),
        Line::from(""),
    ];
    for (at, field) in shown.fields().iter().enumerate() {
        let selected = focused && at == shown.field;
        let name_style = if selected {
            theme.accent()
        } else {
            theme.dim()
        };
        let marker = if selected { "› " } else { "  " };
        let value: String = match field.copy_as.as_str() {
            "username" => view.username.clone(),
            "password" => masked(view.password.as_str(), revealed),
            "url" => view.urls.join("  "),
            "notes" => {
                if revealed {
                    view.notes.as_str().replace('\n', " ⏎ ")
                } else {
                    "•••••••• (r shows)".into()
                }
            }
            "totp" => String::new(),
            _ => view
                .fields
                .iter()
                .find(|f| f.name == field.copy_as)
                .map(|f| {
                    if f.sensitive {
                        masked(f.value.as_str(), revealed)
                    } else {
                        f.value.as_str().to_owned()
                    }
                })
                .unwrap_or_default(),
        };
        lines.push(Line::from(vec![
            Span::styled(marker, name_style),
            Span::styled(field.name.clone(), name_style),
        ]));
        if field.copy_as == "totp" {
            if let Some(totp) = &shown.totp {
                let time = timeline(totp.period(), app.clock);
                let code = totp.code_at(app.clock);
                let bar_width = width.saturating_sub(16).min(30);
                let full = (time.fraction * bar_width as f64).round() as usize;
                lines.push(Line::from(vec![
                    Span::raw("    "),
                    Span::styled(
                        if shown.protected && !revealed {
                            "••• •••".into()
                        } else {
                            spaced(&code)
                        },
                        theme.accent(),
                    ),
                    Span::raw("  "),
                    Span::styled("━".repeat(full), theme.dim()),
                    Span::styled(" ".repeat(bar_width.saturating_sub(full)), theme.dim()),
                    Span::styled(format!(" {:>2}s", time.left), theme.dim()),
                ]));
            }
        } else {
            lines.push(Line::from(format!("    {value}")));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        if revealed {
            "shown for a few seconds · r hides".to_owned()
        } else {
            "r shows secrets for 15 s · c copies the field".to_owned()
        },
        theme.dim(),
    )));
    lines
}

fn masked(value: &str, revealed: bool) -> String {
    if revealed {
        value.to_owned()
    } else {
        "•".repeat(value.chars().count())
    }
}

/// `123456` as `123 456`, as authenticator apps show it.
fn spaced(code: &str) -> String {
    let half = code.len() / 2;
    if code.len() >= 6 && code.is_ascii() {
        format!("{} {}", &code[..half], &code[half..])
    } else {
        code.to_owned()
    }
}

fn footer_line(frame: &mut Frame, app: &App, theme: Theme, area: Rect, now: Instant) {
    let line = if let Some(text) = app.status_now(now) {
        Line::from(Span::styled(format!(" {text}"), theme.accent()))
    } else {
        let hints = match app.focus {
            Focus::Search => "type to search · enter list · esc clear",
            Focus::Item => "↑↓ field · c copy · r show · esc back · ? help",
            Focus::List => {
                "↑↓ move · enter open · / search · tab category · c copy · n generate · ? help · q quit"
            }
        };
        let mut spans = vec![Span::styled(format!(" {hints}"), theme.dim())];
        if let Some((what, until)) = &app.copied {
            let left = until.saturating_duration_since(now).as_secs();
            spans.push(Span::styled(
                format!("  · {what} copied, clears in {left}s"),
                theme.accent(),
            ));
        }
        Line::from(spans)
    };
    frame.render_widget(Paragraph::new(line), area);
}

fn help(frame: &mut Frame, theme: Theme, area: Rect) {
    let rect = centered(area, 62, 20);
    frame.render_widget(Clear, rect);
    let rows = [
        ("↑ ↓  j k", "move through items or fields"),
        ("pgup pgdn", "scroll long fields or move five fields"),
        ("home end", "first or last item or field"),
        ("enter", "open the item / copy the field"),
        ("/", "search titles, usernames, sites, folders"),
        ("tab", "next category (shift+tab: back)"),
        ("c  u  t", "copy password, username, one-time code"),
        ("r", "show the item's secrets for 15 s"),
        ("n", "password generator"),
        ("p", "password health"),
        ("s", "sync now"),
        ("l  ctrl+l", "lock"),
        ("esc", "back · q quit · ctrl+c quit at once"),
    ];
    let mut lines: Vec<Line> = rows
        .iter()
        .map(|(keys, what)| {
            Line::from(vec![
                Span::styled(format!("  {keys:<12}"), theme.accent()),
                Span::raw(*what),
            ])
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Copies clear themselves; the screen locks when left idle and is",
        theme.dim(),
    )));
    lines.push(Line::from(Span::styled(
        "  wiped when you quit (nothing stays in the scrollback).",
        theme.dim(),
    )));
    frame.render_widget(Paragraph::new(lines).block(boxed(" Keys ")), rect);
}
