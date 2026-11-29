//! The interface without a terminal: what keys do, and what each main screen draws (ratatui's
//! test backend, compared line by line with the snapshots below).

use std::time::{Duration, Instant};

use ratatui::{Terminal, backend::TestBackend};
use vault_core::totp::Totp;
use vault_platform::cli_link::Secret;

use super::draw::{self, Theme};
use super::state::*;
use crate::reader::{FieldView, ItemView, Row};

fn row(title: &str, kind: &str, username: &str, folder: Option<&str>, favorite: bool) -> Row {
    Row {
        id: format!("{:0<32}", title.len()),
        kind: kind.into(),
        title: title.into(),
        username: username.into(),
        url: format!("https://{}.example", title.to_lowercase()),
        favorite,
        folder: folder.map(Into::into),
        has_totp: false,
        locked: false,
    }
}

fn rows() -> Vec<Row> {
    let mut rows = vec![
        row("Bank", "login", "acct-001", Some("Money"), true),
        row("Mail", "login", "me@mail.example", None, false),
        row("Travel card", "card", "", Some("Money"), false),
        row("Wi-Fi", "note", "", None, false),
    ];
    // Each a distinct id.
    for (at, row) in rows.iter_mut().enumerate() {
        row.id = format!("{at:x}{:0<31}", "a");
    }
    rows
}

fn view() -> ItemView {
    ItemView {
        id: format!("1{:0<31}", "a"),
        kind: "login".into(),
        title: "Mail".into(),
        favorite: false,
        folder: None,
        username: "me@mail.example".into(),
        password: Secret::new("test-item-password"),
        urls: vec!["https://mail.example".into()],
        totp: None,
        fields: vec![FieldView {
            name: "PIN".into(),
            value: Secret::new("2468"),
            sensitive: true,
        }],
        notes: Secret::new("a test note"),
    }
}

/// RFC 6238's test secret ("12345678901234567890" in Base32).
fn totp() -> Totp {
    Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap()
}

fn open_app(now: Instant) -> App {
    let mut app = App::new(
        "/home/test/vault/default.vault".into(),
        Duration::from_secs(600),
        now,
    );
    app.opened(rows());
    app
}

/// The screen's text, one string per line, trailing spaces cut.
fn screen(app: &App, width: u16, height: u16, now: Instant) -> Vec<String> {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|frame| draw::draw(frame, app, Theme { color: false }, now))
        .unwrap();
    let buffer = terminal.backend().buffer();
    (0..height)
        .map(|y| {
            (0..width)
                .map(|x| buffer[(x, y)].symbol().to_owned())
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect()
}

fn assert_screen(got: &[String], want: &[&str]) {
    let got_text = got.join("\n");
    assert_eq!(
        got.len(),
        want.len(),
        "line count; the screen was:\n{got_text}"
    );
    for (at, (line, wanted)) in got.iter().zip(want).enumerate() {
        assert_eq!(line, wanted, "line {at}; the screen was:\n{got_text}");
    }
}

// ---------------------------------------------------------------------------------------------
// Keys and state.

#[test]
fn the_unlock_screen_asks_for_more_only_when_the_vault_does() {
    let now = Instant::now();
    let mut app = App::new("t".into(), Duration::from_secs(600), now);
    for c in "pass".chars() {
        app.key(Key::Char(c), now);
    }
    assert_eq!(app.key(Key::Enter, now), Effect::Unlock);
    let form = app.unlock.as_mut().unwrap();
    // The vault asked for the Secret Key: a field before the password, focused.
    assert!(form.need("Secret Key (from your emergency kit), or one of two recovery parts"));
    assert_eq!(form.fields.len(), 2);
    assert_eq!(form.fields[0].prompt, "Secret Key");
    assert_eq!(form.focus, 0);
    assert!(!form.need("Something the screen doesn't know"));
    // Enter on an empty key field stays; typed, it moves on to the password.
    assert_eq!(app.key(Key::Enter, now), Effect::None);
    app.key(Key::Char('S'), now);
    assert_eq!(app.key(Key::Enter, now), Effect::None);
    assert_eq!(app.unlock.as_ref().unwrap().focus, 1);
    let answers = app.unlock.as_ref().unwrap().answers();
    assert_eq!(answers[0].0, "Secret Key");
    assert_eq!(answers[1].1.as_str(), "pass");
    // A wrong try wipes the password, keeps the key.
    app.unlock.as_mut().unwrap().clear_password();
    let form = app.unlock.as_ref().unwrap();
    assert!(form.fields[1].value.is_empty());
    assert_eq!(form.fields[0].value.as_str(), "S");
    assert_eq!(app.key(Key::Esc, now), Effect::Quit);
}

#[test]
fn the_list_filters_by_search_and_category() {
    let now = Instant::now();
    let mut app = open_app(now);
    let labels: Vec<String> = app.categories.iter().map(Category::label).collect();
    assert_eq!(
        labels,
        ["All", "Favorites", "Logins", "Cards", "Notes", "Money"]
    );
    assert_eq!(app.visible().len(), 4);
    app.key(Key::Char('/'), now);
    for c in "MAIL".chars() {
        app.key(Key::Char(c), now);
    }
    // Title, username and site are searched, case aside.
    assert_eq!(app.visible().len(), 1);
    app.key(Key::Esc, now);
    assert!(app.query.is_empty());
    assert_eq!(app.focus, Focus::List);
    // The folder "Money" (the last category, shift+tab from All).
    app.key(Key::BackTab, now);
    let titles: Vec<&str> = app.visible().iter().map(|r| r.title.as_str()).collect();
    assert_eq!(titles, ["Bank", "Travel card"]);
    app.key(Key::Down, now);
    app.key(Key::Down, now);
    assert_eq!(app.selected, 1, "the selection stays on the list");
    assert!(matches!(app.key(Key::Enter, now), Effect::Open(_)));
    assert!(matches!(
        app.key(Key::Char('c'), now),
        Effect::Copy { field, .. } if field == "password"
    ));
    // Opened again after a sync: the category is kept.
    app.opened(rows());
    assert_eq!(
        app.categories[app.category],
        Category::Folder("Money".into())
    );
}

#[test]
fn secrets_show_for_fifteen_seconds_then_hide() {
    let now = Instant::now();
    let mut app = open_app(now);
    app.shown = Some(Shown::new(view(), None));
    app.focus = Focus::Item;
    let fields: Vec<String> = app
        .shown
        .as_ref()
        .unwrap()
        .fields()
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(fields, ["username", "password", "website", "PIN", "notes"]);
    app.key(Key::Char('r'), now);
    assert!(app.shown.as_ref().unwrap().revealed(now));
    app.tick(now + REVEAL_FOR, 0);
    assert!(!app.shown.as_ref().unwrap().revealed(now + REVEAL_FOR));
    // The selected field is what a copy takes.
    app.key(Key::Down, now);
    app.key(Key::Down, now);
    app.key(Key::Down, now);
    assert!(matches!(
        app.key(Key::Char('c'), now),
        Effect::Copy { field, .. } if field == "PIN"
    ));
    app.key(Key::Esc, now);
    assert!(app.shown.is_none());
    assert_eq!(app.focus, Focus::List);
}

#[test]
fn it_locks_when_left_idle_and_forgets_what_it_showed() {
    let now = Instant::now();
    let mut app = open_app(now);
    assert!(!app.tick(now + Duration::from_secs(599), 0));
    app.key(Key::Down, now + Duration::from_secs(599));
    assert!(!app.tick(now + Duration::from_secs(1000), 0));
    assert!(app.tick(now + Duration::from_secs(1199), 0));
    app.shown = Some(Shown::new(view(), None));
    app.locked();
    assert!(app.rows.is_empty() && app.shown.is_none() && app.unlock.is_some());
    // The unlock screen never locks.
    assert!(!app.tick(now + Duration::from_secs(5000), 0));
}

#[test]
fn the_codes_timeline_drains_with_its_period() {
    assert_eq!(
        timeline(30, 59),
        Timeline {
            left: 1,
            fraction: 1.0 / 30.0
        }
    );
    assert_eq!(timeline(30, 60).left, 30);
    assert!((timeline(30, 75).fraction - 0.5).abs() < f64::EPSILON);
    assert_eq!(
        timeline(0, 10).left,
        1,
        "a broken period never divides by zero"
    );
    assert_eq!(month_year(1_700_000_000), (11, 2023));
    assert_eq!(month_year(951_782_400), (2, 2000));
}

#[test]
fn the_generator_keeps_its_limits() {
    let now = Instant::now();
    let mut app = open_app(now);
    assert_eq!(app.key(Key::Char('n'), now), Effect::Generate);
    for _ in 0..40 {
        app.key(Key::Char('-'), now);
    }
    let Some(Overlay::Generator(generator)) = &app.overlay else {
        panic!("no generator");
    };
    assert_eq!(generator.length, 8);
    app.key(Key::Char('w'), now);
    for _ in 0..40 {
        app.key(Key::Char('+'), now);
    }
    let Some(Overlay::Generator(generator)) = &app.overlay else {
        panic!("no generator");
    };
    assert!(generator.words);
    assert_eq!(generator.word_count, 20);
    assert_eq!(app.key(Key::Char('c'), now), Effect::CopyGenerated);
    app.key(Key::Esc, now);
    assert!(app.overlay.is_none());
}

// ---------------------------------------------------------------------------------------------
// Screens.

#[test]
fn unlock_screen() {
    let now = Instant::now();
    let mut app = App::new(
        "/home/test/vault/default.vault".into(),
        Duration::from_secs(600),
        now,
    );
    for c in "abc".chars() {
        app.key(Key::Char(c), now);
    }
    assert_screen(
        &screen(&app, 64, 12, now),
        &[
            "",
            "  ╭ Unlock ──────────────────────────────────────────────────╮",
            "  │/home/test/vault/default.vault                            │",
            "  │                                                          │",
            "  │Master password                                           │",
            "  │•••▏                                                      │",
            "  │                                                          │",
            "  │enter unlock · tab next field · esc quit                  │",
            "  │                                                          │",
            "  ╰──────────────────────────────────────────────────────────╯",
            "",
            "",
        ],
    );
}

#[test]
fn list_and_item_side_by_side() {
    let now = Instant::now();
    let mut app = open_app(now);
    app.selected = 1;
    let mut shown = Shown::new(view(), Some(totp()));
    shown.field = 1;
    app.shown = Some(shown);
    app.focus = Focus::Item;
    // 59 s after the epoch: RFC 6238's first test time, 1 s left in its period.
    app.clock = 59;
    assert_screen(
        &screen(&app, 100, 20, now),
        &[
            " vault /home/test/vault/default.vault  / search",
            " [All]  Favorites   Logins   Cards   Notes   Money",
            "╭ Items ─────────────────────────────────╮╭ Item ──────────────────────────────────────────────────╮",
            "│★ Bank  acct-001                        ││Mail                                                    │",
            "│  Mail  me@mail.example                 ││login                                                   │",
            "│  Travel card                           ││                                                        │",
            "│  Wi-Fi                                 ││  username                                              │",
            "│                                        ││    me@mail.example                                     │",
            "│                                        ││› password                                              │",
            "│                                        ││    ••••••••••••                                        │",
            "│                                        ││  one-time code                                         │",
            "│                                        ││    287 082  ━                               1s         │",
            "│                                        ││  website                                               │",
            "│                                        ││    https://mail.example                                │",
            "│                                        ││  PIN                                                   │",
            "│                                        ││    ••••••••••••                                        │",
            "│                                        ││  notes                                                 │",
            "│                                        ││    •••••••• (r shows)                                  │",
            "╰ 4 ─────────────────────────────────────╯╰────────────────────────────────────────────────────────╯",
            " ↑↓ field · c copy · r show · esc back · ? help",
        ],
    );
    // Nothing secret on the screen until asked.
    let text = screen(&app, 100, 20, now).join("\n");
    assert!(!text.contains("test-item-password") && !text.contains("2468"));
    app.key(Key::Char('r'), now);
    let text = screen(&app, 120, 30, now).join("\n");
    assert!(text.contains("test-item-password") && text.contains("2468"));
}

#[test]
fn a_narrow_terminal_shows_one_pane() {
    let now = Instant::now();
    let mut app = open_app(now);
    app.key(Key::Char('/'), now);
    app.key(Key::Char('a'), now);
    assert_screen(
        &screen(&app, 44, 10, now),
        &[
            " vault /home/test/vault/default.vault  / a▏",
            " [All]  Favorites   Logins   Cards   Notes",
            "╭ Items ───────────────────────────────────╮",
            "│★ Bank  acct-001                          │",
            "│  Mail  me@mail.example                   │",
            "│  Travel card                             │",
            "│  Wi-Fi                                   │",
            "│                                          │",
            "╰ 4 ───────────────────────────────────────╯",
            " type to search · enter list · esc clear",
        ],
    );
    assert_screen(
        &screen(&app, 30, 8, now),
        &[
            "Make the terminal larger (40 ×",
            "         10 at least).",
            "",
            "",
            "",
            "",
            "",
            "",
        ],
    );
}

#[test]
fn help_screen() {
    let now = Instant::now();
    let mut app = open_app(now);
    app.key(Key::Char('?'), now);
    let text = screen(&app, 80, 24, now).join("\n");
    for words in ["╭ Keys", "copy password, username, one-time code", "lock"] {
        assert!(text.contains(words), "{words}:\n{text}");
    }
    app.key(Key::Esc, now);
    assert!(app.overlay.is_none());
}
