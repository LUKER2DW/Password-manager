//! The full-screen interface: `vault` alone, or `vault ui`. Works in any terminal crossterm
//! drives (Windows Terminal, the Linux console, a terminal over SSH).
//!
//! Nothing it shows stays behind: it draws on the terminal's alternate screen, which is wiped
//! and left on quit, on a crash and when it locks (no secret in the scrollback). It locks after
//! this device's idle minutes (10 unless changed), and a copied secret leaves the clipboard
//! after this device's seconds (20 unless changed), or at once on quit or lock.
//!
//! `state.rs` holds what is shown and what keys do, `draw.rs` draws it; both are tested
//! without a terminal (`tests.rs`). This file is the loop that joins them to the vault.

mod draw;
mod item_access;
mod state;
#[cfg(test)]
mod tests;

use std::{
    io,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result};
use ratatui::{
    DefaultTerminal,
    crossterm::{
        event::{
            self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind,
            KeyModifiers, MouseEventKind,
        },
        execute,
        terminal::{Clear, ClearType},
    },
};
use vault_platform::clipboard as system_clipboard;
use zeroize::Zeroizing;

use crate::{
    commands::{self, Context},
    prompt::{Missing, Prompter},
    reader,
    session::Session,
};

use draw::Theme;
use state::{App, Effect, Generator, HealthSummary, Key, Overlay};

/// A copied secret, kept to clear the clipboard only while it still holds it.
struct Copied {
    secret: Zeroizing<String>,
    until: Instant,
}

/// The terminal, put back as it was however the interface ends.
struct Screen {
    terminal: DefaultTerminal,
    mouse: bool,
}

impl Screen {
    fn open(mouse: bool) -> Result<Self> {
        let terminal = ratatui::try_init().context("opening the terminal's full screen")?;
        if mouse {
            execute!(io::stdout(), EnableMouseCapture)?;
        }
        Ok(Self { terminal, mouse })
    }

    /// Wipes what was drawn (the alternate screen's buffer too).
    fn wipe(&mut self) {
        let _ = self.terminal.clear();
        let _ = execute!(io::stdout(), Clear(ClearType::All), Clear(ClearType::Purge));
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        self.wipe();
        if self.mouse {
            let _ = execute!(io::stdout(), DisableMouseCapture);
        }
        ratatui::restore();
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The key as the state knows it.
fn key_of(event: event::KeyEvent) -> Option<Key> {
    if event.kind == KeyEventKind::Release {
        return None;
    }
    let ctrl = event.modifiers.contains(KeyModifiers::CONTROL);
    Some(match event.code {
        KeyCode::Char(c) if ctrl => Key::Ctrl(c.to_ascii_lowercase()),
        KeyCode::Char(c) => Key::Char(c),
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        KeyCode::Backspace => Key::Backspace,
        KeyCode::Tab => Key::Tab,
        KeyCode::BackTab => Key::BackTab,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::Left => Key::Left,
        KeyCode::Right => Key::Right,
        KeyCode::PageUp => Key::PageUp,
        KeyCode::PageDown => Key::PageDown,
        KeyCode::Home => Key::Home,
        KeyCode::End => Key::End,
        _ => return None,
    })
}

/// `vault ui`.
pub fn run(ctx: &Context, mouse: bool) -> Result<()> {
    // The file must be there before the screen changes: `vault init` makes one.
    crate::session::read_vault_file(&ctx.path)?;
    let settings = vault_platform::DeviceState::load()
        .map(|state| state.settings)
        .unwrap_or_default();
    let idle = Duration::from_secs(u64::from(settings.auto_lock_minutes.clamp(1, 480)) * 60);
    let title = ctx.path.display().to_string();
    let theme = Theme::from_env();
    let mut app = App::new(title, idle, Instant::now());
    let mut session: Option<Session> = None;
    let mut access = item_access::Access::default();
    let mut copied: Option<Copied> = None;
    let mut screen = Screen::open(mouse)?;
    // A crash puts the terminal back too (the screen wiped before the message).
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(io::stdout(), Clear(ClearType::All), Clear(ClearType::Purge));
        ratatui::restore();
        hook(info);
    }));

    let result = (|| -> Result<()> {
        loop {
            let now = Instant::now();
            access.expire(&mut app, session.as_mut(), now);
            if app.tick(now, unix_now()) {
                access.clear();
                lock(&mut app, &mut session, &mut copied, &mut screen);
                app.say("Locked after being left idle.", now);
            }
            if let Some(copy) = &copied
                && now >= copy.until
            {
                let _ = system_clipboard::clear_if(&copy.secret);
                copied = None;
                app.copied = None;
            }
            screen
                .terminal
                .draw(|frame| draw::draw(frame, &app, theme, now))?;
            if !event::poll(Duration::from_millis(250))? {
                continue;
            }
            let key = match event::read()? {
                Event::Key(key) => key_of(key),
                Event::Mouse(mouse) => match mouse.kind {
                    MouseEventKind::ScrollUp => Some(app.wheel_key(false)),
                    MouseEventKind::ScrollDown => Some(app.wheel_key(true)),
                    _ => None,
                },
                _ => None,
            };
            let Some(key) = key else { continue };
            let now = Instant::now();
            match app.key(key, now) {
                Effect::None => {}
                Effect::Quit => return Ok(()),
                Effect::Lock => {
                    access.clear();
                    lock(&mut app, &mut session, &mut copied, &mut screen);
                    app.say("Locked.", now);
                }
                Effect::Unlock => {
                    if let Some(form) = app.unlock.as_mut() {
                        form.busy = true;
                    }
                    // Drawn once before the slow part (the password hashing).
                    screen
                        .terminal
                        .draw(|frame| draw::draw(frame, &app, theme, now))?;
                    unlock(ctx, &mut app, &mut session);
                }
                Effect::Open(id) => access.use_item(
                    &mut app,
                    session.as_mut(),
                    &mut copied,
                    id,
                    state::ItemAction::Open,
                    None,
                ),
                Effect::Reveal(id) => access.use_item(
                    &mut app,
                    session.as_mut(),
                    &mut copied,
                    id,
                    state::ItemAction::Reveal,
                    None,
                ),
                Effect::Copy { id, field } => access.use_item(
                    &mut app,
                    session.as_mut(),
                    &mut copied,
                    id,
                    state::ItemAction::Copy(field),
                    None,
                ),
                Effect::OpenWithLock => {
                    if let Some(Overlay::ItemLock {
                        id, action, value, ..
                    }) = app.overlay.take()
                    {
                        access.use_item(
                            &mut app,
                            session.as_mut(),
                            &mut copied,
                            id,
                            action,
                            Some(value),
                        );
                        if access.lock_out {
                            access.clear();
                            lock(&mut app, &mut session, &mut copied, &mut screen);
                            app.say("Locked after failed item checks.", Instant::now());
                        }
                    }
                }
                Effect::Generate => generate(&mut app),
                Effect::CopyGenerated => {
                    if let Some(Overlay::Generator(generator)) = &app.overlay {
                        let value = generator.value.clone();
                        put_in_clipboard(&mut app, &mut copied, value, "Password");
                    }
                }
                Effect::Health => {
                    if let Some(session) = &session {
                        app.say("Checking…", now);
                        screen
                            .terminal
                            .draw(|frame| draw::draw(frame, &app, theme, now))?;
                        match health(&session.vault) {
                            Ok(summary) => app.overlay = Some(Overlay::Health(summary)),
                            Err(err) => app.say(format!("{err:#}"), now),
                        }
                    }
                }
                Effect::Sync => {
                    if let Some(open) = session.as_mut() {
                        access.clear();
                        open.vault.lock_secrets();
                        app.shown = None;
                        sync(ctx, &mut screen, &mut app, open)?;
                    }
                }
            }
        }
    })();
    if let Some(copy) = copied.take() {
        let _ = system_clipboard::clear_if(&copy.secret);
    }
    drop(session);
    drop(screen);
    let _ = std::panic::take_hook();
    result
}

/// Locks: the vault closed and wiped, the clipboard cleared, the screen wiped.
fn lock(
    app: &mut App,
    session: &mut Option<Session>,
    copied: &mut Option<Copied>,
    screen: &mut Screen,
) {
    *session = None;
    if let Some(copy) = copied.take() {
        let _ = system_clipboard::clear_if(&copy.secret);
    }
    app.locked();
    screen.wipe();
}

/// Unlocks with the unlock screen's fields; asks for one more when the vault needs it.
fn unlock(ctx: &Context, app: &mut App, session: &mut Option<Session>) {
    let Some(form) = app.unlock.as_mut() else {
        return;
    };
    let mut prompter = Prompter::answers(form.answers());
    let result = ctx.unlock(&mut prompter);
    form.busy = false;
    match result {
        Ok(open) => match reader::rows(&open.vault) {
            Ok(rows) => {
                *session = Some(open);
                app.opened(rows);
                let notes = prompter.take_notes();
                if let Some(note) = notes.last() {
                    app.say(note.clone(), Instant::now());
                }
            }
            Err(err) => form.error = Some(format!("{err:#}")),
        },
        Err(err) => {
            if let Some(missing) = err.downcast_ref::<Missing>() {
                if !form.need(&missing.0) {
                    form.error = Some(format!(
                        "This unlock needs something the screen can't ask ({}): use `vault \
                         unlock` or another command once.",
                        missing.0
                    ));
                }
            } else {
                form.clear_password();
                let notes = prompter.take_notes();
                form.error = Some(match notes.last() {
                    Some(note) => format!("{err:#}. {note}"),
                    None => format!("{err:#}"),
                });
            }
        }
    }
}

fn put_in_clipboard(
    app: &mut App,
    copied: &mut Option<Copied>,
    value: Zeroizing<String>,
    what: &str,
) {
    let now = Instant::now();
    if let Err(err) = crate::clipboard::check_available() {
        app.say(format!("{err:#}"), now);
        return;
    }
    if let Some(previous) = copied.take() {
        let _ = system_clipboard::clear_if(&previous.secret);
    }
    match system_clipboard::copy_secret(&value) {
        Ok(()) => {
            let until = now + crate::clipboard::clear_after();
            *copied = Some(Copied {
                secret: value,
                until,
            });
            app.copied = Some((what.to_owned(), until));
        }
        Err(err) => app.say(format!("{err:#}"), now),
    }
}

/// A new password with the generator's settings.
fn generate(app: &mut App) {
    let Some(Overlay::Generator(generator)) = app.overlay.as_mut() else {
        return;
    };
    let recipe = recipe_of(generator);
    match recipe.make() {
        Ok(value) => {
            generator.bits = recipe.entropy_bits();
            generator.value = value;
        }
        Err(err) => app.say(format!("{err:#}"), Instant::now()),
    }
}

fn recipe_of(generator: &Generator) -> commands::Recipe {
    use vault_core::generator::{PassphraseOptions, PasswordOptions};
    if generator.words {
        commands::Recipe::Passphrase(PassphraseOptions {
            words: generator.word_count,
            ..PassphraseOptions::default()
        })
    } else {
        commands::Recipe::Password(PasswordOptions {
            length: generator.length,
            symbols: generator.symbols,
            ..PasswordOptions::default()
        })
    }
}

/// The health summary of the open vault (strength estimated here; no network).
fn health(vault: &vault_core::Vault) -> Result<HealthSummary> {
    let now = unix_now() as i64;
    let report = vault_core::health::audit(vault, now, state::month_year(now))
        .map_err(crate::session::explain)?;
    let title = |id: &vault_core::ItemId| {
        vault
            .get_item(id)
            .map(|item| item.title.clone())
            .unwrap_or_default()
    };
    Ok(HealthSummary {
        logins: report.logins.len(),
        weak: report.weak().map(|h| title(&h.id)).collect(),
        reused: report.reused().map(|h| title(&h.id)).collect(),
        old: report.old().map(|h| title(&h.id)).collect(),
        expiring: report
            .expired_cards
            .iter()
            .chain(report.expiring.iter().map(|(id, _)| id))
            .map(title)
            .collect(),
        advice: report.advice.len(),
    })
}

/// Sync now: the full screen is left while the round runs (it may ask for the item lock and
/// says what it did), then comes back.
fn sync(ctx: &Context, screen: &mut Screen, app: &mut App, session: &mut Session) -> Result<()> {
    screen.wipe();
    ratatui::restore();
    println!("Syncing {} …", ctx.path.display());
    let mut prompter = Prompter::new(false)?;
    let result = commands::sync_open(ctx, &mut prompter, session);
    match &result {
        Ok(()) => println!("\nDone."),
        Err(err) => println!("\nSync failed: {err:#}"),
    }
    println!("Press Enter to go back.");
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
    // The sync's own lines are cleared before the interface comes back.
    let _ = execute!(io::stdout(), Clear(ClearType::All), Clear(ClearType::Purge));
    screen.terminal = ratatui::try_init()?;
    if screen.mouse {
        execute!(io::stdout(), EnableMouseCapture)?;
    }
    let now = Instant::now();
    match reader::rows(&session.vault) {
        Ok(rows) => {
            app.opened(rows);
            app.shown = None;
            app.focus = state::Focus::List;
            app.say(
                if result.is_ok() {
                    "Synced."
                } else {
                    "Sync failed."
                },
                now,
            );
        }
        Err(err) => app.say(format!("{err:#}"), now),
    }
    Ok(())
}
