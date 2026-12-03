//! What the full-screen interface shows and how keys change it, without a terminal: the
//! drawing (`draw.rs`) reads this, the loop (`mod.rs`) feeds it keys and time and carries out
//! what it asks for ([`Effect`]). Everything here is tested without a vault or a screen.

use std::time::{Duration, Instant};

use vault_core::totp::Totp;
use zeroize::Zeroizing;

use crate::reader::{ItemView, Row};

/// How long a revealed secret stays shown.
pub const REVEAL_FOR: Duration = Duration::from_secs(15);
/// How long a message stays in the footer.
pub const STATUS_FOR: Duration = Duration::from_secs(4);

/// A key, as the loop hands it over (crossterm's events, reduced to what is used).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Ctrl(char),
    Enter,
    Esc,
    Backspace,
    Tab,
    BackTab,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
}

/// What the loop is asked to do after a key.
#[derive(Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    Quit,
    /// Unlock with the fields' answers.
    Unlock,
    /// Open the selected item (its id).
    Open(String),
    /// Open the item again after the item lock's answer.
    OpenWithLock,
    Reveal(String),
    /// Copy a field of the item shown (or of the selected one: its id), by field name.
    Copy {
        id: String,
        field: String,
    },
    /// Copy the generator's password.
    CopyGenerated,
    /// Make a new password with the generator's settings.
    Generate,
    /// Work out the health summary.
    Health,
    Sync,
    Lock,
}

/// A field of the unlock screen.
pub struct UnlockField {
    /// The start of the prompt it answers (`Prompter::answers`).
    pub prompt: &'static str,
    pub label: &'static str,
    pub value: Zeroizing<String>,
}

/// The unlock screen.
pub struct UnlockForm {
    pub fields: Vec<UnlockField>,
    pub focus: usize,
    pub error: Option<String>,
    pub busy: bool,
}

impl Default for UnlockForm {
    fn default() -> Self {
        Self {
            fields: vec![UnlockField {
                prompt: "Master password",
                label: "Master password",
                value: Zeroizing::new(String::new()),
            }],
            focus: 0,
            error: None,
            busy: false,
        }
    }
}

/// The prompts the unlock screen can answer, by the start of their label: (prompt, label).
const KNOWN_PROMPTS: [(&str, &str); 4] = [
    (
        "Passphrase of the Secret Key",
        "Passphrase of the sealed Secret Key",
    ),
    ("Secret Key", "Secret Key (or a recovery part)"),
    ("Another recovery part", "Another recovery part"),
    ("Master password", "Master password"),
];

impl UnlockForm {
    /// Adds the field a prompt needs (before the master password: the vault asks for keys
    /// first) and focuses it. `false` when the screen can't answer that prompt.
    pub fn need(&mut self, label: &str) -> bool {
        let Some(&(prompt, shown)) = KNOWN_PROMPTS
            .iter()
            .find(|(prompt, _)| label.starts_with(prompt))
        else {
            return false;
        };
        if let Some(at) = self.fields.iter().position(|f| f.prompt == prompt) {
            self.focus = at;
            return true;
        }
        let at = self.fields.len().saturating_sub(1);
        self.fields.insert(
            at,
            UnlockField {
                prompt,
                label: shown,
                value: Zeroizing::new(String::new()),
            },
        );
        self.focus = at;
        true
    }

    /// The answers for `Prompter::answers`.
    pub fn answers(&self) -> Vec<(&'static str, Zeroizing<String>)> {
        self.fields
            .iter()
            .map(|f| (f.prompt, Zeroizing::new(f.value.trim().to_owned())))
            .collect()
    }

    /// Everything typed, wiped (after a lock, or a failed try of the password).
    pub fn clear_password(&mut self) {
        for field in &mut self.fields {
            if field.prompt == "Master password" {
                zeroize::Zeroize::zeroize(&mut *field.value);
            }
        }
        self.focus = self.fields.len() - 1;
    }
}

/// Which items the list shows besides the search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Category {
    All,
    Favorites,
    Kind(String),
    Folder(String),
}

impl Category {
    pub fn label(&self) -> String {
        match self {
            Self::All => "All".into(),
            Self::Favorites => "Favorites".into(),
            Self::Kind(kind) => match kind.as_str() {
                "login" => "Logins".into(),
                "card" => "Cards".into(),
                "note" => "Notes".into(),
                "passkey" => "Passkeys".into(),
                "ssh-key" => "SSH keys".into(),
                "identity" => "Identities".into(),
                other => other.to_owned(),
            },
            Self::Folder(name) => name.clone(),
        }
    }

    fn holds(&self, row: &Row) -> bool {
        match self {
            Self::All => true,
            Self::Favorites => row.favorite,
            Self::Kind(kind) => row.kind == *kind,
            Self::Folder(name) => row.folder.as_deref() == Some(name.as_str()),
        }
    }
}

/// Where the keys go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Focus {
    List,
    Search,
    Item,
}

/// The item shown, with what moves on its own: the code, the reveal.
pub struct Shown {
    pub view: ItemView,
    /// The time-based code's maker, when the item has one.
    pub totp: Option<Totp>,
    pub reveal_until: Option<Instant>,
    /// The field selected (an index into [`Shown::fields`]).
    pub field: usize,
    pub protected: bool,
    /// Offset within a wrapped field, changed with Page Up/Down.
    pub page: usize,
    pub last_field_page: std::cell::Cell<usize>,
}

/// One line of the item view: its name, the field name a copy asks for, whether it is
/// secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldLine {
    pub name: String,
    pub copy_as: String,
    pub secret: bool,
}

impl Shown {
    pub fn new(view: ItemView, totp: Option<Totp>) -> Self {
        Self {
            view,
            totp,
            reveal_until: None,
            field: 0,
            protected: false,
            page: 0,
            last_field_page: Default::default(),
        }
    }

    /// The lines the item view lists, in order.
    pub fn fields(&self) -> Vec<FieldLine> {
        let mut lines = Vec::new();
        let mut add = |name: &str, copy_as: &str, secret: bool| {
            lines.push(FieldLine {
                name: name.to_owned(),
                copy_as: copy_as.to_owned(),
                secret,
            });
        };
        if !self.view.username.is_empty() {
            add("username", "username", false);
        }
        if !self.view.password.as_str().is_empty() {
            add("password", "password", true);
        }
        if self.totp.is_some() {
            add("one-time code", "totp", false);
        }
        if !self.view.urls.is_empty() {
            add("website", "url", false);
        }
        for field in &self.view.fields {
            add(&field.name, &field.name, field.sensitive);
        }
        if !self.view.notes.as_str().is_empty() {
            add("notes", "notes", true);
        }
        lines
    }

    pub fn revealed(&self, now: Instant) -> bool {
        self.reveal_until.is_some_and(|until| now < until)
    }
}

/// The generator's settings and its last password.
pub struct Generator {
    pub words: bool,
    pub length: usize,
    pub word_count: usize,
    pub symbols: bool,
    pub value: Zeroizing<String>,
    pub bits: f64,
}

impl Default for Generator {
    fn default() -> Self {
        Self {
            words: false,
            length: 24,
            word_count: 6,
            symbols: true,
            value: Zeroizing::new(String::new()),
            bits: 0.0,
        }
    }
}

/// The health summary, worked out by the loop.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthSummary {
    pub logins: usize,
    pub weak: Vec<String>,
    pub reused: Vec<String>,
    pub old: Vec<String>,
    pub expiring: Vec<String>,
    pub advice: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ItemAction {
    Open,
    Reveal,
    Copy(String),
}

/// What covers the screen for a moment.
pub enum Overlay {
    Help,
    Generator(Generator),
    Health(HealthSummary),
    /// The item lock's PIN or password, for the item (its id).
    ItemLock {
        id: String,
        action: ItemAction,
        hello: bool,
        label: String,
        value: Zeroizing<String>,
    },
}

/// The whole interface.
pub struct App {
    pub title: String,
    pub unlock: Option<UnlockForm>,
    pub rows: Vec<Row>,
    pub categories: Vec<Category>,
    pub category: usize,
    pub query: String,
    pub selected: usize,
    pub focus: Focus,
    pub shown: Option<Shown>,
    pub overlay: Option<Overlay>,
    pub status: Option<(String, Instant)>,
    /// What the clipboard holds of ours, and until when.
    pub copied: Option<(String, Instant)>,

    pub last_input: Instant,
    pub idle: Duration,
    /// Unix seconds now (the codes are made for it).
    pub clock: u64,
}

impl App {
    pub fn new(title: String, idle: Duration, now: Instant) -> Self {
        Self {
            title,
            unlock: Some(UnlockForm::default()),
            rows: Vec::new(),
            categories: vec![Category::All],
            category: 0,
            query: String::new(),
            selected: 0,
            focus: Focus::List,
            shown: None,
            overlay: None,
            status: None,
            copied: None,
            last_input: now,
            idle,
            clock: 0,
        }
    }

    /// The vault opened: its items, and the categories they fall in.
    pub fn opened(&mut self, rows: Vec<Row>) {
        self.unlock = None;
        let mut categories = vec![Category::All];
        if rows.iter().any(|r| r.favorite) {
            categories.push(Category::Favorites);
        }
        for kind in ["login", "card", "note", "passkey", "ssh-key", "identity"] {
            if rows.iter().any(|r| r.kind == kind) {
                categories.push(Category::Kind(kind.to_owned()));
            }
        }
        let mut folders: Vec<String> = rows.iter().filter_map(|r| r.folder.clone()).collect();
        folders.sort_by_key(|f| f.to_lowercase());
        folders.dedup();
        categories.extend(folders.into_iter().map(Category::Folder));
        let keep = self.categories.get(self.category).cloned();
        self.categories = categories;
        self.category = keep
            .and_then(|c| self.categories.iter().position(|o| *o == c))
            .unwrap_or(0);
        self.rows = rows;
        self.clamp();
    }

    /// Locked: everything shown goes, the unlock screen comes back.
    pub fn locked(&mut self) {
        self.rows.clear();
        self.shown = None;
        self.overlay = None;
        self.copied = None;
        self.query.clear();
        self.selected = 0;
        self.focus = Focus::List;
        self.categories = vec![Category::All];
        self.category = 0;
        self.unlock = Some(UnlockForm::default());
    }

    /// The rows the list shows: the category's, matching the search (title, username,
    /// website, folder), in title order.
    pub fn visible(&self) -> Vec<&Row> {
        let query = self.query.to_lowercase();
        let category = &self.categories[self.category];
        self.rows
            .iter()
            .filter(|r| category.holds(r))
            .filter(|r| {
                query.is_empty()
                    || [
                        Some(&r.title),
                        Some(&r.username),
                        Some(&r.url),
                        r.folder.as_ref(),
                    ]
                    .into_iter()
                    .flatten()
                    .any(|text| text.to_lowercase().contains(&query))
            })
            .collect()
    }

    pub fn selected_row(&self) -> Option<&Row> {
        self.visible().get(self.selected).copied()
    }

    fn clamp(&mut self) {
        let count = self.visible().len();
        self.selected = self.selected.min(count.saturating_sub(1));
    }

    pub fn say(&mut self, text: impl Into<String>, now: Instant) {
        self.status = Some((text.into(), now));
    }

    /// The footer's message, while it lasts.
    pub fn status_now(&self, now: Instant) -> Option<&str> {
        self.status
            .as_ref()
            .filter(|(_, at)| now.duration_since(*at) < STATUS_FOR)
            .map(|(text, _)| text.as_str())
    }

    /// Time passed: a reveal runs out. Returns whether the idle time is over (the loop
    /// locks).
    pub fn tick(&mut self, now: Instant, unix: u64) -> bool {
        self.clock = unix;
        if let Some(shown) = &mut self.shown
            && shown.reveal_until.is_some_and(|until| now >= until)
        {
            shown.reveal_until = None;
        }
        self.unlock.is_none() && now.duration_since(self.last_input) >= self.idle
    }

    /// Scroll within an oversized field before moving the selection past it.
    pub fn wheel_key(&self, down: bool) -> Key {
        if self.focus == Focus::Item
            && let Some(shown) = &self.shown
        {
            if down && shown.page < shown.last_field_page.get() {
                return Key::PageDown;
            }
            if !down && shown.page > 0 {
                return Key::PageUp;
            }
        }
        if down { Key::Down } else { Key::Up }
    }

    /// A key pressed at `now`.
    pub fn key(&mut self, key: Key, now: Instant) -> Effect {
        self.last_input = now;
        if key == Key::Ctrl('c') {
            return Effect::Quit;
        }
        if self.unlock.is_some() {
            return self.unlock_key(key);
        }
        if self.overlay.is_some() {
            return self.overlay_key(key);
        }
        if key == Key::Ctrl('l') {
            return Effect::Lock;
        }
        match self.focus {
            Focus::Search => self.search_key(key),
            Focus::List => self.list_key(key, now),
            Focus::Item => self.item_key(key, now),
        }
    }

    fn unlock_key(&mut self, key: Key) -> Effect {
        let Some(form) = self.unlock.as_mut() else {
            return Effect::None;
        };
        if form.busy {
            return Effect::None;
        }
        let count = form.fields.len();
        match key {
            Key::Esc => return Effect::Quit,
            Key::Enter => {
                if form.focus + 1 < count && form.fields[form.focus].value.is_empty() {
                    return Effect::None;
                }
                if form.focus + 1 < count {
                    form.focus += 1;
                    return Effect::None;
                }
                if form.fields[form.focus].value.is_empty() {
                    return Effect::None;
                }
                form.error = None;
                return Effect::Unlock;
            }
            Key::Tab | Key::Down => form.focus = (form.focus + 1) % count,
            Key::BackTab | Key::Up => form.focus = (form.focus + count - 1) % count,
            Key::Backspace => {
                form.fields[form.focus].value.pop();
            }
            Key::Char(c) if form.fields[form.focus].value.len() < 1024 => {
                form.fields[form.focus].value.push(c);
            }
            _ => {}
        }
        Effect::None
    }

    fn overlay_key(&mut self, key: Key) -> Effect {
        match self.overlay.as_mut() {
            Some(Overlay::ItemLock { hello, value, .. }) => match key {
                Key::Esc => {
                    self.overlay = None;
                }
                Key::Enter if *hello || !value.is_empty() => return Effect::OpenWithLock,
                Key::Backspace => {
                    value.pop();
                }
                Key::Char(c) if value.len() < 256 => value.push(c),
                _ => {}
            },
            Some(Overlay::Generator(generator)) => match key {
                Key::Esc | Key::Char('q') => self.overlay = None,
                Key::Char(' ' | 'r') | Key::Enter => return Effect::Generate,
                Key::Char('c') => return Effect::CopyGenerated,
                Key::Char('w') => {
                    generator.words = !generator.words;
                    return Effect::Generate;
                }
                Key::Char('s') if !generator.words => {
                    generator.symbols = !generator.symbols;
                    return Effect::Generate;
                }
                Key::Char('+' | '=') | Key::Right | Key::Up => {
                    if generator.words {
                        generator.word_count = (generator.word_count + 1).min(20);
                    } else {
                        generator.length = (generator.length + 1).min(128);
                    }
                    return Effect::Generate;
                }
                Key::Char('-') | Key::Left | Key::Down => {
                    if generator.words {
                        generator.word_count = generator.word_count.saturating_sub(1).max(3);
                    } else {
                        generator.length = generator.length.saturating_sub(1).max(8);
                    }
                    return Effect::Generate;
                }
                _ => {}
            },
            Some(Overlay::Help | Overlay::Health(_)) => {
                if matches!(key, Key::Esc | Key::Enter | Key::Char('q' | '?')) {
                    self.overlay = None;
                }
            }
            None => {}
        }
        Effect::None
    }

    fn search_key(&mut self, key: Key) -> Effect {
        match key {
            Key::Esc => {
                self.query.clear();
                self.focus = Focus::List;
            }
            Key::Enter | Key::Down => self.focus = Focus::List,
            Key::Backspace => {
                self.query.pop();
            }
            Key::Char(c) if self.query.chars().count() < 100 => self.query.push(c),
            _ => {}
        }
        self.selected = 0;
        self.clamp();
        Effect::None
    }

    fn move_by(&mut self, delta: isize) {
        let count = self.visible().len();
        if count == 0 {
            return;
        }
        let at = (self.selected as isize + delta).clamp(0, count as isize - 1);
        self.selected = at as usize;
    }

    fn list_key(&mut self, key: Key, _now: Instant) -> Effect {
        let selected = self.selected_row().map(|r| r.id.clone());
        match key {
            Key::Esc if !self.query.is_empty() => {
                self.query.clear();
                self.clamp();
            }
            Key::Char('q') | Key::Esc => return Effect::Quit,
            Key::Up | Key::Char('k') => self.move_by(-1),
            Key::Down | Key::Char('j') => self.move_by(1),
            Key::PageUp => self.move_by(-10),
            Key::PageDown => self.move_by(10),
            Key::Home => self.selected = 0,
            Key::End => self.move_by(isize::MAX / 2),
            Key::Char('/') => self.focus = Focus::Search,
            Key::Tab => {
                self.category = (self.category + 1) % self.categories.len();
                self.selected = 0;
                self.clamp();
            }
            Key::BackTab => {
                let count = self.categories.len();
                self.category = (self.category + count - 1) % count;
                self.selected = 0;
                self.clamp();
            }
            Key::Enter | Key::Right => {
                if let Some(id) = selected {
                    return Effect::Open(id);
                }
            }
            Key::Char('c') | Key::Char('u') | Key::Char('t') => {
                if let Some(id) = selected {
                    let field = match key {
                        Key::Char('u') => "username",
                        Key::Char('t') => "totp",
                        _ => "password",
                    };
                    return Effect::Copy {
                        id,
                        field: field.into(),
                    };
                }
            }
            Key::Char('n') => {
                self.overlay = Some(Overlay::Generator(Generator::default()));
                return Effect::Generate;
            }
            Key::Char('p') => return Effect::Health,
            Key::Char('s') => return Effect::Sync,
            Key::Char('l') => return Effect::Lock,
            Key::Char('?') => self.overlay = Some(Overlay::Help),
            _ => {}
        }
        Effect::None
    }

    fn item_key(&mut self, key: Key, now: Instant) -> Effect {
        let Some(shown) = self.shown.as_mut() else {
            self.focus = Focus::List;
            return Effect::None;
        };
        let count = shown.fields().len();
        match key {
            Key::Esc | Key::Left | Key::Char('q') => {
                self.shown = None;
                self.focus = Focus::List;
            }
            Key::Up | Key::Char('k') => {
                shown.field = shown.field.saturating_sub(1);
                shown.page = 0;
            }
            Key::Down | Key::Char('j') => {
                shown.field = (shown.field + 1).min(count.saturating_sub(1));
                shown.page = 0;
            }
            Key::Home => {
                shown.field = 0;
                shown.page = 0;
            }
            Key::End => {
                shown.field = count.saturating_sub(1);
                shown.page = 0;
            }
            Key::PageDown if shown.page < shown.last_field_page.get() => shown.page += 1,
            Key::PageDown => {
                shown.field = (shown.field + 5).min(count.saturating_sub(1));
                shown.page = 0;
            }
            Key::PageUp if shown.page > 0 => shown.page -= 1,
            Key::PageUp => {
                shown.field = shown.field.saturating_sub(5);
            }
            Key::Char('r') if shown.protected && !shown.revealed(now) => {
                return Effect::Reveal(shown.view.id.clone());
            }
            Key::Char('r') => {
                shown.reveal_until = if shown.revealed(now) {
                    None
                } else {
                    Some(now + REVEAL_FOR)
                };
            }
            Key::Char('c') | Key::Enter => {
                if let Some(line) = shown.fields().get(shown.field) {
                    return Effect::Copy {
                        id: shown.view.id.clone(),
                        field: line.copy_as.clone(),
                    };
                }
            }
            Key::Char('u') | Key::Char('t') => {
                let field = if key == Key::Char('u') {
                    "username"
                } else {
                    "totp"
                };
                return Effect::Copy {
                    id: shown.view.id.clone(),
                    field: field.into(),
                };
            }
            Key::Char('?') => self.overlay = Some(Overlay::Help),
            Key::Char('l') => return Effect::Lock,
            _ => {}
        }
        Effect::None
    }
}

/// Where a time-based code stands: the seconds left and the share of its period left.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Timeline {
    pub left: u64,
    pub fraction: f64,
}

/// The [`Timeline`] of a code with `period` seconds at `unix` seconds.
pub fn timeline(period: u64, unix: u64) -> Timeline {
    let period = period.max(1);
    let left = period - unix % period;
    Timeline {
        left,
        fraction: left as f64 / period as f64,
    }
}

/// `(month, year)` of `unix` seconds (UTC), for the health check's card expiry.
pub fn month_year(unix: i64) -> (u32, u32) {
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = unix.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (month as u32, year as u32)
}
