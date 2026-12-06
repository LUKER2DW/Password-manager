//! Pure presentation rules (no UI types), so they can be unit-tested.

use vault_core::{FolderId, ItemData, ItemKind, ItemSummary, bank, card, health, identity, ssh};

/// One extra field as shown on the item page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldView {
    pub label: String,
    /// Empty for sensitive fields (the page shows dots).
    pub value: String,
    pub sensitive: bool,
    /// Position in the item's `custom_fields` (what Copy copies).
    pub index: usize,
    /// Show in red (an expired card).
    pub warning: bool,
    /// Icon name (icons.slint).
    pub icon: &'static str,
    /// Hidden or masked on the page: offers Show.
    pub hideable: bool,
    /// An identity's own detail: its place in `identity::FIELDS` plus one (0 for any other
    /// field), so the page names it in the person's language.
    pub code: i32,
    /// The first detail of one of an identity's sections (`Messages.identity-section`): the
    /// page heads it with the section's name (0 for none).
    pub heading: i32,
    /// What goes with a value on an identity's page, quieter (an RG's issuer, a CNH's
    /// category and date): the details' own values, no words.
    pub note: String,
}

/// The section of an identity's page a detail belongs to (1 person … 5 work), by its place in
/// `identity::FIELDS`, as the editor groups them.
pub fn identity_section(place: usize) -> i32 {
    match place {
        0..=5 => 1,
        6..=20 => 2,
        21..=23 => 3,
        24..=31 => 4,
        _ => 5,
    }
}

/// The item's extra fields for the item page. Cards get friendly labels: the number masked with
/// its brand ("Visa •••• 4242"), the expiry flagged when past; the stored brand is not repeated.
pub fn detail_fields(item: &ItemData, now: (u32, u32)) -> Vec<FieldView> {
    let is_card = item.kind == ItemKind::Card;
    let is_identity = item.kind == ItemKind::Identity;
    let hidden = if is_identity {
        identity::hidden_details(item)
    } else {
        [false; identity::FIELDS.len()]
    };
    let is_bank = item.kind == ItemKind::BankAccount;
    let is_ssh = item.kind == ItemKind::SshKey;
    let named = |field: &vault_core::CustomField, name: &str| {
        is_card && field.name.eq_ignore_ascii_case(name)
    };
    // An identity's name (its username, above these) heads its Person section.
    let mut last_section = if is_identity && !item.username.is_empty() {
        1
    } else {
        0
    };
    item.custom_fields
        .iter()
        .enumerate()
        .filter(|(_, f)| !named(f, card::BRAND))
        // Whose documents an identity's are is how it is labelled, not a detail; an SSH key's
        // host and port are in its `ssh` command.
        .filter(|(_, f)| {
            !(is_identity
                && (f.name.eq_ignore_ascii_case(identity::DOCUMENTS_OF)
                    || f.name.eq_ignore_ascii_case(identity::HIDDEN_DETAILS)))
        })
        .filter(|(_, f)| !(is_ssh && (f.name == ssh::HOST_FIELD || f.name == ssh::PORT_FIELD)))
        // Whose account it is is how it is laid out; a card's bank account is a link, shown
        // as one.
        .filter(|(_, f)| !(is_bank && f.name.eq_ignore_ascii_case(bank::ACCOUNT_OF)))
        .filter(|(_, f)| !(is_card && f.name.eq_ignore_ascii_case(bank::CARD_LINK)))
        .map(|(index, f)| {
            let place = identity::FIELDS
                .iter()
                .position(|(name, _)| name.eq_ignore_ascii_case(&f.name))
                .filter(|_| is_identity);
            // A bank account's own detail: its place after the hundred an identity's take
            // (101 on); a Pix key by its kind (121 on).
            let bank_place = bank::FIELDS
                .iter()
                .position(|(name, _)| name.eq_ignore_ascii_case(&f.name))
                .map(|place| place + 101)
                .or_else(|| {
                    f.name.eq_ignore_ascii_case(bank::PIX_KEY).then(|| {
                        usize::try_from(120 + pix_code(bank::pix_kind(&f.value))).unwrap_or(0)
                    })
                })
                .filter(|_| is_bank);
            let section = place.map_or(0, identity_section);
            let heading = if section != 0 && section != last_section {
                last_section = section;
                section
            } else {
                0
            };
            // An identity may open without a whole-item check. Keep its document numbers
            // behind their own reveal and copy controls.
            let sensitive = place.map_or(f.sensitive, |index| {
                hidden[index] || f.sensitive || identity::FIELDS[index].1
            });
            let mut view = FieldView {
                label: f.name.clone(),
                value: if sensitive {
                    String::new()
                } else {
                    f.value.clone()
                },
                sensitive,
                index,
                warning: false,
                icon: if sensitive { "shield" } else { "tag" },
                hideable: sensitive,
                code: match (place, bank_place) {
                    (Some(p), _) => i32::try_from(p + 1).unwrap_or(0),
                    (None, Some(106)) if identity::cpf_valid(&f.value) => 112,
                    (None, Some(106)) if identity::cnpj_valid(&f.value) => 111,
                    (None, Some(code)) => i32::try_from(code).unwrap_or(0),
                    (None, None) => 0,
                },
                heading,
                note: String::new(),
            };
            // A card's own details are on its face and in its rows (code -1).
            if is_card
                && card::RESERVED
                    .iter()
                    .any(|r| f.name.eq_ignore_ascii_case(r))
            {
                view.code = -1;
            }
            if named(f, card::NUMBER) {
                view.label = "Card number".into();
                view.icon = "card";
                view.value = card::masked(&card::digits(&f.value));
                view.sensitive = false; // masked; Copy still copies the full number as a secret
                view.hideable = true;
            } else if named(f, card::EXPIRY)
                && let Some(expiry) = card::parse_expiry(&f.value)
            {
                view.label = "Expires".into();
                view.icon = "calendar";
                let expired = card::is_expired(expiry, now);
                view.value = if expired {
                    format!("{} · expired", card::format_expiry(expiry))
                } else {
                    card::format_expiry(expiry)
                };
                view.warning = expired;
            }
            view
        })
        .collect()
}

/// The card network mark index used by icons.slint `BrandMark` (0 = unknown).
pub fn brand_mark(brand: card::Brand) -> i32 {
    match brand {
        card::Brand::Visa => 1,
        card::Brand::Mastercard => 2,
        card::Brand::Amex => 3,
        card::Brand::Elo => 4,
        card::Brand::Hipercard => 5,
        card::Brand::Discover => 6,
        card::Brand::Diners => 7,
        card::Brand::Jcb => 8,
        card::Brand::Maestro => 9,
        card::Brand::Unknown => 0,
    }
}

/// These item types need their own check on every visit to their details.
pub fn needs_detail_check(kind: ItemKind) -> bool {
    matches!(kind, ItemKind::Identity | ItemKind::BankAccount)
}

pub fn item_password_strength(item: &ItemData) -> health::Strength {
    let words: Vec<&str> = [item.title.as_str(), item.username.as_str()]
        .into_iter()
        .chain(item.urls.iter().map(String::as_str))
        .filter(|word| !word.is_empty())
        .collect();
    health::strength(&item.password, &words)
}

/// Code for `Messages.weakness` (0 = nothing to say).
pub fn weakness_code(strength: &health::Strength) -> i32 {
    use health::Pattern;
    match strength.pattern {
        Pattern::KeyboardPattern => 1,
        Pattern::Repeats => 2,
        Pattern::Common => 3,
        Pattern::SimilarToCommon => 4,
        Pattern::Sequence => 5,
        Pattern::Dates => 6,
        Pattern::SingleWord => 7,
        Pattern::Names => 8,
        Pattern::None if strength.is_weak() => 9,
        Pattern::None => 0,
    }
}

/// How long ago, for `Messages.ago`: (unit, amount) with unit 0 today, 1 days, 2 months,
/// 3 years; (-1, 0) when unknown.
pub fn ago(then: i64, now: i64) -> (i32, i32) {
    if then <= 0 {
        return (-1, 0);
    }
    let days = (now - then).max(0) / 86_400;
    match days {
        0 => (0, 0),
        1..=59 => (1, days as i32),
        60..=729 => (2, (days / 30) as i32),
        _ => (3, (days / 365) as i32),
    }
}

/// A line of an authenticator's notes naming whose code it is ("Issuer: Example"); empty
/// for an empty value.
pub fn code_note_line(label: &str, value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        String::new()
    } else {
        format!("{label}: {value}")
    }
}

/// Where a security log line came from, for its tag (`SecurityLine.source`): 0 this app,
/// 1 the browser extension, 2 a phone (its autofill, its passkeys), 3 sync (devices joined or
/// removed, a vault key renewed on another device), 4 the SSH agent, 5 auto-type, 6 AI agents.
#[cfg(not(target_arch = "wasm32"))]
pub fn security_source(kind: u16, detail: &str) -> i32 {
    use vault_platform::security_log::{item_lock, kind as k};
    match kind {
        k::EXTENSION_GAVE
        | k::EXTENSION_SAVED
        | k::LOCKED_FILL
        | k::DROP_FOREIGN
        | k::LOCKED_FILLS_DISOWNED => 1,
        k::ITEM_LOCK_OPENED | k::ITEM_LOCK_FAILED if detail == item_lock::EXTENSION => 1,
        k::AUTOFILL_GAVE | k::PASSKEY_USED | k::APP_LINKED => 2,
        k::DEVICE_JOINED | k::DEVICE_REMOVED => 3,
        k::KEY_RENEWED if detail == "taken" => 3,
        k::SSH_SIGNED => 4,
        k::AUTOTYPED => 5,
        k::AI_CONNECTED | k::AI_ENDED | k::AI_GAVE | k::AI_FAILED | k::AI_AUTO | k::AI_SAVED => 6,
        _ => 0,
    }
}

/// The most tags the item page shows as chips; the rest are counted in one more chip.
const TAG_CHIPS: usize = 6;

/// An item's tags as the item page's chips: the first six, then "+n" for the rest.
pub fn tag_chips(tags: &[String]) -> Vec<slint::SharedString> {
    let mut chips: Vec<slint::SharedString> = tags
        .iter()
        .take(TAG_CHIPS)
        .map(|tag| tag.as_str().into())
        .collect();
    if tags.len() > TAG_CHIPS {
        chips.push(format!("+{}", tags.len() - TAG_CHIPS).into());
    }
    chips
}

/// `YYYY-MM-DD` in UTC (language-neutral).
pub fn date(unix: i64) -> String {
    if unix <= 0 {
        return String::from("—");
    }
    let days = unix.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// How a chosen line icon is kept in an item's `icon_url`: the field where a chosen site or
/// picture link goes, so it syncs with the item and needs no new format. Anything without
/// this prefix is a site or a link.
pub const GLYPH: &str = "glyph:";

/// The colours an icon can wear (`IconLook` in icons.slint): 0 its own, then nine.
pub const ICON_COLORS: i32 = 10;

/// A line icon chosen for an item (or, on the phone, a vault) and its colours: the icon's and
/// its tile's, as indices into the apps' palette (0 = the icon's own look). Written
/// `bank` or, with colours chosen, `bank:2:5` (after `glyph:` in an item).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IconLook {
    pub name: String,
    pub color: i32,
    pub background: i32,
}

impl IconLook {
    pub fn new(name: &str, color: i32, background: i32) -> Self {
        let colour = |index: i32| {
            if (0..ICON_COLORS).contains(&index) {
                index
            } else {
                0
            }
        };
        Self {
            name: name.trim().to_owned(),
            color: colour(color),
            background: colour(background),
        }
    }

    /// `bank` or `bank:2:5`; `None` for no icon. Colours out of range are the icon's own.
    pub fn parse(spec: &str) -> Option<Self> {
        let mut parts = spec.trim().split(':');
        let name = parts.next().filter(|name| !name.is_empty())?;
        let mut number = || parts.next().and_then(|part| part.parse().ok()).unwrap_or(0);
        let color = number();
        let background = number();
        Some(Self::new(name, color, background))
    }

    /// The vault's own icon (its settings, format v12), if it has one.
    pub fn of_vault(settings: &vault_core::VaultSettings) -> Option<Self> {
        (!settings.icon.is_empty()).then(|| {
            Self::new(
                &settings.icon,
                i32::from(settings.icon_color),
                i32::from(settings.icon_background),
            )
        })
    }

    /// `settings` with this icon in them (`None`: the vault's initial). Names that aren't a
    /// line icon's are left to `Vault::set_settings` to refuse.
    pub fn into_vault(
        look: Option<&Self>,
        settings: &vault_core::VaultSettings,
    ) -> vault_core::VaultSettings {
        let colour = |index: i32| u8::try_from(index).unwrap_or(0);
        let mut settings = settings.clone();
        match look.filter(|look| !look.name.is_empty()) {
            Some(look) => {
                settings.icon.clone_from(&look.name);
                settings.icon_color = colour(look.color);
                settings.icon_background = colour(look.background);
            }
            None => {
                settings.icon.clear();
                settings.icon_color = 0;
                settings.icon_background = 0;
            }
        }
        settings
    }

    /// The line icon an item's `icon_url` chose, if it chose one.
    pub fn of_icon_url(icon_url: &str) -> Option<Self> {
        Self::parse(icon_url.trim().strip_prefix(GLYPH)?)
    }

    /// As written: the name alone while both colours are the icon's own.
    pub fn spec(&self) -> String {
        if self.color == 0 && self.background == 0 {
            self.name.clone()
        } else {
            format!("{}:{}:{}", self.name, self.color, self.background)
        }
    }

    pub fn icon_url(&self) -> String {
        format!("{GLYPH}{}", self.spec())
    }
}

/// The date and the time to the minute ("2026-11-23 19:42"), `offset_minutes` away from UTC
/// (the device's own clock).
pub fn date_time(unix: i64, offset_minutes: i32) -> String {
    if unix <= 0 {
        return String::from("—");
    }
    let local = unix + i64::from(offset_minutes) * 60;
    let minutes = local.rem_euclid(86_400) / 60;
    format!("{} {:02}:{:02}", date(local), minutes / 60, minutes % 60)
}

/// The website typed in "Icon from", tidied: trimmed, `https://` added when missing, empty
/// when nothing usable was typed.
pub fn icon_site(text: &str) -> String {
    let text = text.trim();
    if text.is_empty() || text.contains(char::is_whitespace) {
        return String::new();
    }
    if text.contains("://") {
        text.to_owned()
    } else {
        format!("https://{text}")
    }
}

/// Current Unix time in seconds.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Current (month, year) in UTC.
pub fn now_month_year() -> (u32, u32) {
    card::this_month()
}

/// Index tabs: 0 all, 1 favorites, 2 logins, 3 cards, 4 secure notes, 5 SSH keys, 6 passkeys,
/// 7 identities, then the items not in use: 8 templates, 9 archived, 10 the trash; and 11 bank
/// accounts (added later, shown after the identities).
pub const CATEGORY_COUNT: usize = 12;
pub const CATEGORY_BANK: i32 = 11;
pub const CATEGORY_REUSED_PASSWORD: i32 = 12;
pub const CATEGORY_IDENTITIES: i32 = 7;
pub const CATEGORY_TEMPLATES: i32 = 8;
pub const CATEGORY_ARCHIVE: i32 = 9;
pub const CATEGORY_TRASH: i32 = 10;

pub fn kind_to_int(kind: ItemKind) -> i32 {
    match kind {
        ItemKind::Login => 0,
        ItemKind::Card => 1,
        ItemKind::SecureNote => 2,
        ItemKind::Passkey => 3,
        ItemKind::SshKey => 4,
        ItemKind::Identity => 5,
        ItemKind::BankAccount => 6,
    }
}

/// A file's size as people read it: `512 B`, `12 KB`, `3.4 MB`.
pub fn file_size(bytes: usize) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < KB * KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{:.1} MB", b / KB / KB)
    }
}

/// Seconds before the auto-lock when the countdown shows: the last minute, or the last half
/// of a shorter wait.
pub fn lock_warning_lead(total_seconds: u64) -> u64 {
    60.min(total_seconds / 2)
}

/// The editor's kind for a login kept for its two-step codes only (see [`editor_kind`]).
pub const EDITOR_AUTHENTICATOR: i32 = 3;
/// The editor's kind for an SSH key.
pub const EDITOR_SSH: i32 = 4;
/// The editor's kind for an identity.
pub const EDITOR_IDENTITY: i32 = 5;
/// The editor's kind for a bank account.
pub const EDITOR_BANK: i32 = 6;

/// What the editor shows an item as: 0 login, 1 card, 2 secure note, or
/// [`EDITOR_AUTHENTICATOR`] for a login with a one-time code secret and no password.
pub fn editor_kind(item: &vault_core::ItemData) -> i32 {
    match item.kind {
        ItemKind::Login if item.password.is_empty() && !item.totp.is_empty() => {
            EDITOR_AUTHENTICATOR
        }
        ItemKind::Card => 1,
        ItemKind::SecureNote => 2,
        ItemKind::SshKey => EDITOR_SSH,
        ItemKind::Identity => EDITOR_IDENTITY,
        ItemKind::BankAccount => EDITOR_BANK,
        _ => 0,
    }
}

/// The kind an editor kind is saved as (an authenticator entry is a login).
pub fn editor_kind_to_kind(value: i32) -> ItemKind {
    match value {
        1 => ItemKind::Card,
        2 => ItemKind::SecureNote,
        EDITOR_SSH => ItemKind::SshKey,
        EDITOR_IDENTITY => ItemKind::Identity,
        EDITOR_BANK => ItemKind::BankAccount,
        _ => ItemKind::Login,
    }
}

/// The editor kind for a new item asked for from list `category` (2 logins, 3 cards, 4 notes)
/// or from the Authenticator page.
/// The site's name in a web address: `https://www.example.com:8443/x` → `example.com`.
pub fn site_name(url: &str) -> String {
    let url = url.trim();
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    let host = host.split(':').next().unwrap_or_default().to_lowercase();
    host.strip_prefix("www.").map(str::to_owned).unwrap_or(host)
}

/// The name an authenticator item takes when none was typed: the service in its setup key
/// (`otpauth://` link), else its website's name.
pub fn authenticator_title(setup_key: &str, website: &str) -> String {
    let issuer = vault_core::totp::names(setup_key).issuer;
    if issuer.is_empty() {
        site_name(website)
    } else {
        issuer
    }
}

/// Each character of a text shown in clear with what it is, for its colour: 0 a letter, 1 a
/// digit, 2 a symbol, 3 a space.
pub fn shown_chars(text: &str) -> impl Iterator<Item = (char, i32)> + '_ {
    text.chars().map(|ch| {
        let kind = if ch.is_alphabetic() {
            0
        } else if ch.is_numeric() {
            1
        } else if ch.is_whitespace() {
            3
        } else {
            2
        };
        (ch, kind)
    })
}

/// `text` with each line break as `\n` (a file or an import may hold `\r\n` or a lone `\r`,
/// which a text on screen doesn't break at).
pub fn plain_line_breaks(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// The part of `text` between two byte offsets (in either order), as a text input gives a
/// selection; `None` when an offset is past the end or inside a character.
pub fn byte_slice(text: &str, from: i32, to: i32) -> Option<&str> {
    let start = usize::try_from(from.min(to)).ok()?;
    let end = usize::try_from(from.max(to)).ok()?;
    text.get(start..end)
}

/// `text` without the part between two byte offsets (a cut); unchanged when they don't fall
/// on characters.
pub fn without_slice(text: &str, from: i32, to: i32) -> String {
    let start = usize::try_from(from.min(to)).unwrap_or(0);
    let end = usize::try_from(from.max(to)).unwrap_or(0);
    match (text.get(..start), text.get(end..)) {
        (Some(before), Some(after)) => [before, after].concat(),
        _ => text.to_owned(),
    }
}

/// A key as the emergency kit prints it, one character per box: its two-character prefix, then
/// `groups` groups of `group_len`, with a `-` between them; "" for a box still empty. What was
/// typed counts only for its letters and digits (dashes and spaces don't matter), in capitals;
/// anything past the last box is left out.
pub fn key_cells(typed: &str, groups: usize, group_len: usize) -> Vec<String> {
    let mut chars = typed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase().to_string());
    let mut cells: Vec<String> = (0..2).map(|_| chars.next().unwrap_or_default()).collect();
    for _ in 0..groups {
        cells.push("-".into());
        cells.extend((0..group_len).map(|_| chars.next().unwrap_or_default()));
    }
    cells
}

pub fn new_item_kind(category: i32, authenticator: bool) -> i32 {
    if authenticator {
        return EDITOR_AUTHENTICATOR;
    }
    match category {
        3 => 1,
        4 => 2,
        5 => EDITOR_SSH,
        CATEGORY_IDENTITIES => EDITOR_IDENTITY,
        CATEGORY_BANK => EDITOR_BANK,
        _ => 0,
    }
}

pub fn in_category(summary: &ItemSummary, category: i32) -> bool {
    // Templates, archived items and the trash have lists of their own, and only there.
    match category {
        CATEGORY_TEMPLATES => return summary.template && summary.trashed_at == 0,
        CATEGORY_ARCHIVE => return summary.archived && summary.trashed_at == 0,
        CATEGORY_TRASH => return summary.trashed_at != 0,
        _ if !summary.is_active() => return false,
        _ => {}
    }
    match category {
        CATEGORY_IDENTITIES => summary.kind == ItemKind::Identity,
        CATEGORY_BANK => summary.kind == ItemKind::BankAccount,
        1 => summary.favorite,
        2 => summary.kind == ItemKind::Login,
        3 => summary.kind == ItemKind::Card,
        4 => summary.kind == ItemKind::SecureNote,
        5 => summary.kind == ItemKind::SshKey,
        // Every item that keeps a passkey, whatever its kind: where they are all seen.
        6 => summary.passkeys > 0,
        _ => true,
    }
}

///
/// `app:` finds the logins an Android app uses (`app:` alone, every one with an app;
/// `app:example`, those whose package says it); an app's package is searched like the rest.
pub fn matches_search(summary: &ItemSummary, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    if let Some(package) = query.strip_prefix(APP_SEARCH) {
        let package = package.trim();
        return summary
            .apps
            .iter()
            .any(|app| app.to_lowercase().contains(package));
    }
    query.is_empty()
        || [&summary.title, &summary.username, &summary.url]
            .into_iter()
            .chain(&summary.apps)
            .any(|field| field.to_lowercase().contains(&query))
        || summary
            .tags
            .iter()
            .any(|tag| tag.to_lowercase().contains(query.trim_start_matches('#')))
}

/// The search that finds logins by the Android apps that use them ([`matches_search`]).
pub const APP_SEARCH: &str = "app:";

/// The websites among a login's addresses: an Android app's address isn't one, it has rows
/// of its own ([`linked_apps`]) and never opens a browser.
pub fn web_urls(urls: &[String]) -> Vec<&String> {
    urls.iter()
        .filter(|url| !vault_core::app_address::is_app(url))
        .collect()
}

/// An Android app among a login's addresses, as its row shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRow {
    pub package: String,
    /// Saved with its certificate: the phone fills it.
    pub confirmed: bool,
    /// The address as kept.
    pub address: String,
}

/// The Android apps among a login's addresses, in order (an address that doesn't read as one
/// is shown by its text, unconfirmed, so it can be removed).
pub fn linked_apps(urls: &[String]) -> Vec<AppRow> {
    urls.iter()
        .filter(|url| vault_core::app_address::is_app(url))
        .map(|url| {
            let parsed = vault_core::app_address::parse(url);
            AppRow {
                package: vault_core::app_address::display_package(url)
                    .unwrap_or_else(|| url.trim())
                    .to_owned(),
                confirmed: parsed.is_some_and(|app| app.signed),
                address: url.clone(),
            }
        })
        .collect()
}

/// A login's addresses after the editor: its first website is `website` ("" takes the
/// websites away, as the field always did), its other websites stay, then the apps the editor
/// kept or added (`apps`, their addresses).
pub fn edited_urls(old: &[String], website: &str, apps: &[String]) -> Vec<String> {
    let website = website.trim();
    let mut urls: Vec<String> = Vec::new();
    if !website.is_empty() {
        urls.push(website.to_owned());
        urls.extend(web_urls(old).into_iter().skip(1).cloned());
    }
    for app in apps {
        if !urls.contains(app) {
            urls.push(app.clone());
        }
    }
    urls
}

/// What a change altered, for the item's earlier versions (`Messages.change-name`): 1 the
/// title, 2 the username, 3 the password, 4 the websites, 5 the notes, 6 the one-time code,
/// 7 the fields, 8 the recovery codes, 9 anything else (tags, expiry, kind, icon...).
pub fn version_changes(before: &vault_core::ItemData, after: &vault_core::ItemData) -> Vec<i32> {
    let mut changes = Vec::new();
    for (code, differs) in [
        (1, before.title != after.title),
        (2, before.username != after.username),
        (3, before.password != after.password),
        (4, before.urls != after.urls),
        (5, before.notes != after.notes),
        (6, before.totp != after.totp),
        (7, before.custom_fields != after.custom_fields),
        (8, before.recovery_codes != after.recovery_codes),
    ] {
        if differs {
            changes.push(code);
        }
    }
    if changes.is_empty() {
        changes.push(9);
    }
    changes
}

/// One value an earlier version held, as its row shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionValue {
    /// What it is (`version_changes`' codes; 7 a field, named by `name`).
    pub code: i32,
    pub name: String,
    pub value: String,
    /// Shown masked until its eye is used (behind the item lock's check).
    pub secret: bool,
    /// Not what the item holds now.
    pub differs: bool,
}

/// What an earlier version held, each value marked when the item holds something else now:
/// the title, username, websites, password, notes, one-time code's secret, every field and
/// the recovery codes. A value empty in both is left out.
pub fn version_values(
    version: &vault_core::ItemData,
    current: &vault_core::ItemData,
) -> Vec<VersionValue> {
    let mut values = Vec::new();
    let push = |values: &mut Vec<VersionValue>, code: i32, value: String, now: String, secret| {
        if value.is_empty() && now.is_empty() {
            return;
        }
        let differs = value != now;
        values.push(VersionValue {
            code,
            name: String::new(),
            value,
            secret,
            differs,
        });
    };
    push(
        &mut values,
        1,
        version.title.clone(),
        current.title.clone(),
        false,
    );
    push(
        &mut values,
        2,
        version.username.clone(),
        current.username.clone(),
        false,
    );
    push(
        &mut values,
        4,
        version.urls.join(", "),
        current.urls.join(", "),
        false,
    );
    push(
        &mut values,
        3,
        version.password.clone(),
        current.password.clone(),
        true,
    );
    // A secure note's text is its secret.
    let note_secret = version.kind == vault_core::ItemKind::SecureNote;
    push(
        &mut values,
        5,
        version.notes.clone(),
        current.notes.clone(),
        note_secret,
    );
    push(
        &mut values,
        6,
        version.totp.clone(),
        current.totp.clone(),
        true,
    );
    for field in &version.custom_fields {
        if version.kind == ItemKind::Identity
            && field.name.eq_ignore_ascii_case(identity::HIDDEN_DETAILS)
        {
            continue;
        }
        let now = current
            .custom_fields
            .iter()
            .find(|f| f.name == field.name)
            .map(|f| f.value.clone())
            .unwrap_or_default();
        let differs = now != field.value;
        if field.value.is_empty() && !differs {
            continue;
        }
        values.push(VersionValue {
            code: 7,
            name: field.name.clone(),
            value: field.value.clone(),
            secret: field.sensitive,
            differs,
        });
    }
    let codes = |item: &vault_core::ItemData| {
        item.recovery_codes
            .iter()
            .map(|c| c.code.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    };
    push(&mut values, 8, codes(version), codes(current), true);
    values
}

/// A date typed as `YYYY-MM-DD` (the form [`date`] writes), as Unix seconds at midnight UTC.
/// `None` when it isn't one.
pub fn parse_date(text: &str) -> Option<i64> {
    let mut parts = text.trim().splitn(3, '-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let unix = (era * 146_097 + doe - 719_468) * 86_400;
    // A day the month doesn't have (31 April) comes back as another date.
    (date(unix) == format!("{year:04}-{month:02}-{day:02}")).then_some(unix)
}

/// Items for the list (sorted by title) plus per-category counts. With a older, the list
/// shows that folder's items and category is ignored.
pub fn filter(
    summaries: &[ItemSummary],
    category: i32,
    folder: Option<FolderId>,
    query: &str,
) -> (Vec<usize>, [i32; CATEGORY_COUNT]) {
    let mut counts = [0i32; CATEGORY_COUNT];
    for summary in summaries {
        for (category, count) in counts.iter_mut().enumerate() {
            if in_category(summary, category as i32) {
                *count += 1;
            }
        }
    }
    let mut visible: Vec<usize> = (0..summaries.len())
        .filter(|&i| {
            let shown = match folder {
                Some(folder) => summaries[i].folder == Some(folder) && summaries[i].is_active(),
                None => in_category(&summaries[i], category),
            };
            shown && matches_search(&summaries[i], query)
        })
        .collect();
    visible.sort_by_key(|&i| summaries[i].title.to_lowercase());
    (visible, counts)
}

/// Second line of a list row: username, else the website host.
pub fn subtitle(summary: &ItemSummary) -> String {
    if needs_detail_check(summary.kind) {
        return String::new();
    }
    if !summary.card_hint.is_empty() {
        return summary.card_hint.clone();
    }
    if !summary.username.is_empty() {
        return summary.username.clone();
    }
    if let Some(package) = vault_core::app_address::display_package(&summary.url) {
        return package.to_owned();
    }
    let url = summary
        .url
        .split_once("://")
        .map_or(summary.url.as_str(), |(_, rest)| rest);
    url.split('/').next().unwrap_or_default().to_owned()
}

/// Fallback letter for an item without an icon.
pub fn initial(title: &str) -> String {
    title
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_else(|| "•".to_owned())
}

/// Muted colours that read well behind white text in both themes.
/// Clear, saturated tones that keep white initials readable (no muddy olives or browns).
const TINTS: [(u8, u8, u8); 8] = [
    (0x3D, 0x6F, 0xD6), // blue
    (0x7B, 0x5C, 0xD6), // violet
    (0x16, 0x93, 0x72), // green
    (0xD2, 0x63, 0x35), // orange
    (0xC0, 0x4A, 0x84), // magenta
    (0x17, 0x8A, 0xB0), // cyan
    (0xC8, 0x45, 0x45), // red
    (0x5B, 0x7F, 0x2E), // leaf
];

/// Stable fallback colour: cards, notes and passkeys get fixed tones; logins hash their site
/// (or title) so the same service always gets the same colour.
pub fn tint(kind: ItemKind, key: &str) -> (u8, u8, u8) {
    match kind {
        ItemKind::Card => (0x4A, 0x5D, 0x7E),
        ItemKind::SecureNote => (0x2F, 0x7D, 0x68),
        ItemKind::Passkey => (0x5C, 0x4B, 0x7A),
        ItemKind::SshKey => (0x3E, 0x4A, 0x5C),
        ItemKind::Identity => (0x7A, 0x5A, 0x3C),
        ItemKind::BankAccount => (0x2E, 0x6B, 0x5E),
        ItemKind::Login => {
            // FNV-1a: tiny, stable across runs and platforms.
            let hash = key.to_lowercase().bytes().fold(0x811C_9DC5u32, |h, b| {
                (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
            });
            TINTS[hash as usize % TINTS.len()]
        }
    }
}

/// Guesses per second assumed for crack-time estimates: the worst realistic case for a password
/// from a website's leaked database. The site stored fast hashes (MD5), and the attacker runs
/// hashcat on a small rig: one RTX 4090 does about 164 billion MD5 guesses per second (hashcat
/// 6.2 benchmark), so six of them make about a trillion. Slow hashes (bcrypt, Argon2) would take
/// millions of times longer.
pub const GUESSES_PER_SECOND: f64 = 1e12;

const AGE_OF_UNIVERSE_YEARS: f64 = 13.8e9;

/// Years ago (counted from 2026) of the milestones used for comparisons, with their codes in
/// model.slint → Messages.crack-comparison. Sorted from the most recent.
const MILESTONES: [(f64, i32); 12] = [
    (19.0, 7),       // the first iPhone (2007)
    (35.0, 8),       // the World Wide Web opened to everyone (1991)
    (57.0, 9),       // the first Moon landing (1969)
    (250.0, 10),     // James Watt's steam engine (1776)
    (576.0, 11),     // Gutenberg's printing press (~1450)
    (1026.0, 12),    // Vikings reached North America (~1000)
    (2070.0, 13),    // Julius Caesar ruled Rome (44 BC)
    (4580.0, 14),    // the Great Pyramid of Giza (~2560 BC)
    (12_000.0, 15),  // the first farms (~10,000 BC)
    (300_000.0, 16), // the first modern humans
    (66e6, 17),      // the dinosaurs died out
    (4.5e9, 18),     // the Earth formed
];

/// Bits above which there are more passwords than atoms in the whole Earth (about 1.3 × 10⁵⁰,
/// close to 2¹⁶⁷).
const EARTH_ATOMS_BITS: f64 = 167.0;
/// Bits above which there are more passwords than atoms in the observable universe (about
/// 10⁸⁰, close to 2²⁶⁶).
const UNIVERSE_ATOMS_BITS: f64 = 266.0;
/// Years until the last, smallest stars (red dwarfs) burn out: about ten trillion.
const LAST_STARS_YEARS: f64 = 1e13;

/// Light-hearted comparison for an average crack time (see `Messages.crack-comparison`).
/// Past the age of the universe it keeps changing as the password grows, instead of
/// repeating the same line.
pub fn crack_comparison(bits: f64) -> i32 {
    let seconds = (bits - 1.0).exp2() / GUESSES_PER_SECOND;
    let years = seconds / (365.25 * 24.0 * 3600.0);
    if seconds < 1.0 {
        1
    } else if seconds < 60.0 {
        2
    } else if seconds < 3600.0 {
        3
    } else if seconds < 24.0 * 3600.0 {
        4
    } else if years < 1.0 {
        5
    } else if years < AGE_OF_UNIVERSE_YEARS {
        // The oldest milestone it outlasts: "if they'd started when …, they'd still be at it".
        MILESTONES
            .iter()
            .rev()
            .find(|(ago, _)| years >= *ago)
            .map_or(6, |(_, code)| *code)
    } else if bits >= UNIVERSE_ATOMS_BITS {
        23
    } else if bits >= EARTH_ATOMS_BITS {
        22
    } else if years >= AGE_OF_UNIVERSE_YEARS * 1e9 {
        // Even a billion times more guesses per second would outlast the universe.
        21
    } else if years >= LAST_STARS_YEARS {
        20
    } else {
        19
    }
}

/// Crack-time units (texts in model.slint → Messages.crack-time).
pub mod crack {
    pub const INSTANT: i32 = 0;
    pub const SECONDS: i32 = 1;
    pub const MINUTES: i32 = 2;
    pub const HOURS: i32 = 3;
    pub const DAYS: i32 = 4;
    pub const YEARS: i32 = 5;
    pub const THOUSAND_YEARS: i32 = 6;
    pub const MILLION_YEARS: i32 = 7;
    pub const BILLION_YEARS: i32 = 8;
    /// Past the age of the universe (13.8 billion years), counted in ages of the universe:
    /// `n` times, then thousands, millions, billions and trillions of times…
    pub const UNIVERSE_TIMES: i32 = 9;
    pub const UNIVERSE_THOUSANDS: i32 = 10;
    pub const UNIVERSE_MILLIONS: i32 = 11;
    pub const UNIVERSE_BILLIONS: i32 = 12;
    pub const UNIVERSE_TRILLIONS: i32 = 13;
    /// …and beyond that, a 1 followed by `n` zeros times the age of the universe.
    pub const UNIVERSE_POWER: i32 = 14;
}

/// Average time to guess a secret with `bits` of entropy (half the search space), as a unit and
/// a rounded amount, e.g. `(MILLION_YEARS, 40)`.
pub fn crack_time(bits: f64) -> (i32, i32) {
    const MINUTE: f64 = 60.0;
    const HOUR: f64 = 60.0 * MINUTE;
    const DAY: f64 = 24.0 * HOUR;
    const YEAR: f64 = 365.25 * DAY;
    let seconds = (bits - 1.0).exp2() / GUESSES_PER_SECOND;
    let years = seconds / YEAR;
    let ages = years / AGE_OF_UNIVERSE_YEARS;
    let (unit, amount) = if seconds < 1.0 {
        (crack::INSTANT, 0.0)
    } else if seconds < MINUTE {
        (crack::SECONDS, seconds)
    } else if seconds < HOUR {
        (crack::MINUTES, seconds / MINUTE)
    } else if seconds < DAY {
        (crack::HOURS, seconds / HOUR)
    } else if seconds < YEAR {
        (crack::DAYS, seconds / DAY)
    } else if years < 1e3 {
        (crack::YEARS, years)
    } else if years < 1e6 {
        (crack::THOUSAND_YEARS, years / 1e3)
    } else if years < 1e9 {
        (crack::MILLION_YEARS, years / 1e6)
    } else if ages < 1.0 {
        (crack::BILLION_YEARS, years / 1e9)
    } else if ages < 999.5 {
        (crack::UNIVERSE_TIMES, ages)
    } else if ages < 999.5e3 {
        (crack::UNIVERSE_THOUSANDS, ages / 1e3)
    } else if ages < 999.5e6 {
        (crack::UNIVERSE_MILLIONS, ages / 1e6)
    } else if ages < 999.5e9 {
        (crack::UNIVERSE_BILLIONS, ages / 1e9)
    } else if ages < 999.5e12 {
        (crack::UNIVERSE_TRILLIONS, ages / 1e12)
    } else {
        (crack::UNIVERSE_POWER, ages.log10().floor())
    };
    (
        unit,
        (amount.round().min(f64::from(i32::MAX)) as i32).max(i32::from(unit != crack::INSTANT)),
    )
}

/// "123456" → "123 456" (easier to read and type).
pub fn group_code(code: &str) -> String {
    if code.len() == 6 || code.len() == 8 {
        let (a, b) = code.split_at(code.len() / 2);
        format!("{a} {b}")
    } else {
        code.to_owned()
    }
}

#[cfg(test)]
mod app_tests {
    use super::*;

    fn signed(package: &str) -> String {
        format!("androidapp://{}@{package}", "AB".repeat(32))
    }

    #[test]
    fn apps_are_rows_of_their_own_never_websites() {
        let urls = vec![
            "https://bank.example".to_owned(),
            signed("com.example.bank"),
            "https://www.bank.example".to_owned(),
            "androidapp://com.example.other".to_owned(),
            format!("android://{}@com.example.imported/", "AAAA".repeat(16)),
        ];
        assert_eq!(
            web_urls(&urls),
            [&urls[0], &urls[2]],
            "an app's address is no website"
        );
        let apps = linked_apps(&urls);
        assert_eq!(apps.len(), 3);
        assert_eq!(apps[0].package, "com.example.bank");
        assert!(apps[0].confirmed);
        assert_eq!(apps[1].package, "com.example.other");
        assert!(!apps[1].confirmed);
        assert_eq!(apps[2].package, "com.example.imported");
        assert!(!apps[2].confirmed);
        assert_eq!(apps[2].address, urls[4]);
        // The editor: the website changed, the other website kept, one app removed.
        assert_eq!(
            edited_urls(&urls, "https://login.bank.example", &[urls[1].clone()]),
            [
                "https://login.bank.example".to_owned(),
                "https://www.bank.example".to_owned(),
                urls[1].clone()
            ]
        );
        // The website emptied: the apps stay.
        assert_eq!(
            edited_urls(&urls, " ", &[urls[3].clone()]),
            [urls[3].clone()]
        );
        // An app's own login keeps its address.
        let own = vec![signed("com.example.bank")];
        assert_eq!(edited_urls(&own, "", &own), own);
    }

    #[test]
    fn app_search_finds_logins_by_their_apps() {
        let mut vault = vault_core::Vault::create(
            "pw",
            &vault_core::SecretKey::generate().unwrap(),
            None,
            vault_core::KdfParams::minimum().unwrap(),
        )
        .unwrap();
        let mut bank = ItemData::login("Bank", "me", "pw", "https://bank.example");
        bank.urls.push(signed("com.example.bank"));
        vault.add_item(&bank).unwrap();
        vault
            .add_item(&ItemData::login("Shop", "me", "pw", "https://shop.example"))
            .unwrap();
        let all = vault.summaries().unwrap();
        let found = |query: &str| -> Vec<String> {
            all.iter()
                .filter(|s| matches_search(s, query))
                .map(|s| s.title.clone())
                .collect()
        };
        assert_eq!(found("app:"), ["Bank"]);
        assert_eq!(found("APP: example.bank"), ["Bank"]);
        assert!(found("app:shop").is_empty());
        assert_eq!(found("com.example.bank"), ["Bank"]);
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;
    use vault_core::{CustomField, ItemData};

    #[test]
    fn a_version_shows_its_values_and_what_differs_from_now() {
        let mut old = ItemData::login("Mail", "me", "old-pw", "https://mail.example");
        old.custom_fields.push(CustomField {
            name: "PIN".into(),
            value: "1234".into(),
            sensitive: true,
        });
        let mut now = old.clone();
        now.password = "new-pw".into();
        now.notes = "added later".into();
        let values = version_values(&old, &now);
        let get = |code: i32| values.iter().find(|v| v.code == code).unwrap();
        assert!(!get(1).differs && !get(2).differs && !get(4).differs);
        assert!(get(3).differs && get(3).secret && get(3).value == "old-pw");
        // Empty then, something now: shown as empty, marked.
        assert!(get(5).differs && get(5).value.is_empty());
        let pin = get(7);
        assert_eq!(
            (pin.name.as_str(), pin.secret, pin.differs),
            ("PIN", true, false)
        );
        // Nothing empty in both (no code, no recovery codes).
        assert!(values.iter().all(|v| v.code != 6 && v.code != 8));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn bank_editor_keeps_a_custom_name_and_uses_only_the_selected_code_system() {
        let mut fields = bank::layout(&bank::new("Test account", true));
        let mut previous = String::new();
        fields[0].value = "341".into();
        assert!(update_bank_name(&mut fields, &mut previous, 0, true));
        assert_eq!(fields[1].value, "Itaú Unibanco");
        assert_eq!(
            editor_bank_look(&fields, true).unwrap().site,
            "https://itau.com.br"
        );
        fields[0].value.clear();
        assert!(update_bank_name(&mut fields, &mut previous, 0, true));
        assert!(fields[1].value.is_empty());
        fields[1].value = "My branch".into();
        fields[7].value = "DEUTDEFF".into();
        assert!(!update_bank_name(&mut fields, &mut previous, 7, false));
        assert_eq!(fields[1].value, "My branch");
        fields[7].value = "341".into();
        assert!(editor_bank_look(&fields, false).is_none());
    }

    #[test]
    fn bank_holder_document_label_checks_the_number() {
        let mut item = bank::new("Test account", true);
        for (value, code) in [
            ("529.982.247-25", 112),
            ("11222333000181", 111),
            ("11.222.333/0001-80", 106),
            ("123", 106),
        ] {
            bank::set(&mut item, bank::HOLDER_TAX_NUMBER, value);
            let row = bank_page(&item)
                .numbers
                .into_iter()
                .find(|row| row.value == value)
                .unwrap();
            assert_eq!(row.code, code);
            assert!(!row.hideable);
        }
    }

    #[test]
    fn shown_chars_by_kind() {
        let kinds: Vec<i32> = super::shown_chars("aZ9 #é").map(|(_, k)| k).collect();
        assert_eq!(kinds, [0, 0, 1, 3, 2, 0]);
    }

    #[test]
    fn line_breaks_as_typed() {
        assert_eq!(super::plain_line_breaks("a\r\n\r\nb\rc\n"), "a\n\nb\nc\n");
    }

    #[test]
    fn selections_by_byte_offsets() {
        assert_eq!(super::byte_slice("añb", 3, 1), Some("ñ"));
        assert_eq!(super::byte_slice("añb", 2, 3), None);
        assert_eq!(super::byte_slice("ab", 0, 9), None);
        assert_eq!(super::without_slice("a\nbc", 1, 3), "ac");
        assert_eq!(super::without_slice("añb", 0, 2), "añb");
    }

    use super::*;

    #[test]
    fn security_lines_say_where_they_came_from() {
        use vault_platform::security_log::{item_lock, kind};
        assert_eq!(security_source(kind::EXTENSION_GAVE, ""), 1);
        assert_eq!(
            security_source(kind::ITEM_LOCK_OPENED, item_lock::EXTENSION),
            1
        );
        assert_eq!(security_source(kind::ITEM_LOCK_OPENED, item_lock::TYPED), 0);
        assert_eq!(security_source(kind::DEVICE_JOINED, "Phone"), 3);
        assert_eq!(security_source(kind::KEY_RENEWED, "taken"), 3);
        assert_eq!(security_source(kind::KEY_RENEWED, ""), 0);
        assert_eq!(security_source(kind::SSH_SIGNED, "ssh.exe"), 4);
        assert_eq!(security_source(kind::UNLOCKED, "password"), 0);
    }

    #[test]
    fn an_authenticators_note_lines() {
        assert_eq!(code_note_line("Issuer", " Example "), "Issuer: Example");
        assert_eq!(code_note_line("Account", "  "), "");
    }

    #[test]
    fn tags_become_at_most_six_chips_and_a_count() {
        let tags: Vec<String> = (1..=8).map(|n| format!("t{n}")).collect();
        let chips = tag_chips(&tags);
        assert_eq!(chips.len(), 7);
        assert_eq!(chips[5].as_str(), "t6");
        assert_eq!(chips[6].as_str(), "+2");
        assert_eq!(tag_chips(&tags[..2]).len(), 2);
    }
    use vault_core::{ItemData, KdfParams, RecoveryKey, SecretKey, Vault};

    fn summaries() -> Vec<ItemSummary> {
        let mut vault = Vault::create(
            "view tests passphrase",
            &SecretKey::generate().unwrap(),
            None::<&RecoveryKey>,
            KdfParams::minimum().unwrap(),
        )
        .unwrap();
        let mut github = ItemData::login("GitHub", "octocat", "p", "https://github.com");
        github.favorite = true;
        github
            .passkeys
            .push(vault_core::Passkey::new("github.com", b"user-1", "octocat", "Octo").unwrap());
        vault.add_item(&github).unwrap();
        vault
            .add_item(&ItemData::login(
                "bank",
                "",
                "p",
                "https://www.bank.example/login",
            ))
            .unwrap();
        vault
            .add_item(&ItemData::new(ItemKind::SecureNote, "Alarm code"))
            .unwrap();
        vault
            .add_item(&ItemData::new(ItemKind::Card, "Visa"))
            .unwrap();
        vault.summaries().unwrap()
    }

    #[test]
    fn categories_counts_and_order() {
        let all = summaries();
        let (visible, counts) = filter(&all, 0, None, "");
        assert_eq!(counts, [4, 1, 2, 1, 1, 0, 1, 0, 0, 0, 0, 0]);
        let titles: Vec<&str> = visible.iter().map(|&i| all[i].title.as_str()).collect();
        assert_eq!(
            titles,
            ["Alarm code", "bank", "GitHub", "Visa"],
            "case-insensitive sort"
        );
        let (favorites, _) = filter(&all, 1, None, "");
        assert_eq!(favorites.len(), 1);
        // Passkeys: every item that keeps one.
        let (passkeys, _) = filter(&all, 6, None, "");
        let titles: Vec<&str> = passkeys.iter().map(|&i| all[i].title.as_str()).collect();
        assert_eq!(titles, ["GitHub"]);
    }

    #[test]
    fn the_trash_the_archive_and_templates_are_listed_apart() {
        let mut all = summaries();
        all[0].trashed_at = 1;
        all[1].archived = true;
        all[2].template = true;
        let (visible, counts) = filter(&all, 0, None, "");
        assert_eq!(visible.len(), 1, "only items in use");
        assert_eq!(
            (
                counts[CATEGORY_TRASH as usize],
                counts[CATEGORY_ARCHIVE as usize],
                counts[CATEGORY_TEMPLATES as usize]
            ),
            (1, 1, 1)
        );
        let (trash, _) = filter(&all, CATEGORY_TRASH, None, "");
        assert_eq!(trash, [0]);
        // A tag is searched like the title; `#` before it is allowed.
        all[3].tags = vec!["Family".into()];
        assert_eq!(filter(&all, 0, None, "#fam").0, [3]);
    }

    #[test]
    fn a_version_tells_what_the_next_change_altered() {
        let before = ItemData::login("Site", "me", "old", "https://s.example");
        let mut after = before.clone();
        after.password = "new".into();
        after.notes = "added".into();
        assert_eq!(version_changes(&before, &after), [3, 5]);
        let mut tagged = before.clone();
        tagged.tags = vec!["work".into()];
        assert_eq!(version_changes(&before, &tagged), [9], "anything else");
    }

    #[test]
    fn dates_typed_read_back() {
        assert_eq!(
            parse_date("2027-03-31").map(date).as_deref(),
            Some("2027-03-31")
        );
        assert_eq!(
            parse_date(" 2024-02-29 ").map(date).as_deref(),
            Some("2024-02-29")
        );
        assert_eq!(parse_date("2023-02-29"), None);
        assert_eq!(parse_date("2027-13-01"), None);
        assert_eq!(parse_date("31/03/2027"), None);
    }

    #[test]
    fn search_looks_at_title_username_and_url() {
        let all = summaries();
        assert_eq!(filter(&all, 0, None, "OCTO").0.len(), 1);
        assert_eq!(filter(&all, 0, None, "bank.example").0.len(), 1);
        assert_eq!(
            filter(&all, 2, None, "visa").0.len(),
            0,
            "search respects the category"
        );
    }

    #[test]
    fn subtitles_and_codes() {
        let all = summaries();
        let bank = all.iter().find(|s| s.title == "bank").unwrap();
        assert_eq!(subtitle(bank), "www.bank.example");
        assert_eq!(group_code("123456"), "123 456");
        assert_eq!(group_code("12345678"), "1234 5678");
        assert_eq!(group_code("1234567"), "1234567");
        assert_eq!(
            editor_kind_to_kind(kind_to_int(ItemKind::Card)),
            ItemKind::Card
        );
    }

    #[test]
    fn icon_sites() {
        assert_eq!(icon_site("  nubank.com.br "), "https://nubank.com.br");
        assert_eq!(icon_site("https://x.example/a"), "https://x.example/a");
        assert_eq!(icon_site(""), "");
        assert_eq!(icon_site("two words"), "");
    }

    #[test]
    fn dates_and_ages() {
        assert_eq!(date(0), "—");
        assert_eq!(date(1_700_000_000), "2023-11-14");
        assert_eq!(date(951_782_400), "2000-02-29");
        // 1_700_000_000 is 2023-11-14 22:13:20 UTC: at UTC-3 the same day at 19:13,
        // in Tokyo (UTC+9) already the next day.
        assert_eq!(date_time(1_700_000_000, 0), "2023-11-14 22:13");
        assert_eq!(date_time(1_700_000_000, -180), "2023-11-14 19:13");
        assert_eq!(date_time(1_700_000_000, 540), "2023-11-15 07:13");
        assert_eq!(date_time(0, 0), "—");
        let now = 1_700_000_000;
        assert_eq!(ago(0, now), (-1, 0));
        assert_eq!(ago(now - 3_600, now), (0, 0));
        assert_eq!(ago(now - 5 * 86_400, now), (1, 5));
        assert_eq!(ago(now - 90 * 86_400, now), (2, 3));
        assert_eq!(ago(now - 800 * 86_400, now), (3, 2));
        assert_eq!(brand_mark(card::Brand::Elo), 4);
    }

    #[test]
    fn icon_looks() {
        // Written before colours could be chosen, and after.
        let plain = IconLook::of_icon_url("glyph:bank").unwrap();
        assert_eq!(
            (plain.name.as_str(), plain.color, plain.background),
            ("bank", 0, 0)
        );
        assert_eq!(plain.icon_url(), "glyph:bank");
        let dressed = IconLook::of_icon_url(" glyph:wifi:2:9 ").unwrap();
        assert_eq!((dressed.color, dressed.background), (2, 9));
        assert_eq!(dressed.spec(), "wifi:2:9");
        assert_eq!(IconLook::new("home", 0, 3).icon_url(), "glyph:home:0:3");
        // Colours out of range, or not numbers, are the icon's own.
        assert_eq!(
            IconLook::parse("key:42:x").unwrap(),
            IconLook::new("key", 0, 0)
        );
        assert_eq!(IconLook::parse("key:-1:5").unwrap().background, 5);
        // No icon: nothing chosen, or a site or picture.
        assert!(IconLook::parse("").is_none());
        assert!(IconLook::of_icon_url("https://example.com").is_none());
        assert!(IconLook::of_icon_url("glyph:").is_none());
    }

    #[test]
    fn a_vaults_icon_in_its_settings() {
        let plain = vault_core::VaultSettings::default();
        assert!(IconLook::of_vault(&plain).is_none(), "its initial");
        let look = IconLook::new("briefcase", 2, 9);
        let dressed = IconLook::into_vault(Some(&look), &plain);
        assert_eq!(
            (
                dressed.icon.as_str(),
                dressed.icon_color,
                dressed.icon_background
            ),
            ("briefcase", 2, 9)
        );
        assert_eq!(dressed.history_limit, plain.history_limit, "the rest kept");
        assert_eq!(IconLook::of_vault(&dressed), Some(look));
        let back = IconLook::into_vault(None, &dressed);
        assert_eq!(back, plain);
    }

    #[test]
    fn card_fields_on_the_item_page() {
        let mut item = ItemData::new(ItemKind::Card, "Visa");
        card::CardDetails {
            number: "4111111111111111".into(),
            expiry: "08/25".into(),
            security_code: "123".into(),
        }
        .apply(&mut item);
        let fields = detail_fields(&item, (11, 2026));
        let labels: Vec<&str> = fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(
            labels,
            ["Card number", "Expires", "Security code"],
            "brand not repeated"
        );
        assert_eq!(fields[0].value, "Visa •••• 1111");
        assert_eq!(fields[0].index, 0);
        assert!(fields[1].warning && fields[1].value.ends_with("expired"));
        assert!(fields[2].sensitive && fields[2].value.is_empty());
        assert_eq!(fields[2].index, 2, "indexes skip nothing in the item");
        let (month, year) = now_month_year();
        assert!((1..=12).contains(&month) && year >= 2026);
    }

    #[test]
    fn lock_warning_leads() {
        assert_eq!(lock_warning_lead(300), 60);
        assert_eq!(lock_warning_lead(60), 30);
        assert_eq!(lock_warning_lead(3600), 60);
    }

    #[test]
    fn authenticator_names() {
        assert_eq!(
            authenticator_title("otpauth://totp/GitHub:me?secret=GEZDGNBV&issuer=GitHub", ""),
            "GitHub"
        );
        assert_eq!(
            authenticator_title("GEZD GNBV", "https://www.example.com/login"),
            "example.com"
        );
        assert_eq!(authenticator_title("GEZDGNBV", ""), "");
        assert_eq!(site_name("http://me@Example.org:8080/a?b"), "example.org");
    }

    #[test]
    fn keys_in_boxes() {
        let cells = key_cells("a0-abcdefg hjkm", 4, 7);
        assert_eq!(cells.len(), 2 + 4 * 8);
        assert_eq!(cells[..3], ["A", "0", "-"]);
        assert_eq!(cells[3..10].concat(), "ABCDEFG");
        assert_eq!(cells[10], "-");
        assert_eq!(cells[11..15].concat(), "HJKM");
        assert_eq!(cells[15], "");
        assert!(key_cells("", 4, 7).iter().all(|c| c.is_empty() || c == "-"));
    }

    #[test]
    fn editor_kinds() {
        let mut login = vault_core::ItemData::new(ItemKind::Login, "GitHub");
        assert_eq!(editor_kind(&login), 0);
        login.totp = "JBSWY3DPEHPK3PXP".into();
        assert_eq!(editor_kind(&login), EDITOR_AUTHENTICATOR);
        login.password = "pw".into();
        assert_eq!(
            editor_kind(&login),
            0,
            "a login with a password stays a login"
        );
        let card = vault_core::ItemData::new(ItemKind::Card, "Visa");
        assert_eq!(editor_kind(&card), 1);
        assert_eq!(editor_kind_to_kind(EDITOR_AUTHENTICATOR), ItemKind::Login);
        assert_eq!(editor_kind_to_kind(2), ItemKind::SecureNote);
        assert_eq!(new_item_kind(3, false), 1);
        assert_eq!(new_item_kind(4, false), 2);
        assert_eq!(new_item_kind(2, false), 0);
        assert_eq!(new_item_kind(0, true), EDITOR_AUTHENTICATOR);
        assert_eq!(new_item_kind(5, false), EDITOR_SSH);
        assert_eq!(editor_kind_to_kind(EDITOR_SSH), ItemKind::SshKey);
        let key = ItemData::new(ItemKind::SshKey, "Server");
        assert_eq!(editor_kind(&key), EDITOR_SSH);
        assert_eq!(
            (file_size(512), file_size(12 * 1024), file_size(3_565_158)),
            ("512 B".into(), "12 KB".into(), "3.4 MB".into())
        );
    }

    #[test]
    fn crack_time_estimates() {
        assert_eq!(crack_time(20.0), (crack::INSTANT, 0));
        // 2^49 / 1e12 ≈ 563 s ≈ 9 minutes
        assert_eq!(crack_time(50.0), (crack::MINUTES, 9));
        // 2^69 / 1e12 s ≈ 18.7 years
        assert_eq!(crack_time(70.0), (crack::YEARS, 19));
        assert_eq!(crack_time(90.0).0, crack::MILLION_YEARS);
        // Past the age of the universe the wording keeps growing with the password.
        assert_eq!(crack_time(98.0), (crack::BILLION_YEARS, 5));
        assert_eq!(crack_time(100.0), (crack::UNIVERSE_TIMES, 1));
        assert_eq!(crack_time(110.0), (crack::UNIVERSE_THOUSANDS, 1));
        assert_eq!(crack_time(128.0), (crack::UNIVERSE_MILLIONS, 391));
        assert_eq!(crack_time(140.0), (crack::UNIVERSE_TRILLIONS, 2));
        assert_eq!(crack_time(256.0), (crack::UNIVERSE_POWER, 47));
        // Every step from 60 to 300 bits reads differently from the one 10 bits earlier.
        let mut last = crack_time(50.0);
        for bits in (60..=300).step_by(10) {
            let now = crack_time(f64::from(bits));
            assert_ne!(now, last, "{bits} bits");
            last = now;
        }
    }

    #[test]
    fn crack_comparisons() {
        assert_eq!(crack_comparison(20.0), 1, "instant");
        assert_eq!(crack_comparison(50.0), 3, "minutes: a coffee break");
        assert_eq!(
            crack_comparison(66.0),
            6,
            "a couple of years: no milestone yet"
        );
        assert_eq!(
            crack_comparison(70.0),
            6,
            "18.7 years: just short of the iPhone"
        );
        assert_eq!(
            crack_comparison(77.0),
            13,
            "~2,400 years: longer than since Caesar"
        );
        assert_eq!(
            crack_comparison(90.0),
            16,
            "~20 million years: since the first humans"
        );
        assert_eq!(crack_comparison(105.0), 19, "beyond the universe");
        assert_eq!(crack_comparison(128.0), 20, "the last stars burn out first");
        assert_eq!(
            crack_comparison(150.0),
            21,
            "a billion times faster wouldn't do"
        );
        assert_eq!(crack_comparison(180.0), 22, "more than the Earth's atoms");
        assert_eq!(
            crack_comparison(300.0),
            23,
            "more than the universe's atoms"
        );
    }

    #[test]
    fn initials_and_tints() {
        assert_eq!(initial("github"), "G");
        assert_eq!(initial("  ånd"), "Å");
        assert_eq!(initial("—"), "•");
        assert_eq!(
            tint(ItemKind::Login, "github.com"),
            tint(ItemKind::Login, "GitHub.com")
        );
        assert_eq!(tint(ItemKind::Card, "x"), tint(ItemKind::Card, "y"));
    }
}

/// An identity's page, in the boxes its editor groups the details in.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IdentityPage {
    pub person: Vec<FieldView>,
    pub contact: Vec<FieldView>,
    /// Document numbers, each with what goes with it (issuer, dates…) as its note.
    pub documents: Vec<FieldView>,
    /// The address as it is written on an envelope, one line each.
    pub address: String,
    /// Work, then the identity's other fields.
    pub others: Vec<FieldView>,
}

/// How an identity's details read on its page: the person, the contact, the documents (the
/// numbers, with their issuer and dates beside them), the address in one block, and
/// work and other fields.
pub fn identity_page(item: &ItemData) -> IdentityPage {
    let all = detail_fields(item, (1, 2000));
    let place_of = |code: i32| usize::try_from(code - 1).ok();
    let value = |name: &str| {
        if all
            .iter()
            .any(|field| field.sensitive && field.label.eq_ignore_ascii_case(name))
        {
            String::new()
        } else {
            identity::get(item, name)
        }
    };
    let joined = |parts: &[String], separator: &str| {
        parts
            .iter()
            .filter(|p| !p.trim().is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(separator)
    };
    let mut page = IdentityPage::default();
    for mut field in all.iter().cloned() {
        let Some(place) = place_of(field.code) else {
            page.others.push(field);
            continue;
        };
        let name = identity::FIELDS[place].0;
        field.heading = 0;
        match identity_section(place) {
            1 => {
                // Born in: the birthplace, with the nationality after it.
                if name == identity::NATIONALITY
                    && !field.sensitive
                    && !value(identity::BIRTHPLACE).is_empty()
                {
                    continue;
                }
                if name == identity::BIRTHPLACE && !field.sensitive {
                    field.value =
                        joined(&[field.value.clone(), value(identity::NATIONALITY)], " · ");
                }
                page.person.push(field);
            }
            2 => {
                let note = match name {
                    identity::ID_NUMBER => joined(
                        &[
                            joined(
                                &[
                                    value(identity::ID_ISSUER),
                                    value(identity::ID_ISSUER_REGION),
                                ],
                                "/",
                            ),
                            value(identity::ID_ISSUED_ON),
                        ],
                        " · ",
                    ),
                    identity::DRIVING_LICENCE => joined(
                        &[
                            value(identity::LICENCE_CATEGORY),
                            value(identity::LICENCE_EXPIRES),
                        ],
                        " · ",
                    ),
                    identity::VOTER_ID => joined(
                        &[value(identity::VOTER_ZONE), value(identity::VOTER_SECTION)],
                        " · ",
                    ),
                    identity::PASSPORT => value(identity::PASSPORT_EXPIRES),
                    // What goes with a number is beside it, not a row of its own.
                    _ if !identity::FIELDS[place].1 && !field.sensitive => continue,
                    _ => String::new(),
                };
                field.note = note;
                page.documents.push(field);
            }
            3 => page.contact.push(field),
            4 if !field.sensitive => {}
            _ => page.others.push(field),
        }
    }
    page.address = [
        joined(
            &[
                value(identity::ADDRESS),
                value(identity::STREET_NUMBER),
                value(identity::COMPLEMENT),
            ],
            ", ",
        ),
        joined(
            &[
                value(identity::NEIGHBOURHOOD),
                joined(&[value(identity::CITY), value(identity::REGION)], " - "),
            ],
            ", ",
        ),
        joined(
            &[value(identity::POSTAL_CODE), value(identity::COUNTRY)],
            " · ",
        ),
    ]
    .into_iter()
    .filter(|line| !line.is_empty())
    .collect::<Vec<_>>()
    .join("\n");
    page
}

/// A card's page: the place of its number and its code among the item's fields, the number
/// masked and its expiry ("08/29"), for the card's face and its rows.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CardPage {
    pub number_index: Option<usize>,
    pub code_index: Option<usize>,
    /// "•••• •••• •••• 4242".
    pub masked: String,
    pub expiry: String,
    pub expiring: bool,
    pub expired: bool,
}

/// A bank as an item's icon draws it: its monogram in its colour, and its website (for its
/// icon while Website icons is on; `vault_core::bank`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BankLook {
    pub name: String,
    pub monogram: String,
    pub colour: Option<(u8, u8, u8)>,
    /// `https://<domain>`, or empty.
    pub site: String,
}

/// The look of the bank whose key is `key` (`ItemSummary::bank`: a Brazilian bank's code or a
/// BIC's first six characters), when the bundled lists know it.
pub fn bank_look(key: &str) -> Option<BankLook> {
    if key.is_empty() {
        return None;
    }
    let bank = if key.len() == 3 {
        bank::bank_by_code(key)
    } else {
        bank::bank_by_bic(key)
    };
    bank.map(bank_appearance)
}

fn bank_appearance(bank: bank::Bank) -> BankLook {
    BankLook {
        monogram: bank::monogram(&bank.name),
        colour: bank.colour.map(|c| {
            let [_, r, g, b] = c.to_be_bytes();
            (r, g, b)
        }),
        site: if bank.domain.is_empty() {
            String::new()
        } else {
            format!("https://{}", bank.domain)
        },
        name: bank.name,
    }
}

/// The institution corresponding to the code currently in the account editor.
pub fn editor_bank_look(fields: &[vault_core::CustomField], brazilian: bool) -> Option<BankLook> {
    let name = if brazilian {
        bank::BANK_CODE
    } else {
        bank::BIC
    };
    let field = fields.iter().find(|field| field.name == name)?;
    if brazilian {
        bank::bank_by_code(&field.value)
    } else {
        bank::bank_by_bic(&field.value)
    }
    .map(bank_appearance)
}

/// Refreshes only a name supplied by the editor when its bank code or BIC changes.
pub fn update_bank_name(
    fields: &mut [vault_core::CustomField],
    previous: &mut String,
    index: i32,
    brazilian: bool,
) -> bool {
    let key = if brazilian {
        bank::BANK_CODE
    } else {
        bank::BIC
    };
    if usize::try_from(index)
        .ok()
        .and_then(|i| fields.get(i))
        .is_none_or(|f| f.name != key)
    {
        return false;
    }
    let name = editor_bank_look(fields, brazilian)
        .map(|look| look.name)
        .unwrap_or_default();
    let Some(field) = fields.iter_mut().find(|f| f.name == bank::BANK_NAME) else {
        return false;
    };
    if field.value == name || (!field.value.is_empty() && field.value != *previous) {
        return false;
    }
    field.value.clone_from(&name);
    *previous = name;
    true
}

/// A saved website takes priority over the known bank's domain for an optional icon.
pub fn bank_icon_site<'a>(website: &'a str, bank: Option<&'a BankLook>) -> &'a str {
    if website.is_empty() {
        bank.map_or("", |look| look.site.as_str())
    } else {
        website
    }
}

/// A bank account's statement header, at the top of its page: a picture of the account (its
/// details are all in the page's rows too).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BankSlip {
    pub brazilian: bool,
    pub bank: String,
    pub code: String,
    pub monogram: String,
    pub colour: Option<(u8, u8, u8)>,
    /// One of `bank::ACCOUNT_TYPES`, as kept (the page names it), or what was typed.
    pub account_type: String,
    /// Brazil: the branch and the account number; elsewhere: the IBAN in groups of four, else
    /// the routing number or sort code with the account number.
    pub first: String,
    pub second: String,
    pub holder: String,
    pub bic: String,
    /// A Brazilian account's main Pix key.
    pub pix: String,
}

pub fn bank_slip(item: &ItemData) -> BankSlip {
    if item.kind != ItemKind::BankAccount {
        return BankSlip::default();
    }
    let brazilian = bank::is_brazilian(item);
    let known = bank::bank_of(item);
    let typed = bank::get(item, bank::BANK_NAME);
    let name = if typed.is_empty() {
        known.as_ref().map(|b| b.name.clone()).unwrap_or_default()
    } else {
        typed
    };
    let look = known.as_ref().and_then(|b| bank_look(&b.key));
    let (first, second) = if brazilian {
        (
            bank::get(item, bank::BRANCH),
            bank::get(item, bank::ACCOUNT_NUMBER),
        )
    } else {
        match bank::get(item, bank::IBAN) {
            iban if !iban.is_empty() => (bank::iban_grouped(&iban), String::new()),
            _ => (
                bank::get(item, bank::ROUTING_NUMBER),
                bank::get(item, bank::ACCOUNT_NUMBER),
            ),
        }
    };
    BankSlip {
        brazilian,
        monogram: bank::monogram(&name),
        colour: look.and_then(|l| l.colour),
        bank: name,
        code: if brazilian {
            bank::get(item, bank::BANK_CODE)
        } else {
            String::new()
        },
        account_type: bank::get(item, bank::ACCOUNT_TYPE),
        first,
        second,
        holder: item.username.clone(),
        bic: if brazilian {
            String::new()
        } else {
            bank::get(item, bank::BIC)
        },
        pix: if brazilian {
            bank::pix_keys(item).into_iter().next().unwrap_or_default()
        } else {
            String::new()
        },
    }
}

/// One of a bank account's keys: a Pix key (Brazil) or its IBAN (elsewhere), each copied on
/// its own; the first is the main one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BankBlock {
    /// What it is: 1 to 6 a Pix key (CPF, CNPJ, e-mail, phone, random key, other), 10 the
    /// IBAN, 11 the BIC, 12 the account number, 13 the routing number or sort code.
    pub what: i32,
    pub value: String,
    /// Its place among the item's fields (what Copy copies).
    pub index: usize,
    pub main: bool,
}

pub fn pix_code(kind: bank::PixKind) -> i32 {
    match kind {
        bank::PixKind::Cpf => 1,
        bank::PixKind::Cnpj => 2,
        bank::PixKind::Email => 3,
        bank::PixKind::Phone => 4,
        bank::PixKind::Random => 5,
        bank::PixKind::Other => 6,
    }
}

pub fn bank_blocks(item: &ItemData) -> Vec<BankBlock> {
    let mut blocks: Vec<BankBlock> = if bank::is_brazilian(item) {
        item.custom_fields
            .iter()
            .enumerate()
            .filter(|(_, f)| f.name.eq_ignore_ascii_case(bank::PIX_KEY) && !f.value.is_empty())
            .map(|(index, f)| BankBlock {
                what: pix_code(bank::pix_kind(&f.value)),
                value: f.value.clone(),
                index,
                main: false,
            })
            .collect()
    } else {
        // Abroad, the IBAN is the number given out: the page's yellow Copy.
        [(bank::IBAN, 10)]
            .into_iter()
            .filter_map(|(name, what)| {
                let index = item
                    .custom_fields
                    .iter()
                    .position(|f| f.name.eq_ignore_ascii_case(name) && !f.value.is_empty())?;
                let value = item.custom_fields[index].value.clone();
                Some(BankBlock {
                    what,
                    value: if what == 10 {
                        bank::iban_grouped(&value)
                    } else {
                        value
                    },
                    index,
                    main: false,
                })
            })
            .collect()
    };
    if let Some(first) = blocks.first_mut() {
        first.main = true;
    }
    blocks
}

/// A bank account's page in its groups: the account (bank, code, type, a branch abroad), the
/// numbers (agência, conta and the holder's CPF or CNPJ; abroad the BIC, the account number
/// and the routing number or sort code: the IBAN is its block), the card and ATM password, and
/// the other fields.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BankPage {
    pub account: Vec<FieldView>,
    pub numbers: Vec<FieldView>,
    pub secrets: Vec<FieldView>,
    pub others: Vec<FieldView>,
}

pub fn bank_page(item: &ItemData) -> BankPage {
    let brazilian = bank::is_brazilian(item);
    let mut page = BankPage::default();
    let fields = detail_fields(item, (1, 2000));
    let order = |codes: &[i32]| -> Vec<FieldView> {
        codes
            .iter()
            .filter_map(|code| fields.iter().find(|f| f.code == *code).cloned())
            .collect()
    };
    page.account = if brazilian {
        order(&[102, 101, 105])
    } else {
        order(&[102, 103, 105])
    };
    page.numbers = if brazilian {
        order(&[103, 104, 106, 111, 112])
    } else {
        order(&[108, 104, 109])
    };
    page.secrets = order(&[110]);
    page.others = fields.into_iter().filter(|f| f.code == 0).collect();
    page
}

/// A card as a bank account's page draws it, small: its network, its number's last four
/// digits and its expiry.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MiniCard {
    pub title: String,
    pub brand: i32,
    pub tail: String,
    pub expiry: String,
    pub expired: bool,
}

pub fn mini_card(item: &ItemData, now: (u32, u32)) -> MiniCard {
    let page = card_page(item, now);
    let digits = card::digits(&card::CardDetails::from_item(item).number);
    MiniCard {
        title: item.title.clone(),
        brand: brand_mark(card::detect_brand(&digits)),
        tail: if digits.len() >= 4 {
            format!("•••• {}", &digits[digits.len() - 4..])
        } else {
            String::new()
        },
        expiry: page.expiry,
        expired: page.expired,
    }
}

pub fn card_page(item: &ItemData, now: (u32, u32)) -> CardPage {
    let find = |name: &str| {
        item.custom_fields
            .iter()
            .position(|f| f.name.eq_ignore_ascii_case(name) && !f.value.trim().is_empty())
    };
    let number_index = find(card::NUMBER).or_else(|| {
        item.sealed.as_ref().filter(|s| !s.card_hint.is_empty())?;
        item.custom_fields
            .iter()
            .position(|f| f.name.eq_ignore_ascii_case(card::NUMBER))
    });
    let digits = number_index
        .map(|i| card::digits(&item.custom_fields[i].value))
        .unwrap_or_default();
    let masked = if !digits.is_empty() {
        format!(
            "•••• •••• •••• {}",
            &digits[digits.len().saturating_sub(4)..]
        )
    } else if let Some(last) = item
        .sealed
        .as_ref()
        .and_then(|s| s.card_hint.split_whitespace().last())
    {
        format!("•••• •••• •••• {last}")
    } else {
        String::new()
    };
    let expiry = find(card::EXPIRY).and_then(|i| card::parse_expiry(&item.custom_fields[i].value));
    CardPage {
        number_index,
        code_index: find(card::SECURITY_CODE),
        masked,
        expiry: expiry.map(card::format_expiry).unwrap_or_default(),
        expiring: expiry.is_some_and(|(month, year)| {
            let months =
                i64::from(year) * 12 + i64::from(month) - i64::from(now.1) * 12 - i64::from(now.0);
            (0..=1).contains(&months)
        }),
        expired: expiry.is_some_and(|e| card::is_expired(e, now)),
    }
}
