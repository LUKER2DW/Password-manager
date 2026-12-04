//! Where the reading commands (`list`, `show`, `read`, `clip`, `totp`, `run`, `inject`) get
//! what they show: the open desktop app (Windows, each use approved there), this user's agent
//! (`vault unlock`), or the vault opened here with the master password. Each command opens the
//! vault at most once.

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use vault_core::{ItemData, ItemId, ItemKind, ItemSummary, Vault, totp::Totp};
use vault_platform::cli_link::{self, Reference, Secret, field_value};
use zeroize::Zeroizing;

use crate::{commands::Context, exit, prompt::Prompter, session::Session};

/// One line of `vault list`: nothing secret.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub favorite: bool,
    /// The folder's name, when it is in one.
    pub folder: Option<String>,
    pub has_totp: bool,
    /// Behind the item lock.
    pub locked: bool,
}

/// One field of an item as `vault show` gives it.
#[derive(Debug, Serialize, Deserialize)]
pub struct FieldView {
    pub name: String,
    pub value: Secret,
    pub sensitive: bool,
}

/// An item, secrets included: masked or left out when shown unless asked for.
#[derive(Debug, Serialize, Deserialize)]
pub struct ItemView {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub favorite: bool,
    pub folder: Option<String>,
    pub username: String,
    pub password: Secret,
    pub urls: Vec<String>,
    /// The one-time code now and the seconds it has left; none for a counter-based one.
    pub totp: Option<(Secret, u64)>,
    pub fields: Vec<FieldView>,
    pub notes: Secret,
}

/// The name a kind goes by in `--json` and in the list.
pub fn kind_name(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "login",
        ItemKind::Card => "card",
        ItemKind::SecureNote => "note",
        ItemKind::Passkey => "passkey",
        ItemKind::SshKey => "ssh-key",
        ItemKind::Identity => "identity",
        ItemKind::BankAccount => "bank-account",
    }
}

fn folder_name(vault: &Vault, folder: Option<vault_core::FolderId>) -> Option<String> {
    let id = folder?;
    vault
        .folders()
        .iter()
        .find(|f| f.id == id)
        .map(|f| f.name.clone())
}

/// The vault's items in use (not in the trash, not archived), by title.
pub fn rows(vault: &Vault) -> Result<Vec<Row>> {
    let mut summaries: Vec<ItemSummary> = vault
        .summaries()
        .map_err(crate::session::explain)?
        .into_iter()
        .filter(ItemSummary::is_active)
        .collect();
    summaries.sort_by_key(|s| s.title.to_lowercase());
    Ok(summaries
        .iter()
        .map(|s| Row {
            id: s.id.to_hex(),
            kind: kind_name(s.kind).to_owned(),
            title: s.title.clone(),
            username: s.username.clone(),
            url: s.url.clone(),
            favorite: s.favorite,
            folder: folder_name(vault, s.folder),
            has_totp: s.has_totp,
            locked: s.locked,
        })
        .collect())
}

/// `item` as shown, with its secrets.
pub fn view(vault: &Vault, id: &ItemId, item: &ItemData) -> ItemView {
    let totp = Totp::parse(&item.totp)
        .ok()
        .filter(|t| !t.is_counter_based())
        .map(|t| {
            let (code, left) = t.now();
            (Secret::new(&code), left)
        });
    ItemView {
        id: id.to_hex(),
        kind: kind_name(item.kind).to_owned(),
        title: item.title.clone(),
        favorite: item.favorite,
        folder: folder_name(vault, item.folder),
        username: item.username.clone(),
        password: Secret::new(&item.password),
        urls: item.urls.clone(),
        totp,
        fields: item
            .custom_fields
            .iter()
            .map(|f| FieldView {
                name: f.name.clone(),
                value: Secret::new(&f.value),
                sensitive: f.sensitive,
            })
            .collect(),
        notes: Secret::new(&item.notes),
    }
}

/// The item a reference or a command names, among the items in use: the first characters of
/// its id (`min_id` hex characters at least), else its title (case aside). With `loose`, a
/// title that contains the text when exactly one does (what `vault show mail` means); never
/// for references, where a guess would hand a script the wrong secret.
pub fn find(vault: &Vault, query: &str, min_id: usize, loose: bool) -> Result<ItemId> {
    find_in(&rows(vault)?, query, min_id, loose)
}

/// [`find`] among every item, in the trash and archived too (`vault rm --permanently`).
pub fn find_any(vault: &Vault, query: &str) -> Result<ItemId> {
    let summaries = vault.summaries().map_err(crate::session::explain)?;
    let rows: Vec<Row> = summaries
        .iter()
        .map(|s| Row {
            id: s.id.to_hex(),
            kind: kind_name(s.kind).to_owned(),
            title: s.title.clone(),
            username: s.username.clone(),
            url: s.url.clone(),
            favorite: s.favorite,
            folder: None,
            has_totp: s.has_totp,
            locked: s.locked,
        })
        .collect();
    find_in(&rows, query, 4, true)
}

fn find_in(rows: &[Row], query: &str, min_id: usize, loose: bool) -> Result<ItemId> {
    let needle = query.trim().to_lowercase();
    if needle.len() >= min_id && needle.chars().all(|c| c.is_ascii_hexdigit()) {
        let by_id: Vec<&Row> = rows.iter().filter(|r| r.id.starts_with(&needle)).collect();
        if let [row] = by_id.as_slice() {
            return parse_id(&row.id);
        }
    }
    let exact: Vec<&Row> = rows
        .iter()
        .filter(|r| r.title.to_lowercase() == needle)
        .collect();
    let candidates = if exact.is_empty() && loose {
        rows.iter()
            .filter(|r| r.title.to_lowercase().contains(&needle))
            .collect()
    } else {
        exact
    };
    match candidates.as_slice() {
        [row] => parse_id(&row.id),
        [] => Err(exit::not_found(format!("no item matches \"{query}\""))),
        many => {
            let list: Vec<String> = many
                .iter()
                .map(|r| format!("  {}  {}", &r.id[..8], r.title))
                .collect();
            bail!(
                "\"{query}\" matches several items; use the id:\n{}",
                list.join("\n")
            )
        }
    }
}

fn parse_id(hex: &str) -> Result<ItemId> {
    ItemId::from_hex(hex).ok_or_else(|| anyhow!("bad item id"))
}

/// Where a reading command gets its answers.
pub enum Reader {
    /// Ask the desktop app first (Windows); opened here if it doesn't answer.
    App,
    /// This user's agent, at its socket (Unix) or pipe (Windows).
    Agent(crate::agent::Client),
    /// The vault opened here.
    Here(Box<Session>),
}

impl Reader {
    /// The reader for this command: `--local` and `--password-stdin` open the vault here; else
    /// the desktop app (Windows, for references only) while it answers, then the agent when
    /// one holds this vault open, else here.
    pub fn choose(ctx: &Context, prompter: &mut Prompter, references: bool) -> Result<Self> {
        if ctx.local || prompter.is_script() {
            return Self::here(ctx, prompter);
        }
        if cfg!(windows) && references && ctx.app_references && !app_left_out() {
            return Ok(Self::App);
        }
        Self::without_app(ctx, prompter)
    }

    /// The agent when one holds this vault open, else the vault opened here.
    fn without_app(ctx: &Context, prompter: &mut Prompter) -> Result<Self> {
        if let Some(client) = crate::agent::Client::find(&ctx.path)? {
            return Ok(Self::Agent(client));
        }
        Self::here(ctx, prompter)
    }

    fn here(ctx: &Context, prompter: &mut Prompter) -> Result<Self> {
        Ok(Self::Here(Box::new(ctx.unlock(prompter)?)))
    }

    /// Every item in use, by title.
    pub fn rows(&mut self, ctx: &Context, prompter: &mut Prompter) -> Result<Vec<Row>> {
        match self {
            Self::App => {
                *self = Self::without_app(ctx, prompter)?;
                self.rows(ctx, prompter)
            }
            Self::Agent(client) => client.rows(),
            Self::Here(session) => rows(&session.vault),
        }
    }

    /// The item `query` names (an id's first characters or a title, loosely), secrets in.
    pub fn item(
        &mut self,
        ctx: &Context,
        prompter: &mut Prompter,
        query: &str,
    ) -> Result<ItemView> {
        match self {
            Self::App => {
                *self = Self::without_app(ctx, prompter)?;
                self.item(ctx, prompter, query)
            }
            Self::Agent(client) => client.item(query, prompter),
            Self::Here(session) => {
                let id = find(&session.vault, query, 4, true)?;
                let item = session.open_item(&id, prompter)?;
                Ok(view(&session.vault, &id, &item))
            }
        }
    }

    /// The values `refs` name, in their order, for `purpose` (shown in the app's question).
    pub fn values(
        &mut self,
        ctx: &Context,
        prompter: &mut Prompter,
        purpose: &str,
        refs: &[Reference],
    ) -> Result<Vec<Zeroizing<String>>> {
        match self {
            Self::App => match crate::through_app::values(purpose.to_owned(), refs.to_vec()) {
                Ok(values) => Ok(values
                    .iter()
                    .map(|v| Zeroizing::new(v.as_str().to_owned()))
                    .collect()),
                // The app isn't running, or doesn't listen: the agent, or opened here, instead.
                Err(err) if crate::through_app::unreachable(&err) => {
                    *self = Self::without_app(ctx, prompter)?;
                    self.values(ctx, prompter, purpose, refs)
                }
                Err(err) => Err(err),
            },
            Self::Agent(client) => client.values(refs, prompter),
            Self::Here(session) => values_here(session, prompter, refs),
        }
    }
}

/// The tests' switch (debug builds only, as `VAULT_TEST_CREDENTIALS`): the desktop app isn't
/// asked, so a test run never reaches a copy of the app the computer runs.
fn app_left_out() -> bool {
    cfg!(debug_assertions) && std::env::var_os("VAULT_TEST_NO_APP").is_some()
}

/// [`Reader::values`] from a vault opened here.
pub fn values_here(
    session: &mut Session,
    prompter: &mut Prompter,
    refs: &[Reference],
) -> Result<Vec<Zeroizing<String>>> {
    let mut values = Vec::with_capacity(refs.len());
    for reference in refs {
        let id = find(&session.vault, &reference.item, 6, false)?;
        let item = session.open_item(&id, prompter)?;
        let value = field_value(&item, &reference.field).ok_or_else(|| {
            exit::not_found(format!(
                "{} has no {} (or it is empty)",
                reference.item, reference.field
            ))
        })?;
        values.push(value);
    }
    Ok(values)
}

/// A reference given on the command line: `vault://item/field`, or `item/field` for short.
pub fn parse_reference(text: &str) -> Result<Reference> {
    let full = if text.trim_start().starts_with("vault://") {
        text.to_owned()
    } else {
        format!("vault://{text}")
    };
    cli_link::Reference::parse(&full)
        .ok_or_else(|| anyhow!("{text}: write it as vault://<item>/<field>"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> Vault {
        let key = vault_core::SecretKey::generate().unwrap();
        let mut vault = Vault::create(
            "unit test master passphrase",
            &key,
            None,
            vault_core::KdfParams::minimum().unwrap(),
        )
        .unwrap();
        for (title, user) in [("Mail", "me"), ("Gmail", "other"), ("Bank", "acct")] {
            vault
                .add_item(&ItemData::login(
                    title,
                    user,
                    "test-item-password",
                    "https://x.example",
                ))
                .unwrap();
        }
        vault
    }

    #[test]
    fn references_name_items_exactly_and_commands_loosely() {
        let vault = vault();
        let mail = find(&vault, "mail", 6, false).unwrap();
        assert_eq!(vault.get_item(&mail).unwrap().title, "Mail");
        // "ban" is a guess: fine for `vault show`, refused for a reference.
        assert!(find(&vault, "ban", 6, true).is_ok());
        let refused = find(&vault, "ban", 6, false).unwrap_err();
        assert_eq!(exit::code_of(&refused), exit::NOT_FOUND);
        let hex = mail.to_hex();
        assert_eq!(find(&vault, &hex[..6], 6, false).unwrap(), mail);
        // "ail" is in two titles: never guessed.
        assert!(find(&vault, "ail", 6, true).is_err());
    }

    #[test]
    fn short_references_read_as_full_ones() {
        let short = parse_reference("Mail/password").unwrap();
        assert_eq!(short, parse_reference("vault://Mail/password").unwrap());
        assert!(parse_reference("no-field").is_err());
    }

    #[test]
    fn rows_say_nothing_secret() {
        let rows = rows(&vault()).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].title, "Bank");
        let json = serde_json::to_string(&rows).unwrap();
        assert!(!json.contains("test-item-password"));
    }
}
