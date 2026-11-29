//! What `vault add` and `vault edit` change in an item, the custom fields' edits among it. The
//! command builds it (every secret typed at a hidden prompt or read from standard input, never
//! an argument), and it is applied where the vault is open: here, or in the agent of `vault
//! unlock`, which gets it over its pipe.

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use vault_core::{CustomField, ItemData, ItemKind, totp::Totp};
use vault_platform::cli_link::Secret;
use zeroize::Zeroizing;

use crate::{exit, session::explain};

/// The names a reference gives the item's own fields: a custom field named so would never be
/// reached by `vault://item/<name>`.
pub const RESERVED: &[&str] = &[
    "password", "username", "user", "totp", "code", "otp", "url", "website", "notes",
];

/// The longest name a field may have (what a reference may name).
const MAX_NAME: usize = 128;

/// One change to an item's custom fields.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FieldEdit {
    /// A field added, or its value changed; `hidden`: a hidden one (its value typed).
    Set {
        name: String,
        value: Secret,
        hidden: bool,
    },
    Rename {
        from: String,
        to: String,
    },
    Hide {
        name: String,
    },
    Unhide {
        name: String,
    },
    Remove {
        name: String,
    },
}

/// The changes to an item: `None` leaves a part as it is.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Changes {
    pub title: Option<String>,
    pub username: Option<String>,
    /// All the websites, replaced.
    pub urls: Option<Vec<String>>,
    pub notes: Option<String>,
    /// The one-time code's secret; empty removes it.
    pub totp: Option<Secret>,
    pub favorite: Option<bool>,
    pub password: Option<Secret>,
    /// In the order they apply: removed, renamed, set, hidden, shown.
    pub fields: Vec<FieldEdit>,
}

/// The custom field options of `vault add` and `vault edit`, as typed.
#[derive(Debug, Default)]
pub struct FieldArgs {
    /// `--field NAME=VALUE`
    pub set: Vec<String>,
    /// `--hidden-field NAME`
    pub hidden: Vec<String>,
    /// `--rename-field OLD=NEW`
    pub rename: Vec<String>,
    pub hide: Vec<String>,
    pub unhide: Vec<String>,
    pub remove: Vec<String>,
}

fn checked_name(name: &str, option: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        bail!("{option}: the field needs a name");
    }
    if name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        bail!("{option}: a field's name is one line of at most {MAX_NAME} characters");
    }
    Ok(name.to_owned())
}

fn split_pair<'a>(text: &'a str, option: &str, shape: &str) -> Result<(&'a str, &'a str)> {
    text.split_once('=')
        .ok_or_else(|| anyhow!("{option} {text}: write it as {shape}"))
}

fn is_reserved(name: &str) -> bool {
    RESERVED.iter().any(|r| r.eq_ignore_ascii_case(name))
}

/// The field edits `args` ask for, checked before anything is typed: names given, none in two
/// options of the same call, no field renamed to a name a reference keeps for itself. Each
/// hidden field's value is asked of `hidden_value` in the order the options were given.
pub fn field_edits(
    args: &FieldArgs,
    mut hidden_value: impl FnMut(&str) -> Result<Zeroizing<String>>,
) -> Result<Vec<FieldEdit>> {
    let mut edits = Vec::new();
    let mut named: Vec<String> = Vec::new();
    let mut claim = |name: &str| -> Result<()> {
        let key = name.to_lowercase();
        if named.contains(&key) {
            bail!("the field \"{name}\" is named twice: one change per field at a time");
        }
        named.push(key);
        Ok(())
    };
    for name in &args.remove {
        let name = checked_name(name, "--remove-field")?;
        claim(&name)?;
        edits.push(FieldEdit::Remove { name });
    }
    for pair in &args.rename {
        let (from, to) = split_pair(pair, "--rename-field", "OLD=NEW")?;
        let (from, to) = (
            checked_name(from, "--rename-field")?,
            checked_name(to, "--rename-field")?,
        );
        if is_reserved(&to) {
            bail!("\"{to}\" is the name of the item's own {to}: choose another for the field");
        }
        claim(&from)?;
        if !from.eq_ignore_ascii_case(&to) {
            claim(&to)?;
        }
        edits.push(FieldEdit::Rename { from, to });
    }
    let mut set = Vec::new();
    for pair in &args.set {
        let (name, value) = split_pair(pair, "--field", "NAME=VALUE")?;
        let name = checked_name(name, "--field")?;
        claim(&name)?;
        set.push((name, Some(value.to_owned())));
    }
    for name in &args.hidden {
        let name = checked_name(name, "--hidden-field")?;
        claim(&name)?;
        set.push((name, None));
    }
    let mut hide = Vec::new();
    for name in &args.hide {
        let name = checked_name(name, "--hide-field")?;
        claim(&name)?;
        hide.push(FieldEdit::Hide { name });
    }
    for name in &args.unhide {
        let name = checked_name(name, "--unhide-field")?;
        claim(&name)?;
        hide.push(FieldEdit::Unhide { name });
    }
    // Every name checked: only now is anything asked for.
    for (name, value) in set {
        let (value, hidden) = match value {
            Some(value) => (Secret::new(&value), false),
            None => {
                let typed = hidden_value(&name)?;
                (Secret::new(&typed), true)
            }
        };
        edits.push(FieldEdit::Set {
            name,
            value,
            hidden,
        });
    }
    edits.extend(hide);
    Ok(edits)
}

fn position(fields: &[CustomField], name: &str) -> Option<usize> {
    fields
        .iter()
        .position(|f| f.name.eq_ignore_ascii_case(name))
}

/// Applies `edits` to `item`'s custom fields, all or none.
pub fn apply_fields(item: &mut ItemData, edits: &[FieldEdit]) -> Result<()> {
    let title = item.title.clone();
    let existing = |fields: &[CustomField], name: &str| {
        position(fields, name)
            .ok_or_else(|| exit::not_found(format!("{title} has no field \"{name}\"")))
    };
    let mut fields = item.custom_fields.clone();
    for edit in edits {
        match edit {
            FieldEdit::Remove { name } => {
                let at = existing(&fields, name)?;
                fields.remove(at);
            }
            FieldEdit::Rename { from, to } => {
                let at = existing(&fields, from)?;
                if position(&fields, to).is_some_and(|other| other != at) {
                    bail!("{title} already has a field \"{to}\"");
                }
                fields[at].name.clone_from(to);
            }
            FieldEdit::Set {
                name,
                value,
                hidden,
            } => match position(&fields, name) {
                Some(at) => {
                    let field = &mut fields[at];
                    if field.sensitive && !hidden {
                        bail!(
                            "the field \"{name}\" is hidden: change it with --hidden-field                              \"{name}\", so its value is typed and never on the command line"
                        );
                    }
                    field.value = value.as_str().to_owned();
                    field.sensitive |= hidden;
                }
                None => {
                    if is_reserved(name) {
                        bail!(
                            "\"{name}\" is the name of the item's own {name}: choose another for                              the field"
                        );
                    }
                    fields.push(CustomField {
                        name: name.clone(),
                        value: value.as_str().to_owned(),
                        sensitive: *hidden,
                    });
                }
            },
            FieldEdit::Hide { name } => {
                let at = existing(&fields, name)?;
                fields[at].sensitive = true;
            }
            FieldEdit::Unhide { name } => {
                let at = existing(&fields, name)?;
                fields[at].sensitive = false;
            }
        }
    }
    item.custom_fields = fields;
    Ok(())
}

/// Applies `changes` to `item`, all or none (a one-time code's secret checked first).
pub fn apply(item: &mut ItemData, changes: &Changes) -> Result<()> {
    if let Some(totp) = &changes.totp
        && !totp.as_str().is_empty()
    {
        Totp::parse(totp.as_str()).map_err(explain)?;
    }
    apply_fields(item, &changes.fields)?;
    if let Some(title) = &changes.title {
        item.title.clone_from(title);
    }
    if let Some(username) = &changes.username {
        item.username.clone_from(username);
    }
    if let Some(urls) = &changes.urls {
        item.urls.clone_from(urls);
    }
    if let Some(notes) = &changes.notes {
        item.notes.clone_from(notes);
    }
    if let Some(totp) = &changes.totp {
        item.totp = totp.as_str().to_owned();
    }
    if let Some(favorite) = changes.favorite {
        item.favorite = favorite;
    }
    if let Some(password) = &changes.password {
        item.password = password.as_str().to_owned();
    }
    Ok(())
}

/// The kinds `vault add` makes, by the names `--json` gives them.
pub fn kind_named(name: &str) -> Result<ItemKind> {
    Ok(match name {
        "login" => ItemKind::Login,
        "card" => ItemKind::Card,
        "note" => ItemKind::SecureNote,
        "passkey" => ItemKind::Passkey,
        _ => bail!("{name}: not a kind `vault add` makes"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item() -> ItemData {
        let mut item = ItemData::login("Mail", "me", "test-item-password", "https://x.example");
        item.custom_fields.push(CustomField {
            name: "Recovery PIN".into(),
            value: "1234".into(),
            sensitive: true,
        });
        item.custom_fields.push(CustomField {
            name: "Account".into(),
            value: "42".into(),
            sensitive: false,
        });
        item
    }

    fn args() -> FieldArgs {
        FieldArgs::default()
    }

    fn typed(value: &'static str) -> impl FnMut(&str) -> Result<Zeroizing<String>> {
        move |_| Ok(Zeroizing::new(value.to_owned()))
    }

    #[test]
    fn fields_are_added_changed_renamed_hidden_and_removed() {
        let mut item = item();
        let edits = field_edits(
            &FieldArgs {
                set: vec!["Region=eu-west".into(), "account=43".into()],
                hidden: vec!["API token".into()],
                rename: vec!["Recovery PIN=Backup PIN".into()],
                ..args()
            },
            typed("test-token-value"),
        )
        .unwrap();
        apply_fields(&mut item, &edits).unwrap();
        let shown: Vec<(&str, &str, bool)> = item
            .custom_fields
            .iter()
            .map(|f| (f.name.as_str(), f.value.as_str(), f.sensitive))
            .collect();
        assert_eq!(
            shown,
            [
                ("Backup PIN", "1234", true),
                ("Account", "43", false),
                ("Region", "eu-west", false),
                ("API token", "test-token-value", true),
            ]
        );
        let edits = field_edits(
            &FieldArgs {
                hide: vec!["account".into()],
                unhide: vec!["backup pin".into()],
                remove: vec!["Region".into()],
                ..args()
            },
            typed("unused"),
        )
        .unwrap();
        apply_fields(&mut item, &edits).unwrap();
        let shown: Vec<(&str, bool)> = item
            .custom_fields
            .iter()
            .map(|f| (f.name.as_str(), f.sensitive))
            .collect();
        assert_eq!(
            shown,
            [
                ("Backup PIN", false),
                ("Account", true),
                ("API token", true)
            ]
        );
    }

    #[test]
    fn a_hidden_value_never_comes_from_the_command_line() {
        let mut item = item();
        let edits = field_edits(
            &FieldArgs {
                set: vec!["Recovery PIN=9999".into()],
                ..args()
            },
            typed("unused"),
        )
        .unwrap();
        let refused = apply_fields(&mut item, &edits).unwrap_err().to_string();
        assert!(refused.contains("--hidden-field"), "{refused}");
        assert_eq!(item.custom_fields[0].value, "1234", "nothing changed");
        // A plain field typed as a hidden one becomes hidden.
        let edits = field_edits(
            &FieldArgs {
                hidden: vec!["Account".into()],
                ..args()
            },
            typed("77"),
        )
        .unwrap();
        apply_fields(&mut item, &edits).unwrap();
        assert!(item.custom_fields[1].sensitive);
        assert_eq!(item.custom_fields[1].value, "77");
    }

    #[test]
    fn wrong_field_edits_are_refused_before_anything_is_typed() {
        let never = |_: &str| -> Result<Zeroizing<String>> { panic!("nothing is typed") };
        for wrong in [
            FieldArgs {
                set: vec!["no equals sign".into()],
                hidden: vec!["Secret".into()],
                ..args()
            },
            FieldArgs {
                set: vec!["=value".into()],
                hidden: vec!["Secret".into()],
                ..args()
            },
            FieldArgs {
                set: vec!["Same=1".into()],
                hidden: vec!["same".into()],
                ..args()
            },
            FieldArgs {
                rename: vec!["Account=password".into()],
                hidden: vec!["Secret".into()],
                ..args()
            },
            FieldArgs {
                remove: vec!["Account".into()],
                hide: vec!["Account".into()],
                hidden: vec!["Secret".into()],
                ..args()
            },
        ] {
            assert!(field_edits(&wrong, never).is_err(), "{wrong:?}");
        }
        // The item decides the rest: a missing field, a name taken, a reserved new name.
        let mut item = item();
        for wrong in [
            FieldArgs {
                remove: vec!["Nothing".into()],
                ..args()
            },
            FieldArgs {
                rename: vec!["Account=Recovery PIN".into()],
                ..args()
            },
            FieldArgs {
                set: vec!["Notes=x".into()],
                ..args()
            },
        ] {
            let edits = field_edits(&wrong, never).unwrap();
            assert!(apply_fields(&mut item, &edits).is_err(), "{wrong:?}");
        }
        assert_eq!(item.custom_fields, self::item().custom_fields);
        let missing = field_edits(
            &FieldArgs {
                hide: vec!["Nothing".into()],
                ..args()
            },
            never,
        )
        .unwrap();
        let error = apply_fields(&mut item, &missing).unwrap_err();
        assert_eq!(exit::code_of(&error), exit::NOT_FOUND);
    }

    #[test]
    fn changes_apply_all_or_nothing() {
        let mut item = item();
        let changes = Changes {
            title: Some("Renamed".into()),
            totp: Some(Secret::new("not base32 !!")),
            ..Changes::default()
        };
        assert!(apply(&mut item, &changes).is_err());
        assert_eq!(item.title, "Mail");
        let changes = Changes {
            title: Some("Renamed".into()),
            password: Some(Secret::new("new-test-password")),
            totp: Some(Secret::new("")),
            urls: Some(vec![]),
            ..Changes::default()
        };
        apply(&mut item, &changes).unwrap();
        assert_eq!(
            (item.title.as_str(), item.password.as_str()),
            ("Renamed", "new-test-password")
        );
        assert!(item.urls.is_empty());
        assert_eq!(kind_named("note").unwrap(), ItemKind::SecureNote);
    }
}
