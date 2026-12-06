//! The local Windows notification that identifies a browser request after Windows Hello.
//! Only display metadata crosses into the shell. The banner is informational and independent
//! of the main window's visibility or keyboard focus.

use serde::Deserialize;
use vault_browser::origin::Origin;
use vault_platform::website_icons as favicon;

use super::super::Controller;

/// Action codes for the localized Windows notification title.
pub(crate) mod what {
    /// Type a login into the page.
    pub const FILL: i32 = 0;
    /// Show or copy a password.
    pub const PASSWORD: i32 = 1;
    /// A one-time code, typed, shown or copied.
    pub const CODE: i32 = 2;
    /// Sign in with a passkey.
    pub const PASSKEY: i32 = 3;
    /// Make a passkey.
    pub const NEW_PASSKEY: i32 = 4;
    /// Type a card into the page.
    pub const CARD: i32 = 5;
    /// Type an address or personal details into the page.
    pub const PERSONAL: i32 = 6;
    /// Change a login's password.
    pub const UPDATE: i32 = 7;
    /// Open the extension's window.
    pub const WINDOW: i32 = 8;
    /// Copy a username.
    pub const USERNAME: i32 = 9;
}

/// One request, as the notification names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HelloAsk {
    pub(crate) what: i32,
    /// The item's name (empty when the request names none, or one the app doesn't have).
    pub(crate) title: String,
    pub(crate) username: String,
    /// The page's site (empty for the extension's own window).
    pub(crate) site: String,
}

/// The fields of a request the notification names.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Asked {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    id: String,
    what: String,
    user_name: String,
}

/// What `asked` (a request that wants Windows Hello) asks for, with the name and username of
/// its item as `item` finds them by id. `None` for a request that raises no Windows Hello.
pub(super) fn hello_ask(
    asked: &[u8],
    item: impl FnOnce(&str) -> Option<(String, String)>,
) -> Option<HelloAsk> {
    let asked: Asked = serde_json::from_slice(asked).ok()?;
    let what = match asked.kind.as_str() {
        "fill" => what::FILL,
        "code" => what::CODE,
        "reveal" if asked.what == "code" => what::CODE,
        "reveal" => what::PASSWORD,
        "copy" if asked.what == "code" => what::CODE,
        "copy" if asked.what == "username" => what::USERNAME,
        "copy" => what::PASSWORD,
        "passkey_get" => what::PASSKEY,
        "passkey_create" => what::NEW_PASSKEY,
        "card_fill" => what::CARD,
        "identity_fill" | "personal_fill" => what::PERSONAL,
        "update" => what::UPDATE,
        "open_window" => what::WINDOW,
        _ => return None,
    };
    let (title, username) = if asked.id.is_empty() {
        (
            String::new(),
            if what == what::NEW_PASSKEY {
                asked.user_name
            } else {
                String::new()
            },
        )
    } else {
        item(&asked.id).unwrap_or_default()
    };
    Some(HelloAsk {
        what,
        title,
        username,
        site: if asked.url.is_empty() {
            String::new()
        } else {
            Origin::of_page(&asked.url)
                .ok()?
                .as_str()
                .strip_prefix("https://")?
                .to_owned()
        },
    })
}

const VAULT_ICON: &[u8] = include_bytes!("../../../ui/brand/icon-64.png");

/// Keep a saved name on one line. Direction overrides and control characters must not be
/// able to move a label over the origin or the instruction.
fn label(value: &str) -> String {
    let clean = value.chars().map(|ch| match ch {
        ch if ch.is_control() => ' ',
        '\u{061c}'
        | '\u{200e}'
        | '\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2066}'..='\u{2069}' => ' ',
        ch => ch,
    });
    let mut out = String::new();
    let mut units = 0;
    for ch in clean {
        units += ch.len_utf16();
        if units > 42 {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

impl Controller {
    pub(super) fn tell_browser_use(&self, asked: &[u8]) {
        let state = self.state.borrow();
        if !state.settings.windows_notifications {
            return;
        }
        let mut saved_url = None;
        let Some(ask) = hello_ask(asked, |id| {
            if state.session.is_some() {
                let item = state.summaries.iter().find(|s| s.id.to_hex() == id)?;
                saved_url = Some(item.url.as_str());
                Some((item.title.clone(), item.username.clone()))
            } else {
                let login = state.locked_fill.as_ref()?.login(id)?;
                saved_url = login.urls.first().map(String::as_str);
                Some((login.title.clone(), login.username.clone()))
            }
        }) else {
            return;
        };
        #[cfg(test)]
        if state.runner == super::super::Runner::Inline {
            drop(state);
            self.state.borrow_mut().hello_asked.push(ask);
            return;
        }
        let app = self.app();
        let title = app.invoke_browser_notice_title(ask.what).to_string();
        let account = [label(&ask.title), label(&ask.username)]
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(" · ");
        // Copying or revealing from the extension window has no destination page. In
        // that case show the saved login's site, with credentials and path stripped.
        let site = if ask.site.is_empty() {
            saved_url
                .and_then(Origin::of_saved)
                .map(|origin| origin.as_str().to_owned())
                .unwrap_or_default()
        } else {
            ask.site.clone()
        };
        let body = [site.as_str(), &account]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let body = if body.is_empty() {
            app.invoke_browser_notice_verified().to_string()
        } else {
            body
        };
        let icon = if state.settings.website_icons {
            let host = if ask.site.is_empty() {
                saved_url.and_then(favicon::host_of)
            } else {
                Some(ask.site.clone())
            };
            host.and_then(|host| {
                let key = favicon::cache_key(&host);
                let pixels = if let Some(session) = &state.session {
                    state.icons.get_with_vault(&key, Some(&session.vault))?
                } else {
                    state.locked_fill.as_ref()?.notice_icon(&key)?.into()
                };
                favicon::png(&pixels)
            })
        } else {
            None
        };
        vault_platform::os_notice::browser_use(
            title,
            body,
            icon.unwrap_or_else(|| VAULT_ICON.to_vec()),
        );
    }

    /// Tests: each request the notification named, as (what, item, username, site).
    #[cfg(test)]
    pub(crate) fn hello_asked(&self) -> Vec<(i32, String, String, String)> {
        self.state
            .borrow()
            .hello_asked
            .iter()
            .map(|ask| {
                (
                    ask.what,
                    ask.title.clone(),
                    ask.username.clone(),
                    ask.site.clone(),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{HelloAsk, hello_ask, what};

    fn item(id: &str) -> Option<(String, String)> {
        (id == "ab").then(|| ("Bank".to_owned(), "me@example.com".to_owned()))
    }

    #[test]
    fn notice_keeps_the_actual_origin_and_only_display_fields() {
        let ask = hello_ask(br#"{"type":"fill","url":"https://other.example@shop.example:8443/login?private=1","id":"ab","password":"test-only","user_name":"untrusted"}"#, item).unwrap();
        assert_eq!(ask.site, "shop.example:8443");
        assert_eq!(ask.username, "me@example.com");
        assert_eq!(super::label("a\n\u{202e}b"), "a  b");
        assert_eq!(
            super::label(&"x".repeat(43)),
            format!("{}…", "x".repeat(42))
        );
    }

    #[test]
    fn each_request_is_named_with_its_item_and_site() {
        let ask = |json: &str| hello_ask(json.as_bytes(), item);
        assert_eq!(
            ask(r#"{"type":"fill","url":"https://www.bank.example/login","id":"ab","hello":true}"#),
            Some(HelloAsk {
                what: what::FILL,
                title: "Bank".into(),
                username: "me@example.com".into(),
                site: "www.bank.example".into(),
            })
        );
        let what_of = |json: &str| ask(json).map(|ask| ask.what);
        assert_eq!(
            what_of(r#"{"type":"copy","id":"ab","what":"password","hello":true}"#),
            Some(what::PASSWORD)
        );
        assert_eq!(
            what_of(r#"{"type":"copy","id":"ab","what":"code","hello":true}"#),
            Some(what::CODE)
        );
        assert_eq!(
            what_of(r#"{"type":"reveal","id":"ab","hello":true}"#),
            Some(what::PASSWORD)
        );
        assert_eq!(
            what_of(r#"{"type":"open_window","hello":true}"#),
            Some(what::WINDOW)
        );
        // A new passkey names the account the site gave.
        let created = ask(
            r#"{"type":"passkey_create","url":"https://site.example","user_name":"me","hello":true}"#,
        )
        .unwrap();
        assert_eq!(
            (created.what, created.username.as_str()),
            (what::NEW_PASSKEY, "me")
        );
        // An item the app doesn't have: the request and the site, no name.
        let unknown = ask(r#"{"type":"fill","url":"https://x.example","id":"cd"}"#).unwrap();
        assert_eq!(
            (unknown.title.as_str(), unknown.site.as_str()),
            ("", "x.example")
        );
        // Requests that never raise Windows Hello: nothing.
        assert_eq!(ask(r#"{"type":"logins","url":"https://x.example"}"#), None);
        assert_eq!(ask("not json"), None);
    }
}
