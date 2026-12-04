//! Vault item model (spec: VAULT_FORMAT.md §4).

use std::fmt;

// The std clock on a computer or phone; the browser's in a web build (std's panics there).
use web_time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Result, passkey::Passkey, random};

/// Random 128-bit item identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ItemId([u8; 16]);

impl ItemId {
    pub(crate) fn generate() -> Result<Self> {
        random::array().map(Self)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub(crate) fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Lowercase hex form (32 characters).
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Parses the hex form produced by [`ItemId::to_hex`].
    pub fn from_hex(text: &str) -> Option<Self> {
        if text.len() != 32 || !text.is_ascii() {
            return None;
        }
        let mut out = [0u8; 16];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Self(out))
    }
}

impl fmt::Debug for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ItemId({})", self.to_hex())
    }
}

impl fmt::Display for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Random 128-bit folder identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FolderId([u8; 16]);

impl FolderId {
    pub(crate) fn generate() -> Result<Self> {
        random::array().map(Self)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hex form (32 characters).
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Parses the hex form produced by [`FolderId::to_hex`].
    pub fn from_hex(text: &str) -> Option<Self> {
        ItemId::from_hex(text).map(|id| Self(id.0))
    }
}

impl fmt::Debug for FolderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FolderId({})", self.to_hex())
    }
}

/// A folder to file items in (like Bitwarden's). Its name is encrypted with the vault body.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Folder {
    #[zeroize(skip)]
    pub id: FolderId,
    pub name: String,
    /// Icon name chosen by the user ("" = the plain folder icon). (Format v3.)
    pub icon: String,
    /// Colour index chosen by the user (0 = default). (Format v3.)
    #[zeroize(skip)]
    pub color: u8,
    /// A website or image link whose picture replaces the icon ("" = none). (Format v4.)
    pub icon_url: String,
    /// Which paired browsers reach its items. (Format v11.)
    #[zeroize(skip)]
    pub browser: FolderBrowser,
}

/// Which paired browsers reach a folder's items (format v11, THREAT_MODEL §3, S18).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FolderBrowser {
    /// Every paired browser.
    #[default]
    Any,
    /// None: the folder is kept out of the browser.
    Never,
    /// Only the extension of this pairing (`vault_browser::pairing::PairingKey::id`); any other
    /// pairing, here or on another computer, doesn't get its items.
    Only([u8; 8]),
}

impl FolderBrowser {
    /// Whether the extension of pairing `pairing` (`None`: not known) reaches the folder.
    pub fn allows(self, pairing: Option<[u8; 8]>) -> bool {
        match self {
            FolderBrowser::Any => true,
            FolderBrowser::Never => false,
            FolderBrowser::Only(id) => pairing == Some(id),
        }
    }
}

/// Folder as stored from format v4 to v10 (before the browser setting).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct FolderV10 {
    #[zeroize(skip)]
    pub(crate) id: FolderId,
    pub(crate) name: String,
    pub(crate) icon: String,
    #[zeroize(skip)]
    pub(crate) color: u8,
    pub(crate) icon_url: String,
}

impl fmt::Debug for FolderV10 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderV10")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl FolderV10 {
    pub(crate) fn upgrade(mut self) -> Folder {
        Folder {
            id: self.id,
            name: std::mem::take(&mut self.name),
            icon: std::mem::take(&mut self.icon),
            color: self.color,
            icon_url: std::mem::take(&mut self.icon_url),
            browser: FolderBrowser::Any,
        }
    }
}

/// Folder as stored by format v3 (icon and colour, no picture link).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct FolderV3 {
    #[zeroize(skip)]
    pub(crate) id: FolderId,
    pub(crate) name: String,
    pub(crate) icon: String,
    #[zeroize(skip)]
    pub(crate) color: u8,
}

impl fmt::Debug for FolderV3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderV3")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl FolderV3 {
    pub(crate) fn upgrade(mut self) -> Folder {
        Folder {
            id: self.id,
            name: std::mem::take(&mut self.name),
            icon: std::mem::take(&mut self.icon),
            color: self.color,
            icon_url: String::new(),
            browser: FolderBrowser::Any,
        }
    }
}

/// Folder as stored by formats v1 and v2 (before icons and colours).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct FolderV1 {
    #[zeroize(skip)]
    pub(crate) id: FolderId,
    pub(crate) name: String,
}

impl fmt::Debug for FolderV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderV1")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl FolderV1 {
    pub(crate) fn upgrade(mut self) -> Folder {
        Folder {
            id: self.id,
            name: std::mem::take(&mut self.name),
            icon: String::new(),
            color: 0,
            icon_url: String::new(),
            browser: FolderBrowser::Any,
        }
    }
}

impl Folder {
    /// Longest icon name accepted.
    pub const MAX_ICON_CHARS: usize = 32;
    /// Longest picture link accepted.
    pub const MAX_ICON_URL_CHARS: usize = 2048;
    /// Highest colour index accepted.
    pub const MAX_COLOR: u8 = 15;
}

impl fmt::Debug for Folder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Folder")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish()
    }
}

/// One of an account's single-use backup codes for two-step sign-in.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryCode {
    pub code: String,
    /// Marked by the user once spent; kept so they can see how many are left.
    pub used: bool,
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCode")
            .field("code", &"<redacted>")
            .field("used", &self.used)
            .finish()
    }
}

impl RecoveryCode {
    /// Parses pasted codes: one per line (or separated by commas/semicolons), surrounding
    /// spaces, bullets and numbering such as `1.` removed, empty lines skipped.
    pub fn parse_list(text: &str) -> Vec<RecoveryCode> {
        text.split(['\n', ',', ';'])
            .map(|line| {
                let line = line.trim().trim_start_matches(['-', '*', '•']).trim();
                // "1. abcd-efgh" / "1) abcd-efgh"
                let line = match line.split_once([' ', '\t']) {
                    Some((number, rest))
                        if number
                            .trim_end_matches(['.', ')'])
                            .chars()
                            .all(|c| c.is_ascii_digit())
                            && number.ends_with(['.', ')']) =>
                    {
                        rest.trim()
                    }
                    _ => line,
                };
                line.to_owned()
            })
            .filter(|code| !code.is_empty())
            .map(|code| RecoveryCode { code, used: false })
            .collect()
    }
}

/// A password an item used before (format v2).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordChange {
    pub password: String,
    /// When it stopped being the password (Unix seconds).
    pub replaced_at: i64,
}

impl fmt::Debug for PasswordChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordChange")
            .field("password", &"<redacted>")
            .field("replaced_at", &self.replaced_at)
            .finish()
    }
}

/// Settings stored inside the vault (encrypted with it), so they follow the vault to every
/// device. (Format v2.)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSettings {
    /// Require verification for a complete item view. Serialized at the end of the v18
    /// body so the authenticated v13-v17 settings prefix remains readable.
    #[serde(skip)]
    pub lock_every_item: bool,
    /// Shown in the app instead of the file name when not empty.
    pub name: String,
    /// Old passwords kept per item (0 = keep none).
    pub history_limit: u16,
    /// The vault's icon: a line icon's name, shown with its name ("" = its name's initial).
    /// (Format v12.)
    pub icon: String,
    /// The icon's colour, an index into the apps' palette (0 = the icon's own). (Format v12.)
    pub icon_color: u8,
    /// The colour of the tile under the icon, from the same palette (0 = a wash of the icon's
    /// colour). (Format v12.)
    pub icon_background: u8,
    /// The order the person gave the Authenticator's codes (held and dragged, on any device):
    /// item ids, the codes not in it after them by title. (Format v13.)
    pub code_order: Vec<ItemId>,
}

impl VaultSettings {
    /// Most ids kept in the order of the codes.
    pub const MAX_CODE_ORDER: usize = 10_000;
    pub const DEFAULT_HISTORY_LIMIT: u16 = 10;
    pub const MAX_HISTORY_LIMIT: u16 = 100;
    pub const MAX_NAME_CHARS: usize = 60;
    /// Longest icon name accepted.
    pub const MAX_ICON_CHARS: usize = 32;
    /// Highest colour index accepted for the icon and its tile.
    pub const MAX_ICON_COLOR: u8 = 9;

    /// Whether `icon` can be a vault's icon: empty, or a line icon's name (lowercase ASCII
    /// letters, digits and dashes, short).
    pub fn is_icon_name(icon: &str) -> bool {
        icon.len() <= Self::MAX_ICON_CHARS
            && icon
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            lock_every_item: false,
            name: String::new(),
            history_limit: Self::DEFAULT_HISTORY_LIMIT,
            icon: String::new(),
            icon_color: 0,
            icon_background: 0,
            code_order: Vec::new(),
        }
    }
}

/// Vault settings as stored by format v12 (before the order of the codes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VaultSettingsV12 {
    pub(crate) name: String,
    pub(crate) history_limit: u16,
    pub(crate) icon: String,
    pub(crate) icon_color: u8,
    pub(crate) icon_background: u8,
}

impl VaultSettingsV12 {
    pub(crate) fn upgrade(self) -> VaultSettings {
        VaultSettings {
            lock_every_item: false,
            name: self.name,
            history_limit: self.history_limit,
            icon: self.icon,
            icon_color: self.icon_color,
            icon_background: self.icon_background,
            code_order: Vec::new(),
        }
    }
}

/// Vault settings as stored by formats v2 to v11 (before the vault's icon).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VaultSettingsV11 {
    pub(crate) name: String,
    pub(crate) history_limit: u16,
}

impl VaultSettingsV11 {
    pub(crate) fn upgrade(self) -> VaultSettings {
        VaultSettings {
            lock_every_item: false,
            name: self.name,
            history_limit: self.history_limit,
            ..VaultSettings::default()
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ItemKind {
    #[default]
    Login,
    Card,
    SecureNote,
    Passkey,
    /// An SSH key pair: the private key where a login keeps its password, the public key and
    /// its fingerprint in fields (format v9; see `crate::ssh`).
    SshKey,
    /// A person's details: name, address, phone, email, documents (format v11; see
    /// `crate::identity`).
    Identity,
    /// A bank account: IBAN, BIC, account number, branch, Pix key (format v14; see
    /// `crate::bank`). Kinds are only ever added at the end: a kind's place is its number in
    /// the file.
    BankAccount,
}

/// A file kept with an item (format v9): a scan, a document, a key file. It is encrypted with
/// the item, and with the item lock when the item is locked.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Attachment {
    pub name: String,
    /// Unix seconds.
    pub added_at: i64,
    pub data: Vec<u8>,
}

impl Attachment {
    /// The largest file an item keeps: the whole vault is one file, written and synced whole.
    pub const MAX_BYTES: usize = 5 * 1024 * 1024;
    /// The most files one item keeps.
    pub const MAX_PER_ITEM: usize = 10;
    const MAX_NAME_CHARS: usize = 255;

    /// A file to attach, named after its last path part (`/` and `\` both split).
    pub fn new(name: &str, data: Vec<u8>) -> crate::Result<Self> {
        let name = name.rsplit(['/', '\\']).next().unwrap_or_default().trim();
        if data.len() > Self::MAX_BYTES {
            return Err(crate::Error::AttachmentTooLarge);
        }
        if name.is_empty()
            || name.chars().count() > Self::MAX_NAME_CHARS
            || name.chars().any(char::is_control)
        {
            return Err(crate::Error::InvalidName);
        }
        Ok(Self {
            name: name.to_owned(),
            added_at: unix_now(),
            data,
        })
    }
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment")
            .field("name", &self.name)
            .field("bytes", &self.data.len())
            .finish()
    }
}

/// A user-defined extra field.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    /// Hidden by default in the UI (e.g. PINs, security answers).
    pub sensitive: bool,
}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value: &dyn fmt::Debug = if self.sensitive {
            &"<redacted>"
        } else {
            &self.value
        };
        f.debug_struct("CustomField")
            .field("name", &self.name)
            .field("value", value)
            .finish()
    }
}

/// Decrypted contents of an item. Wiped from memory when dropped.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ItemData {
    #[zeroize(skip)]
    pub kind: ItemKind,
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub notes: String,
    /// `otpauth://` URI or Base32 TOTP secret; empty when the item has no TOTP.
    pub totp: String,
    pub favorite: bool,
    pub custom_fields: Vec<CustomField>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub updated_at: i64,
    /// Folder the item is filed in; `None` = no folder. (Format v1.)
    #[zeroize(skip)]
    pub folder: Option<FolderId>,
    /// The account's backup codes for two-step sign-in. (Format v1.)
    pub recovery_codes: Vec<RecoveryCode>,
    /// Earlier passwords, oldest first; filled in by [`crate::Vault::update_item`] when the
    /// password changes. (Format v2.)
    pub password_history: Vec<PasswordChange>,
    /// When the current password was set (Unix seconds; 0 = unknown, before format v2).
    pub password_changed_at: i64,
    /// Website whose icon stands for this item ("" = its first URL). (Format v3.)
    pub icon_url: String,
    /// Ask for the master password again before showing or copying this item's secrets.
    /// The client enforces it; it guards against someone at an unlocked computer, not against
    /// malware that already reads the unlocked vault. (Format v5.)
    #[zeroize(skip)]
    pub reprompt: bool,
    /// Present while the item's secrets are locked: they are encrypted under the item guard
    /// key and the fields that hold them are empty. (Format v6.)
    #[zeroize(skip)]
    pub sealed: Option<SealedSecrets>,
    /// Files kept with the item; empty while it is locked. (Format v9.)
    pub attachments: Vec<Attachment>,
    /// The login's passkeys. While the item is locked their private keys are sealed with its
    /// other secrets; who and where stay readable. (Format v10.)
    pub passkeys: Vec<Passkey>,
    /// Plain words to sort and find items by (see [`ItemData::set_tags`]). (Format v11.)
    pub tags: Vec<String>,
    /// When the item expires (Unix seconds; 0 = never): a document, a card, an account.
    /// (Format v11.)
    #[zeroize(skip)]
    pub expires_at: i64,
    /// When it was put in the trash (Unix seconds; 0 = not in it). (Format v11.)
    #[zeroize(skip)]
    pub trashed_at: i64,
    /// Kept, but out of search, filling and health. (Format v11.)
    #[zeroize(skip)]
    pub archived: bool,
    /// A shape new items start from ([`ItemData::from_template`]), not an account. (Format v11.)
    #[zeroize(skip)]
    pub template: bool,
    /// The browser extension never gets it. (Format v11.)
    #[zeroize(skip)]
    pub no_browser: bool,
    /// Earlier versions, oldest first (see [`crate::Vault::update_item`]); empty while the item
    /// is locked. (Format v11.)
    pub versions: Vec<ItemVersion>,
    /// Marked critical: never filled while the vault is locked, never given to an AI agent,
    /// and every use from the browser asks the person. A bank's item is critical whatever this
    /// says ([`ItemData::is_critical`]). (Format v17; last, so an item of the layout before
    /// never reads as this one.)
    #[zeroize(skip)]
    pub critical: bool,
}

/// An item as it was before a change (format v11): the whole item but its own versions,
/// password history, attachments and passkeys.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ItemVersion {
    /// When it stopped being the current version (Unix seconds).
    #[zeroize(skip)]
    pub saved_at: i64,
    pub item: ItemData,
}

impl fmt::Debug for ItemVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemVersion")
            .field("saved_at", &self.saved_at)
            .field("item", &self.item)
            .finish()
    }
}

/// A guarded item's secrets, encrypted under the item guard key, with the few facts a locked
/// item still tells. (Format v6.)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSecrets {
    pub(crate) ciphertext: Vec<u8>,
    pub has_password: bool,
    pub has_totp: bool,
    /// Cards: "Visa •••• 4242" when the number is stored, else empty.
    pub card_hint: String,
    pub card_brand: crate::card::Brand,
}

/// The part of an item that the item guard encrypts: password, one-time code secret, the
/// values of hidden fields (in order), recovery codes, earlier passwords, the text of a
/// secure note, attached files, and the private keys of its passkeys (in order).
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemSecrets {
    password: String,
    totp: String,
    notes: String,
    fields: Vec<String>,
    recovery_codes: Vec<RecoveryCode>,
    password_history: Vec<PasswordChange>,
    /// Format v9: the item's files.
    attachments: Vec<Attachment>,
    /// Format v10: the private keys of the item's passkeys, in the order of `passkeys`.
    passkey_keys: Vec<Vec<u8>>,
    /// Format v11: the item's earlier versions.
    versions: Vec<ItemVersion>,
}

/// Sealed secrets as written from format v11 to v16: their earlier versions in the item layout
/// of those formats ([`ItemDataV11`], before the critical mark). Read as they are found, like
/// [`ItemSecretsV6`].
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemSecretsV16 {
    password: String,
    totp: String,
    notes: String,
    fields: Vec<String>,
    recovery_codes: Vec<RecoveryCode>,
    password_history: Vec<PasswordChange>,
    attachments: Vec<Attachment>,
    passkey_keys: Vec<Vec<u8>>,
    versions: Vec<ItemVersionV11>,
}

/// Sealed secrets as written in format v10 (before the item's versions). Read as they are
/// found, like [`ItemSecretsV6`].
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemSecretsV10 {
    password: String,
    totp: String,
    notes: String,
    fields: Vec<String>,
    recovery_codes: Vec<RecoveryCode>,
    password_history: Vec<PasswordChange>,
    attachments: Vec<Attachment>,
    passkey_keys: Vec<Vec<u8>>,
}

/// Sealed secrets as written in format v9 (before passkeys). Read as they are found, like
/// [`ItemSecretsV6`].
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemSecretsV9 {
    password: String,
    totp: String,
    notes: String,
    fields: Vec<String>,
    recovery_codes: Vec<RecoveryCode>,
    password_history: Vec<PasswordChange>,
    attachments: Vec<Attachment>,
}

/// Sealed secrets as written from format v6 to v8 (before attachments). A guarded item keeps
/// its secrets sealed until the guard opens, so these are read as they are found.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemSecretsV6 {
    password: String,
    totp: String,
    notes: String,
    fields: Vec<String>,
    recovery_codes: Vec<RecoveryCode>,
    password_history: Vec<PasswordChange>,
}

impl ItemSecrets {
    /// Reads sealed secrets in the current layout, the one before the critical mark (v11 to
    /// v16: their versions in that item layout), the one before versions (v10), the one before
    /// passkeys (v9), or the one before attachments (v6 to v8). A v16 layout without versions
    /// is the current one byte for byte; with versions it never reads as the current one (each
    /// version would lack its last field).
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        if let Ok(secrets) = crate::format::decode_exact::<Self>(bytes) {
            return Ok(secrets);
        }
        if let Ok(mut old) = crate::format::decode_exact::<ItemSecretsV16>(bytes) {
            return Ok(Self {
                password: std::mem::take(&mut old.password),
                totp: std::mem::take(&mut old.totp),
                notes: std::mem::take(&mut old.notes),
                fields: std::mem::take(&mut old.fields),
                recovery_codes: std::mem::take(&mut old.recovery_codes),
                password_history: std::mem::take(&mut old.password_history),
                attachments: std::mem::take(&mut old.attachments),
                passkey_keys: std::mem::take(&mut old.passkey_keys),
                versions: std::mem::take(&mut old.versions)
                    .into_iter()
                    .map(ItemVersionV11::upgrade)
                    .collect(),
            });
        }
        if let Ok(mut old) = crate::format::decode_exact::<ItemSecretsV10>(bytes) {
            return Ok(Self {
                password: std::mem::take(&mut old.password),
                totp: std::mem::take(&mut old.totp),
                notes: std::mem::take(&mut old.notes),
                fields: std::mem::take(&mut old.fields),
                recovery_codes: std::mem::take(&mut old.recovery_codes),
                password_history: std::mem::take(&mut old.password_history),
                attachments: std::mem::take(&mut old.attachments),
                passkey_keys: std::mem::take(&mut old.passkey_keys),
                versions: Vec::new(),
            });
        }
        if let Ok(mut old) = crate::format::decode_exact::<ItemSecretsV9>(bytes) {
            return Ok(Self {
                password: std::mem::take(&mut old.password),
                totp: std::mem::take(&mut old.totp),
                notes: std::mem::take(&mut old.notes),
                fields: std::mem::take(&mut old.fields),
                recovery_codes: std::mem::take(&mut old.recovery_codes),
                password_history: std::mem::take(&mut old.password_history),
                attachments: std::mem::take(&mut old.attachments),
                passkey_keys: Vec::new(),
                versions: Vec::new(),
            });
        }
        let mut old: ItemSecretsV6 = crate::format::decode_exact(bytes)?;
        Ok(Self {
            password: std::mem::take(&mut old.password),
            totp: std::mem::take(&mut old.totp),
            notes: std::mem::take(&mut old.notes),
            fields: std::mem::take(&mut old.fields),
            recovery_codes: std::mem::take(&mut old.recovery_codes),
            password_history: std::mem::take(&mut old.password_history),
            attachments: Vec::new(),
            passkey_keys: Vec::new(),
            versions: Vec::new(),
        })
    }
}

impl ItemData {
    /// The item's secrets are still encrypted: password, one-time code, recovery codes, hidden
    /// fields, history, files and the passkeys' private keys are empty here until the item
    /// guard is passed.
    pub fn is_locked(&self) -> bool {
        self.sealed.is_some()
    }

    /// Moves the secrets out, leaving what a locked item still shows.
    pub(crate) fn take_secrets(&mut self) -> ItemSecrets {
        ItemSecrets {
            password: std::mem::take(&mut self.password),
            totp: std::mem::take(&mut self.totp),
            notes: if self.kind == ItemKind::SecureNote {
                std::mem::take(&mut self.notes)
            } else {
                String::new()
            },
            fields: self
                .custom_fields
                .iter_mut()
                .filter(|field| field.sensitive)
                .map(|field| std::mem::take(&mut field.value))
                .collect(),
            recovery_codes: std::mem::take(&mut self.recovery_codes),
            password_history: std::mem::take(&mut self.password_history),
            attachments: std::mem::take(&mut self.attachments),
            passkey_keys: self
                .passkeys
                .iter_mut()
                .map(|passkey| std::mem::take(&mut passkey.key))
                .collect(),
            versions: std::mem::take(&mut self.versions),
        }
    }

    /// Puts secrets taken by [`ItemData::take_secrets`] back.
    pub(crate) fn put_secrets(&mut self, mut secrets: ItemSecrets) -> Result<()> {
        let hidden = self.custom_fields.iter().filter(|f| f.sensitive).count();
        if hidden != secrets.fields.len() || self.passkeys.len() != secrets.passkey_keys.len() {
            return Err(crate::Error::Malformed);
        }
        self.password = std::mem::take(&mut secrets.password);
        self.totp = std::mem::take(&mut secrets.totp);
        if self.kind == ItemKind::SecureNote {
            self.notes = std::mem::take(&mut secrets.notes);
        }
        for (field, value) in self
            .custom_fields
            .iter_mut()
            .filter(|field| field.sensitive)
            .zip(secrets.fields.iter_mut())
        {
            field.value = std::mem::take(value);
        }
        self.recovery_codes = std::mem::take(&mut secrets.recovery_codes);
        self.password_history = std::mem::take(&mut secrets.password_history);
        self.attachments = std::mem::take(&mut secrets.attachments);
        self.versions = std::mem::take(&mut secrets.versions);
        for (passkey, key) in self
            .passkeys
            .iter_mut()
            .zip(secrets.passkey_keys.iter_mut())
        {
            passkey.key = std::mem::take(key);
        }
        Ok(())
    }

    /// Whether the passkeys keep to their limits ([`Passkey::MAX_PER_ITEM`] and those of each
    /// passkey) and no credential id is there twice. (Only logins offer theirs to sites; an
    /// item whose kind was changed keeps them rather than losing them.)
    pub(crate) fn check_passkeys(&self) -> Result<()> {
        if self.passkeys.is_empty() {
            return Ok(());
        }
        let mut ids: Vec<&[u8]> = self
            .passkeys
            .iter()
            .map(|p| p.credential_id.as_slice())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        if self.passkeys.len() > Passkey::MAX_PER_ITEM
            || ids.len() != self.passkeys.len()
            || !self.passkeys.iter().all(Passkey::fits)
        {
            return Err(crate::Error::Malformed);
        }
        Ok(())
    }

    /// Whether `other` has the same passkeys, by credential id and in the same order: what a
    /// locked item may be written back with, since their keys stay sealed in that order.
    pub(crate) fn same_passkeys(&self, other: &Self) -> bool {
        self.passkeys.len() == other.passkeys.len()
            && self
                .passkeys
                .iter()
                .zip(&other.passkeys)
                .all(|(a, b)| a.credential_id == b.credential_id)
    }

    /// Whether the attached files keep to the limits ([`Attachment::MAX_BYTES`],
    /// [`Attachment::MAX_PER_ITEM`]).
    pub(crate) fn check_attachments(&self) -> Result<()> {
        if self.attachments.len() > Attachment::MAX_PER_ITEM
            || self
                .attachments
                .iter()
                .any(|file| file.data.len() > Attachment::MAX_BYTES)
        {
            return Err(crate::Error::AttachmentTooLarge);
        }
        Ok(())
    }

    /// Empty item of the given kind, timestamped now.
    pub fn new(kind: ItemKind, title: &str) -> Self {
        // `ZeroizeOnDrop` implements `Drop`, which forbids struct-update syntax
        // (`..Default::default()`), so every field is listed explicitly.
        let now = unix_now();
        Self {
            kind,
            title: title.to_owned(),
            username: String::new(),
            password: String::new(),
            urls: Vec::new(),
            notes: String::new(),
            totp: String::new(),
            favorite: false,
            custom_fields: Vec::new(),
            created_at: now,
            updated_at: now,
            folder: None,
            recovery_codes: Vec::new(),
            password_history: Vec::new(),
            password_changed_at: 0,
            icon_url: String::new(),
            reprompt: false,
            sealed: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
            tags: Vec::new(),
            expires_at: 0,
            trashed_at: 0,
            archived: false,
            template: false,
            no_browser: false,
            versions: Vec::new(),
            critical: false,
        }
    }

    /// Critical (format v17): marked so, or a bank's item ([`crate::bank::is_bank_item`]),
    /// which always is. Never filled while the vault is locked, never given to an AI agent,
    /// and every use from the browser asks the person.
    pub fn is_critical(&self) -> bool {
        self.no_browser || self.critical || crate::bank::is_bank_item(self)
    }

    /// When the current password was set, falling back to when the item was created.
    pub fn password_set_at(&self) -> i64 {
        if self.password_changed_at > 0 {
            self.password_changed_at
        } else {
            self.created_at
        }
    }

    /// Backup codes not yet marked as used.
    pub fn recovery_codes_left(&self) -> usize {
        self.recovery_codes.iter().filter(|c| !c.used).count()
    }

    /// Convenience constructor for a login.
    pub fn login(title: &str, username: &str, password: &str, url: &str) -> Self {
        let mut item = Self::new(ItemKind::Login, title);
        item.username = username.to_owned();
        item.password = password.to_owned();
        if !url.is_empty() {
            item.urls.push(url.to_owned());
        }
        item
    }

    /// Updates `updated_at` to the current time.
    pub fn touch(&mut self) {
        self.updated_at = unix_now();
    }

    /// The most tags an item has.
    pub const MAX_TAGS: usize = 32;
    /// The longest tag.
    pub const MAX_TAG_CHARS: usize = 40;
    /// How long an item stays in the trash before it is deleted for good (30 days).
    pub const TRASH_SECONDS: i64 = 30 * 86_400;

    /// An item in use: not in the trash, not archived, not a template (see
    /// [`ItemSummary::is_active`]).
    pub fn is_active(&self) -> bool {
        self.trashed_at == 0 && !self.archived && !self.template
    }

    /// Whether it has this tag (ignoring case).
    pub fn has_tag(&self, tag: &str) -> bool {
        has_tag(&self.tags, tag)
    }

    /// Sets the tags from what the person typed: separated by commas (or new lines), trimmed,
    /// empty ones dropped, the same tag once (ignoring case), in the order typed. Refused past
    /// [`ItemData::MAX_TAGS`] tags or [`ItemData::MAX_TAG_CHARS`] characters, or with control
    /// characters.
    pub fn set_tags(&mut self, text: &str) -> Result<()> {
        let mut tags: Vec<String> = Vec::new();
        for tag in text
            .split([',', '\n'])
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            if !has_tag(&tags, tag) {
                tags.push(tag.to_owned());
            }
        }
        check_tags(&tags)?;
        self.tags = tags;
        Ok(())
    }

    /// Whether the tags keep to the rules of [`ItemData::set_tags`].
    pub(crate) fn check_tags(&self) -> Result<()> {
        check_tags(&self.tags)
    }

    /// A new item in the shape of this template: its kind, websites, tags, folder, icon and
    /// fields, with every secret and the values of hidden fields left empty. Not a template
    /// itself, no title.
    pub fn from_template(&self) -> Self {
        let mut item = Self::new(self.kind, "");
        item.urls.clone_from(&self.urls);
        item.tags.clone_from(&self.tags);
        item.folder = self.folder;
        item.icon_url.clone_from(&self.icon_url);
        item.reprompt = self.reprompt;
        item.no_browser = self.no_browser;
        item.critical = self.critical;
        if self.kind != ItemKind::SecureNote {
            item.notes.clone_from(&self.notes);
        }
        item.custom_fields = self
            .custom_fields
            .iter()
            .map(|field| CustomField {
                name: field.name.clone(),
                value: if field.sensitive {
                    String::new()
                } else {
                    field.value.clone()
                },
                sensitive: field.sensitive,
            })
            .collect();
        item
    }

    /// This item as one of its earlier versions keeps it: without versions, password history,
    /// files and passkeys, and with nothing sealed.
    pub(crate) fn as_version(&self) -> Self {
        let mut item = self.clone();
        item.versions.clear();
        item.password_history.clear();
        item.attachments.clear();
        item.passkeys.clear();
        item.sealed = None;
        item
    }

    /// Whether `other` has other contents than this item: anything but the mark, the folder,
    /// the trash, the archive, when it changed, a recovery code marked as used, and what a
    /// version doesn't keep. A version that doesn't differ from the item as it is now has
    /// nothing to restore.
    pub fn contents_differ(&self, other: &Self) -> bool {
        let view = |item: &Self| {
            let mut view = item.as_version();
            for code in &mut view.recovery_codes {
                code.used = false;
            }
            view.favorite = false;
            view.folder = None;
            view.trashed_at = 0;
            view.archived = false;
            view.updated_at = 0;
            view.password_changed_at = 0;
            view
        };
        view(self) != view(other)
    }

    /// Makes the contents of `version` the current ones; the folder, the mark, the trash and
    /// archive, the files, the passkeys, the history and the versions stay as they are.
    pub(crate) fn take_contents(&mut self, version: &ItemData) {
        self.kind = version.kind;
        self.title.clone_from(&version.title);
        self.username.clone_from(&version.username);
        self.password.clone_from(&version.password);
        self.urls.clone_from(&version.urls);
        self.notes.clone_from(&version.notes);
        self.totp.clone_from(&version.totp);
        self.custom_fields.clone_from(&version.custom_fields);
        self.recovery_codes.clone_from(&version.recovery_codes);
        self.icon_url.clone_from(&version.icon_url);
        self.reprompt = version.reprompt;
        self.tags.clone_from(&version.tags);
        self.expires_at = version.expires_at;
        self.template = version.template;
        self.no_browser = version.no_browser;
        self.critical = version.critical;
    }
}

fn has_tag(tags: &[String], tag: &str) -> bool {
    let tag = tag.to_lowercase();
    tags.iter().any(|t| t.to_lowercase() == tag)
}

fn check_tags(tags: &[String]) -> Result<()> {
    let mut seen: Vec<String> = Vec::with_capacity(tags.len());
    for tag in tags {
        let lower = tag.to_lowercase();
        if tag.trim() != tag
            || tag.is_empty()
            || tag.chars().count() > ItemData::MAX_TAG_CHARS
            || tag.chars().any(char::is_control)
            || seen.contains(&lower)
        {
            return Err(crate::Error::InvalidName);
        }
        seen.push(lower);
    }
    if tags.len() > ItemData::MAX_TAGS {
        return Err(crate::Error::InvalidName);
    }
    Ok(())
}

impl fmt::Debug for ItemData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemData")
            .field("kind", &self.kind)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("urls", &self.urls)
            .field("notes", &"<redacted>")
            .field(
                "totp",
                &if self.totp.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("favorite", &self.favorite)
            .field("custom_fields", &self.custom_fields)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("folder", &self.folder)
            .field("recovery_codes", &self.recovery_codes.len())
            .field("password_history", &self.password_history.len())
            .field("password_changed_at", &self.password_changed_at)
            .field("icon_url", &self.icon_url)
            .field("locked", &self.sealed.is_some())
            .field("attachments", &self.attachments)
            .field("passkeys", &self.passkeys)
            .field("tags", &self.tags)
            .field("expires_at", &self.expires_at)
            .field("trashed_at", &self.trashed_at)
            .field("archived", &self.archived)
            .field("template", &self.template)
            .field("no_browser", &self.no_browser)
            .field("versions", &self.versions.len())
            .field("critical", &self.critical)
            .finish()
    }
}

/// Item data as stored by format v0 (before folders and recovery codes). Read-only: v0 vaults
/// are upgraded when opened.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemDataV0 {
    #[zeroize(skip)]
    pub(crate) kind: ItemKind,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) urls: Vec<String>,
    pub(crate) notes: String,
    pub(crate) totp: String,
    pub(crate) favorite: bool,
    pub(crate) custom_fields: Vec<CustomField>,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
}

impl ItemDataV0 {
    /// Moves the fields into the current item layout (`take` leaves wiped-on-drop empties).
    pub(crate) fn upgrade(mut self) -> ItemData {
        ItemData {
            password_history: Vec::new(),
            password_changed_at: 0,
            icon_url: String::new(),
            reprompt: false,
            sealed: None,
            kind: self.kind,
            title: std::mem::take(&mut self.title),
            username: std::mem::take(&mut self.username),
            password: std::mem::take(&mut self.password),
            urls: std::mem::take(&mut self.urls),
            notes: std::mem::take(&mut self.notes),
            totp: std::mem::take(&mut self.totp),
            favorite: self.favorite,
            custom_fields: std::mem::take(&mut self.custom_fields),
            created_at: self.created_at,
            updated_at: self.updated_at,
            folder: None,
            recovery_codes: Vec::new(),
            attachments: Vec::new(),
            passkeys: Vec::new(),
            tags: Vec::new(),
            expires_at: 0,
            trashed_at: 0,
            archived: false,
            template: false,
            no_browser: false,
            versions: Vec::new(),
            critical: false,
        }
    }
}

/// Item data as stored by format v1 (before password history). Read-only: v1 vaults are
/// upgraded when opened.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemDataV1 {
    #[zeroize(skip)]
    pub(crate) kind: ItemKind,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) urls: Vec<String>,
    pub(crate) notes: String,
    pub(crate) totp: String,
    pub(crate) favorite: bool,
    pub(crate) custom_fields: Vec<CustomField>,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    #[zeroize(skip)]
    pub(crate) folder: Option<FolderId>,
    pub(crate) recovery_codes: Vec<RecoveryCode>,
}

impl ItemDataV1 {
    /// Moves the fields into the current item layout (`take` leaves wiped-on-drop empties).
    pub(crate) fn upgrade(mut self) -> ItemData {
        ItemData {
            kind: self.kind,
            title: std::mem::take(&mut self.title),
            username: std::mem::take(&mut self.username),
            password: std::mem::take(&mut self.password),
            urls: std::mem::take(&mut self.urls),
            notes: std::mem::take(&mut self.notes),
            totp: std::mem::take(&mut self.totp),
            favorite: self.favorite,
            custom_fields: std::mem::take(&mut self.custom_fields),
            created_at: self.created_at,
            updated_at: self.updated_at,
            folder: self.folder,
            recovery_codes: std::mem::take(&mut self.recovery_codes),
            password_history: Vec::new(),
            password_changed_at: 0,
            icon_url: String::new(),
            reprompt: false,
            sealed: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
            tags: Vec::new(),
            expires_at: 0,
            trashed_at: 0,
            archived: false,
            template: false,
            no_browser: false,
            versions: Vec::new(),
            critical: false,
        }
    }
}

/// Item data as stored by format v2 (before custom icons). Read-only: v2 vaults are upgraded
/// when opened.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemDataV2 {
    #[zeroize(skip)]
    pub(crate) kind: ItemKind,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) urls: Vec<String>,
    pub(crate) notes: String,
    pub(crate) totp: String,
    pub(crate) favorite: bool,
    pub(crate) custom_fields: Vec<CustomField>,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    #[zeroize(skip)]
    pub(crate) folder: Option<FolderId>,
    pub(crate) recovery_codes: Vec<RecoveryCode>,
    pub(crate) password_history: Vec<PasswordChange>,
    pub(crate) password_changed_at: i64,
}

impl ItemDataV2 {
    /// Moves the fields into the current item layout (`take` leaves wiped-on-drop empties).
    pub(crate) fn upgrade(mut self) -> ItemData {
        ItemData {
            kind: self.kind,
            title: std::mem::take(&mut self.title),
            username: std::mem::take(&mut self.username),
            password: std::mem::take(&mut self.password),
            urls: std::mem::take(&mut self.urls),
            notes: std::mem::take(&mut self.notes),
            totp: std::mem::take(&mut self.totp),
            favorite: self.favorite,
            custom_fields: std::mem::take(&mut self.custom_fields),
            created_at: self.created_at,
            updated_at: self.updated_at,
            folder: self.folder,
            recovery_codes: std::mem::take(&mut self.recovery_codes),
            password_history: std::mem::take(&mut self.password_history),
            password_changed_at: self.password_changed_at,
            icon_url: String::new(),
            reprompt: false,
            sealed: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
            tags: Vec::new(),
            expires_at: 0,
            trashed_at: 0,
            archived: false,
            template: false,
            no_browser: false,
            versions: Vec::new(),
            critical: false,
        }
    }
}

/// Item data as stored by formats v3 and v4 (before the re-prompt flag). Read-only: those
/// vaults are upgraded when opened.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemDataV3 {
    #[zeroize(skip)]
    pub(crate) kind: ItemKind,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) urls: Vec<String>,
    pub(crate) notes: String,
    pub(crate) totp: String,
    pub(crate) favorite: bool,
    pub(crate) custom_fields: Vec<CustomField>,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    #[zeroize(skip)]
    pub(crate) folder: Option<FolderId>,
    pub(crate) recovery_codes: Vec<RecoveryCode>,
    pub(crate) password_history: Vec<PasswordChange>,
    pub(crate) password_changed_at: i64,
    pub(crate) icon_url: String,
}

impl ItemDataV3 {
    /// Moves the fields into the current item layout (`take` leaves wiped-on-drop empties).
    pub(crate) fn upgrade(mut self) -> ItemData {
        ItemData {
            kind: self.kind,
            title: std::mem::take(&mut self.title),
            username: std::mem::take(&mut self.username),
            password: std::mem::take(&mut self.password),
            urls: std::mem::take(&mut self.urls),
            notes: std::mem::take(&mut self.notes),
            totp: std::mem::take(&mut self.totp),
            favorite: self.favorite,
            custom_fields: std::mem::take(&mut self.custom_fields),
            created_at: self.created_at,
            updated_at: self.updated_at,
            folder: self.folder,
            recovery_codes: std::mem::take(&mut self.recovery_codes),
            password_history: std::mem::take(&mut self.password_history),
            password_changed_at: self.password_changed_at,
            icon_url: std::mem::take(&mut self.icon_url),
            reprompt: false,
            sealed: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
            tags: Vec::new(),
            expires_at: 0,
            trashed_at: 0,
            archived: false,
            template: false,
            no_browser: false,
            versions: Vec::new(),
            critical: false,
        }
    }
}

/// Item data as stored by format v5 (before sealed secrets). Read-only: v5 vaults are upgraded
/// when opened.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemDataV5 {
    #[zeroize(skip)]
    pub(crate) kind: ItemKind,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) urls: Vec<String>,
    pub(crate) notes: String,
    pub(crate) totp: String,
    pub(crate) favorite: bool,
    pub(crate) custom_fields: Vec<CustomField>,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    #[zeroize(skip)]
    pub(crate) folder: Option<FolderId>,
    pub(crate) recovery_codes: Vec<RecoveryCode>,
    pub(crate) password_history: Vec<PasswordChange>,
    pub(crate) password_changed_at: i64,
    pub(crate) icon_url: String,
    #[zeroize(skip)]
    pub(crate) reprompt: bool,
}

impl ItemDataV5 {
    /// Moves the fields into the current item layout (`take` leaves wiped-on-drop empties).
    pub(crate) fn upgrade(mut self) -> ItemData {
        ItemData {
            kind: self.kind,
            title: std::mem::take(&mut self.title),
            username: std::mem::take(&mut self.username),
            password: std::mem::take(&mut self.password),
            urls: std::mem::take(&mut self.urls),
            notes: std::mem::take(&mut self.notes),
            totp: std::mem::take(&mut self.totp),
            favorite: self.favorite,
            custom_fields: std::mem::take(&mut self.custom_fields),
            created_at: self.created_at,
            updated_at: self.updated_at,
            folder: self.folder,
            recovery_codes: std::mem::take(&mut self.recovery_codes),
            password_history: std::mem::take(&mut self.password_history),
            password_changed_at: self.password_changed_at,
            icon_url: std::mem::take(&mut self.icon_url),
            reprompt: self.reprompt,
            sealed: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
            tags: Vec::new(),
            expires_at: 0,
            trashed_at: 0,
            archived: false,
            template: false,
            no_browser: false,
            versions: Vec::new(),
            critical: false,
        }
    }
}

/// Item data as stored from format v6 to v8 (before attachments and SSH keys). Read-only: such
/// vaults are upgraded when opened.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemDataV8 {
    #[zeroize(skip)]
    pub(crate) kind: ItemKind,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) urls: Vec<String>,
    pub(crate) notes: String,
    pub(crate) totp: String,
    pub(crate) favorite: bool,
    pub(crate) custom_fields: Vec<CustomField>,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    #[zeroize(skip)]
    pub(crate) folder: Option<FolderId>,
    pub(crate) recovery_codes: Vec<RecoveryCode>,
    pub(crate) password_history: Vec<PasswordChange>,
    pub(crate) password_changed_at: i64,
    pub(crate) icon_url: String,
    #[zeroize(skip)]
    pub(crate) reprompt: bool,
    #[zeroize(skip)]
    pub(crate) sealed: Option<SealedSecrets>,
}

impl ItemDataV8 {
    /// Moves the fields into the current item layout; sealed secrets stay sealed as they are.
    pub(crate) fn upgrade(mut self) -> ItemData {
        ItemData {
            kind: self.kind,
            title: std::mem::take(&mut self.title),
            username: std::mem::take(&mut self.username),
            password: std::mem::take(&mut self.password),
            urls: std::mem::take(&mut self.urls),
            notes: std::mem::take(&mut self.notes),
            totp: std::mem::take(&mut self.totp),
            favorite: self.favorite,
            custom_fields: std::mem::take(&mut self.custom_fields),
            created_at: self.created_at,
            updated_at: self.updated_at,
            folder: self.folder,
            recovery_codes: std::mem::take(&mut self.recovery_codes),
            password_history: std::mem::take(&mut self.password_history),
            password_changed_at: self.password_changed_at,
            icon_url: std::mem::take(&mut self.icon_url),
            reprompt: self.reprompt,
            sealed: self.sealed.take(),
            attachments: Vec::new(),
            passkeys: Vec::new(),
            tags: Vec::new(),
            expires_at: 0,
            trashed_at: 0,
            archived: false,
            template: false,
            no_browser: false,
            versions: Vec::new(),
            critical: false,
        }
    }
}

/// Item data as stored in format v9 (before passkeys). Read-only: such vaults are upgraded
/// when opened.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemDataV9 {
    #[zeroize(skip)]
    pub(crate) kind: ItemKind,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) urls: Vec<String>,
    pub(crate) notes: String,
    pub(crate) totp: String,
    pub(crate) favorite: bool,
    pub(crate) custom_fields: Vec<CustomField>,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    #[zeroize(skip)]
    pub(crate) folder: Option<FolderId>,
    pub(crate) recovery_codes: Vec<RecoveryCode>,
    pub(crate) password_history: Vec<PasswordChange>,
    pub(crate) password_changed_at: i64,
    pub(crate) icon_url: String,
    #[zeroize(skip)]
    pub(crate) reprompt: bool,
    #[zeroize(skip)]
    pub(crate) sealed: Option<SealedSecrets>,
    pub(crate) attachments: Vec<Attachment>,
}

impl ItemDataV9 {
    /// Moves the fields into the current item layout; sealed secrets stay sealed as they are
    /// (they are read in the v9 layout when the guard opens).
    pub(crate) fn upgrade(mut self) -> ItemData {
        ItemData {
            kind: self.kind,
            title: std::mem::take(&mut self.title),
            username: std::mem::take(&mut self.username),
            password: std::mem::take(&mut self.password),
            urls: std::mem::take(&mut self.urls),
            notes: std::mem::take(&mut self.notes),
            totp: std::mem::take(&mut self.totp),
            favorite: self.favorite,
            custom_fields: std::mem::take(&mut self.custom_fields),
            created_at: self.created_at,
            updated_at: self.updated_at,
            folder: self.folder,
            recovery_codes: std::mem::take(&mut self.recovery_codes),
            password_history: std::mem::take(&mut self.password_history),
            password_changed_at: self.password_changed_at,
            icon_url: std::mem::take(&mut self.icon_url),
            reprompt: self.reprompt,
            sealed: self.sealed.take(),
            attachments: std::mem::take(&mut self.attachments),
            passkeys: Vec::new(),
            tags: Vec::new(),
            expires_at: 0,
            trashed_at: 0,
            archived: false,
            template: false,
            no_browser: false,
            versions: Vec::new(),
            critical: false,
        }
    }
}

/// Item data as stored in format v10 (before tags, the trash, archiving, templates, the browser
/// flag and versions). Read-only: such vaults are upgraded when opened.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemDataV10 {
    #[zeroize(skip)]
    pub(crate) kind: ItemKind,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) urls: Vec<String>,
    pub(crate) notes: String,
    pub(crate) totp: String,
    pub(crate) favorite: bool,
    pub(crate) custom_fields: Vec<CustomField>,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    #[zeroize(skip)]
    pub(crate) folder: Option<FolderId>,
    pub(crate) recovery_codes: Vec<RecoveryCode>,
    pub(crate) password_history: Vec<PasswordChange>,
    pub(crate) password_changed_at: i64,
    pub(crate) icon_url: String,
    #[zeroize(skip)]
    pub(crate) reprompt: bool,
    #[zeroize(skip)]
    pub(crate) sealed: Option<SealedSecrets>,
    pub(crate) attachments: Vec<Attachment>,
    pub(crate) passkeys: Vec<Passkey>,
}

impl ItemDataV10 {
    /// Moves the fields into the current item layout; sealed secrets stay sealed as they are
    /// (they are read in the v10 layout when the guard opens).
    pub(crate) fn upgrade(mut self) -> ItemData {
        ItemData {
            kind: self.kind,
            title: std::mem::take(&mut self.title),
            username: std::mem::take(&mut self.username),
            password: std::mem::take(&mut self.password),
            urls: std::mem::take(&mut self.urls),
            notes: std::mem::take(&mut self.notes),
            totp: std::mem::take(&mut self.totp),
            favorite: self.favorite,
            custom_fields: std::mem::take(&mut self.custom_fields),
            created_at: self.created_at,
            updated_at: self.updated_at,
            folder: self.folder,
            recovery_codes: std::mem::take(&mut self.recovery_codes),
            password_history: std::mem::take(&mut self.password_history),
            password_changed_at: self.password_changed_at,
            icon_url: std::mem::take(&mut self.icon_url),
            reprompt: self.reprompt,
            sealed: self.sealed.take(),
            attachments: std::mem::take(&mut self.attachments),
            passkeys: std::mem::take(&mut self.passkeys),
            tags: Vec::new(),
            expires_at: 0,
            trashed_at: 0,
            archived: false,
            template: false,
            no_browser: false,
            versions: Vec::new(),
            critical: false,
        }
    }
}

/// Item data as stored from format v11 to v16 (before the critical mark), its earlier versions
/// in that same layout. Read-only: such vaults are upgraded when opened.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemDataV11 {
    #[zeroize(skip)]
    pub(crate) kind: ItemKind,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) urls: Vec<String>,
    pub(crate) notes: String,
    pub(crate) totp: String,
    pub(crate) favorite: bool,
    pub(crate) custom_fields: Vec<CustomField>,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    #[zeroize(skip)]
    pub(crate) folder: Option<FolderId>,
    pub(crate) recovery_codes: Vec<RecoveryCode>,
    pub(crate) password_history: Vec<PasswordChange>,
    pub(crate) password_changed_at: i64,
    pub(crate) icon_url: String,
    #[zeroize(skip)]
    pub(crate) reprompt: bool,
    #[zeroize(skip)]
    pub(crate) sealed: Option<SealedSecrets>,
    pub(crate) attachments: Vec<Attachment>,
    pub(crate) passkeys: Vec<Passkey>,
    pub(crate) tags: Vec<String>,
    #[zeroize(skip)]
    pub(crate) expires_at: i64,
    #[zeroize(skip)]
    pub(crate) trashed_at: i64,
    #[zeroize(skip)]
    pub(crate) archived: bool,
    #[zeroize(skip)]
    pub(crate) template: bool,
    #[zeroize(skip)]
    pub(crate) no_browser: bool,
    pub(crate) versions: Vec<ItemVersionV11>,
}

/// An earlier version as formats v11 to v16 kept it.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ItemVersionV11 {
    #[zeroize(skip)]
    pub(crate) saved_at: i64,
    pub(crate) item: ItemDataV11,
}

impl ItemVersionV11 {
    fn upgrade(mut self) -> ItemVersion {
        ItemVersion {
            saved_at: self.saved_at,
            item: std::mem::take(&mut self.item).upgrade(),
        }
    }
}

impl ItemDataV11 {
    /// Moves the fields into the current item layout, not critical; sealed secrets stay
    /// sealed as they are (read in the v16 layout when the guard opens).
    pub(crate) fn upgrade(mut self) -> ItemData {
        ItemData {
            kind: self.kind,
            title: std::mem::take(&mut self.title),
            username: std::mem::take(&mut self.username),
            password: std::mem::take(&mut self.password),
            urls: std::mem::take(&mut self.urls),
            notes: std::mem::take(&mut self.notes),
            totp: std::mem::take(&mut self.totp),
            favorite: self.favorite,
            custom_fields: std::mem::take(&mut self.custom_fields),
            created_at: self.created_at,
            updated_at: self.updated_at,
            folder: self.folder,
            recovery_codes: std::mem::take(&mut self.recovery_codes),
            password_history: std::mem::take(&mut self.password_history),
            password_changed_at: self.password_changed_at,
            icon_url: std::mem::take(&mut self.icon_url),
            reprompt: self.reprompt,
            sealed: self.sealed.take(),
            attachments: std::mem::take(&mut self.attachments),
            passkeys: std::mem::take(&mut self.passkeys),
            tags: std::mem::take(&mut self.tags),
            expires_at: self.expires_at,
            trashed_at: self.trashed_at,
            archived: self.archived,
            template: self.template,
            no_browser: self.no_browser,
            versions: std::mem::take(&mut self.versions)
                .into_iter()
                .map(ItemVersionV11::upgrade)
                .collect(),
            critical: false,
        }
    }
}

/// Non-secret overview of an item, for list views. Wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ItemSummary {
    #[zeroize(skip)]
    pub id: ItemId,
    #[zeroize(skip)]
    pub kind: ItemKind,
    pub title: String,
    pub username: String,
    pub url: String,
    pub favorite: bool,
    #[zeroize(skip)]
    pub folder: Option<FolderId>,
    /// The item has a one-time code secret (shown on the Authenticator page).
    pub has_totp: bool,
    /// Cards: "Visa •••• 4242" when the number is stored, else empty.
    pub card_hint: String,
    /// Cards: the network, from the number's first digits.
    #[zeroize(skip)]
    pub card_brand: crate::card::Brand,
    /// Website chosen for the item's icon ("" = `url`).
    pub icon_url: String,
    /// Bank accounts: their bank's key in the bundled lists (a Brazilian bank's code, else
    /// the BIC's first six characters; `crate::bank::Bank::key`), for its monogram and icon.
    pub bank: String,
    /// The item is marked to have its secrets guarded.
    #[zeroize(skip)]
    pub reprompt: bool,
    /// The item's secrets are still encrypted under the item guard key.
    #[zeroize(skip)]
    pub locked: bool,
    /// The item has a password.
    #[zeroize(skip)]
    pub has_password: bool,
    /// How many files are attached (0 while the item is locked).
    #[zeroize(skip)]
    pub attachments: usize,
    /// How many passkeys it keeps (counted while the item is locked too: only their keys are
    /// sealed).
    #[zeroize(skip)]
    pub passkeys: usize,
    pub tags: Vec<String>,
    /// When it expires (0 = never).
    #[zeroize(skip)]
    pub expires_at: i64,
    /// When it was put in the trash (0 = not in it).
    #[zeroize(skip)]
    pub trashed_at: i64,
    #[zeroize(skip)]
    pub archived: bool,
    #[zeroize(skip)]
    pub template: bool,
    /// The item itself is kept out of the browser (its folder may keep it out too).
    #[zeroize(skip)]
    pub no_browser: bool,
    /// How many earlier versions it keeps (0 while the item is locked).
    #[zeroize(skip)]
    pub versions: usize,
    /// Critical, marked or as a bank's ([`ItemData::is_critical`]).
    #[zeroize(skip)]
    pub critical: bool,
    /// The packages of the Android apps among its addresses (`crate::app_address`).
    pub apps: Vec<String>,
    /// Signed app addresses used by the phone to look up installed icons.
    pub signed_apps: Vec<String>,
}

impl ItemSummary {
    /// An item in use: not in the trash, not archived, not a template. Only these are searched,
    /// filled, checked by health and shown in the main lists.
    pub fn is_active(&self) -> bool {
        self.trashed_at == 0 && !self.archived && !self.template
    }

    /// Whether it has this tag (ignoring case).
    pub fn has_tag(&self, tag: &str) -> bool {
        has_tag(&self.tags, tag)
    }
}

impl ItemSummary {
    pub(crate) fn from_data(id: ItemId, data: &ItemData) -> Self {
        let (has_password, has_totp, card_hint, card_brand) = match &data.sealed {
            Some(sealed) => (
                sealed.has_password,
                sealed.has_totp,
                sealed.card_hint.clone(),
                sealed.card_brand,
            ),
            None if data.kind == ItemKind::Card => {
                let number = crate::card::CardDetails::from_item(data).number;
                (
                    !data.password.is_empty(),
                    !data.totp.trim().is_empty(),
                    if number.len() >= 4 {
                        crate::card::masked(&number)
                    } else {
                        String::new()
                    },
                    crate::card::detect_brand(&number),
                )
            }
            // A bank account's line: its bank and numbers, kept in clear (`crate::bank`).
            None if data.kind == ItemKind::BankAccount => (
                !data.password.is_empty(),
                !data.totp.trim().is_empty(),
                crate::bank::summary(data),
                crate::card::Brand::Unknown,
            ),
            None => (
                !data.password.is_empty(),
                !data.totp.trim().is_empty(),
                String::new(),
                crate::card::Brand::Unknown,
            ),
        };
        let bank = if data.kind == ItemKind::BankAccount {
            crate::bank::bank_of(data)
                .map(|b| b.key)
                .unwrap_or_default()
        } else {
            String::new()
        };
        Self {
            id,
            kind: data.kind,
            title: data.title.clone(),
            username: data.username.clone(),
            url: data.urls.first().cloned().unwrap_or_default(),
            favorite: data.favorite,
            folder: data.folder,
            has_totp,
            card_hint,
            icon_url: data.icon_url.clone(),
            bank,
            reprompt: data.reprompt,
            locked: data.is_locked(),
            has_password,
            card_brand,
            attachments: data.attachments.len(),
            passkeys: data.passkeys.len(),
            tags: data.tags.clone(),
            expires_at: data.expires_at,
            trashed_at: data.trashed_at,
            archived: data.archived,
            template: data.template,
            no_browser: data.no_browser,
            versions: data.versions.len(),
            critical: data.is_critical(),
            apps: crate::app_address::packages(&data.urls),
            signed_apps: data
                .urls
                .iter()
                .filter(|url| crate::app_address::parse(url).is_some_and(|app| app.signed))
                .cloned()
                .collect(),
        }
    }
}

impl fmt::Debug for ItemSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemSummary")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("title", &self.title)
            .finish_non_exhaustive()
    }
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guarded item's secrets stay sealed in the layout they were written in until the item
    /// lock opens: those of formats v11 to v16, with versions in the item layout before the
    /// critical mark, are read as such, never as the current layout.
    #[test]
    fn sealed_secrets_of_format_v16_keep_their_versions() {
        // (`ZeroizeOnDrop` types take no struct-update syntax.)
        let version = |title: &str| {
            let mut version = ItemVersionV11::default();
            version.saved_at = 1_764_000_000;
            version.item.kind = ItemKind::Login;
            version.item.title = title.to_owned();
            version.item.username = "me".to_owned();
            version.item.no_browser = true;
            version
        };
        let mut old = ItemSecretsV16::default();
        old.password = "pw".to_owned();
        old.versions = vec![version("first"), version("second")];
        let bytes = crate::format::encode_secret(&old).unwrap();
        assert!(crate::format::decode_exact::<ItemSecrets>(&bytes).is_err());
        let read = ItemSecrets::decode(&bytes).unwrap();
        let titles: Vec<&str> = read
            .versions
            .iter()
            .map(|v| v.item.title.as_str())
            .collect();
        assert_eq!(titles, ["first", "second"]);
        assert!(
            read.versions
                .iter()
                .all(|v| v.item.no_browser && !v.item.critical)
        );
        assert_eq!(read.password, "pw");
        // Without versions the two layouts are the same bytes.
        let empty = crate::format::encode_secret(&ItemSecretsV16::default()).unwrap();
        assert!(crate::format::decode_exact::<ItemSecrets>(&empty).is_ok());
    }

    #[test]
    fn item_id_hex_round_trip() {
        let id = ItemId::generate().unwrap();
        assert_eq!(ItemId::from_hex(&id.to_hex()), Some(id));
        assert_eq!(ItemId::from_hex("zz"), None);
        assert_eq!(ItemId::from_hex(&"g".repeat(32)), None);
    }

    #[test]
    fn debug_redacts_secrets() {
        let mut item = ItemData::login("GitHub", "me", "hunter2", "https://github.com");
        item.notes = "recovery codes: 1234".into();
        item.custom_fields.push(CustomField {
            name: "PIN".into(),
            value: "9876".into(),
            sensitive: true,
        });
        let text = format!("{item:?}");
        assert!(text.contains("GitHub"));
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("1234"));
        assert!(!text.contains("9876"));
    }

    #[test]
    fn recovery_codes_are_parsed_from_pasted_text() {
        let pasted = "  1. abcd-efgh\n2) ijkl-mnop\n\n- qrst-uvwx\n• yz12-3456 , 7890-abcd;  \n";
        let codes: Vec<String> = RecoveryCode::parse_list(pasted)
            .into_iter()
            .map(|c| c.code.clone())
            .collect();
        assert_eq!(
            codes,
            [
                "abcd-efgh",
                "ijkl-mnop",
                "qrst-uvwx",
                "yz12-3456",
                "7890-abcd"
            ]
        );
        // Codes that contain spaces are kept whole.
        assert_eq!(RecoveryCode::parse_list("abcd efgh")[0].code, "abcd efgh");
        let mut item = ItemData::new(ItemKind::Login, "x");
        item.recovery_codes = RecoveryCode::parse_list("a\nb\nc");
        item.recovery_codes[1].used = true;
        assert_eq!(item.recovery_codes_left(), 2);
        assert!(!format!("{item:?}").contains("\"a\""));
    }

    #[test]
    fn login_constructor() {
        let item = ItemData::login("t", "u", "p", "");
        assert_eq!(item.kind, ItemKind::Login);
        assert!(item.urls.is_empty());
        assert!(item.created_at > 0);
    }
}
