//! Bank accounts (format v14): an account's details kept as custom fields with fixed names,
//! as identities keep theirs (`crate::identity`), so they survive import and export
//! unchanged. The holder is the item's `username`, the internet banking password its
//! `password` (a secret like a login's: hidden, sealed by the item lock).
//!
//! A Brazilian account ([`ACCOUNT_OF`] = `BR`) has a bank code, an agência and a conta (each
//! with its check digit), a type, the holder's CPF or CNPJ and its Pix keys (any number of
//! [`PIX_KEY`] fields, in order, the first the main one, each one's kind told by its value:
//! [`pix_kind`]). An account elsewhere has an IBAN and a BIC, or a routing number (ABA) or a
//! sort code with its account number. The numbers are given out for transfers, so they are
//! kept in clear, the holder's CPF or CNPJ too; only the passwords are hidden.
//!
//! The bank is known from its code (Brazil's COMPE list, `data/banks-br.txt`) or its BIC
//! (`data/banks-bic.txt`): its name, the colour of its monogram, its website for its icon.

use crate::{CustomField, ItemData, ItemId, ItemKind};

/// Whose account this is: `BR` for a Brazilian one, empty for any other.
pub const ACCOUNT_OF: &str = "Account of";
/// A Brazilian bank's COMPE code (three digits).
pub const BANK_CODE: &str = "Bank code";
pub const BANK_NAME: &str = "Bank name";
/// The branch (a Brazilian account's agência, with its check digit).
pub const BRANCH: &str = "Branch";
/// The account's number (a Brazilian conta, with its check digit).
pub const ACCOUNT_NUMBER: &str = "Account number";
/// One of [`ACCOUNT_TYPES`].
pub const ACCOUNT_TYPE: &str = "Account type";
/// The holder's CPF or CNPJ (a Brazilian account's).
pub const HOLDER_TAX_NUMBER: &str = "Holder's CPF or CNPJ";
pub const IBAN: &str = "IBAN";
pub const BIC: &str = "BIC / SWIFT";
/// A US routing number (ABA) or a UK sort code.
pub const ROUTING_NUMBER: &str = "Routing number";
/// The password the account's cards take at a till or a cash machine.
pub const ATM_PASSWORD: &str = "Card and ATM password";
/// One Pix key (a Brazilian account has any number of them, in order).
pub const PIX_KEY: &str = "Pix key";
/// On a card: the id of the bank account it is linked to.
pub const CARD_LINK: &str = "Bank account";

/// The details an account offers, in the order shown, and whether each is hidden.
pub const FIELDS: [(&str, bool); 10] = [
    (BANK_CODE, false),
    (BANK_NAME, false),
    (BRANCH, false),
    (ACCOUNT_NUMBER, false),
    (ACCOUNT_TYPE, false),
    (HOLDER_TAX_NUMBER, false),
    (IBAN, false),
    (BIC, false),
    (ROUTING_NUMBER, false),
    (ATM_PASSWORD, true),
];

/// The kinds of account, as kept in [`ACCOUNT_TYPE`] (the apps name them in the person's
/// language: corrente, poupança, pagamento, salário).
pub const ACCOUNT_TYPES: [&str; 4] = ["Checking", "Savings", "Payment", "Salary"];

/// Whether detail `name` belongs to a Brazilian account (`brazilian`) or to one elsewhere:
/// the bank code and the holder's CPF or CNPJ are Brazil's, the IBAN, BIC and routing number
/// the others'.
pub fn shown(name: &str, brazilian: bool) -> bool {
    let only_br = [BANK_CODE, HOLDER_TAX_NUMBER];
    let only_elsewhere = [IBAN, BIC, ROUTING_NUMBER];
    if only_br.iter().any(|n| n.eq_ignore_ascii_case(name)) {
        brazilian
    } else if only_elsewhere.iter().any(|n| n.eq_ignore_ascii_case(name)) {
        !brazilian
    } else {
        true
    }
}

/// Whether `name` is one of an account's own fields (ignoring case): its details, whose
/// account it is, its Pix keys.
pub fn is_reserved(name: &str) -> bool {
    name.eq_ignore_ascii_case(ACCOUNT_OF)
        || name.eq_ignore_ascii_case(PIX_KEY)
        || FIELDS
            .iter()
            .any(|(field, _)| field.eq_ignore_ascii_case(name))
}

/// A new bank account named `title`, Brazilian or not, with every detail it offers empty.
pub fn new(title: &str, brazilian: bool) -> ItemData {
    let mut item = ItemData::new(ItemKind::BankAccount, title);
    item.custom_fields = FIELDS
        .iter()
        .map(|(name, sensitive)| CustomField {
            name: (*name).to_owned(),
            value: String::new(),
            sensitive: *sensitive,
        })
        .collect();
    if brazilian {
        set(&mut item, ACCOUNT_OF, "BR");
    }
    item
}

/// Whether the account is a Brazilian one.
pub fn is_brazilian(item: &ItemData) -> bool {
    get(item, ACCOUNT_OF) == "BR"
}

/// The value of detail `name` (empty when it isn't there; the first Pix key for [`PIX_KEY`]).
pub fn get(item: &ItemData, name: &str) -> String {
    crate::identity::get(item, name)
}

/// Sets detail `name` (not a Pix key: [`set_pix_keys`]): trimmed, hidden when the account hides
/// it; an empty value removes it. The account's own details stay first, in their order.
pub fn set(item: &mut ItemData, name: &str, value: &str) {
    let value = value.trim();
    let sensitive = FIELDS
        .iter()
        .find(|(field, _)| field.eq_ignore_ascii_case(name))
        .is_some_and(|(_, hidden)| *hidden);
    match item
        .custom_fields
        .iter()
        .position(|f| f.name.eq_ignore_ascii_case(name))
    {
        Some(index) if value.is_empty() => {
            item.custom_fields.remove(index);
        }
        Some(index) => {
            item.custom_fields[index].value = value.to_owned();
            item.custom_fields[index].sensitive = sensitive;
        }
        None if value.is_empty() => {}
        None => item.custom_fields.push(CustomField {
            name: name.to_owned(),
            value: value.to_owned(),
            sensitive,
        }),
    }
    tidy(item);
}

/// The account's Pix keys, in order (the first the main one).
pub fn pix_keys(item: &ItemData) -> Vec<String> {
    item.custom_fields
        .iter()
        .filter(|f| f.name.eq_ignore_ascii_case(PIX_KEY))
        .map(|f| f.value.trim().to_owned())
        .filter(|v| !v.is_empty())
        .collect()
}

/// Replaces the account's Pix keys with `keys` (trimmed, the empty ones dropped, each once).
pub fn set_pix_keys(item: &mut ItemData, keys: &[String]) {
    item.custom_fields
        .retain(|f| !f.name.eq_ignore_ascii_case(PIX_KEY));
    let mut seen: Vec<String> = Vec::new();
    for key in keys.iter().map(|k| k.trim()).filter(|k| !k.is_empty()) {
        if seen.iter().any(|s| s == key) {
            continue;
        }
        seen.push(key.to_owned());
        item.custom_fields.push(CustomField {
            name: PIX_KEY.to_owned(),
            value: key.to_owned(),
            sensitive: false,
        });
    }
    tidy(item);
}

/// The account's own details first, in [`FIELDS`] order (the empty ones dropped, each one
/// hidden or not as the account keeps it), then whose account it is, then its Pix keys in
/// their order, then the other fields as they were.
pub fn tidy(item: &mut ItemData) {
    let fields = std::mem::take(&mut item.custom_fields);
    let (mut own, others): (Vec<CustomField>, Vec<CustomField>) =
        fields.into_iter().partition(|f| is_reserved(&f.name));
    own.retain(|f| !f.value.trim().is_empty());
    for field in &mut own {
        if let Some((name, hidden)) = FIELDS
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(&field.name))
        {
            (*name).clone_into(&mut field.name);
            field.sensitive = *hidden;
        } else if field.name.eq_ignore_ascii_case(PIX_KEY) {
            PIX_KEY.clone_into(&mut field.name);
            field.sensitive = false;
        } else {
            ACCOUNT_OF.clone_into(&mut field.name);
        }
    }
    // Stable: the Pix keys keep their order.
    own.sort_by_key(|f| {
        FIELDS
            .iter()
            .position(|(name, _)| *name == f.name)
            .unwrap_or(if f.name == ACCOUNT_OF {
                FIELDS.len()
            } else {
                FIELDS.len() + 1
            })
    });
    item.custom_fields = own;
    item.custom_fields.extend(others);
}

/// The account's details, every one of [`FIELDS`] in its order (empty where the item has
/// none), then its other fields: what an editor shows. Whose account it is and its Pix keys
/// are kept apart (a choice, and a list of their own).
pub fn layout(item: &ItemData) -> Vec<CustomField> {
    let mut fields: Vec<CustomField> = FIELDS
        .iter()
        .map(|(name, hidden)| CustomField {
            name: (*name).to_owned(),
            value: get(item, name),
            sensitive: *hidden,
        })
        .collect();
    fields.extend(
        item.custom_fields
            .iter()
            .filter(|f| !is_reserved(&f.name))
            .cloned(),
    );
    fields
}

// ---- Pix keys -----------------------------------------------------------------------------

/// The kind of a Pix key, told by its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixKind {
    Cpf,
    Cnpj,
    Email,
    Phone,
    /// A random key (EVP): a UUID.
    Random,
    /// None of these: kept as it was typed.
    Other,
}

/// The kind of Pix key `key` is: a CPF or CNPJ when its check digits hold, an email with an
/// `@`, a phone (`+55` with the area code, or ten or eleven digits that are not a CPF), a
/// random key in a UUID's shape.
pub fn pix_kind(key: &str) -> PixKind {
    let key = key.trim();
    if crate::identity::cpf_valid(key) {
        return PixKind::Cpf;
    }
    if crate::identity::cnpj_valid(key) {
        return PixKind::Cnpj;
    }
    if key.contains('@') && !key.starts_with('@') && !key.ends_with('@') && !key.contains(' ') {
        return PixKind::Email;
    }
    let digits: String = key.chars().filter(char::is_ascii_digit).collect();
    let phone_chars = key
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | ' ' | '(' | ')' | '-'));
    if phone_chars
        && ((key.starts_with('+') && (12..=13).contains(&digits.len()))
            || (10..=11).contains(&digits.len()))
    {
        return PixKind::Phone;
    }
    let hex_groups: Vec<&str> = key.split('-').collect();
    if hex_groups.iter().map(|g| g.len()).collect::<Vec<_>>() == [8, 4, 4, 4, 12]
        && hex_groups
            .iter()
            .all(|g| g.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return PixKind::Random;
    }
    PixKind::Other
}

// ---- checks -------------------------------------------------------------------------------

/// `text` without spaces, dots and dashes, in capitals.
fn compact(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(c, ' ' | '.' | '-' | '\u{a0}'))
        .flat_map(char::to_uppercase)
        .collect()
}

/// Whether `iban` is an IBAN: two letters, two check digits and up to 30 letters and digits
/// (15 to 34 in all, spaces allowed), whose ISO 7064 MOD 97-10 check holds.
pub fn iban_valid(iban: &str) -> bool {
    let iban = compact(iban);
    let bytes = iban.as_bytes();
    if !(15..=34).contains(&bytes.len())
        || !bytes.iter().all(u8::is_ascii_alphanumeric)
        || !bytes[..2].iter().all(u8::is_ascii_uppercase)
        || !bytes[2..4].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    // The first four characters go to the end; a letter counts as two digits (A = 10).
    let mut rest: u32 = 0;
    for &c in bytes[4..].iter().chain(&bytes[..4]) {
        rest = if c.is_ascii_digit() {
            (rest * 10 + u32::from(c - b'0')) % 97
        } else {
            (rest * 100 + u32::from(c - b'A') + 10) % 97
        };
    }
    rest == 1
}

/// An IBAN as it is printed: in groups of four, in capitals.
pub fn iban_grouped(iban: &str) -> String {
    compact(iban)
        .as_bytes()
        .chunks(4)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether `bic` is a BIC (SWIFT code): four letters for the bank, two for the country, two
/// letters or digits for the place, and maybe three more for the branch.
pub fn bic_valid(bic: &str) -> bool {
    let bic = compact(bic);
    let bytes = bic.as_bytes();
    (bytes.len() == 8 || bytes.len() == 11)
        && bytes[..6].iter().all(u8::is_ascii_uppercase)
        && bytes[6..].iter().all(u8::is_ascii_alphanumeric)
}

/// Whether `routing` is a US routing number (ABA): nine digits whose weighted sum (3, 7, 1)
/// is a multiple of ten.
pub fn aba_valid(routing: &str) -> bool {
    let digits: Vec<u32> = routing
        .trim()
        .chars()
        .filter_map(|c| c.to_digit(10))
        .collect();
    digits.len() == 9
        && routing.trim().chars().all(|c| c.is_ascii_digit())
        && digits
            .iter()
            .zip([3, 7, 1].iter().cycle())
            .map(|(d, w)| d * w)
            .sum::<u32>()
            % 10
            == 0
}

/// Whether `code` is a UK sort code: six digits, maybe in pairs (`12-34-56`).
pub fn sort_code_valid(code: &str) -> bool {
    let code = code.trim();
    code.chars()
        .all(|c| c.is_ascii_digit() || c == '-' || c == ' ')
        && code.chars().filter(char::is_ascii_digit).count() == 6
}

/// Whether `code` is a Brazilian bank code (COMPE): three digits.
pub fn bank_code_valid(code: &str) -> bool {
    let code = code.trim();
    code.len() == 3 && code.chars().all(|c| c.is_ascii_digit())
}

/// Whether `branch` reads as an agência: one to five digits, maybe a dash and a check digit
/// (a digit or X).
pub fn branch_valid(branch: &str) -> bool {
    number_with_digit(branch, 5)
}

/// Whether `account` reads as a Brazilian conta: one to thirteen digits, maybe a dash and a
/// check digit (a digit or X).
pub fn account_valid(account: &str) -> bool {
    number_with_digit(account, 13)
}

fn number_with_digit(text: &str, longest: usize) -> bool {
    let text = text.trim();
    let (number, digit) = match text.split_once('-') {
        Some((number, digit)) => (number, Some(digit)),
        None => (text, None),
    };
    let number: String = number.chars().filter(|c| *c != '.').collect();
    (1..=longest).contains(&number.len())
        && number.chars().all(|c| c.is_ascii_digit())
        && digit.is_none_or(|d| {
            d.len() == 1 && (d == "X" || d == "x" || d.chars().all(|c| c.is_ascii_digit()))
        })
}

// ---- the bank -----------------------------------------------------------------------------

/// A bank as the bundled lists know it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bank {
    /// Its code (Brazil's three digits) or its BIC's first six characters.
    pub key: String,
    pub name: String,
    /// Its colour, `0xRRGGBB`, for its monogram; none when the list doesn't give one.
    pub colour: Option<u32>,
    /// Its website's domain, for its icon (only while Website icons is on).
    pub domain: String,
}

const BANKS_BR: &str = include_str!("../data/banks-br.txt");
const BANKS_BIC: &str = include_str!("../data/banks-bic.txt");

fn find(list: &str, key: &str) -> Option<Bank> {
    list.lines().find_map(|line| {
        let mut parts = line.split('\t');
        let code = parts.next()?;
        if code != key {
            return None;
        }
        let name = parts.next().unwrap_or_default().trim().to_owned();
        let colour = parts
            .next()
            .and_then(|c| c.strip_prefix('#'))
            .and_then(|c| u32::from_str_radix(c, 16).ok());
        let domain = parts.next().unwrap_or_default().trim().to_owned();
        Some(Bank {
            key: code.to_owned(),
            name,
            colour,
            domain,
        })
    })
}

/// The Brazilian bank with COMPE code `code`.
pub fn bank_by_code(code: &str) -> Option<Bank> {
    bank_code_valid(code)
        .then(|| find(BANKS_BR, code.trim()))
        .flatten()
}

/// The bank a BIC names, when the short list knows it.
pub fn bank_by_bic(bic: &str) -> Option<Bank> {
    let bic = compact(bic);
    let prefix = bic.get(..6)?;
    find(BANKS_BIC, prefix)
}

/// The account's bank: by its code (a Brazilian account), by its BIC, or by the BIC part of
/// its IBAN's country and bank (not read: IBANs don't carry a BIC).
pub fn bank_of(item: &ItemData) -> Option<Bank> {
    if is_brazilian(item) {
        bank_by_code(&get(item, BANK_CODE))
    } else {
        bank_by_bic(&get(item, BIC))
    }
}

/// The bank whose website `url` is: its host is the domain the bundled lists give for a bank,
/// or is under it (`www.itau.com.br`, `internetbanking.caixa.gov.br`).
pub fn bank_of_site(url: &str) -> Option<Bank> {
    let host = crate::site_lists::host_of(url)?;
    [BANKS_BR, BANKS_BIC].into_iter().find_map(|list| {
        list.lines().find_map(|line| {
            let domain = line.split('\t').nth(3)?.trim();
            let under = host
                .strip_suffix(domain)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
            (!domain.is_empty() && under)
                .then(|| find(list, line.split('\t').next()?))
                .flatten()
        })
    })
}

/// Whether `item` is a bank's: a bank account (it keeps the internet banking password), or a
/// login for a bank's website ([`bank_of_site`]). Such an item is always critical
/// ([`ItemData::is_critical`]).
pub fn is_bank_item(item: &ItemData) -> bool {
    match item.kind {
        ItemKind::BankAccount => true,
        ItemKind::Login => item.urls.iter().any(|url| bank_of_site(url).is_some()),
        _ => false,
    }
}

/// The two letters that stand for a bank: the first letters of the first two words of its
/// name, leaving out joining words and single letters ("S.A."), and "Banco" or "Bank" too when
/// two other words remain ("Banco do Brasil" BB, "Deutsche Bank" DB, "Itaú Unibanco" IU); a
/// name of one word gives its first two letters.
pub fn monogram(name: &str) -> String {
    const JOINING: [&str; 6] = ["do", "da", "de", "dos", "of", "the"];
    const BANK: [&str; 3] = ["banco", "bco", "bank"];
    let mut words: Vec<&str> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() > 1 && !JOINING.contains(&w.to_lowercase().as_str()))
        .collect();
    if words
        .iter()
        .filter(|w| !BANK.contains(&w.to_lowercase().as_str()))
        .count()
        >= 2
    {
        words.retain(|w| !BANK.contains(&w.to_lowercase().as_str()));
    }
    let letters: String = match words.as_slice() {
        [] => name
            .chars()
            .filter(|c| c.is_alphanumeric())
            .take(2)
            .collect(),
        [one] => one.chars().take(2).collect(),
        [first, second, ..] => first
            .chars()
            .take(1)
            .chain(second.chars().take(1))
            .collect(),
    };
    letters.to_uppercase()
}

/// The one line that stands for an account in a list: its bank, and its agência and conta
/// (Brazil) or its IBAN's last characters, else its account number.
pub fn summary(item: &ItemData) -> String {
    let bank = match get(item, BANK_NAME) {
        name if !name.is_empty() => name,
        _ => bank_of(item).map(|b| b.name).unwrap_or_default(),
    };
    let numbers = if is_brazilian(item) {
        [get(item, BRANCH), get(item, ACCOUNT_NUMBER)]
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(" / ")
    } else {
        match get(item, IBAN) {
            iban if !iban.is_empty() => iban_grouped(&iban),
            _ => get(item, ACCOUNT_NUMBER),
        }
    };
    [bank, numbers]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

// ---- cards linked to an account -----------------------------------------------------------

/// The bank account card `card` is linked to.
pub fn linked_account(card: &ItemData) -> Option<ItemId> {
    (card.kind == ItemKind::Card)
        .then(|| ItemId::from_hex(get(card, CARD_LINK).trim()))
        .flatten()
}

/// Links card `card` to bank account `account`, or unlinks it (`None`).
pub fn link_card(card: &mut ItemData, account: Option<&ItemId>) {
    card.custom_fields
        .retain(|f| !f.name.eq_ignore_ascii_case(CARD_LINK));
    if let Some(account) = account {
        card.custom_fields.push(CustomField {
            name: CARD_LINK.to_owned(),
            value: account.to_hex(),
            sensitive: false,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn details_are_kept_in_order_and_only_secrets_hidden() {
        let mut account = new("Main account", true);
        assert_eq!(account.kind, ItemKind::BankAccount);
        assert!(is_brazilian(&account));
        account.custom_fields.push(CustomField {
            name: "Manager".into(),
            value: "Test Manager".into(),
            sensitive: false,
        });
        set(&mut account, "account NUMBER", " 12345-6 ");
        set(&mut account, BRANCH, "0001-9");
        set(&mut account, HOLDER_TAX_NUMBER, "529.982.247-25");
        set(&mut account, BANK_CODE, "341");
        set_pix_keys(
            &mut account,
            &[
                "529.982.247-25".into(),
                " alex@example.invalid ".into(),
                String::new(),
                "alex@example.invalid".into(),
            ],
        );
        let names: Vec<&str> = account
            .custom_fields
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                BANK_CODE,
                BRANCH,
                ACCOUNT_NUMBER,
                HOLDER_TAX_NUMBER,
                ACCOUNT_OF,
                PIX_KEY,
                PIX_KEY,
                "Manager"
            ]
        );
        assert!(!account.custom_fields[2].sensitive, "a conta is in clear");
        assert!(!account.custom_fields[3].sensitive, "the CPF is in clear");
        assert_eq!(
            pix_keys(&account),
            ["529.982.247-25", "alex@example.invalid"]
        );
        let laid = layout(&account);
        assert_eq!(laid.len(), FIELDS.len() + 1);
        assert_eq!(laid[3].value, "12345-6");
        assert_eq!(laid[FIELDS.len()].name, "Manager");
        // An IBAN kept hidden by an earlier build comes out in clear.
        account.custom_fields.push(CustomField {
            name: IBAN.into(),
            value: "x".into(),
            sensitive: true,
        });
        tidy(&mut account);
        assert!(
            !account
                .custom_fields
                .iter()
                .any(|f| f.name == IBAN && f.sensitive)
        );
        assert!(shown(BANK_CODE, true) && !shown(BANK_CODE, false));
        assert!(shown(IBAN, false) && !shown(IBAN, true));
        assert!(shown(BRANCH, true) && shown(BRANCH, false));
    }

    #[test]
    fn pix_keys_tell_their_kind() {
        assert_eq!(pix_kind("529.982.247-25"), PixKind::Cpf);
        assert_eq!(pix_kind("11.222.333/0001-81"), PixKind::Cnpj);
        assert_eq!(pix_kind("alex@example.invalid"), PixKind::Email);
        assert_eq!(pix_kind("+55 11 90000-0000"), PixKind::Phone);
        assert_eq!(pix_kind("11900000000"), PixKind::Phone, "not a CPF");
        assert_eq!(
            pix_kind("7d9f2c1e-0a4b-4c3d-9e8f-1a2b3c4d4b3a"),
            PixKind::Random
        );
        assert_eq!(pix_kind("not a key"), PixKind::Other);
    }

    #[test]
    fn numbers_are_checked() {
        // The examples of the IBAN registry.
        for good in [
            "DE89 3704 0044 0532 0130 00",
            "GB82WEST12345698765432",
            "fr14 2004 1010 0505 0001 3m02 606",
            "BR18 0036 0305 0000 1000 9795 493C 1",
            "NL91ABNA0417164300",
        ] {
            assert!(iban_valid(good), "{good}");
        }
        for bad in [
            "DE89 3704 0044 0532 0130 01",
            "GB82WEST1234569876543",
            "",
            "1234567890123456",
            "DE8937040044053201300é",
        ] {
            assert!(!iban_valid(bad), "{bad}");
        }
        assert_eq!(
            iban_grouped("de89370400440532013000"),
            "DE89 3704 0044 0532 0130 00"
        );
        assert!(bic_valid("DEUTDEFF") && bic_valid("deut deff 500"));
        assert!(!bic_valid("DEUT1EFF") && !bic_valid("DEUTDEF"));
        // A routing number made to pass: 0*3+1*7+1*1 + 0*3+0*7+0*1 + 0*3+1*7+5*1 = 20.
        assert!(aba_valid("011000015"));
        assert!(!aba_valid("011000016") && !aba_valid("01100001"));
        assert!(sort_code_valid("12-34-56") && !sort_code_valid("12-34-5"));
        assert!(bank_code_valid("341") && !bank_code_valid("34") && !bank_code_valid("3a1"));
        assert!(branch_valid("0001") && branch_valid("0001-9") && branch_valid("1234-X"));
        assert!(!branch_valid("123456") && !branch_valid("0001-99") && !branch_valid("ab"));
        assert!(account_valid("12345-6") && account_valid("1.234.567-8"));
        assert!(!account_valid("") && !account_valid("12345-67"));
    }

    #[test]
    fn the_bank_is_known_from_its_code_or_bic() {
        let itau = bank_by_code("341").expect("in the list");
        assert_eq!(itau.name, "Itaú Unibanco");
        assert_eq!(itau.colour, Some(0xEC7000));
        assert_eq!(itau.domain, "itau.com.br");
        let other = bank_by_code("003").expect("every COMPE bank is listed");
        assert!(other.colour.is_none() && other.domain.is_empty());
        assert!(bank_by_code("999").is_none() && bank_by_code("abc").is_none());
        assert_eq!(bank_by_bic("DEUTDEFF500").unwrap().name, "Deutsche Bank");
        assert!(bank_by_bic("ZZZZZZ").is_none());
        assert!(bank_by_bic("ABCDEé").is_none());
        let mut account = new("Main", true);
        set(&mut account, BANK_CODE, "341");
        set(&mut account, BRANCH, "0001");
        set(&mut account, ACCOUNT_NUMBER, "12345-6");
        assert_eq!(summary(&account), "Itaú Unibanco · 0001 / 12345-6");
        assert_eq!(monogram("Itaú Unibanco"), "IU");
        assert_eq!(monogram("Banco do Brasil"), "BB");
        assert_eq!(monogram("Nubank"), "NU");
        assert_eq!(monogram("Deutsche Bank"), "DB");
        assert_eq!(monogram("BCO DO BRASIL S.A."), "BB");
        assert_eq!(monogram("Banco Original"), "BO");
        let mut euro = new("Euro", false);
        set(&mut euro, IBAN, "de89370400440532013000");
        assert_eq!(summary(&euro), "DE89 3704 0044 0532 0130 00");
    }

    #[test]
    fn a_card_is_linked_to_an_account_and_unlinked() {
        let mut card = ItemData::new(ItemKind::Card, "Visa");
        let account = ItemId::from_hex("00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(linked_account(&card), None);
        link_card(&mut card, Some(&account));
        link_card(&mut card, Some(&account));
        assert_eq!(linked_account(&card), Some(account));
        assert_eq!(card.custom_fields.len(), 1, "one link");
        link_card(&mut card, None);
        assert_eq!(linked_account(&card), None);
        assert!(card.custom_fields.is_empty());
    }
}
