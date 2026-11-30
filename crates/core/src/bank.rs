//! Bank accounts (format v14): an account's details kept as custom fields with fixed names,
//! as identities keep theirs (`crate::identity`), so they survive import and export
//! unchanged. The holder is the item's `username`. The IBAN and the account number are hidden
//! fields, so the item lock covers them.

use crate::{CustomField, ItemData, ItemKind};

pub const BANK_NAME: &str = "Bank name";
pub const IBAN: &str = "IBAN";
pub const BIC: &str = "BIC / SWIFT";
pub const ACCOUNT_NUMBER: &str = "Account number";
/// The branch's number or name (a Brazilian account's agência).
pub const BRANCH: &str = "Branch";
pub const ACCOUNT_TYPE: &str = "Account type";
/// The bank's routing or sort code (ABA, sort code, a Brazilian bank's code).
pub const ROUTING_NUMBER: &str = "Routing number";
/// A Brazilian account's Pix key: a CPF or CNPJ, an email, a phone or a random key.
pub const PIX_KEY: &str = "Pix key";

/// The details a bank account offers, in the order shown, and whether each is hidden.
pub const FIELDS: [(&str, bool); 8] = [
    (BANK_NAME, false),
    (IBAN, true),
    (BIC, false),
    (ACCOUNT_NUMBER, true),
    (BRANCH, false),
    (ACCOUNT_TYPE, false),
    (ROUTING_NUMBER, false),
    (PIX_KEY, false),
];

/// Whether `name` is one of an account's own fields (ignoring case).
pub fn is_reserved(name: &str) -> bool {
    FIELDS
        .iter()
        .any(|(field, _)| field.eq_ignore_ascii_case(name))
}

/// A new bank account named `title`, with every detail it offers and empty.
pub fn new(title: &str) -> ItemData {
    let mut item = ItemData::new(ItemKind::BankAccount, title);
    item.custom_fields = FIELDS
        .iter()
        .map(|(name, sensitive)| CustomField {
            name: (*name).to_owned(),
            value: String::new(),
            sensitive: *sensitive,
        })
        .collect();
    item
}

/// The value of detail `name` (empty when it isn't there).
pub fn get(item: &ItemData, name: &str) -> String {
    crate::identity::get(item, name)
}

/// Sets detail `name`: trimmed, hidden when the account hides it; an empty value removes it.
/// The account's own details stay first, in their order, then the other fields.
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
            item.custom_fields[index].sensitive |= sensitive;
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

/// The account's own details first, in [`FIELDS`] order, the empty ones dropped and the
/// hidden ones hidden; the other fields after them, as they were.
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
            field.sensitive |= *hidden;
        }
    }
    own.sort_by_key(|f| FIELDS.iter().position(|(name, _)| *name == f.name));
    item.custom_fields = own;
    item.custom_fields.extend(others);
}

/// The account's own details first, every one of [`FIELDS`] in its order (empty where the
/// item has none), then its other fields: what an editor shows.
pub fn layout(item: &ItemData) -> Vec<CustomField> {
    let mut fields: Vec<CustomField> = FIELDS
        .iter()
        .map(|(name, hidden)| {
            item.custom_fields
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(name))
                .map_or_else(
                    || CustomField {
                        name: (*name).to_owned(),
                        value: String::new(),
                        sensitive: *hidden,
                    },
                    |f| CustomField {
                        name: (*name).to_owned(),
                        value: f.value.clone(),
                        sensitive: f.sensitive || *hidden,
                    },
                )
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

/// The last four characters of a number after dots: `•••• 1234` (empty for nothing).
pub fn masked(value: &str) -> String {
    let compact = compact(value);
    if compact.is_empty() {
        return String::new();
    }
    let skip = compact.chars().count().saturating_sub(4);
    format!("•••• {}", compact.chars().skip(skip).collect::<String>())
}

/// The one line that stands for an account in a list: the bank and the number's last
/// characters (the IBAN's, else the account number's).
pub fn summary(item: &ItemData) -> String {
    let number = match get(item, IBAN) {
        iban if !iban.is_empty() => iban,
        _ => get(item, ACCOUNT_NUMBER),
    };
    [get(item, BANK_NAME), masked(&number)]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn details_are_kept_in_order_and_numbers_hidden() {
        let mut account = new("Main account");
        assert_eq!(account.kind, ItemKind::BankAccount);
        assert_eq!(account.custom_fields.len(), FIELDS.len());
        account.custom_fields.push(CustomField {
            name: "Manager".into(),
            value: "Test Manager".into(),
            sensitive: false,
        });
        set(&mut account, "iban", " DE89 3704 0044 0532 0130 00 ");
        set(&mut account, PIX_KEY, "test@example.invalid");
        set(&mut account, BANK_NAME, "Test Bank");
        let names: Vec<&str> = account
            .custom_fields
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(names, [BANK_NAME, IBAN, PIX_KEY, "Manager"]);
        assert!(account.custom_fields[1].sensitive, "an IBAN is hidden");
        assert!(!account.custom_fields[2].sensitive);
        assert_eq!(get(&account, IBAN), "DE89 3704 0044 0532 0130 00");
        assert!(!format!("{account:?}").contains("3704"));
        let laid = layout(&account);
        assert_eq!(laid.len(), FIELDS.len() + 1);
        assert_eq!(laid[1].value, "DE89 3704 0044 0532 0130 00");
        assert_eq!(laid[FIELDS.len()].name, "Manager");
    }

    #[test]
    fn ibans_and_bics_are_checked() {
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
    }

    #[test]
    fn a_line_tells_accounts_apart() {
        let mut item = new("Main");
        set(&mut item, BANK_NAME, "Test Bank");
        set(&mut item, ACCOUNT_NUMBER, "12345-6");
        assert_eq!(summary(&item), "Test Bank · •••• 3456");
        set(&mut item, IBAN, "GB82 WEST 1234 5698 7654 32");
        assert_eq!(summary(&item), "Test Bank · •••• 5432");
        assert_eq!(masked(""), "");
    }
}
