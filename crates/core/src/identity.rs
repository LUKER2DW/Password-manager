//! Identity items (format v11): a person's details kept as custom fields with fixed names, as
//! cards keep theirs (`crate::card`), so they survive import and export unchanged. The name is
//! the item's `username`. Document numbers are hidden fields, so the item lock covers them.

use crate::{CustomField, ItemData, ItemKind};

pub const EMAIL: &str = "Email";
pub const PHONE: &str = "Phone";
pub const ADDRESS: &str = "Address";
pub const CITY: &str = "City";
pub const REGION: &str = "State or region";
pub const POSTAL_CODE: &str = "Postal code";
pub const COUNTRY: &str = "Country";
pub const BIRTH_DATE: &str = "Birth date";
pub const COMPANY: &str = "Company";
pub const ID_NUMBER: &str = "ID number";
pub const TAX_NUMBER: &str = "Tax number";
pub const PASSPORT: &str = "Passport number";
pub const DRIVING_LICENCE: &str = "Driving licence";
// Added after format v11's first identities; plain custom fields, so no format change. Most
// are what Brazilian forms ask for (the apps label them so when the identity's documents are
// Brazilian: `ID_NUMBER` is the RG, `TAX_NUMBER` the CPF, `DRIVING_LICENCE` the CNH).
pub const SOCIAL_NAME: &str = "Social name";
pub const NATIONALITY: &str = "Nationality";
pub const BIRTHPLACE: &str = "Birthplace";
pub const MOTHER_NAME: &str = "Mother's name";
pub const FATHER_NAME: &str = "Father's name";
pub const ID_ISSUER: &str = "ID issued by";
pub const ID_ISSUER_REGION: &str = "ID issuing state";
pub const ID_ISSUED_ON: &str = "ID issued on";
pub const LICENCE_CATEGORY: &str = "Driving licence category";
pub const LICENCE_EXPIRES: &str = "Driving licence valid until";
pub const VOTER_ID: &str = "Voter ID";
pub const VOTER_ZONE: &str = "Voter zone";
pub const VOTER_SECTION: &str = "Voter section";
pub const SOCIAL_SECURITY: &str = "Social security number";
pub const HEALTH_CARD: &str = "Health card number";
pub const PASSPORT_EXPIRES: &str = "Passport valid until";
pub const MOBILE: &str = "Mobile";
pub const STREET_NUMBER: &str = "Street number";
pub const COMPLEMENT: &str = "Address complement";
pub const NEIGHBOURHOOD: &str = "Neighbourhood";
pub const JOB_TITLE: &str = "Job title";
pub const COMPANY_TAX_NUMBER: &str = "Company tax number";
/// Whose documents these are ("BR" for Brazil; none for no country in particular): how the
/// apps label and lay out the details. One of the identity's own fields, but not a detail
/// offered in [`FIELDS`].
pub const DOCUMENTS_OF: &str = "Documents of";
/// Presentation preferences stored as a normal custom field for vault format compatibility.
pub const HIDDEN_DETAILS: &str = "Identity details hidden on page";

/// The details an identity offers, in the order shown, and whether each is hidden. Document
/// numbers are hidden, so the item lock covers them.
pub const FIELDS: [(&str, bool); 35] = [
    // The person (the name itself is the item's `username`).
    (SOCIAL_NAME, false),
    (BIRTH_DATE, false),
    (NATIONALITY, false),
    (BIRTHPLACE, false),
    (MOTHER_NAME, false),
    (FATHER_NAME, false),
    // Documents.
    (TAX_NUMBER, true),
    (ID_NUMBER, true),
    (ID_ISSUER, false),
    (ID_ISSUER_REGION, false),
    (ID_ISSUED_ON, false),
    (DRIVING_LICENCE, true),
    (LICENCE_CATEGORY, false),
    (LICENCE_EXPIRES, false),
    (VOTER_ID, true),
    (VOTER_ZONE, false),
    (VOTER_SECTION, false),
    (SOCIAL_SECURITY, true),
    (HEALTH_CARD, true),
    (PASSPORT, true),
    (PASSPORT_EXPIRES, false),
    // Contact.
    (EMAIL, false),
    (MOBILE, false),
    (PHONE, false),
    // Address.
    (POSTAL_CODE, false),
    (ADDRESS, false),
    (STREET_NUMBER, false),
    (COMPLEMENT, false),
    (NEIGHBOURHOOD, false),
    (CITY, false),
    (REGION, false),
    (COUNTRY, false),
    // Work.
    (COMPANY, false),
    (JOB_TITLE, false),
    (COMPANY_TAX_NUMBER, false),
];

/// Whether `name` is one of an identity's own fields (ignoring case).
pub fn is_reserved(name: &str) -> bool {
    name.eq_ignore_ascii_case(DOCUMENTS_OF)
        || name.eq_ignore_ascii_case(HIDDEN_DETAILS)
        || FIELDS
            .iter()
            .any(|(field, _)| field.eq_ignore_ascii_case(name))
}

/// Which built-in fields the person asked to keep masked on the item page.
pub fn hidden_details(item: &ItemData) -> [bool; FIELDS.len()] {
    let names = get(item, HIDDEN_DETAILS);
    FIELDS.map(|(name, document)| {
        names.lines().any(|line| line == name)
            || (!document
                && item
                    .custom_fields
                    .iter()
                    .any(|field| field.name.eq_ignore_ascii_case(name) && field.sensitive))
    })
}

/// Store the selected names. Document numbers still keep their storage protection.
pub fn set_hidden_details(item: &mut ItemData, hidden: impl IntoIterator<Item = bool>) {
    let mut names = Vec::new();
    for (&(name, document), hidden) in FIELDS.iter().zip(hidden) {
        if let Some(field) = item
            .custom_fields
            .iter_mut()
            .find(|field| field.name.eq_ignore_ascii_case(name))
        {
            field.sensitive = document || hidden;
            if hidden && !field.value.is_empty() {
                names.push(name);
            }
        }
    }
    set(item, HIDDEN_DETAILS, &names.join("\n"));
}

/// A new identity named `title`, with every detail offered and empty.
pub fn new(title: &str) -> ItemData {
    let mut item = ItemData::new(ItemKind::Identity, title);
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
    item.custom_fields
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(name))
        .map(|f| f.value.clone())
        .unwrap_or_default()
}

/// Sets detail `name`: trimmed, hidden when it is a document number; an empty value removes
/// it. The identity's own details stay first, in their order, then the other fields.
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

/// The identity's own details first, in [`FIELDS`] order, the empty ones dropped; the other
/// fields after them, as they were.
pub fn tidy(item: &mut ItemData) {
    let fields = std::mem::take(&mut item.custom_fields);
    let (mut own, others): (Vec<CustomField>, Vec<CustomField>) =
        fields.into_iter().partition(|f| is_reserved(&f.name));
    own.retain(|f| !f.value.trim().is_empty());
    own.sort_by_key(|f| {
        FIELDS
            .iter()
            .position(|(name, _)| name.eq_ignore_ascii_case(&f.name))
            .unwrap_or(usize::MAX)
    });
    item.custom_fields = own;
    item.custom_fields.extend(others);
}

/// The one line that stands for an identity in a list: its email, else its phone, else its
/// city and country.
pub fn summary(item: &ItemData) -> String {
    let email = get(item, EMAIL);
    if !email.is_empty() {
        return email;
    }
    let phone = get(item, PHONE);
    if !phone.is_empty() {
        return phone;
    }
    [get(item, CITY), get(item, COUNTRY)]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether `cpf` is a CPF: eleven digits (dots and a dash allowed) whose last two check the
/// others, and not all the same digit.
pub fn cpf_valid(cpf: &str) -> bool {
    let Some(digits) = number_digits(cpf, 11) else {
        return false;
    };
    !digits.iter().all(|&d| d == digits[0])
        && check_digit(&digits[..9], &[10, 9, 8, 7, 6, 5, 4, 3, 2]) == digits[9]
        && check_digit(&digits[..10], &[11, 10, 9, 8, 7, 6, 5, 4, 3, 2]) == digits[10]
}

/// Whether `cnpj` is a CNPJ: fourteen digits (dots, a slash and a dash allowed) whose last two
/// check the others.
pub fn cnpj_valid(cnpj: &str) -> bool {
    let Some(digits) = number_digits(cnpj, 14) else {
        return false;
    };
    !digits.iter().all(|&d| d == digits[0])
        && check_digit(&digits[..12], &[5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]) == digits[12]
        && check_digit(&digits[..13], &[6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]) == digits[13]
}

/// Whether `cnh` reads as a CNH (a Brazilian driving licence): eleven digits, not all the
/// same. Its check digits are not asked for (their rule has had variants).
pub fn cnh_plausible(cnh: &str) -> bool {
    number_digits(cnh, 11).is_some_and(|digits| !digits.iter().all(|&d| d == digits[0]))
}

/// Whether `rg` reads as an RG: 5 to 14 digits (dots, dashes and spaces allowed), the last of
/// them maybe an X. States number them differently, so nothing more is checked.
pub fn rg_plausible(rg: &str) -> bool {
    let compact: Vec<char> = rg
        .trim()
        .chars()
        .filter(|c| !matches!(c, '.' | '-' | ' ' | '/'))
        .collect();
    let Some((last, first)) = compact.split_last() else {
        return false;
    };
    (5..=14).contains(&compact.len())
        && first.iter().all(char::is_ascii_digit)
        && (last.is_ascii_digit() || last.eq_ignore_ascii_case(&'x'))
}

/// Whether `number` reads as a passport number: 5 to 12 letters and digits (spaces allowed),
/// at least one of them a digit.
pub fn passport_plausible(number: &str) -> bool {
    let compact: Vec<char> = number.chars().filter(|c| *c != ' ').collect();
    (5..=12).contains(&compact.len())
        && compact.iter().all(char::is_ascii_alphanumeric)
        && compact.iter().any(char::is_ascii_digit)
}

/// The `len` digits of a number written with dots, dashes, slashes and spaces only.
fn number_digits(text: &str, len: usize) -> Option<Vec<u32>> {
    let text = text.trim();
    if !text
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '/' | ' '))
    {
        return None;
    }
    let digits: Vec<u32> = text.chars().filter_map(|c| c.to_digit(10)).collect();
    (digits.len() == len).then_some(digits)
}

/// The modulo-11 check digit of `digits` under `weights` (CPF and CNPJ).
fn check_digit(digits: &[u32], weights: &[u32]) -> u32 {
    let sum: u32 = digits.iter().zip(weights).map(|(d, w)| d * w).sum();
    match sum % 11 {
        0 | 1 => 0,
        rest => 11 - rest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn details_are_kept_in_order_and_documents_hidden() {
        let mut item = new("Me");
        assert_eq!(item.kind, ItemKind::Identity);
        assert_eq!(item.custom_fields.len(), FIELDS.len());
        item.custom_fields.push(CustomField {
            name: "Nickname".into(),
            value: "Tester".into(),
            sensitive: false,
        });
        set(&mut item, PASSPORT, " X1234567 ");
        set(&mut item, EMAIL, "test@example.invalid");
        set(&mut item, VOTER_ID, "0000 0000 0000");
        set(&mut item, NEIGHBOURHOOD, "Test Quarter");
        let names: Vec<&str> = item.custom_fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [VOTER_ID, PASSPORT, EMAIL, NEIGHBOURHOOD, "Nickname"]
        );
        assert!(item.custom_fields[0].sensitive && item.custom_fields[1].sensitive);
        assert!(!item.custom_fields[2].sensitive && !item.custom_fields[3].sensitive);
        assert_eq!(get(&item, "passport NUMBER"), "X1234567");
        assert_eq!(summary(&item), "test@example.invalid");
        set(&mut item, EMAIL, "");
        set(&mut item, CITY, "Testville");
        set(&mut item, COUNTRY, "Nowhere");
        assert_eq!(summary(&item), "Testville, Nowhere");
        assert!(!format!("{item:?}").contains("X1234567"));
    }

    #[test]
    fn documents_are_checked() {
        // Test numbers, made to pass the checks (no one's).
        assert!(cpf_valid("529.982.247-25") && cpf_valid("52998224725"));
        assert!(!cpf_valid("529.982.247-26"), "a wrong check digit");
        assert!(!cpf_valid("111.111.111-11"), "the same digit");
        assert!(!cpf_valid("5299822472"), "ten digits");
        assert!(!cpf_valid("529.982.247-2x"));
        assert!(cnpj_valid("11.222.333/0001-81") && cnpj_valid("11222333000181"));
        assert!(!cnpj_valid("11.222.333/0001-82"));
        assert!(!cnpj_valid("52998224725"), "a CPF is not a CNPJ");
        assert!(cnh_plausible("0123 4567 890") && !cnh_plausible("1111111111"));
        assert!(!cnh_plausible("00000000000"));
        assert!(rg_plausible("12.345.678-9") && rg_plausible("12.345.678-X"));
        assert!(!rg_plausible("1234") && !rg_plausible("12A45678"));
        assert!(passport_plausible("X1234567") && passport_plausible("FA 123456"));
        assert!(!passport_plausible("ABCDEFG") && !passport_plausible("X12"));
    }
}
