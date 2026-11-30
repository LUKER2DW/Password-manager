//! The specific document or transfer detail chosen for autofill. The field chooses both
//! the item kind and the validator. No banking password or card PIN has a field here.

use crate::{ItemData, ItemKind, bank, identity};
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum PersonalField {
    Cpf,
    Cnpj,
    Rg,
    RgIssuer,
    RgState,
    Licence,
    LicenceCategory,
    LicenceExpiry,
    Passport,
    PassportExpiry,
    Iban,
    Bic,
    BankName,
    BankCode,
    Branch,
    Account,
    AccountType,
    Holder,
    HolderCpf,
    HolderCnpj,
    Routing,
    SortCode,
    Pix,
}

impl PersonalField {
    pub fn kind(self) -> ItemKind {
        match self {
            Self::Cpf
            | Self::Cnpj
            | Self::Rg
            | Self::RgIssuer
            | Self::RgState
            | Self::Licence
            | Self::LicenceCategory
            | Self::LicenceExpiry
            | Self::Passport
            | Self::PassportExpiry => ItemKind::Identity,
            _ => ItemKind::BankAccount,
        }
    }

    pub fn value(self, item: &ItemData) -> Option<Zeroizing<String>> {
        if item.kind != self.kind() || item.is_locked() {
            return None;
        }
        let value = Zeroizing::new(match self {
            Self::Cpf => identity::get(item, identity::TAX_NUMBER),
            Self::Cnpj => identity::get(item, identity::COMPANY_TAX_NUMBER),
            Self::Rg => identity::get(item, identity::ID_NUMBER),
            Self::RgIssuer => identity::get(item, identity::ID_ISSUER),
            Self::RgState => identity::get(item, identity::ID_ISSUER_REGION),
            Self::Licence => identity::get(item, identity::DRIVING_LICENCE),
            Self::LicenceCategory => identity::get(item, identity::LICENCE_CATEGORY),
            Self::LicenceExpiry => identity::get(item, identity::LICENCE_EXPIRES),
            Self::Passport => identity::get(item, identity::PASSPORT),
            Self::PassportExpiry => identity::get(item, identity::PASSPORT_EXPIRES),
            Self::Iban => bank::get(item, bank::IBAN),
            Self::Bic => bank::get(item, bank::BIC),
            Self::BankName => match bank::get(item, bank::BANK_NAME) {
                name if name.is_empty() => bank::bank_of(item)
                    .map(|bank| bank.name)
                    .unwrap_or_default(),
                name => name,
            },
            Self::BankCode => bank::get(item, bank::BANK_CODE),
            Self::Branch => bank::get(item, bank::BRANCH),
            Self::Account => bank::get(item, bank::ACCOUNT_NUMBER),
            Self::AccountType => bank::get(item, bank::ACCOUNT_TYPE),
            Self::Holder => item.username.clone(),
            Self::HolderCpf | Self::HolderCnpj => bank::get(item, bank::HOLDER_TAX_NUMBER),
            Self::Routing | Self::SortCode => bank::get(item, bank::ROUTING_NUMBER),
            Self::Pix => bank::get(item, bank::PIX_KEY),
        });
        if value.trim().is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
            return None;
        }
        let valid = match self {
            Self::Cpf => identity::cpf_valid(&value),
            Self::Cnpj => identity::cnpj_valid(&value),
            Self::Rg => identity::rg_plausible(&value),
            Self::RgIssuer => {
                value.len() <= 32
                    && value
                        .chars()
                        .all(|c| c.is_alphabetic() || matches!(c, ' ' | '-' | '/'))
            }
            Self::RgState => value.len() == 2 && value.bytes().all(|b| b.is_ascii_alphabetic()),
            Self::Licence => identity::cnh_plausible(&value),
            Self::LicenceCategory => matches!(
                value.to_ascii_uppercase().as_str(),
                "A" | "B" | "C" | "D" | "E" | "AB" | "AC" | "AD" | "AE" | "ACC"
            ),
            Self::LicenceExpiry => iso_date(&value),
            Self::Passport => identity::passport_plausible(&value),
            Self::PassportExpiry => iso_date(&value),
            Self::Iban => bank::iban_valid(&value),
            Self::Bic => bank::bic_valid(&value),
            Self::BankName => true,
            Self::BankCode => bank::bank_code_valid(&value),
            Self::Branch => bank::branch_valid(&value),
            Self::Account if bank::is_brazilian(item) => bank::account_valid(&value),
            Self::Account => {
                (1..=34).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric())
            }
            Self::AccountType => bank::ACCOUNT_TYPES.contains(&value.as_str()),
            Self::Holder => true,
            Self::HolderCpf => identity::cpf_valid(&value),
            Self::HolderCnpj => identity::cnpj_valid(&value),
            Self::Routing => bank::aba_valid(&value),
            Self::SortCode => bank::sort_code_valid(&value),
            Self::Pix => bank::pix_kind(&value) != bank::PixKind::Other,
        };
        valid.then_some(value)
    }
}

fn iso_date(value: &str) -> bool {
    let Some((year, rest)) = value.split_once('-') else {
        return false;
    };
    let Some((month, day)) = rest.split_once('-') else {
        return false;
    };
    if year.len() != 4
        || month.len() != 2
        || day.len() != 2
        || ![year, month, day]
            .iter()
            .all(|s| s.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let year = year.parse::<u32>().unwrap_or_default();
    let days = match month {
        "02" if year.is_multiple_of(4)
            && (!year.is_multiple_of(100) || year.is_multiple_of(400)) =>
        {
            29
        }
        "02" => 28,
        "04" | "06" | "09" | "11" => 30,
        "01" | "03" | "05" | "07" | "08" | "10" | "12" => 31,
        _ => return false,
    };
    year > 0 && day.parse::<u32>().is_ok_and(|d| (1..=days).contains(&d))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_numbers_and_dates_are_checked_before_release() {
        let mut item = identity::new("Synthetic identity");
        identity::set(&mut item, identity::TAX_NUMBER, "111.111.111-11");
        assert!(PersonalField::Cpf.value(&item).is_none());
        identity::set(&mut item, identity::TAX_NUMBER, "529.982.247-25");
        assert!(PersonalField::Cpf.value(&item).is_some());
        assert!(PersonalField::HolderCpf.value(&item).is_none());
        for (date, valid) in [
            ("2028-02-29", true),
            ("2027-02-29", false),
            ("2028-04-31", false),
        ] {
            identity::set(&mut item, identity::PASSPORT_EXPIRES, date);
            assert_eq!(PersonalField::PassportExpiry.value(&item).is_some(), valid);
        }
    }
}
