//! Bank accounts on the phone (format v14): the page's rows in their groups (the account, its
//! numbers, its passwords, its Pix keys or its IBAN abroad), the cards linked to an account
//! (set from the card's editor and from the account's page: `vault_core::bank::CARD_LINK` on
//! the card), the bank named from its code as it is typed, and the account's own details saved.

use slint::{ModelRc, SharedString, VecModel};
use vault_core::{ItemData, ItemId, ItemKind, ItemSummary, bank};

use super::{Controller, error, notice};
use crate::ui::{BankBlock, BankSlip, ItemRow, MiniCard};
use crate::view;

/// How many cards or accounts a search lists at once.
const FOUND_ROWS: usize = 8;

impl Controller {
    fn active_summaries(&self) -> Vec<ItemSummary> {
        let mut found: Vec<ItemSummary> = self
            .state
            .borrow()
            .vault
            .as_ref()
            .and_then(|vault| vault.summaries().ok())
            .unwrap_or_default()
            .into_iter()
            .filter(ItemSummary::is_active)
            .collect();
        found.sort_by_key(|s| s.title.to_lowercase());
        found
    }

    /// The cards linked to account `account`.
    fn cards_of(&self, account: ItemId) -> Vec<ItemId> {
        let state = self.state.borrow();
        let Some(vault) = state.vault.as_ref() else {
            return Vec::new();
        };
        vault
            .summaries()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.kind == ItemKind::Card && s.is_active())
            .filter(|s| {
                vault
                    .get_item(&s.id)
                    .ok()
                    .and_then(|card| bank::linked_account(&card))
                    == Some(account)
            })
            .map(|s| s.id)
            .collect()
    }

    // ---- the pages ------------------------------------------------------------------------

    /// A bank account's page: its rows in their groups, its keys and its cards; a card's page:
    /// the account it is linked to.
    pub(super) fn show_bank(&self, id: ItemId, item: &ItemData, open: bool) {
        let app = self.app();
        let is_bank = item.kind == ItemKind::BankAccount && open;
        let shown = self.state.borrow().shown_fields.clone();
        // Its tile: its bank's monogram in its colour (the bank line icon when it isn't known).
        if is_bank {
            let look = bank::bank_of(item).and_then(|b| view::bank_look(&b.key));
            if item.urls.iter().all(|url| url.is_empty()) {
                let (image, found) =
                    self.picture(view::bank_icon_site("", look.as_ref()), &item.icon_url);
                app.set_d_icon(image);
                app.set_d_has_icon(found);
            }
            app.set_d_initial(
                look.as_ref()
                    .map(|l| SharedString::from(l.monogram.as_str()))
                    .unwrap_or_default(),
            );
            if let Some((r, g, b)) = look.and_then(|l| l.colour) {
                app.set_d_tint(slint::Color::from_rgb_u8(r, g, b));
            }
        }
        let slip = view::bank_slip(item);
        app.set_d_bank_slip(BankSlip {
            brazilian: slip.brazilian,
            bank: slip.bank.into(),
            code: slip.code.into(),
            monogram: slip.monogram.into(),
            colour: slip
                .colour
                .map(|(r, g, b)| slint::Color::from_rgb_u8(r, g, b))
                .unwrap_or_default(),
            has_colour: slip.colour.is_some(),
            light: slip.colour.is_some_and(|(r, g, b)| {
                u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114 > 160_000
            }),
            account_type: slip.account_type.into(),
            first: slip.first.into(),
            second: slip.second.into(),
            holder: slip.holder.into(),
            bic: slip.bic.into(),
            pix: slip.pix.into(),
        });
        let page = if is_bank {
            view::bank_page(item)
        } else {
            view::BankPage::default()
        };
        app.set_d_bank_account(super::sections::rows(&page.account, item, &shown, open));
        app.set_d_bank_numbers(super::sections::rows(&page.numbers, item, &shown, open));
        app.set_d_bank_secrets(super::sections::rows(&page.secrets, item, &shown, open));
        if is_bank {
            app.set_d_fields(super::sections::rows(&page.others, item, &shown, open));
        }
        let blocks: Vec<BankBlock> = if is_bank {
            view::bank_blocks(item)
                .into_iter()
                .map(|b| BankBlock {
                    what: b.what,
                    value: b.value.into(),
                    index: i32::try_from(b.index).unwrap_or(-1),
                    main: b.main,
                })
                .collect()
        } else {
            Vec::new()
        };
        app.set_d_bank_blocks(ModelRc::new(VecModel::from(blocks)));
        let cards = if is_bank {
            self.cards_of(id)
        } else {
            Vec::new()
        };
        let summaries = self.active_summaries();
        let minis: Vec<MiniCard> = {
            let state = self.state.borrow();
            cards
                .iter()
                .filter_map(|card| {
                    let summary = summaries.iter().find(|s| s.id == *card)?;
                    let item = state.vault.as_ref()?.get_item(card).ok()?;
                    let mut mini = view::mini_card(&item, view::now_month_year());
                    if mini.tail.is_empty() {
                        mini.tail = summary
                            .card_hint
                            .rsplit_once(' ')
                            .map(|(_, tail)| format!("•••• {tail}"))
                            .unwrap_or_default();
                        mini.brand = view::brand_mark(summary.card_brand);
                    }
                    Some(MiniCard {
                        title: mini.title.into(),
                        brand: mini.brand,
                        tail: mini.tail.into(),
                        expiry: mini.expiry.into(),
                        expired: mini.expired,
                    })
                })
                .collect()
        };
        self.state.borrow_mut().bank_cards = cards;
        app.set_d_bank_cards(ModelRc::new(VecModel::from(minis)));
        app.set_d_bank_linking(false);
        app.set_d_bank_link_rows(ModelRc::default());
        let account = (item.kind == ItemKind::Card)
            .then(|| bank::linked_account(item))
            .flatten()
            .and_then(|account| {
                summaries
                    .iter()
                    .find(|s| s.id == account && s.kind == ItemKind::BankAccount)
                    .cloned()
            });
        app.set_d_card_account(
            account
                .as_ref()
                .map(|s| SharedString::from(s.title.as_str()))
                .unwrap_or_default(),
        );
        app.set_d_card_account_line(
            account
                .as_ref()
                .and_then(|s| view::bank_look(&s.bank))
                .map(|bank| SharedString::from(bank.name))
                .unwrap_or_default(),
        );
        self.state.borrow_mut().card_account_page = account.map(|s| s.id);
    }

    pub(super) fn bank_card_open(&self, index: i32) {
        let card = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().bank_cards.get(i).copied());
        if let Some(card) = card {
            self.open_item_id(card);
        }
    }

    pub(super) fn open_card_account(&self) {
        let account = self.state.borrow().card_account_page;
        if let Some(account) = account {
            self.open_item_id(account);
        }
    }

    /// "Link a card" on the account's page: the cards that match what is typed.
    pub(super) fn bank_link_search(&self, text: &str) {
        let words = text.trim().to_lowercase();
        if self.selected_item().is_none() {
            return;
        }
        let mine = self.state.borrow().bank_cards.clone();
        let found: Vec<ItemSummary> = self
            .active_summaries()
            .into_iter()
            .filter(|s| {
                s.kind == ItemKind::Card
                    && !mine.contains(&s.id)
                    && (words.is_empty()
                        || s.title.to_lowercase().contains(&words)
                        || s.username.to_lowercase().contains(&words)
                        || s.card_hint.to_lowercase().contains(&words))
            })
            .take(FOUND_ROWS)
            .collect();
        let rows: Vec<ItemRow> = found.iter().map(|s| self.item_row(s, false)).collect();
        self.state.borrow_mut().bank_link_rows = found.iter().map(|s| s.id).collect();
        let app = self.app();
        app.set_d_bank_linking(true);
        app.set_d_bank_link_rows(ModelRc::new(VecModel::from(rows)));
    }

    /// Links (`Some`) or unlinks (`None`) card `card`: only its link changes, so a card behind
    /// the item lock needs no answer (the link is not a secret).
    fn set_card_account(&self, card: ItemId, account: Option<ItemId>) -> bool {
        let updated = {
            let mut state = self.state.borrow_mut();
            let Some(vault) = state.vault.as_mut() else {
                return false;
            };
            let Ok(mut item) = vault.get_item(&card) else {
                return false;
            };
            bank::link_card(&mut item, account.as_ref());
            item.touch();
            vault.update_item(&card, &item).is_ok()
        };
        updated && self.save()
    }

    fn after_link(&self) {
        self.refresh_list();
        self.show_item();
        self.notify(notice::SAVED, "");
    }

    pub(super) fn bank_card_link(&self, index: i32) {
        let card = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().bank_link_rows.get(i).copied());
        let account = self.state.borrow().selected;
        if let (Some(card), Some(account)) = (card, account)
            && self.set_card_account(card, Some(account))
        {
            self.after_link();
        }
    }

    pub(super) fn bank_card_unlink(&self, index: i32) {
        let card = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().bank_cards.get(i).copied());
        if let Some(card) = card
            && self.set_card_account(card, None)
        {
            self.after_link();
        }
    }

    pub(super) fn card_account_unlink(&self) {
        let card = self.state.borrow().selected;
        if let Some(card) = card
            && self.set_card_account(card, None)
        {
            self.after_link();
        }
    }

    // ---- the editors ----------------------------------------------------------------------

    /// A card's editor opened: the account it is linked to.
    pub(super) fn card_account_from(&self, item: Option<&ItemData>) {
        let account = item.and_then(bank::linked_account);
        self.show_card_account(account);
    }

    fn show_card_account(&self, account: Option<ItemId>) {
        let summary = account.and_then(|id| {
            self.active_summaries()
                .into_iter()
                .find(|s| s.id == id && s.kind == ItemKind::BankAccount)
        });
        let app = self.app();
        self.state.borrow_mut().card_account = summary.as_ref().map(|s| s.id);
        app.set_ed_card_account(
            summary
                .as_ref()
                .map(|s| SharedString::from(s.title.as_str()))
                .unwrap_or_default(),
        );
        app.set_ed_card_account_line(
            summary
                .as_ref()
                .and_then(|s| view::bank_look(&s.bank))
                .map(|bank| SharedString::from(bank.name))
                .unwrap_or_default(),
        );
        app.set_ed_card_account_rows(ModelRc::default());
        app.set_ed_card_account_query(SharedString::new());
    }

    pub(super) fn card_account_search(&self, text: &str) {
        let words = text.trim().to_lowercase();
        let found: Vec<ItemSummary> = self
            .active_summaries()
            .into_iter()
            .filter(|s| {
                s.kind == ItemKind::BankAccount
                    && (words.is_empty()
                        || s.title.to_lowercase().contains(&words)
                        || view::bank_look(&s.bank)
                            .is_some_and(|bank| bank.name.to_lowercase().contains(&words)))
            })
            .take(FOUND_ROWS)
            .collect();
        let rows: Vec<ItemRow> = found.iter().map(|s| self.item_row(s, false)).collect();
        self.state.borrow_mut().card_account_rows = found.iter().map(|s| s.id).collect();
        self.app()
            .set_ed_card_account_rows(ModelRc::new(VecModel::from(rows)));
    }

    pub(super) fn card_account_pick(&self, index: i32) {
        let account = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().card_account_rows.get(i).copied());
        if account.is_some() {
            self.show_card_account(account);
        }
    }

    pub(super) fn card_account_clear(&self) {
        self.show_card_account(None);
    }

    /// A card being saved keeps the account chosen in its editor.
    pub(super) fn card_account_into(&self, item: &mut ItemData) {
        if item.kind == ItemKind::Card {
            let account = self.state.borrow().card_account;
            bank::link_card(item, account.as_ref());
        }
    }

    /// A bank account's editor opened: whose account it is and its Pix keys, one per line.
    pub(super) fn bank_editor_from(&self, item: Option<&ItemData>) {
        let app = self.app();
        match item.filter(|item| item.kind == ItemKind::BankAccount) {
            Some(item) => {
                app.set_ed_documents_br(bank::is_brazilian(item));
                app.set_ed_pix_keys(bank::pix_keys(item).join("\n").into());
            }
            None => app.set_ed_pix_keys(SharedString::new()),
        }
        self.state.borrow_mut().bank_auto_name = item
            .and_then(bank::bank_of)
            .map(|b| b.name)
            .unwrap_or_default();
    }

    /// A detail typed in a bank account's editor: the bank's name filled in from its code,
    /// unless the person typed another one.
    pub(super) fn bank_code_typed(&self, index: i32) {
        let changed = {
            let mut state = self.state.borrow_mut();
            if state.id_layout != Some(ItemKind::BankAccount) {
                return;
            }
            let state = &mut *state;
            view::update_bank_name(
                &mut state.edit_fields,
                &mut state.bank_auto_name,
                index,
                self.app().get_ed_documents_br(),
            )
        };
        self.editor_site_icon();
        if changed {
            self.show_edit_fields();
        }
    }

    /// The details as the bank account keeps them (those of the other country dropped), whose
    /// account it is, its Pix keys (one per line), then its extra fields as edited.
    pub(super) fn bank_fields_into(&self, item: &mut ItemData) {
        let from = self.extra_from();
        let brazilian = self.app().get_ed_documents_br();
        let fields = {
            let state = self.state.borrow();
            let mut fields: Vec<_> = state.edit_fields[..from]
                .iter()
                .filter(|f| bank::shown(&f.name, brazilian))
                .cloned()
                .collect();
            fields.extend(super::extra_fields::kept(&state.edit_fields[from..]));
            fields
        };
        item.custom_fields = fields;
        if brazilian {
            bank::set(item, bank::ACCOUNT_OF, "BR");
        }
        let keys: Vec<String> = if brazilian {
            self.app()
                .get_ed_pix_keys()
                .lines()
                .map(str::to_owned)
                .collect()
        } else {
            Vec::new()
        };
        bank::set_pix_keys(item, &keys);
    }

    /// Whether the bank account being saved has a number mistyped (sets the error).
    pub(super) fn bank_numbers_wrong(&self, item: &ItemData) -> bool {
        let wrong = |name: &str, ok: fn(&str) -> bool| {
            let value = bank::get(item, name);
            !value.is_empty() && !ok(&value)
        };
        let code = if bank::is_brazilian(item) {
            if wrong(bank::BANK_CODE, bank::bank_code_valid) {
                Some(error::BANK_CODE)
            } else if wrong(bank::BRANCH, bank::branch_valid) {
                Some(error::BANK_BRANCH)
            } else if wrong(bank::ACCOUNT_NUMBER, bank::account_valid) {
                Some(error::BANK_ACCOUNT)
            } else if wrong(bank::HOLDER_TAX_NUMBER, |v| {
                vault_core::identity::cpf_valid(v) || vault_core::identity::cnpj_valid(v)
            }) {
                Some(error::BANK_TAX_NUMBER)
            } else {
                None
            }
        } else if wrong(bank::IBAN, bank::iban_valid) {
            Some(error::BANK_IBAN)
        } else if wrong(bank::BIC, bank::bic_valid) {
            Some(error::BANK_BIC)
        } else {
            None
        };
        if let Some(code) = code {
            self.set_error(code, "");
        }
        code.is_some()
    }
}
