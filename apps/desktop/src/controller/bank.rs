//! Bank accounts on the desktop (format v14): the page's rows in their groups (the account,
//! its numbers, its passwords, its Pix keys or its IBAN abroad), the bank named from its code as it is typed, and
//! the cards linked to an account, set from the card's editor and from the account's page
//! (`vault_core::bank::CARD_LINK` on the card; the vault file doesn't change for it).

use std::rc::Rc;

use slint::{ModelRc, SharedString, VecModel};
use vault_core::{ItemData, ItemId, ItemKind, ItemSummary, bank};

use super::{Controller, error, notice};
use crate::ui::{BankBlock, BankSlip, DetailField, ItemRow, MiniCard, Panel};
use crate::view;

/// How many cards or accounts a search lists at once.
const FOUND_ROWS: usize = 8;

/// A bank account's statement header for the page (the desktop's and the phone's).
pub(crate) fn slip_of(item: &ItemData) -> BankSlip {
    let slip = view::bank_slip(item);
    BankSlip {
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
    }
}

/// A box's rows for the page (a hidden one left out while the item is locked).
fn detail_rows(fields: Vec<view::FieldView>, locked: bool) -> ModelRc<DetailField> {
    let rows: Vec<DetailField> = fields
        .into_iter()
        .filter(|f| !locked || !f.hideable)
        .map(|f| DetailField {
            label: SharedString::from(f.label),
            value: SharedString::from(f.value),
            sensitive: f.sensitive,
            index: i32::try_from(f.index).unwrap_or(-1),
            warning: f.warning,
            icon: SharedString::from(f.icon),
            hideable: f.hideable,
            code: f.code,
            heading: f.heading,
            note: SharedString::from(f.note),
        })
        .collect();
    ModelRc::from(Rc::new(VecModel::from(rows)))
}

impl Controller {
    /// An item's row in a short list (the cards of an account, a search).
    fn short_row(&self, s: &ItemSummary) -> ItemRow {
        let visual = self.icon_for_summary(s);
        ItemRow {
            title: SharedString::from(s.title.as_str()),
            subtitle: SharedString::from(view::subtitle(s)),
            kind: view::kind_to_int(s.kind),
            favorite: s.favorite,
            icon: visual.image,
            has_icon: visual.has_image,
            initial: visual.initial,
            tint: visual.tint,
            brand: view::brand_mark(s.card_brand),
            glyph: visual.glyph,
            glyph_color: visual.glyph_color,
            glyph_bg: visual.glyph_bg,
        }
    }

    fn active_summaries(&self) -> Vec<ItemSummary> {
        let mut found: Vec<ItemSummary> = self
            .state
            .borrow()
            .session
            .as_ref()
            .and_then(|s| s.vault.summaries().ok())
            .unwrap_or_default()
            .into_iter()
            .filter(ItemSummary::is_active)
            .collect();
        found.sort_by_key(|s| s.title.to_lowercase());
        found
    }

    /// The account each card is linked to, read once per call (cards only).
    fn card_links(&self) -> Vec<(ItemId, Option<ItemId>)> {
        let state = self.state.borrow();
        let Some(session) = state.session.as_ref() else {
            return Vec::new();
        };
        session
            .vault
            .summaries()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.kind == ItemKind::Card && s.is_active())
            .filter_map(|s| {
                let card = session.vault.get_item(&s.id).ok()?;
                Some((s.id, bank::linked_account(&card)))
            })
            .collect()
    }

    // ---- the account's page -------------------------------------------------------------

    /// What a bank account's page shows: its rows in their groups, its keys and its cards;
    /// a card's page, the account it is linked to.
    pub(super) fn show_bank_detail(&self, id: ItemId, item: &ItemData, locked: bool) {
        let app = self.app();
        let is_bank = item.kind == ItemKind::BankAccount && !locked;
        app.set_detail_bank_slip(if is_bank {
            slip_of(item)
        } else {
            BankSlip::default()
        });
        // Its details in their groups; a hidden one's row only while the item is open.
        let page = if is_bank {
            view::bank_page(item)
        } else {
            view::BankPage::default()
        };
        app.set_detail_bank_account_rows(detail_rows(page.account, locked));
        app.set_detail_bank_number_rows(detail_rows(page.numbers, locked));
        app.set_detail_bank_secret_rows(detail_rows(page.secrets, locked));
        if is_bank {
            app.set_detail_id_others(detail_rows(page.others, locked));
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
        app.set_detail_bank_blocks(ModelRc::from(Rc::new(VecModel::from(blocks))));
        // The cards linked to this account.
        let cards: Vec<ItemId> = if is_bank {
            self.card_links()
                .into_iter()
                .filter(|(_, account)| *account == Some(id))
                .map(|(card, _)| card)
                .collect()
        } else {
            Vec::new()
        };
        let summaries = self.active_summaries();
        let rows: Vec<MiniCard> = {
            let state = self.state.borrow();
            cards
                .iter()
                .filter_map(|card| {
                    let summary = summaries.iter().find(|s| s.id == *card)?;
                    let item = state.session.as_ref()?.vault.get_item(card).ok()?;
                    let mut mini = view::mini_card(&item, view::now_month_year());
                    // A card behind the item lock: its hint, kept readable.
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
        app.set_detail_bank_cards(ModelRc::from(Rc::new(VecModel::from(rows))));
        app.set_detail_bank_linking(false);
        app.set_detail_bank_link_rows(ModelRc::default());
        // A card's account.
        let account = if item.kind == ItemKind::Card {
            bank::linked_account(item).and_then(|account| {
                summaries
                    .iter()
                    .find(|s| s.id == account && s.kind == ItemKind::BankAccount)
                    .cloned()
            })
        } else {
            None
        };
        app.set_detail_card_account(
            account
                .as_ref()
                .map(|s| SharedString::from(s.title.as_str()))
                .unwrap_or_default(),
        );
        app.set_detail_card_account_line(
            account
                .as_ref()
                .and_then(|s| view::bank_look(&s.bank))
                .map(|bank| SharedString::from(bank.name))
                .unwrap_or_default(),
        );
        self.state.borrow_mut().card_account_page = account.map(|s| s.id);
    }

    /// Opens item `id` on its page, out of any list that might hide it.
    pub(super) fn open_item_page(&self, id: ItemId) {
        self.begin_detail_visit();
        let app = self.app();
        app.set_category(0);
        app.set_search_text(SharedString::new());
        app.set_panel(Panel::Detail);
        self.state.borrow_mut().selected = Some(id);
        self.refresh_list();
        self.show_detail();
    }

    /// A card of the account's page opened.
    pub(super) fn bank_card_open(&self, index: i32) {
        let card = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().bank_cards.get(i).copied());
        if let Some(card) = card {
            self.open_item_page(card);
        }
    }

    /// The card page's account opened.
    pub(super) fn open_card_account(&self) {
        let account = self.state.borrow().card_account_page;
        if let Some(account) = account {
            self.open_item_page(account);
        }
    }

    /// "Link a card" on the account's page: the cards that match what is typed (not those
    /// already on this account).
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
        let rows: Vec<ItemRow> = found.iter().map(|s| self.short_row(s)).collect();
        self.state.borrow_mut().bank_link_rows = found.iter().map(|s| s.id).collect();
        let app = self.app();
        app.set_detail_bank_linking(true);
        app.set_detail_bank_link_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
    }

    /// Links (`Some`) or unlinks (`None`) card `card` from the account's page: the card is
    /// written back with only its link changed, so a card behind the item lock needs no
    /// answer (the link is not a secret).
    fn set_card_account(&self, card: ItemId, account: Option<ItemId>) -> bool {
        let updated = {
            let mut state = self.state.borrow_mut();
            let Some(session) = state.session.as_mut() else {
                return false;
            };
            let Ok(mut item) = session.vault.get_item(&card) else {
                return false;
            };
            bank::link_card(&mut item, account.as_ref());
            item.touch();
            session.vault.update_item(&card, &item)
        };
        match updated {
            Ok(()) => self.save_vault(),
            Err(err) => {
                let (code, detail) = self.core_error(&err);
                self.set_error(code, &detail);
                false
            }
        }
    }

    pub(super) fn bank_card_link(&self, index: i32) {
        let card = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().bank_link_rows.get(i).copied());
        let account = self.state.borrow().selected;
        if let (Some(card), Some(account)) = (card, account)
            && self.set_card_account(card, Some(account))
        {
            self.refresh_list();
            self.show_detail();
            self.notify(notice::SAVED, "");
        }
    }

    pub(super) fn bank_card_unlink(&self, index: i32) {
        let card = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().bank_cards.get(i).copied());
        if let Some(card) = card
            && self.set_card_account(card, None)
        {
            self.refresh_list();
            self.show_detail();
            self.notify(notice::SAVED, "");
        }
    }

    /// The card's page: its account unlinked there.
    pub(super) fn card_account_unlink(&self) {
        let card = self.state.borrow().selected;
        if let Some(card) = card
            && self.set_card_account(card, None)
        {
            self.refresh_list();
            self.show_detail();
            self.notify(notice::SAVED, "");
        }
    }

    // ---- the editors ----------------------------------------------------------------------

    /// The bank code typed in a bank account's editor: the bank's name filled in from the
    /// bundled list, unless the person typed another one.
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

    /// The bank accounts that match what is typed in a card's editor.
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
        let rows: Vec<ItemRow> = found.iter().map(|s| self.short_row(s)).collect();
        self.state.borrow_mut().card_account_rows = found.iter().map(|s| s.id).collect();
        self.app()
            .set_ed_card_account_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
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
    pub(super) fn bank_editor_from(&self, item: &ItemData) {
        let app = self.app();
        if item.kind == ItemKind::BankAccount {
            app.set_ed_documents_br(bank::is_brazilian(item));
            app.set_ed_pix_keys(bank::pix_keys(item).join("\n").into());
        } else {
            app.set_ed_pix_keys(SharedString::new());
        }
        self.state.borrow_mut().bank_auto_name =
            bank::bank_of(item).map(|b| b.name).unwrap_or_default();
        self.editor_site_icon();
    }

    /// A bank account being saved: whose account it is, its Pix keys (one per line), and its
    /// details tidied (those of the other country dropped).
    pub(super) fn bank_fields_into(&self, item: &mut ItemData) {
        let app = self.app();
        let brazilian = app.get_ed_documents_br();
        item.custom_fields.retain(|f| {
            !f.name.eq_ignore_ascii_case(bank::ACCOUNT_OF)
                && (!bank::is_reserved(&f.name) || bank::shown(&f.name, brazilian))
        });
        if brazilian {
            bank::set(item, bank::ACCOUNT_OF, "BR");
        }
        let keys: Vec<String> = if brazilian {
            app.get_ed_pix_keys().lines().map(str::to_owned).collect()
        } else {
            Vec::new()
        };
        bank::set_pix_keys(item, &keys);
    }

    /// Whether the bank account being saved has a number the person mistyped: an IBAN, a BIC,
    /// an agência, a conta or a bank code that can't be one. Sets the error and says so.
    pub(super) fn bank_numbers_wrong(&self, item: &ItemData) -> bool {
        let brazilian = bank::is_brazilian(item);
        let wrong = |name: &str, ok: fn(&str) -> bool| {
            let value = bank::get(item, name);
            !value.is_empty() && !ok(&value)
        };
        let code = if brazilian {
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
