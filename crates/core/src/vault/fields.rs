//! Edit ordering for item fields (SYNC.md §4.3). The sealed vault body stores the
//! clocks. Values and history remain in the item's own encryption layers.

use serde::{Deserialize, Serialize};

use crate::{ItemData, Result, format, format::ItemRecord, sync::record_digest};

// The order on disk follows the table above. Keep a new field at the end.
macro_rules! field_order {
    ($($field:ident, $typed:literal, $($name:ident),+ ;)+) => {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Field { $($field,)+ }
        const COUNT: usize = [$(Field::$field,)+].len();
    };
}

macro_rules! for_field {
    ($each:ident; $($field:ident, $typed:literal, $($name:ident),+ ;)+) => {
        $($each!($field, $typed, $($name),+);)+
    };
}

// Groups with different lifetimes are kept apart. A password and the date it was set
// belong together. A collection is a field and keeps its ordering and deletions.
macro_rules! item_fields {
    ($define:ident $(, $each:ident)?) => {
        $define! {
            $($each;)?
            Title, false, title;
            Username, true, username;
            Password, true, password, password_changed_at;
            Urls, true, urls;
            Notes, true, notes;
            Totp, true, totp;
            Favorite, false, favorite;
            CustomFields, true, custom_fields;
            Created, false, created_at;
            Folder, false, folder;
            RecoveryCodes, true, recovery_codes;
            Icon, false, icon_url;
            Reprompt, false, reprompt;
            Attachments, true, attachments;
            Passkeys, true, passkeys;
            Tags, false, tags;
            Expires, false, expires_at;
            Trash, false, trashed_at;
            Archived, false, archived;
            Template, false, template;
            // How far the item reaches outside the open app: kept out of the browser, or
            // critical (format v17; one clock, so the body's layout stays v16's).
            Reach, false, no_browser, critical;
        }
    };
}
item_fields!(field_order);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Stamp {
    revision: u64,
    at: i64,
    /// An encrypted record's digest breaks ties without publishing a hash of a secret.
    edit: [u8; 8],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Clocks {
    /// A type conversion starts a new set of kind-specific fields.
    schema: Stamp,
    stamps: [Stamp; COUNT],
    /// Whether the current contents were synthesized by sync rather than edited locally.
    pub(super) folded: bool,
}

impl Clocks {
    /// Before the first tracked edit, all fields have the record's order.
    pub(super) fn baseline(revision: u64, at: i64) -> Self {
        Self {
            schema: Stamp::default(),
            stamps: [Stamp {
                revision,
                at,
                edit: [0; 8],
            }; COUNT],
            folded: false,
        }
    }

    pub(super) fn valid(&self, revision: u64) -> bool {
        self.schema.revision <= revision && self.stamps.iter().all(|s| s.revision <= revision)
    }

    pub(super) fn edit(&mut self, record: &ItemRecord, old: &ItemData, new: &ItemData) {
        let changed = Stamp {
            revision: record.revision,
            at: new.updated_at,
            edit: record_digest(&record.data),
        };
        let changed_kind = old.kind != new.kind;
        let mut edited = changed_kind;
        if changed_kind {
            self.schema = changed;
        }
        macro_rules! changed_field {
            ($field:ident, $typed:literal, $($name:ident),+) => {
                if ($typed && changed_kind) $(|| old.$name != new.$name)+ {
                    self.stamps[Field::$field as usize] = changed;
                    edited = true;
                }
            };
        }
        item_fields!(for_field, changed_field);
        if edited {
            self.folded = false;
        }
    }

    pub(super) fn password_time(&self) -> i64 {
        self.stamps[Field::Password as usize].at
    }

    pub(super) fn merge(
        &self,
        other: &Self,
        ours: &ItemData,
        theirs: &ItemData,
    ) -> Result<(ItemData, Self)> {
        let mut clocks = self.clone();
        let mut result = ours.clone();
        let schema = (self.schema, ours.kind as u8).cmp(&(other.schema, theirs.kind as u8));
        if schema.is_lt() {
            clocks.schema = other.schema;
            result.kind = theirs.kind;
        }
        macro_rules! merge_field {
            ($field:ident, $typed:literal, $($name:ident),+) => {{
                let index = Field::$field as usize;
                let left = self.stamps[index];
                let right = other.stamps[index];
                let take_right = if $typed && !schema.is_eq() {
                    schema.is_lt()
                } else if Field::$field == Field::Trash
                    && (ours.trashed_at == 0) != (theirs.trashed_at == 0)
                {
                    theirs.trashed_at == 0
                } else if left != right {
                    left < right
                } else if true $(&& ours.$name == theirs.$name)+ {
                    false
                } else {
                    // Two untracked records may have the same time and revision.
                    // Compare only the field, so the choice survives another fold.
                    let left_value = format::encode_secret(&($(&ours.$name,)+))?;
                    let right_value = format::encode_secret(&($(&theirs.$name,)+))?;
                    left_value.as_slice() < right_value.as_slice()
                };
                if take_right {
                    $(result.$name.clone_from(&theirs.$name);)+
                    clocks.stamps[index] = right;
                }
            }};
        }
        item_fields!(for_field, merge_field);
        result.updated_at = ours.updated_at.max(theirs.updated_at);
        Ok((result, clocks))
    }
}
