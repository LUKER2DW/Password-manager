use super::*;
use vault_core::{GuardCheck, KdfParams, SecretKey};

fn certificate(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "{hex}");
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

/// A page at https://`domain` in Chrome.
fn in_chrome(domain: &str) -> Asker {
    Asker {
        app: "com.android.chrome".into(),
        signers_sha512: Vec::new(),
        signers: vec![certificate(CHROME)],
        browser: true,
        domain: Some(domain.into()),
        scheme: Some("https".into()),
    }
}

fn site(domain: &str) -> Recipient {
    Recipient::of(&in_chrome(domain)).unwrap()
}

fn app_with_signers(package: &str, signers: Vec<[u8; 32]>) -> Recipient {
    Recipient::of(&Asker {
        app: package.into(),
        signers,
        ..Asker::default()
    })
    .unwrap()
}

/// An app's own fields.
fn app(package: &str) -> Recipient {
    app_with_signers(package, vec![[7; 32]])
}

fn app_address(package: &str, signer: [u8; 32]) -> String {
    App::of(package, &[signer], &[]).unwrap().address()
}

#[test]
fn google_app_facets_match_only_the_verified_sha512_signer_and_package() {
    let package = "com.example.app";
    let facet = app_address::credential_facet_sha512(package, &[7; 64]).unwrap();
    let key = SecretKey::generate().unwrap();
    let mut vault =
        Vault::create("test master", &key, None, KdfParams::minimum().unwrap()).unwrap();
    let id = vault
        .add_item(&ItemData::login(
            "Test app",
            "test-user",
            "test-password",
            &facet,
        ))
        .unwrap();
    let valid = Asker {
        app: package.into(),
        signers: vec![[2; 32], [3; 32]],
        signers_sha512: vec![[4; 64], [7; 64]],
        ..Asker::default()
    };
    let to = Recipient::of(&valid).unwrap();
    assert!(login_by_id(&vault, &id.to_hex(), &to).is_some());
    assert_eq!(
        LoginLabel::for_recipient(&LoginLabel::snapshot(&vault), &to, false).len(),
        3
    );
    let impostor = Asker {
        signers_sha512: vec![[4; 64], [8; 64]],
        ..valid
    };
    assert!(login_by_id(&vault, &id.to_hex(), &Recipient::of(&impostor).unwrap()).is_none());
    let mut item = vault.get_item(&id).unwrap();
    item.reprompt = true;
    vault.update_item(&id, &item).unwrap();
    assert!(login_by_id(&vault, &id.to_hex(), &to).is_none());
    assert!(has_protected_login(&vault, &to));
}

fn test_vault() -> Vault {
    Vault::create(
        "pw",
        &SecretKey::generate().unwrap(),
        None,
        KdfParams::minimum().unwrap(),
    )
    .unwrap()
}

#[test]
fn saved_account_labels_require_the_same_vault_file_and_quick_unlock() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join(prefs::FIRST_VAULT);
    let mut vault = test_vault();
    let id = vault.id_hex();
    vault
        .add_item(&ItemData::login(
            "Sample account",
            "sample@example.test",
            "password-never-in-the-labels",
            "https://shop.example.test",
        ))
        .unwrap();
    let mut unlock = bio::BioUnlock {
        sealed_key: vec![1; 32],
        hardware: vec![2; 32],
        password_at: 1_700_000_000,
    };
    let now = unlock.password_at + 1;
    let bytes = vault.to_bytes().unwrap();
    files::write_atomic(&path, &bytes).unwrap();
    bio::write(folder.path(), &id, &unlock).unwrap();
    let stored =
        serialize_account_labels(&vault, vault_core::storage::fingerprint(&bytes), &unlock)
            .unwrap();
    assert!(
        !std::str::from_utf8(&stored)
            .unwrap()
            .contains("password-never-in-the-labels")
    );
    let revision = account_label_revision(folder.path(), now).unwrap();
    let recipient = site("shop.example.test");
    assert_eq!(
        &revision
            .matching_accounts(&stored, &recipient, false)
            .unwrap()[1..],
        &["Sample account", "sample@example.test"]
    );
    assert_eq!(
        revision.matching_accounts(&stored, &site("other.example.test"), false),
        Some(Vec::new())
    );
    assert_eq!(
        revision.matching_accounts(&stored, &recipient, true),
        Some(Vec::new())
    );

    unlock.hardware[0] ^= 1;
    bio::write(folder.path(), &id, &unlock).unwrap();
    let reenrolled = account_label_revision(folder.path(), now).unwrap();
    assert!(
        reenrolled
            .matching_accounts(&stored, &recipient, false)
            .is_none()
    );
    unlock.hardware[0] ^= 1;
    bio::write(folder.path(), &id, &unlock).unwrap();
    files::write_atomic(&path, &vault.to_bytes().unwrap()).unwrap();
    let changed = account_label_revision(folder.path(), now).unwrap();
    assert!(
        changed
            .matching_accounts(&stored, &recipient, false)
            .is_none()
    );
    let settings = prefs::path_for(&path);
    let mut device = prefs::Prefs::load(&settings);
    device.master_session_hours = 1;
    device.save(&settings);
    let expires = unlock.password_at + 3600;
    assert!(account_label_revision(folder.path(), expires - 1).is_some());
    assert!(account_label_revision(folder.path(), expires).is_none());
    assert!(locked_unlock(folder.path(), expires).is_none());
    files::remove(&bio::path(folder.path(), &id));
    assert!(account_label_revision(folder.path(), now).is_none());
}

#[test]
fn android_card_field_selection_returns_only_the_requested_detail() {
    let mut vault = test_vault();
    let mut item = ItemData::new(ItemKind::Card, "Synthetic card");
    item.username = "Test holder".into();
    vault_core::card::CardDetails {
        number: "4242424242424242".into(),
        expiry: "09/31".into(),
        security_code: "456".into(),
    }
    .apply(&mut item);
    let id = vault.add_item(&item).unwrap().to_hex();
    for (field, expected) in [
        ("card_number", "4242424242424242"),
        ("card_holder", "Test holder"),
        ("card_month", "09"),
        ("card_year", "2031"),
        ("card_expiry", "09/31"),
    ] {
        let field = FormField::parse(field, false).unwrap();
        assert_eq!(field.read(&vault, &id).unwrap().1.as_str(), expected);
    }
    assert!(FormField::parse("security_code", true).is_none());
}

#[test]
fn personal_fields_are_limited_by_the_form_item_kind_and_item_lock() {
    assert!(FormField::parse("passport", false).is_none());
    assert!(FormField::parse("iban", false).is_none());
    assert!(FormField::parse("cc-csc", true).is_none());
    assert!(FormField::parse("password", true).is_none());
    let mut vault = test_vault();
    let mut item = vault_core::identity::new("Test documents");
    vault_core::identity::set(&mut item, vault_core::identity::PASSPORT, "T1234567");
    let id = vault.add_item(&item).unwrap();
    let passport = FormField::parse("passport", true).unwrap();
    let mut without_passport = vault_core::identity::new("Missing passport");
    vault_core::identity::set(&mut without_passport, vault_core::identity::PASSPORT, " ");
    vault.add_item(&without_passport).unwrap();
    assert_eq!(
        passport.choices(&vault),
        vec![id.to_hex(), "Test documents".to_owned()]
    );
    assert_eq!(
        passport.read(&vault, &id.to_hex()).unwrap().1.as_str(),
        "T1234567"
    );
    let card = FormField::parse("card_number", false).unwrap();
    assert!(card.read(&vault, &id.to_hex()).is_none());
    item.reprompt = true;
    vault.update_item(&id, &item).unwrap();
    assert!(passport.choices(&vault).is_empty());
    assert!(passport.read(&vault, &id.to_hex()).is_none());
}

#[test]
fn a_personal_fill_can_use_fresh_device_unlock_without_opening_the_main_app() {
    let dir = tempfile::tempdir().unwrap();
    let now = 1_800_000_000;
    let mut vault = test_vault();
    let mut item = vault_core::identity::new("Synthetic identity");
    vault_core::identity::set(&mut item, vault_core::identity::CITY, "Example City");
    let id = vault.add_item(&item).unwrap().to_hex();
    let vault_id = vault.id_hex();
    let secret = Vault::new_device_secret().unwrap();
    let unlock = bio::BioUnlock {
        sealed_key: vault.seal_for_device(&secret[..]).unwrap(),
        hardware: Vec::new(),
        password_at: now,
    };
    bio::write(dir.path(), &vault_id, &unlock).unwrap();
    std::fs::write(
        dir.path().join(prefs::FIRST_VAULT),
        vault.to_bytes().unwrap(),
    )
    .unwrap();

    let city = FormField::parse("city", false).unwrap();
    let choices = personal_with_secret(dir.path(), &secret[..], city, None, now).unwrap();
    assert_eq!(choices[0].as_str(), id);
    assert_eq!(choices[1].as_str(), "Synthetic identity");
    let answer = personal_with_secret(dir.path(), &secret[..], city, Some(&id), now).unwrap();
    assert_eq!(answer[0].as_str(), "Example City");
    assert!(personal_with_secret(dir.path(), &[0; 32], city, Some(&id), now).is_none());
    assert!(
        personal_with_secret(
            dir.path(),
            &secret[..],
            city,
            Some(&id),
            now + bio::session_seconds(bio::DEFAULT_SESSION_HOURS)
        )
        .is_none()
    );
}

/// U100: a critical login (marked, or a bank's) is filled from the open vault only: never
/// offered among the labels kept after the lock, nor read from the vault the fingerprint
/// opens for one fill.
#[test]
fn a_critical_login_is_never_filled_while_the_vault_is_locked() {
    let dir = tempfile::tempdir().unwrap();
    let now = 1_800_000_000;
    let mut vault = test_vault();
    let mut mail = ItemData::login("Mail", "me", "mail-pw", "https://mail.example.test");
    mail.critical = true;
    let mail = vault.add_item(&mail).unwrap().to_hex();
    let forum = vault
        .add_item(&ItemData::login(
            "Forum",
            "me",
            "forum-pw",
            "https://mail.example.test",
        ))
        .unwrap()
        .to_hex();
    let secret = Vault::new_device_secret().unwrap();
    let unlock = bio::BioUnlock {
        sealed_key: vault.seal_for_device(&secret[..]).unwrap(),
        hardware: Vec::new(),
        password_at: now,
    };
    bio::write(dir.path(), &vault.id_hex(), &unlock).unwrap();
    std::fs::write(
        dir.path().join(prefs::FIRST_VAULT),
        vault.to_bytes().unwrap(),
    )
    .unwrap();
    let to = site("mail.example.test");
    // The exclusion applies even with the vault open.
    assert_eq!(logins_for(&vault, &to).len(), 1);
    // Locked: only the other one, by label and by the fingerprint's one-fill vault.
    let labels = LoginLabel::snapshot(&vault);
    assert_eq!(
        labels
            .iter()
            .map(|label| label.id.as_str())
            .collect::<Vec<_>>(),
        [forum.as_str()]
    );
    let offered = open_with_secret(dir.path(), &secret[..], &to, now).unwrap();
    assert_eq!(
        offered
            .iter()
            .map(|login| login.id.as_str())
            .collect::<Vec<_>>(),
        [forum.as_str()]
    );
    assert!(login_with_secret(dir.path(), &secret[..], &to, &mail, now).is_none());
    assert!(login_with_secret(dir.path(), &secret[..], &to, &forum, now).is_some());
}

#[test]
fn locked_account_labels_offer_multiple_eligible_accounts_only_to_their_recipient() {
    let mut vault = test_vault();
    let app_package = "com.example.fixture";
    let facet = app_address(app_package, [7; 32]);
    for (title, username) in [
        ("Personal", "ada@example.test"),
        ("Work", "work@example.test"),
    ] {
        let mut login = ItemData::login(
            title,
            username,
            "test-password",
            "https://dummy@example.test/path?token=dummy",
        );
        login.urls.push(facet.clone());
        vault.add_item(&login).unwrap();
    }
    let mut excluded = ItemData::login("Excluded", "hidden@example.test", "test-password", &facet);
    excluded.no_browser = true;
    vault.add_item(&excluded).unwrap();
    let mut guarded = ItemData::login("Protected", "guarded@example.test", "test-password", &facet);
    guarded.reprompt = true;
    vault.add_item(&guarded).unwrap();

    let labels = LoginLabel::snapshot(&vault);
    assert_eq!(labels.len(), 2);
    assert_eq!(labels[0].urls, ["example.test", &facet]);
    assert_eq!(label_address("https://*.example.test/path"), None);
    let offered = LoginLabel::for_recipient(&labels, &app(app_package), false);
    assert_eq!(offered.len(), 6);
    assert_eq!(
        (&offered[2][..], &offered[5][..]),
        ("ada@example.test", "work@example.test")
    );
    assert_eq!(
        LoginLabel::for_recipient(&labels, &site("example.test"), false),
        offered
    );
    assert!(LoginLabel::for_recipient(&labels, &site("other.example.test"), false).is_empty());
    assert!(
        LoginLabel::for_recipient(
            &labels,
            &app_with_signers(app_package, vec![[3; 32]]),
            false
        )
        .is_empty()
    );
}

#[test]
fn imported_app_logins_and_codes_require_the_right_package_and_signer() {
    use base64::{Engine, engine::general_purpose::URL_SAFE};

    let package = "com.example.demo";
    let digest = URL_SAFE.encode([7; 32]);
    let facet = format!("android://{digest}@{package}/");
    let csv = format!(
        "name,url,username,password,note\nDemo,{facet},demo@example.test,fixture-password,\n"
    );
    let imported =
        vault_import::import(csv.as_bytes(), vault_import::Format::Csv, "", None).unwrap();
    let mut vault = test_vault();
    vault.add_item(&imported.items[0]).unwrap();
    let mut code = ItemData::login("Demo code", "", "", &facet);
    code.totp = "JBSWY3DPEHPK3PXP".into();
    let id = vault.add_item(&code).unwrap().to_hex();
    let labels = LoginLabel::snapshot(&vault);

    let to = app_with_signers(package, vec![[8; 32], [7; 32]]);
    let logins = logins_for(&vault, &to);
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].username, "demo@example.test");
    assert_eq!(
        LoginLabel::for_recipient(&labels, &to, false)[2],
        logins[0].username
    );
    assert_eq!(LoginLabel::for_recipient(&labels, &to, true)[0], id);
    assert_eq!(codes_for(&vault, &to, 1_800_000_000)[0].id, id);

    for wrong in [
        app_with_signers(package, vec![[8; 32]]),
        app("com.example.other"),
        site(package),
    ] {
        assert!(logins_for(&vault, &wrong).is_empty());
        assert!(codes_for(&vault, &wrong, 1_800_000_000).is_empty());
        assert!(LoginLabel::for_recipient(&labels, &wrong, false).is_empty());
        assert!(LoginLabel::for_recipient(&labels, &wrong, true).is_empty());
    }
    assert!(!site_matches(&facet, package));
}

#[test]
fn sites_match_exactly_or_under_a_wildcard() {
    assert!(site_matches("https://github.com/login", "github.com"));
    assert!(site_matches("github.com", "GitHub.com"));
    assert!(!site_matches(
        "https://user@accounts.example.com:8443/",
        "accounts.example.com"
    ));
    assert!(!site_matches("https://github.com", "evilgithub.com"));
    assert!(!site_matches("https://github.com", "github.com.evil.net"));
    assert!(
        !site_matches("https://www.github.com", "github.com"),
        "exact host only"
    );
    assert!(site_matches("*.example.com", "example.com"));
    assert!(site_matches("https://*.example.com", "mail.example.com"));
    assert!(!site_matches("*.example.com", "badexample.com"));
    assert!(!site_matches("androidapp://com.example", "com.example"));
    assert_eq!(
        place_of(&site("www.Example.com")),
        (
            "example.com".to_owned(),
            "https://www.example.com".to_owned()
        )
    );
    assert_eq!(
        place_of(&app("com.example.app")),
        (
            "com.example.app".to_owned(),
            app_address("com.example.app", [7; 32])
        )
    );
}

#[test]
fn app_logins_require_a_verified_signing_lineage() {
    let package = "com.example.app";
    let (former, current, attacker) = ([7; 32], [8; 32], [9; 32]);
    let saved = app_address(package, former);
    let alternate = format!(
        "AndroidApp://{}@{package}/",
        certificate_hex(&former).to_ascii_lowercase()
    );
    assert!(app_matches(&saved, package, &[former]));
    assert!(app_matches(&alternate, package, &[former]));
    assert!(app_matches(&saved, package, &[current, former]));
    assert!(!app_matches(&saved, package, &[]));
    assert!(!app_matches(&saved, package, &[attacker]));
    assert!(!app_matches(&saved, "com.example.other", &[former]));
    assert!(!app_matches(
        "androidapp://com.example.app",
        package,
        &[former]
    ));
    assert!(!app_matches(
        "androidapp://not-a-digest@com.example.app",
        package,
        &[former]
    ));
    assert!(!app_matches("https://com.example.app", package, &[former]));

    let mut vault = test_vault();
    vault
        .add_item(&ItemData::login("The app", "me", "test-pw", &saved))
        .unwrap();
    let rotated = app_with_signers(package, vec![current, former]);
    assert_eq!(logins_for(&vault, &rotated).len(), 1, "verified rotation");
    assert!(
        logins_for(&vault, &app_with_signers(package, vec![attacker])).is_empty(),
        "same package with another signer"
    );
    assert_eq!(place_of(&rotated).1, app_address(package, current));
    let original = logins_for(&vault, &rotated).pop().unwrap();
    let replacement = app_with_signers(package, vec![attacker]);
    assert!(login_by_id(&vault, &original.id, &replacement).is_none());
    assert_eq!(
        save_into(&mut vault, &replacement, "me", "other-pw").unwrap(),
        Kept::Added
    );
    assert_eq!(
        login_by_id(&vault, &original.id, &rotated)
            .unwrap()
            .password
            .as_str(),
        "test-pw"
    );
    assert_eq!(
        Recipient::of(&Asker {
            app: package.into(),
            ..Asker::default()
        }),
        None,
        "an app without one verified signer gets nothing"
    );
}

#[test]
fn a_legacy_app_facet_is_rebound_only_by_saving() {
    let package = "com.example.app";
    let signer = [7; 32];
    let from = app_with_signers(package, vec![signer]);
    let mut vault = test_vault();
    let id = vault
        .add_item(&ItemData::login(
            "Legacy",
            "me",
            "old-pw",
            "androidapp://com.example.app",
        ))
        .unwrap();

    assert!(
        logins_for(&vault, &from).is_empty(),
        "never offered for fill"
    );
    assert_eq!(
        save_into(&mut vault, &from, "me", "new-pw").unwrap(),
        Kept::Replaced
    );
    let rebound = vault.get_item(&id).unwrap();
    assert_eq!(rebound.urls, [app_address(package, signer)]);
    assert_eq!(rebound.password, "new-pw");
    assert_eq!(logins_for(&vault, &from).len(), 1);
    assert!(
        logins_for(&vault, &app_with_signers(package, vec![[9; 32]])).is_empty(),
        "the rebound facet remains signer-bound"
    );
}

#[test]
fn a_save_does_not_choose_between_ambiguous_legacy_logins() {
    let mut vault = test_vault();
    let from = app("com.example.app");
    for title in ["First", "Second"] {
        vault
            .add_item(&ItemData::login(
                title,
                "me",
                "old-pw",
                "androidapp://com.example.app",
            ))
            .unwrap();
    }
    assert_eq!(
        save_into(&mut vault, &from, "me", "new-pw").unwrap(),
        Kept::Added
    );
    assert_eq!(passwords(&vault), ["new-pw", "old-pw", "old-pw"]);
    assert_eq!(logins_for(&vault, &from).len(), 1);
}

#[test]
fn queued_app_saves_keep_legacy_and_rotated_accounts_guarded() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = test_vault();
    vault
        .set_item_guard(false, GuardCheck::Master, None, None)
        .unwrap();
    let package = "com.example.app";
    let legacy = "androidapp://com.example.app";
    for (user, url) in [
        ("legacy", legacy.to_owned()),
        ("rotated", app_address(package, [1; 32])),
    ] {
        let mut item = ItemData::login(user, user, "old-pw", &url);
        item.reprompt = true;
        vault.add_item(&item).unwrap();
    }
    std::fs::write(
        dir.path().join(prefs::FIRST_VAULT),
        vault.to_bytes().unwrap(),
    )
    .unwrap();
    assert!(dropped_logins(dir.path(), &vault).is_empty());
    // A queued record written before app facets carried a signer.
    let id = vault.id_hex();
    let mut file = read_drop(dir.path(), &id).unwrap();
    let old = br#"{"title":"Legacy","url":"androidapp://com.example.app","username":"legacy","password":"test-pw"}"#;
    file.entries
        .push(drop_box::seal_entry(&file.public_key, &id, old).unwrap());
    assert!(write_drop(dir.path(), &id, &file));

    let rotated = app_with_signers(package, vec![[2; 32], [1; 32]]);
    for user in ["legacy", "rotated", "new"] {
        assert!(keep_locked(dir.path(), &rotated, user, "test-pw"));
    }
    let items: Vec<ItemData> = dropped_logins(dir.path(), &vault)
        .into_iter()
        .map(|waiting| waiting.item)
        .collect();
    assert_eq!(
        items.iter().map(|item| item.reprompt).collect::<Vec<_>>(),
        [true, true, true, false]
    );
    assert_eq!(items[0].urls, [legacy]);
    for item in &items[1..] {
        assert_eq!(item.urls, [app_address(package, [2; 32])]);
    }
}

#[test]
fn a_wildcard_over_a_public_suffix_covers_nothing() {
    // Sites of different owners: a registry's suffix, or a hosting company's (private
    // multi-tenant suffixes are in the list too).
    for (saved, domain) in [
        ("*.co.uk", "shop.co.uk"),
        ("*.co.uk", "bank.co.uk"),
        ("*.com", "example.com"),
        ("*.com.br", "loja.com.br"),
        ("*.github.io", "someone.github.io"),
        ("https://*.github.io/", "someone.github.io"),
        ("*.blogspot.com", "someone.blogspot.com"),
        ("*.herokuapp.com", "someone.herokuapp.com"),
    ] {
        assert!(!site_matches(saved, domain), "{saved} {domain}");
    }
    // Not a plain name, or not https: refused as the extension refuses them.
    for saved in [
        "*.example.com/login",
        "*.example.com:8443",
        "user@*.example.com",
        "http://*.example.com",
        "*.*.example.com",
        "a.*.example.com",
        "*.",
        "*",
    ] {
        assert!(!site_matches(saved, "x.example.com"), "{saved}");
    }
    // A site of one's own under a public suffix still covers what is under it.
    assert!(site_matches("*.shop.co.uk", "www.shop.co.uk"));
    assert!(site_matches("*.shop.co.uk", "shop.co.uk"));
    assert!(!site_matches("*.shop.co.uk", "bank.co.uk"));
    assert!(site_matches("*.someone.github.io", "www.someone.github.io"));
    assert!(!site_matches("*.someone.github.io", "other.github.io"));
    // A backslash ends the host, as in a browser's address bar.
    assert!(!site_matches(
        "https://evil.example\\@github.com",
        "github.com"
    ));
    assert!(site_matches(
        "https://evil.example\\@github.com",
        "evil.example"
    ));
}

#[test]
fn a_rule_that_covers_nothing_is_told_apart() {
    // Skipped by autofill, so the item page says so.
    for saved in [
        "*.co.uk",
        "*.github.io",
        "https://*.github.io/",
        "*.com",
        "*.example.com/login",
        "*.example.com:8443",
        "http://*.example.com",
        "a.*.example.com",
        "*",
    ] {
        assert!(wildcard_unused(saved), "{saved}");
        assert!(!site_matches(saved, "www.example.com"), "{saved}");
    }
    // A rule over one owner's site, and plain addresses, are not.
    for saved in [
        "*.example.com",
        "https://*.example.com/",
        "*.shop.co.uk",
        "example.com",
        "https://github.com/login",
        "",
    ] {
        assert!(!wildcard_unused(saved), "{saved}");
    }
    assert!(site_matches("*.example.com", "www.example.com"));
}

#[test]
fn a_star_in_the_path_is_no_rule() {
    // The address's host is the site, as the extension reads it.
    let page = vault_browser::origin::Origin::of_saved("https://example.com/").unwrap();
    for saved in [
        "https://example.com/*",
        "https://example.com/login?next=*",
        "example.com/*",
    ] {
        assert!(site_matches(saved, "example.com"), "{saved}");
        assert!(!site_matches(saved, "www.example.com"), "{saved}");
        assert!(!wildcard_unused(saved), "{saved}");
        assert!(
            vault_browser::origin::item_matches(&[saved], &page),
            "the extension agrees: {saved}"
        );
    }
}

#[test]
fn stored_wide_rules_are_judged_again_before_logins_are_offered() {
    let mut vault = test_vault();
    // As an import or an older version could have saved them.
    for (title, url) in [
        ("Too wide", "*.co.uk"),
        ("Hosting", "*.github.io"),
        ("Own site", "*.shop.co.uk"),
    ] {
        vault
            .add_item(&ItemData::login(title, "me", "test-pw", url))
            .unwrap();
    }
    let titles = |domain: &str| -> Vec<String> {
        logins_for(&vault, &site(domain))
            .into_iter()
            .map(|login| login.title)
            .collect()
    };
    assert!(titles("bank.co.uk").is_empty(), "another owner's site");
    assert!(titles("someone.github.io").is_empty());
    assert_eq!(titles("www.shop.co.uk"), ["Own site"]);
    let wide = vault
        .item_ids()
        .find(|id| vault.get_item(id).unwrap().title == "Too wide")
        .unwrap()
        .to_hex();
    let bank = site("bank.co.uk");
    assert!(login_by_id(&vault, &wide, &bank).is_none());
    // Saving from that site makes a login of its own, not a change to the wide one.
    assert_eq!(
        save_into(&mut vault, &bank, "me", "new-pw").unwrap(),
        Kept::Added
    );
    let found = logins_for(&vault, &bank);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].title, "bank.co.uk");
    assert_eq!(
        vault
            .get_item(&ItemId::from_hex(&wide).unwrap())
            .unwrap()
            .password,
        "test-pw",
        "the wide login keeps its password"
    );
}

#[test]
fn logins_saved_while_locked_come_in_at_the_next_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = test_vault();
    std::fs::write(
        dir.path().join(prefs::FIRST_VAULT),
        vault.to_bytes().unwrap(),
    )
    .unwrap();
    let (example, other) = (site("example.com"), app("com.example.app"));
    assert!(
        !keep_locked(dir.path(), &example, "me", "pw1"),
        "no drop box before an unlock"
    );
    assert!(dropped_logins(dir.path(), &vault).is_empty());
    assert!(keep_locked(dir.path(), &example, "me", "pw1"));
    assert!(keep_locked(dir.path(), &other, "you", "pw2"));
    let items = dropped_logins(dir.path(), &vault);
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|waiting| waiting.link.is_none()));
    assert!(keep_locked(dir.path(), &example, "later", "pw-later"));
    for waiting in &items {
        assert!(vault.add_item_once(waiting.id, &waiting.item).unwrap());
        assert!(!vault.add_item_once(waiting.id, &waiting.item).unwrap());
    }
    let imported: Vec<_> = items.iter().map(|waiting| waiting.id).collect();
    remove_imported(dir.path(), &vault.id_hex(), &imported);
    let pending = dropped_logins(dir.path(), &vault);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].item.username, "later");
    let found = logins_for(&vault, &example);
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].username.as_str(), found[0].password.as_str()),
        ("me", "pw1")
    );
    assert_eq!(logins_for(&vault, &other).len(), 1);
    assert!(logins_for(&vault, &app("com.example.app2")).is_empty());
    // Saving again: the same login gets the new password, another username a new login.
    let mut save =
        |username, password| save_into(&mut vault, &example, username, password).unwrap();
    assert_eq!(save("me", "pw3"), Kept::Replaced);
    assert_eq!(save("me", "pw3"), Kept::Same);
    assert_eq!(save("other", "pw4"), Kept::Added);
    let found = logins_for(&vault, &example);
    assert_eq!(found.len(), 2);
    let me = found.iter().find(|l| l.username == "me").unwrap();
    assert_eq!(me.password.as_str(), "pw3");
    assert!(login_by_id(&vault, &me.id, &example).is_some());
    assert!(
        login_by_id(&vault, &me.id, &site("evil.com")).is_none(),
        "only for its place"
    );
    assert!(suggest().is_some_and(|p| p.chars().count() >= 20));
}

#[test]
fn a_website_counts_only_from_a_known_browser() {
    assert_eq!(site("Example.com.").name(), "example.com");
    // A browser must identify an HTTPS document positively.
    let quiet = Asker {
        scheme: None,
        ..in_chrome("example.com")
    };
    assert_eq!(Recipient::of(&quiet), None);
    // Its name with somebody else's certificate, none, or several signers (no list).
    for signers in [vec![], vec![[0; 32]], vec![certificate(FIREFOX)]] {
        let impostor = Asker {
            signers,
            ..in_chrome("example.com")
        };
        assert_eq!(Recipient::of(&impostor), None, "{impostor:?}");
    }
    // A certificate it was rotated from counts, whatever else is there.
    let rotated = Asker {
        signers_sha512: Vec::new(),
        signers: vec![certificate(CHROME), [9; 32]],
        ..in_chrome("example.com")
    };
    assert_eq!(Recipient::of(&rotated), Some(site("example.com")));
    // Chrome's certificate doesn't make another package Chrome.
    let other = Asker {
        app: "com.example.app".into(),
        browser: false,
        ..in_chrome("example.com")
    };
    assert_eq!(
        Recipient::of(&other),
        Some(app_with_signers(
            "com.example.app",
            vec![certificate(CHROME)]
        ))
    );
    // A browser this app doesn't know: neither the site nor "the browser".
    for domain in [Some("example.com".to_owned()), None] {
        let unknown = Asker {
            app: "com.example.browser".into(),
            signers_sha512: Vec::new(),
            signers: vec![[1; 32]],
            browser: true,
            domain,
            scheme: None,
        };
        assert_eq!(Recipient::of(&unknown), None, "{unknown:?}");
    }
    // A known one's own fields, outside any page: no login belongs to the browser.
    let own = Asker {
        domain: None,
        scheme: None,
        ..in_chrome("example.com")
    };
    assert_eq!(Recipient::of(&own), None);
    assert_eq!(Recipient::of(&Asker::default()), None, "nobody asks");
}

#[test]
fn a_page_without_https_gets_nothing() {
    for scheme in ["http", "HTTP", "ftp", "file", ""] {
        let page = Asker {
            scheme: Some(scheme.into()),
            ..in_chrome("example.com")
        };
        assert_eq!(Recipient::of(&page), None, "{scheme}");
        // Nor does the app that shows it.
        let web_view = Asker {
            app: "com.example.app".into(),
            browser: false,
            ..page
        };
        assert_eq!(Recipient::of(&web_view), None, "{scheme}");
    }
    // A page whose address can't be read, or isn't a plain host.
    for domain in [
        "",
        ".",
        " ",
        "evil.com/@bank.com",
        "bank.com@evil.com",
        "evil.com:8443",
        "evil.com#bank.com",
        "evil.com\\bank.com",
        "*.example.com",
        "[::1]",
        "two words",
    ] {
        assert_eq!(Recipient::of(&in_chrome(domain)), None, "{domain:?}");
    }
    assert_eq!(site("192.0.2.1").name(), "192.0.2.1");
}

#[test]
fn a_domain_nobody_vouches_for_matches_no_website() {
    let mut vault = test_vault();
    let signer = [1; 32];
    for (title, url) in [
        ("Bank", "https://bank.example".to_owned()),
        ("Bank's app", app_address("com.example.bank", signer)),
        ("The app", app_address("com.example.app", signer)),
        ("In Chrome", app_address("com.android.chrome", signer)),
    ] {
        vault
            .add_item(&ItemData::login(title, "me", "test-pw", &url))
            .unwrap();
    }
    let titles = |asker: &Asker| -> Vec<String> {
        Recipient::of(asker)
            .map(|to| logins_for(&vault, &to))
            .unwrap_or_default()
            .into_iter()
            .map(|login| login.title)
            .collect()
    };
    assert_eq!(titles(&in_chrome("bank.example")), ["Bank"]);
    // An app whose view tree says "bank.example" gets its own logins only.
    let claims = Asker {
        app: "com.example.app".into(),
        signers_sha512: Vec::new(),
        signers: vec![[1; 32]],
        browser: false,
        ..in_chrome("bank.example")
    };
    assert_eq!(titles(&claims), ["The app"]);
    // One that calls itself Chrome gets nothing, its "own" logins included.
    let impostor = Asker {
        signers_sha512: Vec::new(),
        signers: vec![[1; 32]],
        ..in_chrome("bank.example")
    };
    assert!(titles(&impostor).is_empty());
    // Saving follows the same rule: what the app claims isn't the saved address.
    let to = Recipient::of(&claims).unwrap();
    assert_eq!(
        place_of(&to).1,
        app_address("com.example.app", signer),
        "not https://bank.example"
    );
}

#[test]
fn every_known_browser_has_a_whole_certificate() {
    for (package, certificates) in BROWSERS {
        assert!(!certificates.is_empty(), "{package}");
        for hex in certificates {
            assert_eq!(hex.len(), 64, "{package}");
            assert_eq!(hex.to_uppercase(), *hex, "{package}");
            let page = Asker {
                app: package.into(),
                signers_sha512: Vec::new(),
                signers: vec![certificate(hex)],
                ..in_chrome("example.com")
            };
            assert_eq!(Recipient::of(&page), Some(site("example.com")), "{package}");
        }
    }
    // The package manager tells this app about browsers only if the manifest asks to see
    // what opens https links (Android 11 on).
    let manifest = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../mobile-android/AndroidManifest.xml"),
    )
    .unwrap();
    let queries = manifest
        .split("<queries>")
        .nth(1)
        .and_then(|rest| rest.split("</queries>").next())
        .expect("the manifest's <queries>");
    assert!(queries.contains("android.intent.action.VIEW"));
    assert!(queries.contains("android:scheme=\"https\""));
}

/// A login for example.com, behind the lock `check` (its own, or all items').
fn guarded(check: GuardCheck, all_items: bool, secret: Option<&str>) -> (Vault, ItemId) {
    let mut vault = test_vault();
    vault
        .set_item_guard(all_items, check, secret, None)
        .unwrap();
    let mut item = ItemData::login("Guarded", "me", "guarded-pw", "https://example.com");
    item.reprompt = !all_items;
    let id = vault.add_item(&item).unwrap();
    (vault, id)
}

fn passwords(vault: &Vault) -> Vec<String> {
    let mut found: Vec<String> = vault
        .item_ids()
        .map(|id| vault.get_item(&id).unwrap().password.clone())
        .collect();
    found.sort();
    found
}

#[test]
fn a_login_waiting_for_the_master_password_is_not_changed_from_another_app() {
    let example = site("example.com");
    for all_items in [false, true] {
        let (mut vault, id) = guarded(GuardCheck::Master, all_items, None);
        // Its secrets are readable here (this check encrypts nothing): the rule holds.
        assert!(!vault.get_item(&id).unwrap().is_locked());
        assert!(logins_for(&vault, &example).is_empty(), "not offered");
        assert_eq!(
            save_into(&mut vault, &example, "me", "new-pw").unwrap(),
            Kept::AddedBeside
        );
        let item = vault.get_item(&id).unwrap();
        assert_eq!(item.password, "guarded-pw", "all items: {all_items}");
        assert!(item.password_history.is_empty());
        assert_eq!(passwords(&vault), ["guarded-pw", "new-pw"]);
        // The new one is behind the lock as well, not a way around it.
        assert!(logins_for(&vault, &example).is_empty());
        // Nor is the same password told apart from another one.
        assert_eq!(
            save_into(&mut vault, &example, "me", "guarded-pw").unwrap(),
            Kept::AddedBeside
        );
    }
}

#[test]
fn a_login_behind_a_pin_is_not_changed_from_another_app() {
    let example = site("example.com");
    for all_items in [false, true] {
        let (mut vault, id) = guarded(GuardCheck::Pin, all_items, Some("4821"));
        vault.lock_secrets();
        assert!(vault.get_item(&id).unwrap().is_locked(), "sealed");
        assert_eq!(
            save_into(&mut vault, &example, "me", "new-pw").unwrap(),
            Kept::AddedBeside
        );
        // Opened for another item just now: still the app's to change.
        assert!(vault.unlock_secrets("4821").unwrap());
        assert_eq!(
            save_into(&mut vault, &example, "me", "newer-pw").unwrap(),
            Kept::AddedBeside
        );
        assert!(logins_for(&vault, &example).is_empty(), "not offered");
        vault.seal_pending().unwrap();
        assert_eq!(passwords(&vault), ["guarded-pw", "new-pw", "newer-pw"]);
        assert_eq!(vault.get_item(&id).unwrap().password, "guarded-pw");
    }
}

#[test]
fn a_new_login_waiting_for_its_seal_is_not_changed_from_another_app() {
    let example = site("example.com");
    let mut vault = test_vault();
    vault
        .set_item_guard(true, GuardCheck::Pin, Some("4821"), None)
        .unwrap();
    vault.lock_secrets();
    // Added while the lock was closed: under the vault key alone until its next opening.
    let id = vault
        .add_item(&ItemData::login(
            "Waiting",
            "me",
            "waiting-pw",
            "https://example.com",
        ))
        .unwrap();
    assert_eq!(vault.pending_seal().unwrap(), 1);
    assert!(!vault.get_item(&id).unwrap().is_locked(), "readable here");
    assert_eq!(
        save_into(&mut vault, &example, "me", "new-pw").unwrap(),
        Kept::AddedBeside
    );
    assert_eq!(vault.get_item(&id).unwrap().password, "waiting-pw");
    assert_eq!(vault.pending_seal().unwrap(), 2, "the new one waits too");
}

#[test]
fn a_login_without_the_lock_gets_its_new_password() {
    let example = site("example.com");
    // Another login is behind the lock: this one isn't.
    let (mut vault, _) = guarded(GuardCheck::Pin, false, Some("4821"));
    vault.lock_secrets();
    let id = vault
        .add_item(&ItemData::login(
            "Open",
            "you",
            "old-pw",
            "https://example.com",
        ))
        .unwrap();
    assert_eq!(
        save_into(&mut vault, &example, "you", "new-pw").unwrap(),
        Kept::Replaced
    );
    let item = vault.get_item(&id).unwrap();
    assert_eq!(item.password, "new-pw");
    assert_eq!(item.password_history[0].password, "old-pw");
    // Next to a locked one of the same username, the open one is the one that changes.
    let id = vault
        .add_item(&ItemData::login(
            "Mine too",
            "me",
            "old-pw",
            "https://example.com",
        ))
        .unwrap();
    assert_eq!(
        save_into(&mut vault, &example, "me", "new-pw").unwrap(),
        Kept::Replaced
    );
    assert_eq!(vault.get_item(&id).unwrap().password, "new-pw");
}

#[test]
fn a_login_saved_while_locked_joins_its_account_behind_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, id) = guarded(GuardCheck::Master, false, None);
    std::fs::write(
        dir.path().join(prefs::FIRST_VAULT),
        vault.to_bytes().unwrap(),
    )
    .unwrap();
    assert!(dropped_logins(dir.path(), &vault).is_empty(), "made now");
    let example = site("example.com");
    assert!(keep_locked(dir.path(), &example, "me", "new-pw"));
    assert!(keep_locked(dir.path(), &example, "you", "other-pw"));
    let items = dropped_logins(dir.path(), &vault);
    let locked: Vec<(&str, bool)> = items
        .iter()
        .map(|waiting| (waiting.item.username.as_str(), waiting.item.reprompt))
        .collect();
    assert_eq!(locked, [("me", true), ("you", false)]);
    for waiting in &items {
        vault.add_item(&waiting.item).unwrap();
    }
    assert_eq!(vault.get_item(&id).unwrap().password, "guarded-pw");
    let offered = logins_for(&vault, &example);
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].username, "you");
}

/// AutoFail (USENIX Security 2026): a sandboxed frame or another opaque origin comes as the
/// domain "null", which is nobody's site, never one bucket that collects every such frame.
#[test]
fn a_sandboxed_frame_is_nobodys_site() {
    for domain in ["null", "NULL", " null ", "null."] {
        assert_eq!(Recipient::of(&in_chrome(domain)), None, "{domain:?}");
    }
    // A site whose name only starts with it is a site like any other.
    assert_eq!(site("nullable.example").name(), "nullable.example");
}

/// A frame of another site than the page around it gets no login, a frame of the same site
/// does (a sign-in served from the site's own accounts host).
#[test]
fn a_frame_counts_only_inside_its_own_site() {
    for (top, frame) in [
        ("www.example.com", "www.example.com"),
        ("www.example.com", "idmsa.example.com"),
        ("example.com", "login.example.com"),
        ("shop.example.co.uk", "accounts.example.co.uk"),
        ("WWW.Example.com.", "www.example.com"),
    ] {
        assert!(same_site(top, frame), "{top} / {frame}");
    }
    for (top, frame) in [
        ("evil.example", "bank.example"),
        ("example.co.uk", "other.co.uk"),
        ("alice.github.io", "bob.github.io"),
        ("192.168.1.10", "192.168.1.11"),
        ("bank.example.evil.example", "bank.example"),
    ] {
        assert!(!same_site(top, frame), "{top} / {frame}");
    }
}

/// A site list that names one app for one site.
struct Lists {
    site: &'static str,
    package: &'static str,
    signer: [u8; 32],
}

impl Links for Lists {
    fn lists(&self, site: &str, package: &str, signers: &[[u8; 32]]) -> bool {
        site == self.site && package == self.package && signers.contains(&self.signer)
    }
}

#[test]
fn an_app_gets_a_site_s_logins_only_when_the_site_lists_it() {
    let mut vault = test_vault();
    let signer = [1; 32];
    for (title, url) in [
        ("Bank", "https://bank.example".to_owned()),
        ("Shop", "https://shop.example".to_owned()),
        ("Bank's app", app_address("com.example.bank", signer)),
    ] {
        vault
            .add_item(&ItemData::login(title, "me", "test-pw", &url))
            .unwrap();
    }
    let lists = Lists {
        site: "bank.example",
        package: "com.example.bank",
        signer,
    };
    let titles = |asker: &Asker| -> Vec<String> {
        Recipient::of_linked(asker, &lists)
            .map(|to| logins_for(&vault, &to))
            .unwrap_or_default()
            .into_iter()
            .map(|login| login.title)
            .collect()
    };
    let bank_app = Asker {
        app: "com.example.bank".into(),
        signers_sha512: Vec::new(),
        signers: vec![signer],
        browser: false,
        domain: Some("bank.example".into()),
        scheme: None,
    };
    assert_eq!(titles(&bank_app), ["Bank", "Bank's app"]);
    // Its own fields with no web domain, or a web view's https page: the same.
    let https = Asker {
        scheme: Some("https".into()),
        ..bank_app.clone()
    };
    assert_eq!(titles(&https), ["Bank", "Bank's app"]);
    // Another site the app names isn't listed: its own logins only.
    let shop = Asker {
        domain: Some("shop.example".into()),
        ..bank_app.clone()
    };
    assert_eq!(titles(&shop), ["Bank's app"]);
    // Another signer, or another package with the same claim: not listed.
    let resigned = Asker {
        signers_sha512: Vec::new(),
        signers: vec![[2; 32]],
        ..bank_app.clone()
    };
    assert!(titles(&resigned).is_empty());
    // A browser's word about a page is never checked this way.
    let browser = Asker {
        browser: true,
        ..bank_app.clone()
    };
    assert!(titles(&browser).is_empty());
    assert_eq!(Recipient::linkable(&in_chrome("bank.example")), None);
    // A page that isn't https gets nothing at all.
    let http = Asker {
        scheme: Some("http".into()),
        ..bank_app.clone()
    };
    assert!(titles(&http).is_empty());
    // Nothing a site can't be: an address, a name without a dot.
    for bad in ["10.0.0.1", "intranet", ""] {
        let asker = Asker {
            domain: Some(bad.into()),
            ..bank_app.clone()
        };
        assert_eq!(Recipient::linkable(&asker), None, "{bad}");
    }
    // Without the site's word (NoLinks), only the app.
    let to = Recipient::of_linked(&bank_app, &crate::asset_links::NoLinks).unwrap();
    assert_eq!(to, Recipient::of(&bank_app).unwrap());
}

#[test]
fn a_save_from_a_listed_app_changes_only_the_app_s_logins() {
    let mut vault = test_vault();
    let signer = [1; 32];
    let site_id = vault
        .add_item(&ItemData::login(
            "Bank",
            "me",
            "site-pw",
            "https://bank.example",
        ))
        .unwrap();
    let lists = Lists {
        site: "bank.example",
        package: "com.example.bank",
        signer,
    };
    let to = Recipient::of_linked(
        &Asker {
            app: "com.example.bank".into(),
            signers_sha512: Vec::new(),
            signers: vec![signer],
            browser: false,
            domain: Some("bank.example".into()),
            scheme: None,
        },
        &lists,
    )
    .unwrap();
    assert_eq!(logins_for(&vault, &to).len(), 1);
    assert_eq!(
        save_into(&mut vault, &to, "me", "new-pw").unwrap(),
        Kept::Added
    );
    assert_eq!(vault.get_item(&site_id).unwrap().password, "site-pw");
    assert_eq!(place_of(&to).1, app_address("com.example.bank", signer));
}

/// The bank's app, which bank.example lists.
fn listed_bank_app(signer: [u8; 32]) -> Recipient {
    let lists = Lists {
        site: "bank.example",
        package: "com.example.bank",
        signer,
    };
    Recipient::of_linked(
        &Asker {
            app: "com.example.bank".into(),
            signers_sha512: Vec::new(),
            signers: vec![signer],
            browser: false,
            domain: Some("bank.example".into()),
            scheme: None,
        },
        &lists,
    )
    .unwrap()
}

#[test]
fn a_listed_app_s_new_login_is_offered_its_site_s_login_and_linked_on_yes() {
    let mut vault = test_vault();
    let signer = [1; 32];
    let mut bank = ItemData::login("Bank", "me", "same-pw", "https://bank.example");
    bank.totp = RFC_KEY.into();
    let site_id = vault.add_item(&bank).unwrap();
    let to = listed_bank_app(signer);
    let (kept, offer) = save_offering_link(&mut vault, &to, "me", "same-pw").unwrap();
    assert_eq!(kept, Kept::Added);
    let offer = offer.expect("an offer");
    assert_eq!(offer.site, "bank.example");
    assert_eq!(offer.package, "com.example.bank");
    assert_eq!(offer.choices.len(), 1);
    assert_eq!(
        (
            offer.choices[0].title.as_str(),
            offer.choices[0].username.as_str(),
            offer.choices[0].website.as_str()
        ),
        ("Bank", "me", "bank.example")
    );
    assert!(offer.choices[0].same_password);
    // A choice the offer hasn't changes nothing.
    assert_eq!(
        link_into(&mut vault, &offer, 1, false).unwrap(),
        Linked::Unchanged
    );
    // Nothing is linked before the answer.
    assert_eq!(vault.get_item(&site_id).unwrap().urls.len(), 1);
    assert_eq!(
        link_into(&mut vault, &offer, 0, false).unwrap(),
        Linked::Linked
    );
    let site = vault.get_item(&site_id).unwrap();
    assert_eq!(
        site.urls,
        [
            "https://bank.example".to_owned(),
            app_address("com.example.bank", signer)
        ]
    );
    // The app's own login is in the trash; the app now gets the site's login and its code,
    // by its own address (no site list needed any more).
    let own = app_with_signers("com.example.bank", vec![signer]);
    let logins = logins_for(&vault, &own);
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].title, "Bank");
    assert_eq!(codes_for(&vault, &own, 59).len(), 1);
    assert_eq!(
        vault
            .item_ids()
            .filter(|id| vault.get_item(id).unwrap().trashed_at != 0)
            .count(),
        1
    );
    // Answered once: the logins are no longer as offered.
    assert_eq!(
        link_into(&mut vault, &offer, 0, true).unwrap(),
        Linked::Unchanged
    );
    // A later save from the app changes the linked login, as any of the app's own.
    assert_eq!(
        save_into(&mut vault, &own, "me", "newer-pw").unwrap(),
        Kept::Replaced
    );
    assert_eq!(vault.get_item(&site_id).unwrap().password, "newer-pw");
}

#[test]
fn another_password_is_taken_only_when_the_person_says_so() {
    let mut vault = test_vault();
    let signer = [1; 32];
    let site_id = vault
        .add_item(&ItemData::login(
            "Bank",
            "me",
            "site-pw",
            "https://bank.example",
        ))
        .unwrap();
    let to = listed_bank_app(signer);
    let (_, offer) = save_offering_link(&mut vault, &to, "me", "app-pw").unwrap();
    let offer = offer.unwrap();
    assert!(!offer.choices[0].same_password);
    // A yes without the new password links nothing: the app's password would be lost.
    assert_eq!(
        link_into(&mut vault, &offer, 0, false).unwrap(),
        Linked::Unchanged
    );
    let site = vault.get_item(&site_id).unwrap();
    assert_eq!(site.password, "site-pw");
    assert_eq!(site.urls.len(), 1);
    assert_eq!(
        link_into(&mut vault, &offer, 0, true).unwrap(),
        Linked::Linked
    );
    let site = vault.get_item(&site_id).unwrap();
    assert_eq!(site.password, "app-pw");
    assert_eq!(site.password_history.len(), 1);
    assert_eq!(site.password_history[0].password, "site-pw");
}

#[test]
fn no_link_is_offered_without_the_site_s_word_or_one_clear_login() {
    let signer = [1; 32];
    // The app alone (the site doesn't list it): no offer.
    let mut vault = test_vault();
    vault
        .add_item(&ItemData::login("Bank", "me", "pw", "https://bank.example"))
        .unwrap();
    let alone = app_with_signers("com.example.bank", vec![signer]);
    assert_eq!(
        save_offering_link(&mut vault, &alone, "me", "pw")
            .unwrap()
            .1,
        None
    );
    // Another username, a guarded one, an empty username: no offer.
    let cases: [(&[(&str, bool)], &str); 3] = [
        (&[("you", false)], "me"),
        (&[("me", true)], "me"),
        (&[("", false)], ""),
    ];
    for (logins, username) in cases {
        let mut vault = test_vault();
        for (user, guarded) in logins {
            let mut bank = ItemData::login("Bank", user, "pw", "https://bank.example");
            bank.reprompt = *guarded;
            vault.add_item(&bank).unwrap();
        }
        let to = listed_bank_app(signer);
        let (_, offer) = save_offering_link(&mut vault, &to, username, "pw").unwrap();
        assert_eq!(offer, None, "{logins:?}");
    }
    // A site login changed after the offer (guarded meanwhile): nothing is linked.
    let mut vault = test_vault();
    let site_id = vault
        .add_item(&ItemData::login("Bank", "me", "pw", "https://bank.example"))
        .unwrap();
    let (_, offer) = save_offering_link(&mut vault, &listed_bank_app(signer), "me", "pw").unwrap();
    let mut site = vault.get_item(&site_id).unwrap();
    site.reprompt = true;
    vault.update_item(&site_id, &site).unwrap();
    assert_eq!(
        link_into(&mut vault, &offer.unwrap(), 0, true).unwrap(),
        Linked::Unchanged
    );
}

#[test]
fn several_site_logins_for_the_account_are_offered_as_a_list_without_the_guarded() {
    let signer = [1; 32];
    let mut vault = test_vault();
    let mut ids = Vec::new();
    for (title, url, password, guarded) in [
        ("Bank (personal)", "https://bank.example", "app-pw", false),
        (
            "Bank (business)",
            "https://bank.example/business",
            "other-pw",
            false,
        ),
        ("Bank (savings)", "https://bank.example", "app-pw", true),
        ("Elsewhere", "https://other.example", "app-pw", false),
    ] {
        let mut bank = ItemData::login(title, "me", password, url);
        bank.reprompt = guarded;
        ids.push(vault.add_item(&bank).unwrap());
    }
    let (_, offer) =
        save_offering_link(&mut vault, &listed_bank_app(signer), "me", "app-pw").unwrap();
    let offer = offer.expect("a list to choose from");
    let listed: Vec<(&str, &str, bool)> = offer
        .choices
        .iter()
        .map(|c| (c.title.as_str(), c.website.as_str(), c.same_password))
        .collect();
    // By title; the guarded one and the other site's are left out.
    assert_eq!(
        listed,
        [
            ("Bank (business)", "bank.example/business", false),
            ("Bank (personal)", "bank.example", true),
        ]
    );
    // The one chosen is linked, and only that one; the other keeps its password.
    assert_eq!(
        link_into(&mut vault, &offer, 1, false).unwrap(),
        Linked::Linked
    );
    assert_eq!(
        vault.get_item(&ids[0]).unwrap().urls,
        [
            "https://bank.example".to_owned(),
            app_address("com.example.bank", signer)
        ]
    );
    for id in &ids[1..] {
        assert_eq!(vault.get_item(id).unwrap().urls.len(), 1);
    }
    assert_eq!(vault.get_item(&ids[1]).unwrap().password, "other-pw");
    // Every login of the site behind the lock: nothing to offer.
    let mut vault = test_vault();
    let mut bank = ItemData::login("Bank", "me", "pw", "https://bank.example");
    bank.reprompt = true;
    vault.add_item(&bank).unwrap();
    vault.add_item(&bank).unwrap();
    let (_, offer) = save_offering_link(&mut vault, &listed_bank_app(signer), "me", "pw").unwrap();
    assert_eq!(offer, None);
}

#[test]
fn a_login_that_waited_in_the_drop_box_is_offered_its_site_s_login_once_proven() {
    let dir = tempfile::tempdir().unwrap();
    let signer = [1; 32];
    let mut vault = test_vault();
    let site_id = vault
        .add_item(&ItemData::login(
            "Bank",
            "me",
            "site-pw",
            "https://bank.example",
        ))
        .unwrap();
    std::fs::write(
        dir.path().join(prefs::FIRST_VAULT),
        vault.to_bytes().unwrap(),
    )
    .unwrap();
    assert!(dropped_logins(dir.path(), &vault).is_empty(), "made now");
    // Saved while locked from the app its site listed then, and from the app alone.
    assert!(keep_locked(
        dir.path(),
        &listed_bank_app(signer),
        "me",
        "app-pw"
    ));
    let alone = app_with_signers("com.example.bank", vec![signer]);
    assert!(keep_locked(dir.path(), &alone, "you", "your-pw"));
    let waiting = dropped_logins(dir.path(), &vault);
    assert_eq!(waiting.len(), 2);
    assert!(waiting[1].link.is_none(), "no site named: nothing to offer");
    let link = waiting[0].link.clone().expect("the site it named");
    let app_item = vault.add_item(&waiting[0].item).unwrap();
    // The proof is asked again: without the site's word, nothing is offered.
    assert!(!link.proven(&crate::asset_links::NoLinks));
    let lists = Lists {
        site: "bank.example",
        package: "com.example.bank",
        signer,
    };
    assert!(link.proven(&lists));
    let offer = link.offer(&vault, app_item).expect("the site's login");
    assert_eq!(offer.choices.len(), 1);
    assert!(!offer.choices[0].same_password);
    // Not for another item than the app's own login.
    assert_eq!(link.offer(&vault, site_id), None);
    assert_eq!(
        link_into(&mut vault, &offer, 0, true).unwrap(),
        Linked::Linked
    );
    let site = vault.get_item(&site_id).unwrap();
    assert_eq!(site.password, "app-pw");
    assert!(site.urls.contains(&app_address("com.example.bank", signer)));
    assert_ne!(vault.get_item(&app_item).unwrap().trashed_at, 0);
}

/// An app added by package name in the editor (no certificate) is filled only once a login
/// saved from that app, through Android's save prompt, proves its signer.
#[test]
fn an_app_added_in_the_editor_fills_only_after_a_save_proves_its_signer() {
    let package = "com.example.bank";
    let signer = [5; 32];
    let mut vault = test_vault();
    let mut bank = ItemData::login("Bank", "me", "site-pw", "https://bank.example");
    bank.urls
        .push(vault_core::app_address::package_only(package).unwrap());
    let id = vault.add_item(&bank).unwrap();
    let from = app_with_signers(package, vec![signer]);
    assert!(logins_for(&vault, &from).is_empty(), "never filled before");
    assert!(codes_for(&vault, &from, 59).is_empty());
    // Another account's save changes nothing of it.
    assert_eq!(
        save_into(&mut vault, &from, "someone", "pw").unwrap(),
        Kept::Added
    );
    assert!(logins_for(&vault, &from).iter().all(|l| l.title != "Bank"));
    // The account's save (Android's prompt shows the signer) binds it: filled from then on,
    // for that signer only, and the website stays.
    assert_eq!(
        save_into(&mut vault, &from, "me", "site-pw").unwrap(),
        Kept::Replaced
    );
    let bank = vault.get_item(&id).unwrap();
    assert_eq!(
        bank.urls,
        [
            "https://bank.example".to_owned(),
            app_address(package, signer)
        ]
    );
    assert!(logins_for(&vault, &from).iter().any(|l| l.title == "Bank"));
    assert!(
        logins_for(&vault, &app_with_signers(package, vec![[6; 32]])).is_empty(),
        "another signer gets nothing"
    );
}

/// RFC 6238's key ("12345678901234567890" in Base32).
const RFC_KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

#[test]
fn a_code_field_offers_the_current_code_of_the_place_s_logins() {
    let mut vault = test_vault();
    let mut with_code = ItemData::login("Example", "me", "test-pw", "https://example.com");
    with_code.totp = RFC_KEY.into();
    let id = vault.add_item(&with_code).unwrap();
    // A login with no code, one with a counter-based code, one for another site.
    vault
        .add_item(&ItemData::login(
            "No code",
            "me",
            "test-pw",
            "https://example.com",
        ))
        .unwrap();
    let mut counter = ItemData::login("Counter", "me", "test-pw", "https://example.com");
    counter.totp = format!("otpauth://hotp/x?secret={RFC_KEY}&counter=1");
    vault.add_item(&counter).unwrap();
    let mut elsewhere = ItemData::login("Elsewhere", "me", "test-pw", "https://other.example");
    elsewhere.totp = RFC_KEY.into();
    vault.add_item(&elsewhere).unwrap();
    // Kept out of autofill.
    let mut kept_out = ItemData::login("Kept out", "me", "test-pw", "https://example.com");
    kept_out.totp = RFC_KEY.into();
    kept_out.no_browser = true;
    vault.add_item(&kept_out).unwrap();

    let example = site("example.com");
    let codes = codes_for(&vault, &example, 59);
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0].title, "Example");
    // RFC 6238's SHA-1 vector at T = 59: 94287082, six digits.
    assert_eq!(codes[0].code.as_str(), "287082");
    let chosen = code_by_id(&vault, &id.to_hex(), &example, 59).unwrap();
    assert_eq!(chosen.code.as_str(), "287082");
    // Not for another place.
    assert!(code_by_id(&vault, &id.to_hex(), &site("other.example"), 59).is_none());
    assert!(code_by_id(&vault, &id.to_hex(), &app("com.example.app"), 59).is_none());
}

#[test]
fn a_code_behind_the_item_lock_is_not_offered() {
    let mut vault = test_vault();
    vault
        .set_item_guard(false, GuardCheck::Pin, Some("4821"), None)
        .unwrap();
    let mut item = ItemData::login("Guarded", "me", "guarded-pw", "https://example.com");
    item.reprompt = true;
    item.totp = RFC_KEY.into();
    let id = vault.add_item(&item).unwrap();
    let example = site("example.com");
    assert!(codes_for(&vault, &example, 59).is_empty());
    assert!(code_by_id(&vault, &id.to_hex(), &example, 59).is_none());
}

#[test]
fn code_fields_are_told_by_hints_autocomplete_and_names() {
    for hints in [
        "smsOTPCode",
        "2faAppOTPCode",
        "emailOTPCode",
        "one-time-code",
        "x\nOTP",
    ] {
        assert!(is_code_field(hints, "", "", false), "{hints}");
    }
    assert!(is_code_field("", "one-time-code", "", false));
    assert!(is_code_field("", "section-x One-Time-Code", "", false));
    for names in [
        "otp",
        "totpPin",
        "app_2fa_code",
        "Two-factor code",
        "Verification code sent to your phone",
        "Código de verificação",
        "mfa-input",
    ] {
        assert!(is_code_field("", "", names, false), "{names}");
    }
    // "Code" alone counts next to a sign-in only.
    assert!(is_code_field("", "", "code", true));
    assert!(!is_code_field("", "", "code", false));
    assert!(is_code_field("", "", "Security token", true));
    // Other codes never do.
    for names in [
        "zip code",
        "postal_code",
        "promo code",
        "coupon",
        "card security code",
        "cvc",
        "country code",
        "captcha code",
        "card verification code",
    ] {
        assert!(!is_code_field("", "", names, true), "{names}");
    }
    assert!(!is_code_field(
        "username\npassword",
        "current-password",
        "user",
        true
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn a_website_choice_requires_confirmation_for_the_exact_app_and_revision() {
    let mut vault = test_vault();
    let mut item = ItemData::login("Home", "test-user", "test-pw", "https://192.0.2.10");
    let id = vault.add_item(&item).unwrap();
    let app = app("com.example.home");
    let other = app_with_signers("com.example.home", vec![[8; 32]]);
    let mut guarded = item.clone();
    guarded.reprompt = true;
    vault.add_item(&guarded).unwrap();
    assert!(logins_for(&vault, &app).is_empty());
    let choices = website_choices(&vault, &app);
    assert_eq!(choices.len(), 3);
    assert_eq!(choices[1], "https://192.0.2.10");
    assert!(website_choices(&vault, &site("example.test")).is_empty());
    assert!(chosen_website(&vault, &other, &choices[0]).is_none());
    let (_, picked, address) = chosen_website(&vault, &app, &choices[0]).unwrap();
    assert_eq!(picked.username, "test-user");
    assert!(address.starts_with("android://") && address.ends_with("@com.example.home/"));
    assert!(
        logins_for(&vault, &app).is_empty(),
        "one-time use binds nothing"
    );
    item.urls.push(address);
    vault.update_item(&id, &item).unwrap();
    assert!(chosen_website(&vault, &app, &choices[0]).is_none());
    assert_eq!(logins_for(&vault, &app).len(), 1);
    assert!(logins_for(&vault, &other).is_empty());
}
