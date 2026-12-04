//! Off-screen design review of the phone app: renders every screen with Slint's software
//! renderer into PNG files plus an `index.html` gallery. Nothing is shown on screen.
//!
//! ```text
//! cargo run -p vault-mobile --example phone_screens -- [output-dir] [scale]
//! ```
//!
//! Uses a throwaway vault with fake data in a temporary folder. The vault's Secret Key is put
//! in the OS credential store during the run and removed at the end.

use std::{cell::Cell, path::PathBuf, rc::Rc, time::Duration};

use slint::{
    ComponentHandle, Model, PhysicalSize, PlatformError, Rgb8Pixel,
    platform::{
        Platform, WindowAdapter, WindowEvent,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    },
};
use vault_mobile::{
    Controller, NoSystem, PromptWords, System,
    ui::{PhoneWindow, Place, Secrets, Theme},
};

const WIDTH: u32 = 390;
const HEIGHT: u32 = 844;
const PASSWORD: &str = "phone demo passphrase";

thread_local! {
    static CLOCK: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

/// A phone with a screen lock, for the shots of every use asking: its check passes when the
/// example answers for it (`Controller::person_checked`).
struct AskingPhone;

impl System for AskingPhone {
    fn checks_person(&self) -> Option<bool> {
        Some(true)
    }

    fn check_person(&self, _: &PromptWords) -> Result<(), String> {
        Ok(())
    }
}

struct OffscreenPlatform {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for OffscreenPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.window.clone())
    }

    fn duration_since_start(&self) -> Duration {
        CLOCK.with(Cell::get)
    }
}

/// Lets time pass so animations (the marker stroke) settle.
fn advance(millis: u64) {
    for _ in 0..(millis / 20).max(1) {
        CLOCK.with(|clock| clock.set(clock.get() + Duration::from_millis(20)));
        slint::platform::update_timers_and_animations();
    }
}

struct Camera {
    window: Rc<MinimalSoftwareWindow>,
    dir: PathBuf,
    shots: Vec<(String, String)>,
}

impl Camera {
    fn shot(&mut self, name: &str, caption: &str) {
        advance(400);
        self.window.request_redraw();
        let size = self.window.size();
        let (width, height) = (size.width as usize, size.height as usize);
        let mut buffer = vec![Rgb8Pixel::default(); width * height];
        self.window.draw_if_needed(|renderer| {
            renderer.render(&mut buffer, width);
        });
        let image = image::RgbImage::from_fn(size.width, size.height, |x, y| {
            let pixel = buffer[y as usize * width + x as usize];
            image::Rgb([pixel.r, pixel.g, pixel.b])
        });
        let file = format!("{:02}-{name}.png", self.shots.len() + 1);
        image.save(self.dir.join(&file)).expect("write PNG");
        println!("  {file}");
        self.shots.push((file, caption.to_owned()));
    }

    /// A finger drag from (x, `from_y`) to (x, `to_y`) in logical pixels, in small steps, as a
    /// phone sends it: scrolls what is under it.
    fn drag(&self, from_y: f32, to_y: f32) {
        let scale = self.window.scale_factor();
        let at = |y: f32| slint::LogicalPosition::new(WIDTH as f32 / 2.0, y);
        let _ = scale;
        self.window.dispatch_event(WindowEvent::PointerPressed {
            position: at(from_y),
            button: slint::platform::PointerEventButton::Left,
        });
        let steps = 12;
        for step in 1..=steps {
            let y = from_y + (to_y - from_y) * step as f32 / steps as f32;
            advance(16);
            self.window
                .dispatch_event(WindowEvent::PointerMoved { position: at(y) });
        }
        self.window.dispatch_event(WindowEvent::PointerReleased {
            position: at(to_y),
            button: slint::platform::PointerEventButton::Left,
        });
        advance(1200);
    }

    /// Scrolls the page to its end (several drags) and takes a shot at the phone's height.
    fn shot_scrolled(&mut self, name: &str, caption: &str) {
        for _ in 0..14 {
            self.drag(700.0, 140.0);
        }
        self.shot(name, caption);
    }

    /// Scrolls the page down `drags` times and takes a shot.
    fn shot_down(&mut self, name: &str, caption: &str, drags: usize) {
        for _ in 0..drags {
            self.drag(700.0, 260.0);
        }
        self.shot(name, caption);
    }

    fn write_gallery(&self) {
        let mut html = String::from(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <title>Vault phone screens</title><style>\
             body{margin:0;padding:24px 16px;background:#d9dee4;font:15px/1.5 Bahnschrift,'Segoe UI',sans-serif;color:#1f2a3d}\
             h1{font-weight:300;font-size:30px;margin:0 0 4px}p.lead{color:#677385;margin:0 0 28px}\
             main{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:28px 20px}\
             figure{margin:0}img{width:100%;height:auto;display:block;border:1px solid #b9c2cc;border-radius:18px}\
             figcaption{padding:8px 2px;color:#40506a}</style></head><body>\
             <h1>Vault on a phone: screen review</h1>\
             <p class=\"lead\">Rendered off-screen with Slint's software renderer. Fake data only.</p><main>",
        );
        for (file, caption) in &self.shots {
            html.push_str(&format!(
                "<figure><img src=\"{file}\" alt=\"{caption}\" loading=\"lazy\"><figcaption>{caption}</figcaption></figure>"
            ));
        }
        html.push_str("</main></body></html>");
        std::fs::write(self.dir.join("index.html"), html).expect("write gallery");
    }
}

/// Two vaults for the vault chooser, each with its icon as last seen on the phone (demo names
/// and places only).
fn demo_vaults(first_open: bool) -> slint::ModelRc<vault_mobile::ui::VaultRow> {
    slint::ModelRc::new(slint::VecModel::from(vec![
        vault_mobile::ui::VaultRow {
            icon: "".into(),
            icon_color: 0,
            icon_bg: 0,
            name: "Personal".into(),
            initial: "P".into(),
            tint: slint::Color::from_rgb_u8(0x3D, 0x6F, 0xD6),
            place: "vault.example-net.ts.net".into(),
            open: first_open,
        },
        vault_mobile::ui::VaultRow {
            icon: "briefcase".into(),
            icon_color: 0,
            icon_bg: 3,
            name: "Work".into(),
            initial: "W".into(),
            tint: slint::Color::from_rgb_u8(0xC0, 0x4A, 0x84),
            place: "".into(),
            open: false,
        },
    ]))
}

fn type_secret(app: &PhoneWindow, field: i32, text: &str) {
    app.global::<Secrets>().invoke_clear(field);
    app.global::<Secrets>().invoke_insert(field, text.into());
}

/// Saves one demo login through the editor, as a person would.
fn add_login(app: &PhoneWindow, title: &str, user: &str, password: &str, site: &str, totp: &str) {
    app.invoke_new_item();
    app.set_ed_kind(0);
    app.set_ed_title(title.into());
    app.set_ed_username(user.into());
    app.set_ed_website(site.into());
    type_secret(app, 15, totp);
    type_secret(app, 3, password);
    app.invoke_save_item();
    app.invoke_close_item();
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(
        args.next()
            .unwrap_or_else(|| "target/phone-screens".to_owned()),
    );
    let scale: f32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(2.0);
    std::fs::create_dir_all(&dir).expect("create the output folder");

    let home = tempfile::tempdir().expect("temporary folder");
    // SAFETY: set before any other thread exists; the app reads it for its data folder.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("VAULT_HOME", home.path());
    }
    // The demo's Secret Key goes under a stand-in for the TPM: no key is made in the chip.
    vault_platform::secret_store::use_key_wrapper(Some(std::sync::Arc::new(
        vault_platform::secret_store::MemoryChip::default(),
    )));

    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(OffscreenPlatform {
        window: window.clone(),
    }))
    .expect("set the off-screen platform");
    window.set_size(PhysicalSize::new(
        (WIDTH as f32 * scale) as u32,
        (HEIGHT as f32 * scale) as u32,
    ));
    window.dispatch_event(WindowEvent::ScaleFactorChanged {
        scale_factor: scale,
    });

    // The vault as the desktop app would have made it, in a file to bring to the phone.
    let key = vault_core::SecretKey::generate().expect("a Secret Key");
    let mut made = vault_core::Vault::create(
        PASSWORD,
        &key,
        None,
        vault_core::KdfParams::minimum().expect("parameters"),
    )
    .expect("a demo vault");
    let mut settings = made.settings().clone();
    settings.name = "Personal".into();
    made.set_settings(settings).expect("a name");
    let from_computer = home.path().join("from-the-computer.vault");
    std::fs::write(&from_computer, made.to_bytes().expect("bytes")).expect("write the file");
    drop(made);

    let app = PhoneWindow::new().expect("create the window");
    app.show().expect("show the window");
    let path = home.path().join("phone").join("vault.vault");
    let controller = Controller::start(&app, path.clone(), true);
    // English, unless VAULT_LANG says otherwise (`VAULT_LANG=pt-BR` for the Portuguese screens),
    // whatever this computer's language is.
    let language = std::env::var("VAULT_LANG").unwrap_or_else(|_| "en".to_owned());
    app.invoke_language_changed(vault_mobile::i18n::choice_of(&language).max(1));
    let mut camera = Camera {
        window,
        dir,
        shots: Vec::new(),
    };

    camera.shot(
        "start",
        "No vault on this phone yet: the server's invite, or the file",
    );
    app.set_can_pick_file(false);
    camera.shot(
        "start-browser",
        "In a browser (no file picker): the server's invite",
    );
    app.set_can_pick_file(true);
    controller.bring_vault(b"a photo, not a vault".to_vec());
    camera.shot("start-wrong", "A file that isn't a vault, in words");
    controller.bring_vault_file(&from_computer);
    type_secret(&app, 1, &key.to_display_string());
    type_secret(&app, 0, PASSWORD);
    camera.shot("first-unlock", "The first time: the Secret Key, once");
    // Its eye: the key as the kit prints it, two groups to a line.
    app.global::<Secrets>().invoke_toggle_shown(1);
    camera.shot(
        "first-unlock-key-shown",
        "The Secret Key shown, box by box as on the kit",
    );
    app.global::<Secrets>().invoke_toggle_shown(1);
    // On Android: no file picker yet, and the app's own keyboard for the secret fields.
    app.set_can_pick_file(false);
    app.set_drawn_keyboard(true);
    app.global::<Secrets>().set_focused(0);
    camera.shot(
        "first-unlock-keyboard",
        "On Android: the app's own keyboard types the master password",
    );
    app.global::<Secrets>().set_focused(-1);
    app.set_drawn_keyboard(false);
    app.set_can_pick_file(true);
    app.set_error_code(1);
    app.set_locked_idle(5);
    camera.shot(
        "unlock-after-idle",
        "Locked by itself: the unlock screen says after how long",
    );
    app.set_locked_idle(0);
    app.set_unlock_failed(6);
    app.set_unlock_wait(83);
    camera.shot(
        "unlock-wait",
        "Six failed tries in a row: the next one waits, counted down",
    );
    app.set_unlock_wait(0);
    app.set_unlock_failed(0);
    app.set_error_code(0);
    app.invoke_unlock();
    camera.shot("empty", "An empty vault");
    app.set_notice_code(28);
    app.set_notice_count(3);
    app.set_notice_arg("2026-11-26 14:02".into());
    camera.shot(
        "failed-unlocks",
        "Opened after failed tries: how many, and since when, said once",
    );
    app.set_notice_code(0);

    add_login(
        &app,
        "GitHub",
        "octocat",
        "gh-demo-Passw0rd!",
        "github.com",
        "JBSWY3DPEHPK3PXP",
    );
    add_login(
        &app,
        "Mail",
        "me@example.com",
        "mail-demo-Passw0rd!",
        "mail.example.com",
        "GEZDGNBVGY3TQOJQ",
    );
    add_login(
        &app,
        "Bank",
        "0001-2345",
        "bank-demo-Passw0rd!",
        "bank.example",
        "",
    );
    add_login(
        &app,
        "Forum",
        "nightowl",
        "forum-demo-Passw0rd!",
        "forum.example",
        "",
    );
    add_login(
        &app,
        "Streaming",
        "me@example.com",
        "tv-demo-Passw0rd!",
        "tv.example",
        "",
    );
    app.invoke_new_item();
    app.set_ed_kind(2);
    app.set_ed_title("Wi-Fi at home".into());
    app.set_ed_notes("Network: demo-net\nRouter page: 192.0.2.1\n\nGuests:\n- the same network, password on the fridge".into());
    app.invoke_save_item();
    app.invoke_close_item();
    app.invoke_open_item(1);
    app.invoke_toggle_favorite();
    app.invoke_close_item();
    advance(4000);

    camera.shot("vault", "The vault: search, filters, the list");
    app.set_folders_open(true);
    camera.shot(
        "vault-no-folders",
        "No folders yet: the list offers the first one",
    );
    app.set_folders_open(false);
    app.set_search("ex".into());
    app.invoke_search_changed("ex".into());
    camera.shot("search", "Searching");
    app.set_search("".into());
    app.invoke_search_changed("".into());

    app.set_notice_code(0);
    app.set_lock_in(14);
    camera.shot(
        "lock-countdown",
        "The last 30 seconds before the vault locks by itself",
    );
    app.set_lock_in(0);
    app.invoke_open_item(2);
    camera.shot("item", "One login: every field, a tap copies");
    app.invoke_toggle_password();
    camera.shot("item-shown", "The password, while asked for");
    app.invoke_copy(1);
    camera.shot("item-copied", "Copied: said just above the bottom");
    // The notice goes after a few seconds of real time; the other shots go without it.
    app.set_notice_code(0);
    advance(4000);
    // Every use asks; on a phone with no screen lock, the item PIN stands in, for one use.
    app.set_use_check(2);
    app.set_use_what(2);
    app.invoke_ask(20);
    camera.shot(
        "item-use-pin",
        "Every use asks: the item PIN, on a phone with no screen lock",
    );
    app.set_confirming(0);
    app.invoke_sheet_closed(20);
    // Secrets behind the item lock ("Lock every secret", set in Settings with a PIN): the item
    // shows, its secrets masked, and the eye or a copy asks first (the fingerprint where it
    // opens the lock, else the PIN).
    let item_lock = |check: i32, all: bool, pin: &str| {
        app.set_guard_check(check);
        app.set_guard_all(all);
        app.set_guard_whole(false);
        app.set_guard_bio(false);
        app.invoke_ask(24);
        type_secret(&app, 10, PASSWORD);
        type_secret(&app, 18, pin);
        type_secret(&app, 19, pin);
        app.invoke_confirmed(24);
        assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
        app.set_notice_code(0);
    };
    app.invoke_close_item();
    item_lock(1, true, "482193");
    app.invoke_open_item(2);
    camera.shot(
        "item-secrets-locked",
        "Secrets behind the item lock: the item shows, its secrets masked",
    );
    app.invoke_toggle_password();
    camera.shot(
        "item-secrets-pin",
        "Its eye, without the fingerprint for the lock: the item PIN first",
    );
    app.set_confirming(0);
    app.invoke_sheet_closed(20);
    app.invoke_close_item();
    item_lock(0, false, "");
    // A secure note, its text waiting for its button while every use asks (on a phone, the
    // fingerprint or screen lock is asked first).
    let note = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "Wi-Fi at home")
        .unwrap();
    app.invoke_open_item(i32::try_from(note).unwrap());
    camera.shot(
        "item-note",
        "A note as typed: its lines and blank lines kept, selectable, a Copy button",
    );
    app.set_d_note_waits(true);
    app.set_d_notes("".into());
    camera.shot(
        "item-note-waits",
        "Every use asks: a secure note shows once asked for",
    );
    app.invoke_close_item();
    // On a phone with a screen lock: a one-time code is dots until its eye, and shown only
    // until it runs out.
    controller.set_system(Rc::new(AskingPhone));
    app.invoke_open_item(2);
    camera.shot(
        "item-code-hidden",
        "Every use asks: the one-time code waits for its eye",
    );
    app.invoke_toggle_code();
    controller.person_checked(Ok(()));
    camera.shot(
        "item-code-shown",
        "After the fingerprint: shown until that code runs out",
    );
    app.invoke_close_item();
    app.set_place(Place::Codes);
    camera.shot("codes-hidden", "Codes: each one dots, with its own eye");
    app.invoke_toggle_code_at(0);
    controller.person_checked(Ok(()));
    camera.shot(
        "codes-one-shown",
        "Codes: the one asked for, shown until it runs out",
    );
    app.set_place(Place::Items);
    controller.set_system(Rc::new(NoSystem));
    app.invoke_open_item(2);
    app.invoke_edit_item();
    camera.shot("editor", "Editing a login");
    app.invoke_ask(10);
    camera.shot("editor-ask", "Make a strong one: asked first");
    app.set_ed_similar_title("GitHub".into());
    app.invoke_ask(25);
    camera.shot(
        "editor-duplicate",
        "A new login like one already saved: asked before a second copy",
    );
    app.set_confirming(0);
    app.invoke_ask(10);
    app.invoke_confirmed(10);
    camera.shot(
        "editor-generator",
        "The generator, for the login: Use brings it back",
    );
    app.invoke_gen_use();
    camera.shot(
        "editor-generated",
        "A strong password made in the generator",
    );
    camera.shot_scrolled(
        "editor-end",
        "The editor's end: folder, icon, favourite, delete",
    );
    app.set_ed_glyph("bank".into());
    app.set_ed_glyph_color(0);
    app.set_ed_glyph_bg(0);
    app.set_ed_icons_open(true);
    camera.shot_scrolled(
        "editor-icons",
        "Choose: a line icon in its own colours, or colours chosen",
    );
    app.set_ed_glyph_bg(1);
    camera.shot_scrolled("editor-icons-tile", "The same icon on a blue tile");
    app.set_ed_icons_open(false);
    app.invoke_cancel_edit();

    // An Android app that uses the login: added by package name, its own row.
    app.invoke_open_item(2);
    app.invoke_edit_item();
    app.set_ed_new_app("com.example.mail".into());
    app.invoke_ed_add_app();
    // Back to the editor's top, where the sign-in is.
    for _ in 0..14 {
        camera.drag(140.0, 700.0);
    }
    camera.shot(
        "editor-app",
        "An Android app added to the login by package name",
    );
    app.invoke_save_item();
    app.invoke_open_item(2);
    camera.shot(
        "item-app",
        "The login's Android app: its own row, not a website",
    );
    app.invoke_close_item();
    app.set_search("app:".into());
    app.invoke_search_changed("app:".into());
    camera.shot("search-app", "app: lists the logins Android apps use");
    app.set_search("".into());
    app.invoke_search_changed("".into());

    // An app's login that waited in the drop box, offered its site's logins after the unlock.
    let choice = |title: &str, website: &str, same: bool| vault_mobile::ui::LinkChoiceRow {
        title: title.into(),
        username: "test.person@example.com".into(),
        website: website.into(),
        same,
    };
    app.set_link_site("bank.example".into());
    app.set_link_app("com.example.bank".into());
    app.set_link_choices(slint::ModelRc::new(slint::VecModel::from(vec![choice(
        "Bank",
        "bank.example",
        true,
    )])));
    app.set_link_chosen(0);
    app.set_link_shown(true);
    camera.shot(
        "link-sheet",
        "After the unlock: link the app that saved a login to its site's login?",
    );
    app.set_link_choices(slint::ModelRc::new(slint::VecModel::from(vec![
        choice("Bank business", "bank.example/business", false),
        choice("Bank personal", "bank.example", true),
    ])));
    app.set_link_chosen(0);
    camera.shot(
        "link-sheet-choose",
        "Several logins of the site: the person picks one (another password: Link and update)",
    );
    app.set_link_shown(false);
    app.set_link_chosen(-1);
    app.invoke_close_item();

    // ---- each kind's page and editor (M11 U20) ----
    // A card.
    app.invoke_new_item();
    app.set_ed_kind(1);
    app.invoke_ed_kind_changed();
    app.set_ed_title("Visa ending 4242".into());
    app.set_ed_username("ALEX DEMO".into());
    app.set_ed_card_number("4242 4242 4242 4242".into());
    app.invoke_ed_card_number_edited("4242 4242 4242 4242".into());
    app.set_ed_card_expiry("08/29".into());
    app.set_ed_card_code("123".into());
    type_secret(&app, 3, "4321");
    camera.shot(
        "editor-card",
        "A new card: number with its network, expiry, CVV and PIN",
    );
    app.invoke_save_item();
    camera.shot("item-card", "A card: drawn as one, then its rows");
    app.invoke_toggle_card_code();
    camera.shot(
        "item-card-code",
        "A card's security code shown with its own eye: the card turns to its back",
    );
    app.invoke_toggle_card_code();
    app.invoke_edit_item();
    camera.shot_scrolled("editor-card-end", "A card's editor: notes and its options");
    app.invoke_cancel_edit();
    app.invoke_close_item();

    // An identity, Brazilian documents.
    app.invoke_new_item();
    app.set_ed_kind(5);
    app.invoke_ed_kind_changed();
    app.set_ed_title("Me".into());
    app.set_ed_username("Alex Demo da Silva".into());
    for (index, text) in [
        (1, "14/03/1990"),
        (2, "Brazilian"),
        (3, "Campinas, SP"),
        (4, "Maria Demo"),
        (8, "SSP"),
        (9, "SP"),
        (10, "02/05/2015"),
        (21, "alex@example.com"),
        (22, "(11) 90000-0000"),
        (24, "01310-100"),
        (25, "Avenida Paulista"),
        (26, "1000"),
        (27, "Apt 52"),
        (28, "Bela Vista"),
        (29, "São Paulo"),
        (30, "SP"),
        (31, "Brazil"),
    ] {
        app.invoke_ed_id_edited(index, text.into());
    }
    app.invoke_ed_id_hidden_edit(6, false);
    type_secret(&app, 16, "123.456.789-09");
    app.invoke_ed_id_hidden_edit(7, false);
    type_secret(&app, 16, "12.345.678-9");
    camera.shot(
        "editor-identity",
        "A new identity: whose documents, the person",
    );
    camera.shot_down(
        "editor-identity-documents",
        "An identity's documents: numbers hidden",
        2,
    );
    camera.shot_down(
        "editor-identity-address",
        "Its address: the CEP fills in the rest",
        3,
    );
    camera.shot_scrolled("editor-identity-end", "Work and notes, its options, Save");
    app.invoke_save_item();
    camera.shot(
        "item-identity-locked",
        "An identity waits for fresh verification",
    );
    app.invoke_request_item_access();
    type_secret(&app, 2, PASSWORD);
    app.invoke_unlock_item();
    camera.shot(
        "item-identity",
        "An identity: person and documents after verification",
    );
    camera.shot_scrolled("item-identity-end", "Contact, and the address in one block");
    app.invoke_close_item();

    // A bank account: its holder, the IBAN and account number hidden, the Pix key.
    app.invoke_new_item();
    app.set_ed_kind(6);
    app.invoke_ed_kind_changed();
    app.set_ed_title("Main account".into());
    app.set_ed_username("Alex Demo da Silva".into());
    for (index, text) in [(0, "341"), (2, "0001-9"), (3, "12345-6"), (4, "Checking")] {
        app.invoke_ed_id_edited(index, text.into());
    }
    app.invoke_ed_id_edited(5, "529.982.247-25".into());
    app.set_ed_pix_keys("alex@example.com\n+55 11 90000-0000".into());
    type_secret(&app, 3, "demo-bank-pass");
    camera.shot(
        "editor-bank",
        "A new bank account: holder, bank from its code, agência, conta, CPF",
    );
    camera.shot_scrolled("editor-bank-end", "Type, Pix keys, passwords");
    app.invoke_save_item();
    app.invoke_request_item_access();
    type_secret(&app, 2, PASSWORD);
    app.invoke_unlock_item();
    // The vault's card linked to it from its page.
    app.invoke_bank_link_search("".into());
    app.invoke_bank_card_link(0);
    camera.shot("item-bank", "A bank account: its rows in groups");
    camera.shot_scrolled("item-bank-end", "Its Pix keys, then its cards");
    app.invoke_close_item();

    // An SSH key with where it connects.
    app.invoke_new_item();
    app.set_ed_kind(4);
    app.invoke_ed_kind_changed();
    app.set_ed_title("Home server".into());
    app.set_ed_username("root".into());
    app.set_ed_ssh_host("192.168.100.1".into());
    app.set_ed_ssh_port("22".into());
    app.invoke_ed_ssh_generate();
    // On Android the system makes RSA keys too.
    app.set_can_make_rsa(true);
    camera.shot("editor-ssh", "An SSH key: where it connects, then the key");
    camera.shot_scrolled(
        "editor-ssh-end",
        "The key: its private half hidden, its public half",
    );
    app.invoke_save_item();
    camera.shot(
        "item-ssh",
        "An SSH key: the command, the public key, the private one asked",
    );
    app.invoke_close_item();

    // A note (found again: the list grew since).
    let note = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "Wi-Fi at home")
        .unwrap();
    app.invoke_open_item(i32::try_from(note).unwrap());
    app.invoke_edit_item();
    // Extra fields (M11 U23): a plain one and a hidden one, then the question before showing
    // the hidden one in clear.
    app.invoke_ed_field_add();
    app.invoke_ed_field_renamed(0, "Router".into());
    app.invoke_ed_id_edited(0, "Living room".into());
    app.invoke_ed_field_add();
    app.invoke_ed_field_renamed(1, "Admin PIN".into());
    app.invoke_ed_field_hidden(1, true);
    app.invoke_ed_id_hidden_edit(1, false);
    type_secret(&app, 16, "0000");
    app.global::<Secrets>().set_focused(-1);
    app.set_notice_code(0);
    camera.shot("editor-note", "A note's editor");
    camera.drag(700.0, 260.0);
    camera.shot(
        "editor-fields",
        "Extra fields: a name and a value, a hidden one as dots",
    );
    app.invoke_ed_field_hidden(1, false);
    camera.shot(
        "editor-field-unhide",
        "Showing a hidden field in clear: asked first, then the phone's check",
    );
    app.invoke_sheet_closed(251);
    app.set_confirming(0);
    app.invoke_cancel_edit();
    app.invoke_close_item();

    // A code on its own, then linked to a login (a phone with the code scanner).
    app.set_can_scan(true);
    app.invoke_new_code();
    type_secret(
        &app,
        15,
        "otpauth://totp/Discord:me%40example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Discord",
    );
    camera.shot(
        "editor-code",
        "A new code: its setup key first, the live code",
    );
    app.invoke_save_item();
    camera.shot(
        "item-code-only",
        "A code with no login: its code to tap, its setup key",
    );
    app.invoke_link_from_page();
    camera.shot_scrolled(
        "editor-code-link",
        "Linking it: pick the login it signs in to",
    );
    app.invoke_cancel_edit();
    app.invoke_close_item();

    app.invoke_new_item();
    camera.shot("new", "A new login or note");
    app.invoke_save_item();
    camera.shot("new-error", "What is missing, in words");
    app.invoke_cancel_edit();

    app.set_place(Place::Codes);
    camera.shot("codes", "One-time codes with their countdown and seconds");
    app.set_place(Place::Generator);
    app.invoke_gen_changed();
    camera.shot("generator", "The generator: characters");
    app.set_gen_mode(1);
    app.invoke_gen_changed();
    camera.shot("generator-words", "The generator: words");
    app.set_gen_mode(0);
    app.invoke_gen_changed();
    app.invoke_gen_copy();
    app.set_notice_code(0);
    camera.shot_scrolled(
        "generator-history",
        "The generator's history: copied or used, masked",
    );
    // "Check this password" on a login (demo values: no breach service is asked here).
    app.set_place(Place::Items);
    app.invoke_open_item(2);
    app.set_d_checked(true);
    app.set_d_bits(38);
    app.set_d_crack_unit(2);
    app.set_d_crack_amount(3);
    app.set_d_weakness(3);
    app.set_d_leak(12_345);
    app.set_d_leak_count("12,345".into());
    camera.shot(
        "item-checked",
        "Check this password: its strength and the leak check",
    );
    app.invoke_close_item();
    // The vault chooser on the vault's name.
    app.set_vaults(demo_vaults(true));
    app.set_vault_current(0);
    app.set_choosing_vault(true);
    camera.shot("vault-chooser", "The vault's name opens the vault chooser");
    app.set_choosing_vault(false);

    app.set_place(Place::Settings);
    app.set_settings_section(-1);
    app.set_autofill_available(true);
    camera.shot("settings", "Settings: the groups");
    let tall = |camera: &mut Camera, factor: f32| {
        camera.window.set_size(PhysicalSize::new(
            (WIDTH as f32 * scale) as u32,
            (HEIGHT as f32 * scale * factor) as u32,
        ));
    };
    app.set_bio_available(true);
    app.set_bio_on(true);
    app.set_ask_each_use(true);
    app.set_ask_each_use_state(0);
    app.set_settings_section(0);
    let line =
        |kind, at: &str, site: &str, title: &str, detail: &str| vault_mobile::ui::SecurityLine {
            kind,
            at: at.into(),
            site: site.into(),
            title: title.into(),
            detail: detail.into(),
            source: match kind {
                3..=5 => 1,
                10 | 11 => 3,
                16 | 17 => 2,
                _ => 0,
            },
            place: if kind == 0 {
                "".into()
            } else {
                "DEMO-PC · 192.168.0.10".into()
            },
        };
    app.set_security_log(slint::ModelRc::new(slint::VecModel::from(vec![
        line(16, "2026-11-27 21:14", "github.com", "GitHub", "login"),
        line(2, "2026-11-27 21:12", "", "", "password"),
        line(1, "2026-11-27 08:03", "", "", "device"),
    ])));
    app.set_security_log_pages(2);
    app.set_check_lasts(1);
    app.set_guard_check(1);
    app.set_guard_current_check(1);
    app.set_guard_all(true);
    app.set_guard_bio(true);
    tall(&mut camera, 3.0);
    camera.shot(
        "settings-security",
        "Security: fingerprint, the item lock, every use asks, locking, screenshots, clipboard",
    );
    app.set_ask_each_use_state(1);
    camera.shot(
        "settings-security-no-lock",
        "Security on a phone with no screen lock: the item PIN asks instead",
    );
    app.set_ask_each_use_state(0);
    app.set_can_remove_after(true);
    tall(&mut camera, 2.1);
    camera.shot(
        "settings-security-synced",
        "Security for a vault that syncs: removing this phone's copy after 10 failed tries",
    );
    app.set_can_remove_after(false);
    // A full page of the log (ten lines, two lines of detail each) and the pages under it.
    let full: Vec<_> = (0..10)
        .map(|i| {
            if i % 3 == 0 {
                line(16, "2026-11-27 21:14", "github.com", "GitHub", "login")
            } else {
                line(1, "2026-11-27 08:03", "", "", "device")
            }
        })
        .collect();
    app.set_security_log(slint::ModelRc::new(slint::VecModel::from(full)));
    app.set_security_log_pages(3);
    app.set_security_log_page(1);
    tall(&mut camera, 1.0);
    camera.shot_scrolled(
        "settings-security-log-pages",
        "A full page of the security log, scrolled to its end: ‹ Newer, the page, Older ›",
    );
    // Back to the top, with the three lines the other shots show.
    for _ in 0..14 {
        camera.drag(140.0, 700.0);
    }
    app.set_security_log(slint::ModelRc::new(slint::VecModel::from(vec![
        line(16, "2026-11-27 21:14", "github.com", "GitHub", "login"),
        line(2, "2026-11-27 21:12", "", "", "password"),
        line(1, "2026-11-27 08:03", "", "", "device"),
    ])));
    app.set_security_log_pages(2);
    app.set_security_log_page(0);
    app.set_can_remove_after(true);
    app.invoke_ask(21);
    camera.shot(
        "settings-remove-after",
        "Turning it on: exactly what goes, the master password asked",
    );
    app.set_confirming(0);
    app.set_can_remove_after(false);
    app.invoke_ask(12);
    camera.shot(
        "settings-password",
        "Security: changing the master password, in the sheet",
    );
    app.set_pw_place(1);
    app.set_pw_warning(1);
    camera.shot(
        "settings-password-easy",
        "An easy new master password: why, six random words offered, keeping it allowed",
    );
    app.set_pw_place(0);
    app.set_pw_warning(0);
    app.set_error_code(13);
    camera.shot(
        "settings-password-wrong",
        "The sheet stays open and says what went wrong",
    );
    app.set_error_code(0);
    app.set_confirming(0);
    app.set_settings_section(1);
    tall(&mut camera, 1.0);
    camera.shot("settings-autofill", "Autofill: Android's service");
    app.set_settings_section(2);
    app.set_vault_size("24 KB".into());
    tall(&mut camera, 1.6);
    camera.shot(
        "settings-vaults",
        "Vault: this one, the others, adding and removing",
    );
    tall(&mut camera, 1.0);
    camera.shot_scrolled(
        "settings-vaults-end",
        "Vaults, at the phone's height, scrolled to the end",
    );
    app.set_settings_section(3);
    app.set_backup_confirmed("vault-backup-2026-11-21.vault · 24 KB · 2026-11-21 14:03 UTC".into());
    app.set_import_added(12);
    app.set_import_skipped(3);
    tall(&mut camera, 1.6);
    camera.shot(
        "settings-import",
        "Import and export: copies, another manager's export",
    );
    app.set_import_added(-1);
    tall(&mut camera, 1.0);
    app.invoke_ask(7);
    camera.shot(
        "settings-export-protected",
        "A protected export: the master password, then the export's own, in the sheet",
    );
    app.set_error_code(46);
    camera.shot(
        "settings-export-weak",
        "A protected export's password too easy to guess: refused, a passphrase offered",
    );
    app.set_error_code(0);
    app.set_confirming(0);
    app.set_import_name("vault-export.vaultx".into());
    app.invoke_ask(11);
    camera.shot(
        "settings-import-password",
        "A file with a password: asked for when it is chosen",
    );
    app.set_confirming(0);
    app.set_import_name("".into());
    app.set_settings_section(4);
    tall(&mut camera, 1.0);
    camera.shot("settings-sync-off", "Sync: off, an invite line to paste");
    // Joined (demo values only: no server is reached here).
    app.set_sync_place("https://vault.example-net.ts.net".into());
    app.set_sync_minutes(2);
    app.set_sync_state(1);
    app.set_sync_copies(3);
    app.set_sync_total("72 KB".into());
    app.set_sync_own("24 KB".into());
    app.set_sync_devices(slint::ModelRc::new(slint::VecModel::from(vec![
        vault_mobile::ui::DeviceRow {
            name: "Phone".into(),
            added: "2026-11-20".into(),
            own: true,
            away: false,
            ..Default::default()
        },
        vault_mobile::ui::DeviceRow {
            name: "Desktop".into(),
            added: "2026-11-02".into(),
            own: false,
            away: false,
            problem: "this copy is older than one already seen from that device".into(),
            problem_at: "2026-11-27 09:42".into(),
            refused: true,
        },
        vault_mobile::ui::DeviceRow {
            name: "Laptop".into(),
            added: "2026-11-12".into(),
            own: false,
            away: true,
            ..Default::default()
        },
    ])));
    app.set_sync_pinned(true);
    tall(&mut camera, 1.0);
    camera.shot(
        "settings-synced",
        "Sync: how it stands, the devices, the server",
    );
    camera.shot_scrolled(
        "settings-synced-end",
        "Sync, at the phone's height, scrolled to the end",
    );
    app.set_sync_explained(true);
    tall(&mut camera, 2.2);
    camera.shot(
        "settings-synced-whole",
        "Sync: the whole page, how it works open",
    );
    app.set_sync_explained(false);
    app.set_sync_backup_form(true);
    app.set_sync_backup_address("https://backup.example-net.ts.net".into());
    app.set_sync_backup_pin("ab".repeat(32).into());
    app.set_sync_backup_invite("12".repeat(16).into());
    tall(&mut camera, 2.2);
    camera.shot(
        "settings-sync-backup-form",
        "Review the backup server invitation",
    );
    app.invoke_sync_close_backup_form();
    app.set_sync_removing(2);
    tall(&mut camera, 1.0);
    app.invoke_ask(3);
    camera.shot("settings-device-remove", "Removing a device, asked first");
    app.set_confirming(0);
    app.set_sync_removing(-1);
    // The vault key renewed on the computer: its new Secret Key is asked once.
    app.set_sync_key_renewed(true);
    app.set_sync_key_behind(1);
    camera.shot(
        "settings-sync-renewed",
        "Sync: the vault key was renewed on another device",
    );
    app.invoke_ask(19);
    camera.shot(
        "settings-sync-take-key",
        "Sync: the new Secret Key and the master password",
    );
    app.set_confirming(0);
    app.set_sync_key_renewed(false);
    app.set_sync_key_behind(0);
    app.set_sync_state(3);
    app.set_sync_detail("the sync server can't be reached".into());
    tall(&mut camera, 1.0);
    camera.shot("settings-sync-failed", "Sync: the server can't be reached");
    app.set_sync_place("".into());
    app.set_sync_state(0);
    app.set_sync_detail("".into());
    app.set_sync_copies(0);
    app.set_settings_section(5);
    camera.shot(
        "settings-appearance",
        "Appearance: theme, language, background, icons",
    );
    app.set_updates_available(true);
    app.set_update_checks(true);
    app.set_update_state(3);
    app.set_update_version("0.5.0".into());
    app.set_settings_section(6);
    camera.shot(
        "settings-about",
        "About and updates: the version, updates from GitHub, what changed",
    );
    app.set_settings_section(-1);
    app.set_update_source(1);
    app.set_update_servers(false);
    app.set_update_state(0);
    app.set_settings_section(6);
    camera.shot(
        "settings-about-server",
        "Updates from the vault server, which this vault doesn't sync through",
    );
    app.set_settings_section(-1);
    app.set_update_source(0);
    app.set_updates_available(false);
    app.set_update_state(0);
    app.set_settings_section(7);
    app.invoke_health_opened();
    camera.shot(
        "settings-health",
        "Password health: what needs a look, and why",
    );
    app.set_password_check_open(true);
    type_secret(&app, 17, "password123");
    let mut check = app.get_password_check_result();
    check.leak = vault_mobile::ui::PasswordLeak::Found;
    check.count = 125;
    app.set_password_check_result(check);
    camera.shot(
        "settings-health-one-password",
        "Password health: a check of one unsaved password",
    );
    app.invoke_hide_password_check();
    app.set_leaks_cached(120);
    app.set_leaks_date("2026-12-04 09:30".into());
    app.set_health_checking(true);
    app.set_health_done(40);
    app.set_health_total(120);
    camera.shot(
        "settings-health-checking",
        "Password health: every saved password checked for leaks, counted as it goes",
    );
    app.set_health_checking(false);
    app.set_health_total(0);
    app.set_health_filter(1);
    app.invoke_health_filtered(1);
    camera.shot(
        "settings-health-weak",
        "Password health: a count tapped, only those logins",
    );
    app.set_health_filter(-1);
    app.invoke_health_filtered(-1);
    app.set_settings_section(8);
    app.set_folder_editing(-1);
    app.set_folder_name("Work".into());
    app.set_folder_icon("briefcase".into());
    app.invoke_folder_save();
    app.set_folder_editing(-1);
    app.set_folder_name("Old".into());
    app.set_folder_parent(0);
    app.set_folder_icon("database".into());
    app.set_folder_color(4);
    app.invoke_folder_save();
    camera.shot(
        "settings-folders",
        "Folders: a folder inside another, each with an icon",
    );
    app.invoke_folder_edit(1);
    app.set_folder_choosing_parent(true);
    camera.shot_scrolled(
        "settings-folder-inside",
        "A folder's form: what it is inside",
    );
    app.set_folder_editing(-2);
    app.set_settings_section(2);
    app.invoke_vault_icon_changed("home".into(), 0, 1);
    app.set_vault_icons_open(true);
    camera.shot_scrolled(
        "settings-vault-icon",
        "The vault's icon and its colours, kept in the vault",
    );
    app.set_vault_icons_open(false);
    app.invoke_vault_icon_changed("".into(), 0, 0);
    app.invoke_ask(1);
    camera.shot(
        "settings-vault-remove-asked",
        "Removing a vault from the phone: asked first",
    );
    app.set_confirming(0);
    app.set_settings_section(-1);

    // The folders, as the list shows them (after the change of place has settled: it closes
    // the folder picker).
    app.set_place(Place::Items);
    camera.shot("vault-with-folders", "The list, with the Folders button");
    app.set_folders_open(true);
    camera.shot("vault-folders", "Folders: every one, with its count");
    app.set_folders_open(false);
    app.set_folder_filter(0);
    app.invoke_filter_changed(0);
    camera.shot("vault-in-folder", "In a folder: its name, and x to leave");
    app.set_folder_filter(-1);
    app.invoke_filter_changed(0);
    camera.shot_scrolled("vault-folders-under-all", "Under All: the folders");

    app.global::<Theme>().set_dark(false);
    app.set_place(Place::Items);
    camera.shot("vault-light", "The vault on the light theme");
    app.invoke_open_item(2);
    camera.shot("item-light", "One login on the light theme");
    app.invoke_close_item();
    app.invoke_lock_now();
    camera.shot("unlock-light", "Locked, light theme");
    app.global::<Theme>().set_dark(true);
    camera.shot("unlock", "Locked");
    app.set_bio_ready(true);
    app.set_vaults(demo_vaults(false));
    app.set_choosing_vault(true);
    camera.shot(
        "unlock-fingerprint",
        "Locked: the fingerprint, and another vault",
    );
    app.set_choosing_vault(false);
    app.set_bio_ready(false);
    type_secret(&app, 0, "not the password");
    app.invoke_unlock();
    camera.shot("unlock-wrong", "A wrong password, in words");
    app.invoke_start_recovery(0);
    camera.shot(
        "recover",
        "Forgot the master password: the kit's three parts, then a new one",
    );
    type_secret(&app, 12, "A0-ABCDEFG-HJKMNPQ-RS");
    app.global::<Secrets>().invoke_toggle_shown(12);
    camera.shot(
        "recover-part-shown",
        "A recovery part shown with its eye, in the kit's boxes (demo value)",
    );
    app.global::<Secrets>().invoke_toggle_shown(12);
    type_secret(&app, 12, "");
    app.invoke_recover();
    camera.shot("recover-wrong", "Recovery: what is missing, in words");
    app.set_recovered_key("S0-ABCDEFG-HJKMNPQ-RSTVWXY-Z012345".into());
    camera.shot(
        "recover-key",
        "Recovered: the new Secret Key, before the vault opens (demo value)",
    );
    app.set_recovered_key("".into());
    app.invoke_cancel_recovery();
    controller.bring_vault_file(&from_computer);
    camera.shot(
        "newer-copy",
        "A newer copy chosen: it replaces the phone's once it opens",
    );

    camera.write_gallery();
    println!(
        "Wrote {} screens to {}",
        camera.shots.len(),
        camera.dir.display()
    );

    // Leave nothing behind in the OS credential store.
    drop(controller);
    if let Ok(bytes) = std::fs::read(&path)
        && let Ok(info) = vault_core::Vault::inspect(&bytes)
    {
        let _ = vault_platform::secret_store::forget(&info.id_hex);
    }
}
