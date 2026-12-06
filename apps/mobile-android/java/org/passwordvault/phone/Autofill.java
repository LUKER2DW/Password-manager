// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.BlendMode;
import android.graphics.drawable.Icon;
import android.service.autofill.BatchUpdates;
import android.service.autofill.CharSequenceTransformation;
import android.service.autofill.CustomDescription;
import android.service.autofill.InlinePresentation;
import android.service.autofill.RegexValidator;
import android.service.autofill.Validator;
import android.service.autofill.Validators;
import android.service.autofill.VisibilitySetterAction;
import android.view.View;
import android.view.autofill.AutofillId;
import android.view.inputmethod.InlineSuggestionsRequest;
import android.widget.RemoteViews;
import android.widget.inline.InlinePresentationSpec;
import androidx.autofill.inline.UiVersions;
import androidx.autofill.inline.v1.InlineSuggestionUi;
import java.util.List;
import java.util.Arrays;
import java.util.regex.Pattern;

/**
 * What autofill asks of the app (a Rust library, src/autofill.rs), and the rows of its offers.
 * Every question says who asks ({@link Place}); only logins saved for exactly that website or app
 * come back, and none behind the item lock. The native methods work out from the place's parts,
 * each time, who it is and whether it gets anything.
 */
final class Autofill {
    private static final int ICON_SIZE = 64; // vault_platform::website_icons::ICON_SIZE
    private static final Pattern SAVE_USERNAME = Pattern.compile("(?s).*\\S.*");
    private static final Pattern SAVE_PASSWORD = Pattern.compile("(?s).+");
    // Fallback validators are nested in the parcel. Bound the preview work for large forms.
    private static final int MAX_PASSWORD_PREVIEWS = 16;
    private Autofill() {}

    /** The website or app the place stands for; null when nothing is offered or saved there. */
    static String recipient(Place at) {
        return recipient(at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    /** id, title, username of each login for this place in the vault open in the app; null when locked. */
    static String[] openLogins(Place at) {
        return openLogins(at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    static String[] lockedAccounts(Context context, Place at, boolean code) {
        return lockedAccounts(context, context.getFilesDir().getAbsolutePath(),
                at.app, at.autofillSigners, at.browser, at.domain, at.scheme, code);
    }

    /** username, password of one of those logins; null when the vault is locked or it doesn't fit. */
    static String[] openLogin(String item, Place at) {
        return openLogin(item, at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    /**
     * title, username, password of the chosen login, or of all matching logins when no account
     * was chosen yet. Opens the vault with the device secret; null when it can't.
     */
    static String[] openWithSecret(String home, byte[] secret, String item, Place at) {
        return openWithSecret(home, secret, item, at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    /**
     * Asks the website an app's fields name whether it lists the app for its sign-ins (Digital
     * Asset Links): a request over the network, kept a day (yes) or an hour (no). Off the UI
     * thread only. True when the app gets the site's logins too.
     */
    static boolean checkLinks(Place at) {
        return checkLinks(at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    /**
     * id, title, username of each login for this place with a time-based one-time code, in the
     * vault open in the app; null when locked.
     */
    static String[] openCodes(Place at) {
        return openCodes(at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    /** The current code of one of those logins; null when the vault is locked or it doesn't fit. */
    static String openCode(String item, Place at) {
        return openCode(item, at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    /** The chosen login's code after opening the vault with the device secret. */
    static String codeWithSecret(String home, byte[] secret, String item, Place at) {
        return codeWithSecret(home, secret, item, at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    /**
     * Saves a login to the open vault, or its drop box while locked. The reply is null on
     * failure. Otherwise it carries the save status and any link offer made by this save.
     */
    static String[] save(String home, Place from, String username, String password) {
        return save(home, from.app, from.autofillSigners, from.browser, from.domain, from.scheme,
                username, password);
    }

    /**
     * The person's answer to that offer ({@link LinkActivity}), for the site's login
     * {@code choice}: 1 linked, 0 nothing changed.
     */
    static native int link(String number, int choice, boolean link, boolean takePassword);

    static String[] accountChoices(String home, byte[] key, Place at) {
        return accountChoices(home, key, at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    private static native String[] accountChoices(String home, byte[] key, String app,
            byte[] signers, boolean browser, String domain, String scheme);

    /** Only called by the authenticated picker activity, never to populate the keyboard. */
    static String[] website(Place at, String home, byte[] key, String choice, boolean remember) {
        return website(home, key, choice, remember, at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    private static native String[] website(String home, byte[] key, String choice, boolean remember,
            String app, byte[] signers, boolean browser, String domain, String scheme);

    static String[] personal(Place at, String field, String item) {
        return personal(at, field, item, null, null);
    }

    static String[] personal(Place at, String field, String item, String home, byte[] secret) {
        return personal(field, item, home, secret, at.app, at.autofillSigners, at.browser, at.domain, at.scheme);
    }

    private static native String[] personal(String field, String item, String home, byte[] secret,
            String app, byte[] signers, boolean browser, String domain, String scheme);

    private static native String recipient(String app, byte[] signers, boolean browser,
            String domain, String scheme);

    private static native String[] openLogins(String app, byte[] signers, boolean browser,
            String domain, String scheme);

    private static native String[] lockedAccounts(Context context, String home, String app,
            byte[] signers, boolean browser, String domain, String scheme, boolean code);

    private static native byte[] websiteIcon(String host);

    private static native String[] openLogin(String item, String app, byte[] signers,
            boolean browser, String domain, String scheme);

    private static native String[] openWithSecret(String home, byte[] secret, String item, String app,
            byte[] signers, boolean browser, String domain, String scheme);

    private static native String[] save(String home, String app, byte[] signers, boolean browser,
            String domain, String scheme, String username, String password);

    private static native boolean checkLinks(String app, byte[] signers, boolean browser,
            String domain, String scheme);

    private static native String[] openCodes(String app, byte[] signers, boolean browser,
            String domain, String scheme);

    private static native String openCode(String item, String app, byte[] signers,
            boolean browser, String domain, String scheme);

    private static native String codeWithSecret(String home, byte[] secret, String item, String app,
            byte[] signers, boolean browser, String domain, String scheme);

    /**
     * The app's own folder, where the answers of sites' lists of apps are kept: each entry
     * point (the services, their screens) says it first.
     */
    static native void useFolder(String home);

    /**
     * Whether a text field takes a one-time code: its autofill hints (one per line), its HTML
     * autocomplete, its names (id, name, label, hint), and whether its form signs in too.
     */
    static native boolean isCodeField(String hints, String autocomplete, String names,
            boolean signIn);

    /** The vault the app opened last, when fingerprint unlock is on for it and fresh. */
    static native String lockedVault(String home);

    /** That vault's device secret, sealed by the phone's secure hardware. */
    static native byte[] lockedSealed(String home);

    /** A strong password from the app's generator. */
    static native String suggest();

    /**
     * Whether a frame at {@code frame} inside a page at {@code top} are one site's (the same
     * registrable domain); false when either is empty.
     */
    static native boolean sameSite(String top, String frame);

    /** One line of the offer: a name, and under it, smaller, another. */
    static RemoteViews row(Context context, String first, String second) {
        return row(context, first, second, vaultIcon(context));
    }

    static RemoteViews row(Context context, String first, String second, Icon icon) {
        RemoteViews row = new RemoteViews(context.getPackageName(), id(context, "layout", "autofill_row"));
        row.setImageViewIcon(id(context, "id", "offer_icon"), icon);
        row.setTextViewText(id(context, "id", "first"), first);
        if (second == null) {
            row.setViewVisibility(id(context, "id", "second"), View.GONE);
        } else {
            row.setTextViewText(id(context, "id", "second"), second);
        }
        return row;
    }

    static Icon vaultIcon(Context context) {
        return Icon.createWithResource(context, id(context, "mipmap", "ic_launcher"));
    }

    /** The icon for the signed receiving app or a known browser's verified website. */
    static Icon recipientIcon(Context context, Place place, String recipient) {
        if (recipient.equalsIgnoreCase(place.domain)) {
            byte[] rgba = websiteIcon(recipient);
            if (rgba == null || rgba.length != ICON_SIZE * ICON_SIZE * 4) return vaultIcon(context);
            int[] pixels = new int[ICON_SIZE * ICON_SIZE];
            for (int i = 0; i < pixels.length; i++) {
                int at = 4 * i;
                pixels[i] = android.graphics.Color.argb(
                        rgba[at + 3] & 0xff, rgba[at] & 0xff, rgba[at + 1] & 0xff, rgba[at + 2] & 0xff);
            }
            return Icon.createWithBitmap(Bitmap.createBitmap(pixels, ICON_SIZE, ICON_SIZE, Bitmap.Config.ARGB_8888));
        }
        Bitmap bitmap = place.signers.length < 32 ? null
                : AppIcons.load(context, place.app, Arrays.copyOf(place.signers, 32));
        return bitmap == null ? vaultIcon(context) : Icon.createWithBitmap(bitmap);
    }

    /**
     * The same offer as a suggestion in the keyboard's bar (Android 11 on), when the keyboard
     * asked for them: the {@code index}th of the request, in the style the keyboard gave.
     * Null when it didn't ask, has room for no more, or draws none of the styles this knows:
     * the offer is then in the dropdown under the field only. Nothing in it is secret: the
     * same title and username as {@link #row}.
     */
    static InlinePresentation inline(Context context, InlineSuggestionsRequest request,
            int index, String first, String second, Icon icon) {
        if (request == null || index < 0 || index >= request.getMaxSuggestionCount()) {
            return null;
        }
        List<InlinePresentationSpec> specs = request.getInlinePresentationSpecs();
        if (specs == null || specs.isEmpty()) {
            return null;
        }
        InlinePresentationSpec spec = specs.get(Math.min(index, specs.size() - 1));
        if (!UiVersions.getVersions(spec.getStyle()).contains(UiVersions.INLINE_UI_VERSION_1)) {
            return null;
        }
        // A long press on the suggestion opens the app: nothing else, and nothing in it.
        PendingIntent attribution = PendingIntent.getActivity(context, 0,
                new Intent(context, VaultActivity.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        // AndroidX applies the keyboard's icon tint using the icon's blend mode.
        icon.setTintBlendMode(BlendMode.DST);
        InlineSuggestionUi.Content.Builder content = InlineSuggestionUi.newContentBuilder(attribution)
                .setContentDescription(first == null ? word(context, "autofill_options") : second == null ? first : first + ", " + second)
                .setStartIcon(icon);
        if (first != null) content.setTitle(first);
        if (second != null) {
            content.setSubtitle(second);
        }
        return new InlinePresentation(content.build().getSlice(), spec, false);
    }

    /** Android fills the confirmation's account and optional password preview from the form. */
    static CustomDescription saveDescription(Context context, Place place, String recipient,
            AutofillId username, List<AutofillId> passwordOrder) {
        int layout = id(context, "layout", "autofill_save");
        RemoteViews panel = new RemoteViews(context.getPackageName(), layout);
        panel.setTextViewText(id(context, "id", "save_destination"),
                saveDestination(context, place, recipient));
        CustomDescription.Builder description = new CustomDescription.Builder(panel);
        if (username != null) {
            RemoteViews showUser = new RemoteViews(context.getPackageName(), layout);
            showUser.setViewVisibility(id(context, "id", "save_user"), View.VISIBLE);
            description.batchUpdate(new RegexValidator(username, SAVE_USERNAME),
                    new BatchUpdates.Builder().updateTemplate(showUser)
                            .transformChild(id(context, "id", "save_username"),
                                    new CharSequenceTransformation.Builder(username, SAVE_USERNAME, "$0").build())
                            .build());
        }
        addPasswordEye(context, layout, description, passwordOrder);
        return description.build();
    }

    private static void addPasswordEye(Context context, int layout,
            CustomDescription.Builder description, List<AutofillId> passwordOrder) {
        if (passwordOrder.isEmpty() || passwordOrder.size() > MAX_PASSWORD_PREVIEWS) return;

        int mask = id(context, "id", "save_password_value");
        int clear = id(context, "id", "save_password_clear");
        int show = id(context, "id", "save_show_password");
        int hide = id(context, "id", "save_hide_password");
        RemoteViews enableEye = new RemoteViews(context.getPackageName(), layout);
        enableEye.setViewVisibility(show, View.VISIBLE);
        Validator earlier = null;
        for (AutofillId field : passwordOrder) {
            Validator filled = new RegexValidator(field, SAVE_PASSWORD);
            Validator chosen = earlier == null ? filled : Validators.and(filled, Validators.not(earlier));
            description.batchUpdate(chosen, new BatchUpdates.Builder().updateTemplate(enableEye)
                    .transformChild(clear,
                            new CharSequenceTransformation.Builder(field, SAVE_PASSWORD, "$0").build())
                    .build());
            earlier = earlier == null ? filled : Validators.or(earlier, filled);
        }

        // The system dialog keeps this one submitted password in its hidden view until it closes.
        description.addOnClickAction(show, new VisibilitySetterAction.Builder(clear, View.VISIBLE)
                .setVisibility(mask, View.GONE)
                .setVisibility(show, View.GONE)
                .setVisibility(hide, View.VISIBLE).build());
        description.addOnClickAction(hide, new VisibilitySetterAction.Builder(clear, View.GONE)
                .setVisibility(mask, View.VISIBLE)
                .setVisibility(show, View.VISIBLE)
                .setVisibility(hide, View.GONE).build());
    }

    private static String saveDestination(Context context, Place place, String recipient) {
        String name = place.app.equals(recipient) ? appLabel(context, recipient) : recipient;
        return context.getString(id(context, "string", "autofill_save_destination"), name);
    }

    private static String appLabel(Context context, String app) {
        try {
            PackageManager packages = context.getPackageManager();
            String label = packages.getApplicationInfo(app, 0).loadLabel(packages).toString().trim();
            if (!label.isEmpty()) return label;
        } catch (PackageManager.NameNotFoundException | RuntimeException unavailable) {
            // The package still identifies the recipient when its label cannot be read.
        }
        return app;
    }

    /** A word from the app's own resources (res/values*), in the phone's language. */
    static String word(Context context, String name) {
        return context.getString(id(context, "string", name));
    }

    private static int id(Context context, String type, String name) {
        return context.getResources().getIdentifier(name, type, context.getPackageName());
    }
}
