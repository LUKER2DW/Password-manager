// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.os.Bundle;
import android.service.autofill.Dataset;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillManager;
import android.view.autofill.AutofillValue;
import android.widget.Toast;
import java.util.Arrays;

/**
 * What runs when an autofill offer is chosen: a screen of its own, with nothing on it but the
 * system's prompts. Every fill is confirmed first, with a fingerprint or the phone's own lock.
 *
 * What it answers goes to the app that started it, so that has to be the app the offer was made
 * for; who it is ({@link Place}) is worked out again here, its certificate included, and the
 * login is only one that belongs there.
 *
 * - One login of the open vault ({@link #ITEM}): confirmed, then its username and password.
 * - The vault locked: with fingerprint unlock on, a fingerprint opens the vault file here just
 *   long enough to read the logins for this place (several: the person picks one); otherwise
 *   the app opens, to be unlocked first.
 * - A one-time code's field ({@link #CODE}): the same, with the login's current code (made
 *   here, filled, never copied) instead of its username and password.
 */
public class AutofillActivity extends Activity {
    static {
        System.loadLibrary("vault_mobile_android");
    }

    static final String ITEM = "org.passwordvault.phone.ITEM";
    static final String USERNAME = "org.passwordvault.phone.USERNAME";
    static final String PASSWORD = "org.passwordvault.phone.PASSWORD";
    static final String CODE = "org.passwordvault.phone.CODE";

    static final String PERSONAL = "org.passwordvault.phone.PERSONAL";
    static final String TARGET = "org.passwordvault.phone.TARGET";

    private AutofillId usernameField;
    private AutofillId passwordField;
    private AutofillId codeField;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Shield.guardAlways(getWindow());
        Autofill.useFolder(getFilesDir().getAbsolutePath());
        Intent intent = getIntent();
        Place place = Place.read(this, intent.getExtras());
        String recipient = place == null || !place.app.equals(getCallingPackage())
                ? null : Autofill.recipient(place);
        if (recipient == null) {
            done(null);
            return;
        }
        String item = intent.getStringExtra(ITEM);
        usernameField = intent.getParcelableExtra(USERNAME);
        passwordField = intent.getParcelableExtra(PASSWORD);
        codeField = intent.getParcelableExtra(CODE);
        String shown = place.shown(recipient);
        String title = Autofill.word(this, "autofill_title");
        String cancel = Autofill.word(this, "autofill_cancel");

        if (intent.getStringExtra(PERSONAL) != null) {
            Biometrics.confirm(this, title, shown, cancel, (ok, error) -> {
                if (ok == null) refuse(error);
                else fillPersonal(place, item);
            });
            return;
        }
        if (codeField != null) {
            fillCode(place, item, title, shown, cancel);
            return;
        }
        if (item != null) {
            Biometrics.confirm(this, title, shown, cancel, (ok, error) -> {
                if (ok == null) {
                    refuse(error);
                    return;
                }
                // username, password; null when the vault was locked meanwhile.
                String[] login = Autofill.openLogin(item, place);
                if (login == null) {
                    openApp();
                } else {
                    fill(login[0], login[1]);
                }
            });
            return;
        }
        String home = getFilesDir().getAbsolutePath();
        String vault = Autofill.lockedVault(home);
        byte[] sealed = vault == null ? null : Autofill.lockedSealed(home);
        if (sealed == null || !Biometrics.available(this)) {
            openApp();
            return;
        }
        Biometrics.open(this, vault, sealed, title, shown, cancel, (secret, error) -> {
            if (secret == null) {
                refuse(error);
                return;
            }
            // title, username, password for each login.
            String[] found = Autofill.openWithSecret(home, secret, place);
            Arrays.fill(secret, (byte) 0);
            if (found == null) {
                openApp();
            } else {
                choose(found);
            }
        });
    }

    private void fillPersonal(Place place, String item) {
        Intent intent = getIntent();
        Place current = Place.read(this, intent.getExtras());
        android.app.assist.AssistStructure structure = intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE);
        if (structure == null || !place.same(current) || !place.app.equals(getCallingPackage())
                || !place.app.equals(structure.getActivityComponent().getPackageName()) || item == null) {
            done(null);
            return;
        }
        Fields fields = Fields.find(structure);
        String field = intent.getStringExtra(PERSONAL);
        AutofillId target = intent.getParcelableExtra(TARGET);
        if (target == null || !target.equals(fields.focusedField) || !field.equals(fields.personalField)
                || !fields.asksForPersonal() || fields.framedByAnotherSite()
                || !current.same(Place.of(this, place.app, fields))) {
            done(null);
            return;
        }
        String[] values = Autofill.personal(current, field, item);
        AutofillValue value = values == null || values.length != 1 ? null : personalValue(fields, values[0]);
        if (value == null) {
            done(null);
            return;
        }
        Dataset.Builder dataset = new Dataset.Builder();
        dataset.setValue(target, value, Autofill.row(this, Autofill.word(this, "autofill_title"), null));
        done(dataset.build());
    }

    private static AutofillValue personalValue(Fields fields, String value) {
        if ("card_expiry".equals(fields.personalField) && value.matches("[0-9]{2}/[0-9]{2}")) {
            if ("month".equalsIgnoreCase(fields.personalHtmlType)
                    && fields.personalType == android.view.View.AUTOFILL_TYPE_TEXT) {
                return AutofillValue.forText("20" + value.substring(3) + "-" + value.substring(0, 2));
            }
            if (fields.personalType == android.view.View.AUTOFILL_TYPE_DATE) {
                value = "20" + value.substring(3) + "-" + value.substring(0, 2) + "-01";
            }
        }
        if (fields.personalType == android.view.View.AUTOFILL_TYPE_DATE) {
            try {
                java.time.LocalDate day = java.time.LocalDate.parse(value);
                return AutofillValue.forDate(day.atStartOfDay(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli());
            } catch (java.time.DateTimeException invalid) {
                return null;
            }
        }
        if (fields.personalType == android.view.View.AUTOFILL_TYPE_LIST) {
            if (fields.personalOptions == null) return null;
            String translated = value;
            if ("account_type".equals(fields.personalField)) {
                switch (value) {
                    case "Checking": translated = "Corrente"; break;
                    case "Savings": translated = "Poupança"; break;
                    case "Payment": translated = "Pagamento"; break;
                    case "Salary": translated = "Salário"; break;
                }
            }
            for (int i = 0; i < fields.personalOptions.length; i++) {
                String option = String.valueOf(fields.personalOptions[i]).trim();
                if (value.equalsIgnoreCase(option) || translated.equalsIgnoreCase(option)
                        || ("bank_code".equals(fields.personalField) && option.startsWith(value + " "))
                        || ("card_month".equals(fields.personalField) && value.matches("0[1-9]") && option.equals(value.substring(1)))) {
                    return AutofillValue.forList(i);
                }
            }
            return null;
        }
        return AutofillValue.forText(value);
    }

    /** A one-time code's field: one login's code, or (the vault locked) the person picks one. */
    private void fillCode(Place place, String item, String title, String shown, String cancel) {
        if (item != null) {
            Biometrics.confirm(this, title, shown, cancel, (ok, error) -> {
                if (ok == null) {
                    refuse(error);
                    return;
                }
                // Made now, so it is the current one; null when the vault was locked meanwhile.
                String code = Autofill.openCode(item, place);
                if (code == null) {
                    openApp();
                } else {
                    code(code);
                }
            });
            return;
        }
        String home = getFilesDir().getAbsolutePath();
        String vault = Autofill.lockedVault(home);
        byte[] sealed = vault == null ? null : Autofill.lockedSealed(home);
        if (sealed == null || !Biometrics.available(this)) {
            openApp();
            return;
        }
        Biometrics.open(this, vault, sealed, title, shown, cancel, (secret, error) -> {
            if (secret == null) {
                refuse(error);
                return;
            }
            // title, username, code for each login with one.
            String[] found = Autofill.codesWithSecret(home, secret, place);
            Arrays.fill(secret, (byte) 0);
            if (found == null) {
                openApp();
            } else {
                chooseCode(found);
            }
        });
    }

    private void chooseCode(String[] found) {
        int count = found.length / 3;
        if (count == 0) {
            Toast.makeText(this, Autofill.word(this, "autofill_no_code"), Toast.LENGTH_LONG).show();
            done(null);
            return;
        }
        if (count == 1) {
            code(found[2]);
            return;
        }
        String[] names = new String[count];
        for (int i = 0; i < count; i++) {
            String user = found[i * 3 + 1];
            names[i] = user.isEmpty() ? found[i * 3] : user + " · " + found[i * 3];
        }
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(Autofill.word(this, "autofill_title"))
                .setItems(names, (shown, which) -> code(found[which * 3 + 2]))
                .setOnCancelListener(shown -> done(null))
                .create();
        Shield.guard(dialog);
        dialog.show();
    }

    private void code(String code) {
        Place current = Place.read(this, getIntent().getExtras());
        if (current == null || !current.app.equals(getCallingPackage())
                || Autofill.recipient(current) == null || code.isEmpty()) {
            done(null);
            return;
        }
        Dataset.Builder dataset = new Dataset.Builder();
        android.widget.RemoteViews row = Autofill.row(this, Autofill.word(this, "autofill_code_detail"), null);
        dataset.setValue(codeField, AutofillValue.forText(code), row);
        done(dataset.build());
    }

    /** Several logins for this place: the person picks one. */
    private void choose(String[] found) {
        int count = found.length / 3;
        if (count == 0) {
            Toast.makeText(this, Autofill.word(this, "autofill_nothing"), Toast.LENGTH_LONG).show();
            done(null);
            return;
        }
        if (count == 1) {
            fill(found[1], found[2]);
            return;
        }
        String[] names = new String[count];
        for (int i = 0; i < count; i++) {
            String user = found[i * 3 + 1];
            names[i] = user.isEmpty() ? found[i * 3] : user + " · " + found[i * 3];
        }
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(Autofill.word(this, "autofill_title"))
                .setItems(names, (shown, which) -> fill(found[which * 3 + 1], found[which * 3 + 2]))
                .setOnCancelListener(shown -> done(null))
                .create();
        // The usernames and titles: out of screenshots, and no overlay over the list.
        Shield.guard(dialog);
        dialog.show();
    }

    private void fill(String username, String password) {
        // The biometric prompt or account picker may have outlived the original caller.
        Place current = Place.read(this, getIntent().getExtras());
        if (current == null || !current.app.equals(getCallingPackage())
                || Autofill.recipient(current) == null) {
            done(null);
            return;
        }
        Dataset.Builder dataset = new Dataset.Builder();
        boolean any = false;
        android.widget.RemoteViews row = Autofill.row(this, username.isEmpty() ? "•••" : username, null);
        if (usernameField != null && !username.isEmpty()) {
            dataset.setValue(usernameField, AutofillValue.forText(username), row);
            any = true;
        }
        if (passwordField != null && !password.isEmpty()) {
            dataset.setValue(passwordField, AutofillValue.forText(password), row);
            any = true;
        }
        done(any ? dataset.build() : null);
    }

    private void done(Dataset dataset) {
        if (dataset == null) {
            setResult(RESULT_CANCELED);
        } else {
            Intent data = new Intent();
            data.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset);
            setResult(RESULT_OK, data);
        }
        finish();
    }

    /** The prompt was cancelled (nothing to say) or couldn't run (the reason, briefly). */
    private void refuse(String error) {
        if ("no_lock".equals(error)) {
            Toast.makeText(this, Autofill.word(this, "autofill_no_lock"), Toast.LENGTH_LONG).show();
        } else if (error != null && !error.isEmpty() && !"invalidated".equals(error)) {
            Toast.makeText(this, error, Toast.LENGTH_LONG).show();
        } else if ("invalidated".equals(error)) {
            Toast.makeText(this, Autofill.word(this, "autofill_open_app"), Toast.LENGTH_LONG).show();
        }
        done(null);
    }

    /** The vault has to be unlocked in the app first (or its master password is due). */
    private void openApp() {
        Toast.makeText(this, Autofill.word(this, "autofill_open_app"), Toast.LENGTH_LONG).show();
        startActivity(new Intent(this, VaultActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        done(null);
    }
}
