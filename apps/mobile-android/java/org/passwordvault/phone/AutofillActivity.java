// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.service.autofill.Dataset;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillManager;
import android.view.autofill.AutofillValue;
import android.widget.Toast;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.Consumer;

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
    static final String QUICK = "org.passwordvault.phone.QUICK";
    static final String PICK_ACCOUNT = "org.passwordvault.phone.PICK_ACCOUNT";
    static final String USERNAME = "org.passwordvault.phone.USERNAME";
    static final String PASSWORD = "org.passwordvault.phone.PASSWORD";
    static final String CODE = "org.passwordvault.phone.CODE";

    static final String PERSONAL = "org.passwordvault.phone.PERSONAL";
    static final String TARGET = "org.passwordvault.phone.TARGET";

    private AutofillId usernameField;
    private AutofillId passwordField;
    private AutofillId codeField;
    private byte[] personalSecret;
    private boolean pickerActive;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable expireChoice = () -> done(null);

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Shield.guardAlways(getWindow());
        Autofill.useFolder(getFilesDir().getAbsolutePath());
        Intent intent = getIntent();
        Place place = Place.read(this, intent.getExtras());
        AutofillId target = intent.getParcelableExtra(TARGET);
        String personal = intent.getStringExtra(PERSONAL);
        usernameField = intent.getParcelableExtra(USERNAME);
        passwordField = intent.getParcelableExtra(PASSWORD);
        codeField = intent.getParcelableExtra(CODE);
        Fields fields = requestedFields(place, target);
        String recipient = fields == null ? null : Autofill.recipient(place);
        if (recipient == null || !sameFields(fields, personal)) {
            done(null);
            return;
        }
        String item = intent.getStringExtra(ITEM);
        String shown = place.shown(recipient);
        String title = Autofill.word(this, "autofill_title");
        String cancel = Autofill.word(this, "autofill_cancel");
        // A suggestion may outlive the process that published it. Use the existing
        // quick unlock for this request if that open vault is no longer available.
        boolean quick = intent.getBooleanExtra(QUICK, false) || !Passkeys.vaultOpen();

        if (personal != null) {
            if (item == null) {
                unlockForFill(title, shown, cancel, secret -> choosePersonal(place, fields, secret));
                return;
            }
            if (quick) {
                unlockForFill(title, shown, cancel, secret -> fillPersonal(place, fields, item, secret));
                return;
            }
            Biometrics.confirm(this, title, shown, cancel, (ok, error) -> {
                if (ok == null) refuse(error);
                else fillPersonal(place, fields, item, null);
            });
            return;
        }
        if (codeField != null) {
            fillCode(place, item, quick, title, shown, cancel);
            return;
        }
        boolean pickAccount = intent.getBooleanExtra(PICK_ACCOUNT, false);
        if (!quick && (item != null || pickAccount)) {
            Biometrics.confirm(this, title, shown, cancel, (ok, error) -> {
                if (ok == null) {
                    refuse(error);
                    return;
                }
                if (pickAccount) options(place, null);
                else fillOpen(place, item);
            });
            return;
        }
        unlockForFill(title, shown, cancel, secret -> {
            // title, username, password for each login.
            if (pickAccount) { options(place, secret); return; }
            String[] found = Autofill.openWithSecret(getFilesDir().getAbsolutePath(), secret, item, place);
            if (found == null) openApp();
            else if (found.length == 0 && !place.browser) options(place, secret);
            else choose(found);
        });
    }

    private void fillOpen(Place place, String item) {
        String[] login = Autofill.openLogin(item, place);
        if (login == null) openApp();
        else fill(login[0], login[1]);
    }

    private String resource(String name) { return Autofill.word(this, name); }

    private void options(Place place, byte[] key) {
        clearChoice();
        pickerActive = true;
        if (key != null) personalSecret = key.clone();
        handler.postDelayed(expireChoice, 60_000);
        java.util.ArrayList<String> labels = new java.util.ArrayList<>();
        java.util.ArrayList<Runnable> actions = new java.util.ArrayList<>();
        String[] matches = key == null ? Autofill.openLogins(place) : Autofill.accountChoices(getFilesDir().getAbsolutePath(), key, place);
        if (matches != null) {
            for (int i = 0; i + 2 < matches.length; i += 3) {
                String id = matches[i];
                labels.add(matches[i + 2].isEmpty() ? matches[i + 1] : matches[i + 2]);
                actions.add(() -> {
                    if (personalSecret == null) fillOpen(place, id);
                    else {
                        String[] result = Autofill.openWithSecret(getFilesDir().getAbsolutePath(), personalSecret, id, place);
                        if (result == null || result.length != 3) done(null);
                        else fill(result[1], result[2]);
                    }
                });
            }
        }
        if (!place.browser) {
            labels.add(resource("autofill_select_password"));
            actions.add(() -> selectWebsite(place));
        }
        if (passwordField != null) {
            labels.add(resource("autofill_suggest"));
            actions.add(() -> {
                String generated = Autofill.suggest();
                if (generated == null) done(null);
                else fill("", generated);
            });
        }
        labels.add(resource("autofill_manage"));
        actions.add(() -> {
            startActivity(new Intent(this, VaultActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            done(null);
        });
        showSheet(new AlertDialog.Builder(this).setTitle(resource("autofill_options"))
                .setItems(labels.toArray(new String[0]), (dialog, which) -> actions.get(which).run()));
    }

    private void showSheet(AlertDialog.Builder builder) {
        AlertDialog dialog = builder.setOnCancelListener(d -> done(null)).create();
        Shield.guard(dialog);
        dialog.show();
        android.view.Window window = dialog.getWindow();
        if (window != null) {
            window.setGravity(android.view.Gravity.BOTTOM);
            window.setLayout(android.view.ViewGroup.LayoutParams.MATCH_PARENT, android.view.ViewGroup.LayoutParams.WRAP_CONTENT);
            window.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
        }
    }

    private void selectWebsite(Place place) {
        String[] choices = Autofill.website(place, getFilesDir().getAbsolutePath(), personalSecret, null, false);
        if (choices == null || choices.length < 3) {
            Toast.makeText(this, resource("autofill_nothing"), Toast.LENGTH_SHORT).show();
            done(null);
            return;
        }
        String[] rows = new String[choices.length / 3];
        for (int i = 0; i < rows.length; i++) rows[i] = choices[3*i + 1] + "\n" + choices[3*i + 2];
        showSheet(new AlertDialog.Builder(this).setTitle(resource("autofill_select_password"))
                .setItems(rows, (dialog, which) -> confirmWebsite(place, choices[3*which], choices[3*which+1])));
    }

    private void confirmWebsite(Place place, String choice, String website) {
        int prompt = getResources().getIdentifier("autofill_confirm_website", "string", getPackageName());
        android.widget.CheckBox remember = new android.widget.CheckBox(this);
        remember.setText(resource("autofill_remember_app"));
        AlertDialog.Builder builder = new AlertDialog.Builder(this).setMessage(getString(prompt, website, place.app))
                .setNegativeButton(android.R.string.cancel, (d, w) -> done(null))
                .setPositiveButton(resource("autofill_use"), (d, w) -> {
                    Place current = Place.read(this, getIntent().getExtras());
                    AutofillId target = getIntent().getParcelableExtra(TARGET);
                    Fields fields = requestedFields(current, target);
                    if (!pickerActive || fields == null || !place.same(current) || !sameFields(fields, null)) {
                        done(null);
                        return;
                    }
                    String[] login = Autofill.website(current, getFilesDir().getAbsolutePath(), personalSecret,
                            choice, personalSecret == null && remember.isChecked());
                    if (login == null || login.length != 2) done(null);
                    else fill(login[0], login[1]);
                });
        if (personalSecret == null) builder.setView(remember);
        AlertDialog dialog = builder.setOnCancelListener(d -> done(null)).create();
        Shield.guard(dialog);
        dialog.show();
    }

    /** Open just for this request with the existing device-bound quick unlock. */
    private void unlockForFill(String title, String shown, String cancel, Consumer<byte[]> answer) {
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
            try {
                if (!isFinishing() && !isDestroyed()) answer.accept(secret);
            } finally {
                Arrays.fill(secret, (byte) 0);
            }
        });
    }

    /** Bind the selected offer to the exact fields and recipient in Android's request. */
    private Fields requestedFields(Place place, AutofillId target) {
        AssistStructure structure = getIntent().getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE);
        if (place == null || !place.app.equals(getCallingPackage())
                || structure == null || structure.getActivityComponent() == null
                || !place.app.equals(structure.getActivityComponent().getPackageName())) return null;
        Fields fields = Fields.find(structure, target);
        return fields != null && !fields.framedByAnotherSite()
                && place.same(Place.of(this, place.app, fields)) ? fields : null;
    }

    private boolean sameFields(Fields fields, String personal) {
        if (personal != null) return personal.equals(fields.personalField) && fields.asksForPersonal();
        if (codeField != null) return codeField.equals(fields.code) && fields.asksForCode();
        // An email-only field can have both a login and a contact offer.
        return !fields.asksForCode() && (!fields.asksForPersonal() || "email".equals(fields.personalField))
                && Objects.equals(usernameField, fields.username) && Objects.equals(passwordField, fields.password);
    }

    private void choosePersonal(Place place, Fields fields, byte[] secret) {
        String[] choices = Autofill.personal(place, fields.personalField, null,
                getFilesDir().getAbsolutePath(), secret);
        if (choices == null) {
            openApp();
            return;
        }
        if (choices.length < 2) {
            Toast.makeText(this, Autofill.word(this, "autofill_no_personal"), Toast.LENGTH_LONG).show();
            done(null);
            return;
        }
        if (choices.length == 2) {
            fillPersonal(place, fields, choices[0], secret);
            return;
        }
        String[] titles = new String[choices.length / 2];
        for (int i = 0; i < titles.length; i++) titles[i] = choices[2 * i + 1];
        personalSecret = secret.clone();
        handler.postDelayed(expireChoice, 30_000);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(Autofill.word(this, "autofill_title"))
                .setItems(titles, (shown, which) -> {
                    if (personalSecret != null) fillPersonal(place, fields, choices[2 * which], personalSecret);
                })
                .setOnCancelListener(shown -> done(null))
                .create();
        Shield.guard(dialog);
        dialog.show();
    }

    private void fillPersonal(Place place, Fields fields, String item, byte[] secret) {
        Place current = Place.read(this, getIntent().getExtras());
        if (!place.same(current) || !place.app.equals(getCallingPackage())
                || Autofill.recipient(current) == null) {
            done(null);
            return;
        }
        String[] values = Autofill.personal(current, fields.personalField, item, getFilesDir().getAbsolutePath(), secret);
        AutofillValue value = values == null || values.length != 1 ? null : personalValue(fields, values[0]);
        if (value == null) {
            done(null);
            return;
        }
        Dataset.Builder dataset = new Dataset.Builder();
        dataset.setValue(fields.focusedField, value, Autofill.row(this, Autofill.word(this, "autofill_title"), null));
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

    /** The selected login's one-time code from the open or quick-unlocked vault. */
    private void fillCode(Place place, String item, boolean quick, String title, String shown, String cancel) {
        if (item == null) {
            done(null);
            return;
        }
        if (!quick) {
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
        unlockForFill(title, shown, cancel, secret -> {
            String value = Autofill.codeWithSecret(getFilesDir().getAbsolutePath(), secret, item, place);
            if (value == null) done(null);
            else code(value);
        });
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
        chooseLogin(found, 0, 1, which -> fill(found[which * 3 + 1], found[which * 3 + 2]));
    }

    private void chooseLogin(String[] entries, int titleIndex, int userIndex, java.util.function.IntConsumer answer) {
        int count = entries.length / 3;
        if (count == 0) {
            Toast.makeText(this, Autofill.word(this, "autofill_nothing"), Toast.LENGTH_LONG).show();
            done(null);
            return;
        }
        if (count == 1) {
            answer.accept(0);
            return;
        }
        String[] names = new String[count];
        for (int i = 0; i < count; i++) {
            String user = entries[i * 3 + userIndex];
            String title = entries[i * 3 + titleIndex];
            names[i] = user.isEmpty() ? title : title.isEmpty() || title.equals(user) ? user : user + " · " + title;
        }
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(Autofill.word(this, "autofill_choose_account"))
                .setItems(names, (shown, which) -> answer.accept(which))
                .setOnCancelListener(shown -> done(null))
                .create();
        // The usernames and titles: out of screenshots, and no overlay over the list.
        Shield.guard(dialog);
        dialog.show();
    }

    private void fill(String username, String password) {
        // The biometric prompt or account picker may have outlived the original caller.
        Place current = Place.read(this, getIntent().getExtras());
        Fields fields = requestedFields(current, getIntent().getParcelableExtra(TARGET));
        if (fields == null || !sameFields(fields, null) || Autofill.recipient(current) == null) {
            done(null);
            return;
        }
        Dataset.Builder dataset = new Dataset.Builder();
        boolean any = false;
        android.widget.RemoteViews row = Autofill.row(this, username.isEmpty() ? "•••" : username, null);
        if (fields.registryNumber != null && fields.registryDigit != null && !username.isEmpty()) {
            String[] parts = StudentLogin.split(username);
            if (parts != null) {
                username = parts[0];
                dataset.setValue(fields.registryDigit, AutofillValue.forText(parts[1]), row);
                if (fields.registryState != null && fields.registryStates != null) {
                    for (int i = 0; i < fields.registryStates.length; i++) {
                        if (parts[2].equalsIgnoreCase(String.valueOf(fields.registryStates[i]))) {
                            dataset.setValue(fields.registryState, AutofillValue.forList(i), row);
                            break;
                        }
                    }
                }
            }
        }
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
        clearChoice();
        if (dataset == null) {
            setResult(RESULT_CANCELED);
        } else {
            Intent data = new Intent();
            data.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset);
            // Android otherwise replaces the original offer with the decoded dataset.
            data.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true);
            setResult(RESULT_OK, data);
        }
        finish();
    }

    @Override
    protected void onStop() {
        super.onStop();
        if (personalSecret != null || pickerActive) done(null);
    }

    @Override
    protected void onDestroy() {
        clearChoice();
        super.onDestroy();
    }

    private void clearChoice() {
        pickerActive = false;
        handler.removeCallbacks(expireChoice);
        if (personalSecret != null) {
            Arrays.fill(personalSecret, (byte) 0);
            personalSecret = null;
        }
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
