// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.InlinePresentation;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveInfo;
import android.service.autofill.SaveRequest;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import android.view.inputmethod.InlineSuggestionsRequest;
import android.widget.Toast;
import java.util.ArrayList;
import java.util.List;

/**
 * Android's autofill, answered from the vault. A sign-in form in another app or in a browser
 * asks; this finds its fields ({@link Fields}) and who is behind them ({@link Place}): the app,
 * what it is signed with, and the domain of the web page they are in. A website's logins are
 * offered only in a browser known by its certificate, on an https page; other browsers and
 * pages get nothing, other apps only what was saved for the app itself, and a website's logins
 * too when the fields name that website and its Digital Asset Links file lists the app for its
 * sign-ins ({@link Autofill#checkLinks}, asked once per request on this service's thread).
 *
 * - With the vault open in the app, each login saved for exactly that place is offered by its
 *   username and title; nothing secret leaves until one is chosen and the person confirms with
 *   a fingerprint or the phone's lock ({@link AutofillActivity}).
 * - With the vault locked, the matching account labels kept for quick unlock are offered;
 *   without any, one "Fill from Vault" offer that names no account: the fingerprint opens the
 *   vault for that fill, or the app opens to be unlocked.
 * - On a new-password field, "Generate password" fills one made by the app's generator.
 * - On a one-time code's field, each login for that place with a time-based code is offered;
 *   the code is made and filled only once one is chosen and confirmed, never copied.
 * - The offers are in the dropdown under the field, and in the keyboard's bar as well when the
 *   keyboard asks for them (Android 11 on, {@link Autofill#inline}): the same titles and
 *   usernames, nothing secret.
 * - After a sign-in or sign-up, Android asks "Save to Vault?"; the login goes into the open
 *   vault, or, while it is locked, into its drop box for the next unlock. It is saved for the
 *   place the offer was made for, or not at all; a login behind the item lock isn't changed
 *   (the new password becomes a login of its own).
 *
 * The app never fills itself.
 */
public class VaultAutofillService extends AutofillService {
    private static final String SAVE_PASSWORD_ORDER = "org.passwordvault.phone.SAVE_PASSWORD_ORDER";
    static {
        System.loadLibrary("vault_mobile_android");
    }

    private static final String PREVIOUS_USERNAME = "org.passwordvault.phone.PREVIOUS_USERNAME";
    private static final String PREVIOUS_REQUEST = "org.passwordvault.phone.PREVIOUS_REQUEST";
    private static final String SAVE_REQUEST = "org.passwordvault.phone.SAVE_REQUEST";
    private static final java.util.concurrent.atomic.AtomicInteger requests = new java.util.concurrent.atomic.AtomicInteger();
    private static final int MAX_DIRECT_ACCOUNTS = 5;

    @Override
    public void onCreate() {
        super.onCreate();
        Autofill.useFolder(getFilesDir().getAbsolutePath());
    }

    @Override
    public void onFillRequest(FillRequest request, CancellationSignal cancel, FillCallback callback) {
        List<FillContext> contexts = request.getFillContexts();
        if (contexts.isEmpty()) {
            callback.onSuccess(null);
            return;
        }
        FillContext current = contexts.get(contexts.size() - 1);
        AssistStructure structure = current.getStructure();
        if (structure.getActivityComponent() == null) {
            callback.onSuccess(null);
            return;
        }
        String app = structure.getActivityComponent().getPackageName();
        if (getPackageName().equals(app)) {
            callback.onSuccess(null);
            return;
        }
        Fields fields = Fields.find(structure, current.getFocusedId());
        if (fields == null || fields.framedByAnotherSite()) {
            callback.onSuccess(null);
            return;
        }
        // Null when the keyboard shows no suggestions of its own.
        InlineSuggestionsRequest inline = request.getInlineSuggestionsRequest();
        boolean canSave = (request.getFlags() & FillRequest.FLAG_COMPATIBILITY_MODE_REQUEST) == 0;
        new Thread(() -> {
            if (cancel.isCanceled()) return;
            try {
                Place place = Place.of(this, app, fields);
                // An app whose fields name a website: does the site list it? (network, kept)
                Autofill.checkLinks(place);
                if (cancel.isCanceled()) return;
                String recipient = Autofill.recipient(place);
                Icon icon = recipient == null ? null : Autofill.recipientIcon(this, place, recipient);
                FillResponse response = recipient == null ? null
                        : fields.asksForPersonal() ? respondPersonal(fields, place, recipient, inline, icon, canSave)
                        : fields.asksForCode() ? respondCode(fields, place, inline, icon)
                        : respond(fields, place, recipient, inline, icon, contexts, canSave);
                if (!cancel.isCanceled()) callback.onSuccess(response);
            } catch (Exception e) {
                if (!cancel.isCanceled()) callback.onFailure(null);
            }
        }).start();
    }

    private FillResponse respondPersonal(Fields fields, Place place, String recipient,
            InlineSuggestionsRequest inline, Icon icon, boolean canSave) {
        // Email-only sign-ins can also request a contact. Keep their existing login choices.
        boolean emailLogin = !fields.hasPasswords() && "email".equals(fields.personalField)
                && fields.focusedField.equals(fields.username);
        FillResponse.Builder response = new FillResponse.Builder();
        int shown = emailLogin ? addLogins(response, fields, place, inline, icon) : 0;
        String[] choices = Autofill.personal(place, fields.personalField, null);
        if (emailLogin && canSave) delayUsernameSave(response, fields);
        if (choices == null && !emailLogin) {
            Intent intent = asking(place, fields, null).putExtra(AutofillActivity.PERSONAL, fields.personalField);
            String label = Autofill.word(this, "autofill_unlock");
            response.addDataset(confirmedField(fields.focusedField, intent, label,
                    place.shown(recipient), inline, shown++, icon));
        }
        if (choices == null || choices.length < 2) {
            return shown == 0 && !(emailLogin && canSave) ? null : response.build();
        }
        for (int i = 0; i + 1 < choices.length; i += 2) {
            String title = choices[i + 1];
            Intent intent = asking(place, fields, choices[i])
                    .putExtra(AutofillActivity.PERSONAL, fields.personalField);
            response.addDataset(confirmedField(fields.focusedField, intent, title,
                    place.shown(recipient), inline, shown++, icon));
        }
        return response.build();
    }

    /** The offers for a one-time code's field: each login for the place that has a code. */
    private FillResponse respondCode(Fields fields, Place place, InlineSuggestionsRequest inline, Icon icon) {
        // id, title, username for each login with a code (no code until one is chosen).
        String[] codes = Autofill.openCodes(place);
        boolean quick = codes == null;
        // Locked: the names kept for quick unlock, which only the fingerprint can use.
        if (quick && !Biometrics.available(this)) return null;
        if (quick) codes = Autofill.lockedAccounts(this, place, true);
        if (codes == null || codes.length == 0) return null;
        FillResponse.Builder response = new FillResponse.Builder();
        String detail = Autofill.word(this, "autofill_code_detail");
        int shown = 0;
        for (int i = 0; i + 2 < codes.length; i += 3) {
            String user = codes[i + 2];
            String first = user.isEmpty() ? codes[i + 1] : user;
            response.addDataset(codeOffer(fields, place, codes[i], quick,
                    first.isEmpty() ? detail : first, first.isEmpty() ? null : detail,
                    inline, shown++, icon));
        }
        return shown == 0 ? null : response.build();
    }

    private int addLogins(FillResponse.Builder response, Fields fields, Place place,
            InlineSuggestionsRequest inline, Icon icon) {
        // id, title, username for each login (no passwords until one is chosen and confirmed).
        String[] logins = Autofill.openLogins(place);
        boolean quick = logins == null;
        if (quick && Biometrics.available(this)) logins = Autofill.lockedAccounts(this, place, false);
        if (quick && (logins == null || logins.length == 0)) {
            // Locked, with no names kept for this place: one offer that names nothing. Chosen,
            // the fingerprint opens the vault for this fill (the person picks the account), or
            // the app opens to be unlocked first ({@link AutofillActivity}).
            response.addDataset(loginOffer(fields, place, null, true, false,
                    Autofill.word(this, "autofill_unlock"), null, inline, 0, icon));
            return 1;
        }
        if (logins != null && logins.length == 1 && "protected_login".equals(logins[0])) {
            response.addDataset(loginOffer(fields, place, logins[0], false, false,
                    Autofill.word(this, "autofill_protected"), null, inline, 0, icon));
            return 1;
        }
        if (logins == null || logins.length == 0) {
            if (place.browser || inline == null || inline.getMaxSuggestionCount() == 0) return 0;
            response.addDataset(loginOffer(fields, place, null, false, true,
                    Autofill.word(this, "autofill_select_password"), null, inline, 0, icon));
            return 1;
        }
        int count = logins.length / 3;
        int direct = Math.min(count, MAX_DIRECT_ACCOUNTS);
        int slots = inline == null ? 0 : inline.getMaxSuggestionCount();
        boolean inlineOverflow = slots > 0 && count > slots;
        boolean picker = (slots != 1 && inlineOverflow) || count > direct;
        for (int index = 0; index < direct; index++) {
            int i = 3 * index;
            String title = logins[i + 1];
            String user = logins[i + 2];
            String first = user.isEmpty() ? title : user;
            String second = user.isEmpty() || title.isEmpty() || title.equals(user) ? null : title;
            int chip = picker && slots > 1 && index >= slots - 1 ? -1 : index;
            response.addDataset(loginOffer(fields, place, logins[i], quick, false,
                    first.isEmpty() ? Autofill.word(this, "autofill_saved_password") : first,
                    second, inline, chip, icon));
        }
        if (picker) {
            response.addDataset(loginOffer(fields, place, null, quick, true,
                        Autofill.word(this, "autofill_select_password"), null,
                        inline, slots <= 1 ? -1 : Math.min(direct, slots - 1), icon));
        }
        return direct + (picker ? 1 : 0);
    }

    // Android can return the first screen's FillContext with a later password request.
    // Keep the field id and verified recipient only; read its value after the system's save prompt.
    private void delayUsernameSave(FillResponse.Builder response, Fields fields) {
        response.setSaveInfo(new SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_USERNAME,
                new AutofillId[] {fields.username}).setFlags(SaveInfo.FLAG_DELAY_SAVE).build());
    }

    private FillContext previousUsername(List<FillContext> contexts, Place place) {
        if (contexts.size() > 1) {
            FillContext earlier = contexts.get(contexts.size() - 2);
            Fields first = usernameStep(earlier, earlier.getFocusedId(), place, false);
            // Stop at a different screen or recipient; do not reuse an older account.
            return first == null ? null : earlier;
        }
        return null;
    }

    private Fields usernameStep(FillContext context, AutofillId id, Place place, boolean readValues) {
        AssistStructure structure = context.getStructure();
        if (structure.getActivityComponent() == null
                || !place.app.equals(structure.getActivityComponent().getPackageName())) return null;
        Fields first = Fields.find(structure, id, readValues);
        return first != null && id.equals(first.username) && !first.hasPasswords()
                && !first.framedByAnotherSite() && place.same(Place.of(this, place.app, first)) ? first : null;
    }

    private FillResponse respond(Fields fields, Place place, String recipient,
            InlineSuggestionsRequest inline, Icon icon, List<FillContext> contexts, boolean canSave) {
        FillResponse.Builder response = new FillResponse.Builder();
        boolean newPassword = fields.offersNewPassword();
        boolean login = !newPassword && (!fields.hasPasswords() || fields.password != null);
        int shown = login ? addLogins(response, fields, place, inline, icon) : 0;
        boolean any = shown > 0;
        if (fields.hasPasswords()) {
            String strong = newPassword ? Autofill.suggest() : null;
            if (strong != null) {
                // Into every field that takes the new password (its confirmation too), and
                // never into a change form's current password.
                Dataset.Builder suggestion = new Dataset.Builder();
                String first = Autofill.word(this, "autofill_suggest");
                String second = Autofill.word(this, "autofill_suggest_detail");
                Icon generatorIcon = Autofill.vaultIcon(this);
                android.widget.RemoteViews row = Autofill.row(this, first, second, generatorIcon);
                InlinePresentation chip = Autofill.inline(this, inline, shown++, first, null, generatorIcon);
                for (AutofillId field : fields.newPasswords()) {
                    if (chip != null) {
                        suggestion.setValue(field, AutofillValue.forText(strong), row, chip);
                    } else {
                        suggestion.setValue(field, AutofillValue.forText(strong), row);
                    }
                }
                response.addDataset(suggestion.build());
                any = true;
            }
            ArrayList<AutofillId> passwordOrder = fields.savePasswordOrder();
            // Compatibility mode can supply a masked password instead of the actual value.
            if (!canSave || passwordOrder.isEmpty()) return any ? response.build() : null;
            FillContext earlier = fields.username == null ? previousUsername(contexts, place) : null;
            AutofillId previous = earlier == null ? null : earlier.getFocusedId();
            int types = SaveInfo.SAVE_DATA_TYPE_PASSWORD
                    | (fields.username != null || previous != null ? SaveInfo.SAVE_DATA_TYPE_USERNAME : 0);
            AutofillId required = passwordOrder.get(0);
            SaveInfo.Builder save = new SaveInfo.Builder(types, new AutofillId[] {required})
                    .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE);
            // The username and the other password fields: what is saved may be the new one.
            AutofillId[] others = fields.otherPasswords(required);
            ArrayList<AutofillId> optional = new ArrayList<>(java.util.Arrays.asList(others));
            for (AutofillId id : fields.ids()) {
                if (!id.equals(required) && !optional.contains(id)) optional.add(id);
            }
            if (!optional.isEmpty()) save.setOptionalIds(optional.toArray(new AutofillId[0]));
            // The prompt names the recipient. The save checks its signing identity again.
            save.setCustomDescription(Autofill.saveDescription(this, place, recipient,
                    fields.username != null ? fields.username : previous, passwordOrder));
            response.setSaveInfo(save.build());
            // Comes back with the save: it is for this request, place and exact field group.
            Bundle asked = new Bundle();
            place.write(asked);
            asked.putInt(SAVE_REQUEST, contexts.get(contexts.size() - 1).getRequestId());
            asked.putParcelable(AutofillActivity.TARGET, fields.focusedField);
            asked.putParcelable(AutofillActivity.USERNAME, fields.username);
            asked.putParcelableArrayList(SAVE_PASSWORD_ORDER, passwordOrder);
            if (previous != null) {
                asked.putParcelable(PREVIOUS_USERNAME, previous);
                asked.putInt(PREVIOUS_REQUEST, earlier.getRequestId());
            }
            response.setClientState(asked);
            any = true;
        } else if (canSave && fields.username != null && fields.username.equals(fields.focusedField)) {
            delayUsernameSave(response, fields);
            any = true;
        }
        return any ? response.build() : null;
    }

    /**
     * An offer whose values come only after {@link AutofillActivity} confirms: one login
     * ({@code item}), or, with the vault locked ({@code item} null), whichever the person picks.
     * {@code index}: its place among the offers, for the keyboard's bar.
     */
    private Dataset loginOffer(Fields fields, Place place, String item, boolean quick, boolean picker,
            String first, String second, InlineSuggestionsRequest inline, int index, Icon icon) {
        Intent intent = asking(place, fields, item)
                .putExtra(AutofillActivity.QUICK, quick)
                .putExtra(AutofillActivity.PICK_ACCOUNT, picker)
                .putExtra(AutofillActivity.USERNAME, fields.username)
                .putExtra(AutofillActivity.PASSWORD, fields.password);
        Dataset.Builder dataset = new Dataset.Builder();
        android.widget.RemoteViews row = Autofill.row(this, first, second, icon);
        // Give the username the full chip width. The title stays in the menu and picker.
        Icon chipIcon = picker ? Icon.createWithResource(this, getResources().getIdentifier("autofill_key", "drawable", getPackageName())) : icon;
        InlinePresentation chip = Autofill.inline(this, inline, index, first, null, chipIcon);
        for (AutofillId field : fields.ids()) {
            if (chip != null) {
                dataset.setValue(field, null, row, chip);
            } else {
                dataset.setValue(field, null, row);
            }
        }
        dataset.setAuthentication(pending(intent).getIntentSender());
        return dataset.build();
    }

    /** The code comes after the confirmation. */
    private Dataset codeOffer(Fields fields, Place place, String item, boolean quick, String first,
            String second, InlineSuggestionsRequest inline, int index, Icon icon) {
        Intent intent = asking(place, fields, item).putExtra(AutofillActivity.CODE, fields.code)
                .putExtra(AutofillActivity.QUICK, quick);
        return confirmedField(fields.code, intent, first, second, inline, index, icon);
    }

    private Dataset confirmedField(AutofillId id, Intent intent, String first, String second,
            InlineSuggestionsRequest inline, int index, Icon icon) {
        Dataset.Builder dataset = new Dataset.Builder();
        android.widget.RemoteViews row = Autofill.row(this, first, second, icon);
        InlinePresentation chip = Autofill.inline(this, inline, index, first, second, icon);
        if (chip != null) {
            dataset.setValue(id, null, row, chip);
        } else {
            dataset.setValue(id, null, row);
        }
        dataset.setAuthentication(pending(intent).getIntentSender());
        return dataset.build();
    }

    /** The activity that confirms, for this place and login. */
    private Intent asking(Place place, Fields fields, String item) {
        Bundle asked = new Bundle();
        place.write(asked);
        return new Intent(this, AutofillActivity.class)
                .putExtras(asked)
                .putExtra(AutofillActivity.TARGET, fields.focusedField)
                .putExtra(AutofillActivity.ITEM, item);
    }

    private PendingIntent pending(Intent intent) {
        // Android adds the form to this intent when the offer is chosen: it must stay mutable.
        // What is put here stays as it is: an intent filled in keeps its own extras.
        int flags = PendingIntent.FLAG_CANCEL_CURRENT | PendingIntent.FLAG_MUTABLE;
        return PendingIntent.getActivity(this, requests.incrementAndGet(), intent, flags);
    }

    @Override
    public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        List<FillContext> contexts = request.getFillContexts();
        Bundle state = request.getClientState();
        FillContext submitted = contextFor(contexts, state, SAVE_REQUEST);
        if (submitted == null || submitted.getStructure().getActivityComponent() == null) {
            saveFailed(callback);
            return;
        }
        AssistStructure structure = submitted.getStructure();
        String app = structure.getActivityComponent().getPackageName();
        if (getPackageName().equals(app)) {
            callback.onSuccess();
            return;
        }
        // The form the offer was made for, found again by the login fields it registered.
        ArrayList<AutofillId> passwords = state.getParcelableArrayList(SAVE_PASSWORD_ORDER);
        Fields fields = passwords == null || passwords.isEmpty() ? null : Fields.holding(structure,
                state.getParcelable(AutofillActivity.TARGET), state.getParcelable(AutofillActivity.USERNAME), passwords);
        String typed = fields == null ? null : fields.savedPassword(passwords);
        if (typed == null || fields.framedByAnotherSite()) {
            saveFailed(callback);
            return;
        }
        String home = getFilesDir().getAbsolutePath();
        new Thread(() -> {
            Place place = Place.of(this, app, fields);
            // Another app, or another page, than the one it was offered in: not saved.
            if (!place.same(Place.read(this, state))) {
                saveFailed(callback);
                return;
            }
            String user = fields.usernameValue == null ? "" : fields.usernameValue;
            AutofillId previous = state.getParcelable(PREVIOUS_USERNAME);
            if (fields.username == null && previous != null) {
                FillContext earlier = contextFor(contexts, state, PREVIOUS_REQUEST);
                Fields first = earlier == null ? null : usernameStep(earlier, previous, place, true);
                if (first != null && first.usernameValue != null) user = first.usernameValue;
            }
            String[] saved = Autofill.save(home, place, user, typed);
            if (saved == null || saved.length == 0) {
                saveFailed(callback);
                return;
            }
            // A new login of an app its site lists, beside the site's own logins for that
            // account: the person is asked whether the app shares one of them instead.
            if (saved.length >= 8 && (saved.length - 4) % 4 == 0) {
                Intent link = new Intent(this, LinkActivity.class)
                        .putExtra(LinkActivity.NUMBER, saved[1])
                        .putExtra(LinkActivity.SITE, saved[2])
                        .putExtra(LinkActivity.APP, saved[3])
                        .putExtra(LinkActivity.CHOICES,
                                java.util.Arrays.copyOfRange(saved, 4, saved.length));
                PendingIntent pending = PendingIntent.getActivity(this, requests.incrementAndGet(), link,
                        PendingIntent.FLAG_CANCEL_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                callback.onSuccess(pending.getIntentSender());
                return;
            }
            callback.onSuccess();
            if ("beside".equals(saved[0])) {
                tell("autofill_saved_beside");
            }
        }).start();
    }

    private static FillContext contextFor(List<FillContext> contexts, Bundle state, String key) {
        if (state == null || !state.containsKey(key)) return null;
        int id = state.getInt(key);
        for (FillContext context : contexts) {
            if (context.getRequestId() == id) return context;
        }
        return null;
    }

    private void saveFailed(SaveCallback callback) {
        callback.onFailure(Autofill.word(this, "autofill_not_saved"));
        // Android only logs that message: the person is told here.
        tell("autofill_not_saved");
    }

    private void tell(String word) {
        new Handler(Looper.getMainLooper()).post(() ->
                Toast.makeText(this, Autofill.word(this, word), Toast.LENGTH_LONG).show());
    }
}
