// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.service.autofill.AutofillService;
import android.service.autofill.CustomDescription;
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
 * - With the vault locked, the offer is "Unlock Vault to fill": a fingerprint opens the vault
 *   just long enough to read the logins for that place.
 * - On a password field, "Use a strong password" fills one made by the app's generator.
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
    static {
        System.loadLibrary("vault_mobile_android");
    }

    private static int requests;

    @Override
    public void onCreate() {
        super.onCreate();
        Autofill.useFolder(getFilesDir().getAbsolutePath());
    }

    @Override
    public void onFillRequest(FillRequest request, CancellationSignal cancel, FillCallback callback) {
        List<FillContext> contexts = request.getFillContexts();
        AssistStructure structure = contexts.get(contexts.size() - 1).getStructure();
        String app = structure.getActivityComponent().getPackageName();
        if (getPackageName().equals(app)) {
            callback.onSuccess(null);
            return;
        }
        Fields fields = Fields.find(structure);
        // A frame of another site than the page around it: nothing is offered (Fields).
        if ((fields.password == null && fields.username == null && fields.code == null && !fields.asksForPersonal())
                || fields.framedByAnotherSite()) {
            callback.onSuccess(null);
            return;
        }
        // Null when the keyboard shows no suggestions of its own.
        InlineSuggestionsRequest inline = request.getInlineSuggestionsRequest();
        new Thread(() -> {
            try {
                Place place = Place.of(this, app, fields);
                // An app whose fields name a website: does the site list it? (network, kept)
                Autofill.checkLinks(place);
                String recipient = Autofill.recipient(place);
                callback.onSuccess(recipient == null ? null
                        : fields.asksForPersonal() ? respondPersonal(fields, place, recipient, inline)
                        : fields.asksForCode() ? respondCode(fields, place, inline)
                        : respond(fields, place, recipient, inline));
            } catch (Exception e) {
                callback.onFailure(String.valueOf(e.getMessage()));
            }
        }).start();
    }

    private FillResponse respondPersonal(Fields fields, Place place, String recipient, InlineSuggestionsRequest inline) {
        // Email-only sign-ins can also request a contact. Keep their existing login choices.
        boolean emailLogin = fields.password == null && "email".equals(fields.personalField)
                && fields.focusedField.equals(fields.username);
        FillResponse.Builder response = new FillResponse.Builder();
        int shown = emailLogin ? addLogins(response, fields, place, inline) : 0;
        String[] choices = Autofill.personal(place, fields.personalField, null);
        if (choices == null || choices.length < 2) return shown == 0 ? null : response.build();
        for (int i = 0; i + 1 < choices.length; i += 2) {
            String title = choices[i + 1];
            Intent intent = asking(place, choices[i])
                    .putExtra(AutofillActivity.PERSONAL, fields.personalField)
                    .putExtra(AutofillActivity.TARGET, fields.focusedField);
            response.addDataset(confirmedField(fields.focusedField, intent, title,
                    place.shown(recipient), inline, shown++));
        }
        return response.build();
    }

    /** The offers for a one-time code's field: each login for the place that has a code. */
    private FillResponse respondCode(Fields fields, Place place, InlineSuggestionsRequest inline) {
        FillResponse.Builder response = new FillResponse.Builder();
        // id, title, username for each login with a code (no code until one is chosen).
        String[] codes = Autofill.openCodes(place);
        String detail = Autofill.word(this, "autofill_code_detail");
        if (codes == null) {
            response.addDataset(lockedCode(fields, place, null,
                    Autofill.word(this, "autofill_unlock"), detail, inline, 0));
            return response.build();
        }
        int shown = 0;
        for (int i = 0; i + 2 < codes.length; i += 3) {
            String user = codes[i + 2];
            String first = codes[i + 1];
            response.addDataset(lockedCode(fields, place, codes[i], first,
                    user.isEmpty() ? detail : user, inline, shown++));
        }
        return shown == 0 ? null : response.build();
    }

    private int addLogins(FillResponse.Builder response, Fields fields, Place place,
            InlineSuggestionsRequest inline) {
        int shown = 0;
        // id, title, username for each login (no passwords until one is chosen and confirmed).
        String[] logins = Autofill.openLogins(place);
        if (logins == null) {
            response.addDataset(locked(fields, place, null,
                    Autofill.word(this, "autofill_unlock"), null, inline, shown++));
        } else {
            for (int i = 0; i + 2 < logins.length; i += 3) {
                String user = logins[i + 2];
                response.addDataset(locked(fields, place, logins[i],
                        user.isEmpty() ? logins[i + 1] : user, user.isEmpty() ? null : logins[i + 1],
                        inline, shown++));
            }
        }
        return shown;
    }

    private FillResponse respond(Fields fields, Place place, String recipient,
            InlineSuggestionsRequest inline) {
        FillResponse.Builder response = new FillResponse.Builder();
        int shown = addLogins(response, fields, place, inline);
        boolean any = shown > 0;
        if (fields.password != null) {
            String strong = Autofill.suggest();
            if (strong != null) {
                // Into every field that takes the new password (its confirmation too), and
                // never into a change form's current password.
                Dataset.Builder suggestion = new Dataset.Builder();
                String first = Autofill.word(this, "autofill_suggest");
                String second = Autofill.word(this, "autofill_suggest_detail");
                android.widget.RemoteViews row = Autofill.row(this, first, second);
                InlinePresentation chip = Autofill.inline(this, inline, shown++, first, second);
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
            int types = SaveInfo.SAVE_DATA_TYPE_PASSWORD
                    | (fields.username != null ? SaveInfo.SAVE_DATA_TYPE_USERNAME : 0);
            SaveInfo.Builder save = new SaveInfo.Builder(types, new AutofillId[] {fields.password});
            // The username and the other password fields: what is saved may be the new one.
            AutofillId[] others = fields.otherPasswords();
            AutofillId[] optional = new AutofillId[others.length + (fields.username != null ? 1 : 0)];
            System.arraycopy(others, 0, optional, 0, others.length);
            if (fields.username != null) {
                optional[others.length] = fields.username;
            }
            if (optional.length > 0) {
                save.setOptionalIds(optional);
            }
            // A legacy package-only facet is rebound only through this explicit save. Show the
            // complete signer that will be recorded so package text is never the whole identity.
            if (place.app.equals(recipient)) {
                save.setCustomDescription(new CustomDescription.Builder(
                        Autofill.identity(this, recipient, place.currentSigner())).build());
            }
            response.setSaveInfo(save.build());
            // Comes back with the save: it is for this place and this password field.
            Bundle asked = new Bundle();
            place.write(asked);
            asked.putParcelable(AutofillActivity.PASSWORD, fields.password);
            response.setClientState(asked);
            any = true;
        }
        return any ? response.build() : null;
    }

    /**
     * An offer whose values come only after {@link AutofillActivity} confirms: one login
     * ({@code item}), or, with the vault locked ({@code item} null), whichever the person picks.
     * {@code index}: its place among the offers, for the keyboard's bar.
     */
    private Dataset locked(Fields fields, Place place, String item, String first, String second,
            InlineSuggestionsRequest inline, int index) {
        Intent intent = asking(place, item)
                .putExtra(AutofillActivity.USERNAME, fields.username)
                .putExtra(AutofillActivity.PASSWORD, fields.password);
        Dataset.Builder dataset = new Dataset.Builder();
        android.widget.RemoteViews row = Autofill.row(this, first, second);
        InlinePresentation chip = Autofill.inline(this, inline, index, first, second);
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

    /** {@link #locked} for a one-time code's field: the code comes after the confirmation. */
    private Dataset lockedCode(Fields fields, Place place, String item, String first,
            String second, InlineSuggestionsRequest inline, int index) {
        Intent intent = asking(place, item).putExtra(AutofillActivity.CODE, fields.code);
        return confirmedField(fields.code, intent, first, second, inline, index);
    }

    private Dataset confirmedField(AutofillId id, Intent intent, String first, String second,
            InlineSuggestionsRequest inline, int index) {
        Dataset.Builder dataset = new Dataset.Builder();
        android.widget.RemoteViews row = Autofill.row(this, first, second);
        InlinePresentation chip = Autofill.inline(this, inline, index, first, second);
        if (chip != null) {
            dataset.setValue(id, null, row, chip);
        } else {
            dataset.setValue(id, null, row);
        }
        dataset.setAuthentication(pending(intent).getIntentSender());
        return dataset.build();
    }

    /** The activity that confirms, for this place and login. */
    private Intent asking(Place place, String item) {
        Bundle asked = new Bundle();
        place.write(asked);
        return new Intent(this, AutofillActivity.class)
                .putExtras(asked)
                .putExtra(AutofillActivity.PERSONAL, (String) null)
                .putExtra(AutofillActivity.ITEM, item);
    }

    private PendingIntent pending(Intent intent) {
        // Android adds the form to this intent when the offer is chosen: it must stay mutable.
        // What is put here stays as it is: an intent filled in keeps its own extras.
        int flags = PendingIntent.FLAG_CANCEL_CURRENT | PendingIntent.FLAG_MUTABLE;
        return PendingIntent.getActivity(this, ++requests, intent, flags);
    }

    @Override
    public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        List<FillContext> contexts = request.getFillContexts();
        AssistStructure structure = contexts.get(contexts.size() - 1).getStructure();
        String app = structure.getActivityComponent().getPackageName();
        if (getPackageName().equals(app)) {
            callback.onSuccess();
            return;
        }
        // The form the offer was made for, found again by its password field.
        Bundle state = request.getClientState();
        AutofillId password = state == null ? null : state.getParcelable(AutofillActivity.PASSWORD);
        Fields fields = password == null ? null : Fields.holding(structure, password);
        String typed = fields == null ? null : fields.savedPassword();
        if (fields != null && (typed == null || typed.isEmpty() || fields.framedByAnotherSite())) {
            callback.onSuccess();
            return;
        }
        String home = getFilesDir().getAbsolutePath();
        new Thread(() -> {
            int saved = Autofill.NOT_SAVED;
            Place place = fields == null ? null : Place.of(this, app, fields);
            // Another app, or another page, than the one it was offered in: not saved.
            if (place != null && place.same(Place.read(this, state))) {
                String user = fields.usernameValue == null ? "" : fields.usernameValue;
                saved = Autofill.save(home, place, user, typed);
            }
            if (saved == Autofill.NOT_SAVED) {
                callback.onFailure(Autofill.word(this, "autofill_not_saved"));
                // Android only logs that message: the person is told here.
                tell("autofill_not_saved");
                return;
            }
            // A new login of an app its site lists, beside the site's own logins for that
            // account: the person is asked whether the app shares one of them instead.
            String[] offer = saved == Autofill.SAVED ? Autofill.linkOffer() : null;
            if (offer != null && offer.length >= 7 && (offer.length - 3) % 4 == 0) {
                Intent asking = new Intent(this, LinkActivity.class)
                        .putExtra(LinkActivity.NUMBER, offer[0])
                        .putExtra(LinkActivity.SITE, offer[1])
                        .putExtra(LinkActivity.APP, offer[2])
                        .putExtra(LinkActivity.CHOICES,
                                java.util.Arrays.copyOfRange(offer, 3, offer.length));
                PendingIntent pending = PendingIntent.getActivity(this, ++requests, asking,
                        PendingIntent.FLAG_CANCEL_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                callback.onSuccess(pending.getIntentSender());
                return;
            }
            callback.onSuccess();
            if (saved == Autofill.SAVED_BESIDE) {
                tell("autofill_saved_beside");
            }
        }).start();
    }

    private void tell(String word) {
        new Handler(Looper.getMainLooper()).post(() ->
                Toast.makeText(this, Autofill.word(this, word), Toast.LENGTH_LONG).show());
    }
}
