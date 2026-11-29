// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;

/**
 * "Link this app to the site's login?", asked after a login was saved from an app that its
 * website lists (Digital Asset Links), when the vault has that site's login for the same
 * account. The app's login is saved already; a yes adds the app to the site's login (one
 * password and one-time code for both) and moves the app's own to the trash, a no keeps the
 * two apart. When the passwords differ, the yes also says the site login's password becomes
 * the new one (the old one kept in its history).
 *
 * Not exported: only the autofill service's pending intent leads here. Nothing secret is in the
 * intent: the offer is kept in the app (src/autofill.rs) under its number, answered once, and
 * checked again there before anything changes.
 */
public class LinkActivity extends Activity {
    static {
        System.loadLibrary("vault_mobile_android");
    }

    static final String NUMBER = "org.passwordvault.phone.LINK_NUMBER";
    static final String SITE = "org.passwordvault.phone.LINK_SITE";
    static final String APP = "org.passwordvault.phone.LINK_APP";
    static final String SAME = "org.passwordvault.phone.LINK_SAME";

    private boolean answered;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Shield.guardAlways(getWindow());
        Intent intent = getIntent();
        String number = intent.getStringExtra(NUMBER);
        String site = intent.getStringExtra(SITE);
        String app = intent.getStringExtra(APP);
        boolean same = intent.getBooleanExtra(SAME, false);
        if (number == null || site == null || app == null) {
            finish();
            return;
        }
        String message = String.format(
                Autofill.word(this, same ? "autofill_link_same" : "autofill_link_other"), app, site);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(String.format(Autofill.word(this, "autofill_link_title"), site))
                .setMessage(message)
                .setPositiveButton(Autofill.word(this, same ? "autofill_link_yes" : "autofill_link_update"),
                        (shown, which) -> answer(number, true, !same))
                .setNegativeButton(Autofill.word(this, "autofill_link_no"),
                        (shown, which) -> answer(number, false, false))
                .setOnCancelListener(shown -> answer(number, false, false))
                .create();
        // Out of screenshots, and no other app's overlay over the question.
        Shield.guard(dialog);
        dialog.show();
    }

    private void answer(String number, boolean link, boolean takePassword) {
        if (answered) {
            return;
        }
        answered = true;
        // The app answers on its own thread: never wait for it on this one.
        new Thread(() -> {
            int linked = Autofill.link(number, link, takePassword);
            new Handler(Looper.getMainLooper()).post(() -> {
                if (link) {
                    Toast.makeText(this, Autofill.word(this,
                            linked == 1 ? "autofill_linked" : "autofill_not_linked"),
                            Toast.LENGTH_LONG).show();
                }
                finish();
            });
        }).start();
    }
}
