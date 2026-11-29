// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/**
 * "Link this app to the site's login?", asked after a login was saved from an app that its
 * website lists (Digital Asset Links), when the vault has that site's logins for the same
 * account. The app's login is saved already; a yes adds the app to the site's login (one
 * password and one-time code for both) and moves the app's own to the trash, a no keeps the
 * two apart. When the passwords differ, the yes also says the site login's password becomes
 * the new one (the old one kept in its history). With several of the site's logins for the
 * account, the person picks one from a list first. Logins behind the item lock are never in
 * it (src/autofill.rs).
 *
 * Not exported: only the autofill service's pending intent leads here. Nothing secret is in the
 * intent (titles, usernames, websites and whether the passwords are the same): the offer is
 * kept in the app (src/autofill.rs) under its number, answered once, and checked again there
 * before anything changes.
 */
public class LinkActivity extends Activity {
    static {
        System.loadLibrary("vault_mobile_android");
    }

    static final String NUMBER = "org.passwordvault.phone.LINK_NUMBER";
    static final String SITE = "org.passwordvault.phone.LINK_SITE";
    static final String APP = "org.passwordvault.phone.LINK_APP";
    /** Four strings per login of the site: title, username, website, "1" for the same password. */
    static final String CHOICES = "org.passwordvault.phone.LINK_CHOICES";

    private boolean answered;
    /** The login chosen (-1: none yet, with several). */
    private int chosen = -1;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Shield.guardAlways(getWindow());
        Intent intent = getIntent();
        String number = intent.getStringExtra(NUMBER);
        String site = intent.getStringExtra(SITE);
        String app = intent.getStringExtra(APP);
        String[] choices = intent.getStringArrayExtra(CHOICES);
        if (number == null || site == null || app == null || choices == null
                || choices.length < 4 || choices.length % 4 != 0) {
            finish();
            return;
        }
        int count = choices.length / 4;
        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle(String.format(Autofill.word(this, "autofill_link_title"), site))
                .setNegativeButton(Autofill.word(this, "autofill_link_no"),
                        (shown, which) -> answer(number, 0, false, false))
                .setOnCancelListener(shown -> answer(number, 0, false, false));
        AlertDialog dialog;
        if (count == 1) {
            boolean same = "1".equals(choices[3]);
            chosen = 0;
            dialog = builder
                    .setMessage(String.format(Autofill.word(this,
                            same ? "autofill_link_same" : "autofill_link_other"), app, site))
                    .setPositiveButton(Autofill.word(this,
                            same ? "autofill_link_yes" : "autofill_link_update"),
                            (shown, which) -> answer(number, 0, true, !same))
                    .create();
        } else {
            TextView note = new TextView(this);
            note.setText(Autofill.word(this, "autofill_link_other_note"));
            note.setVisibility(View.GONE);
            dialog = builder
                    .setView(choiceList(String.format(
                            Autofill.word(this, "autofill_link_several"), app, site),
                            choices, note))
                    // Its words and whether it may be tapped follow the login chosen.
                    .setPositiveButton(Autofill.word(this, "autofill_link_yes"),
                            (shown, which) -> answer(number, chosen, true,
                                    chosen >= 0 && !"1".equals(choices[chosen * 4 + 3])))
                    .create();
            dialog.setOnShowListener(shown -> {
                Button link = dialog.getButton(DialogInterface.BUTTON_POSITIVE);
                link.setEnabled(false);
                group.setOnCheckedChangeListener((radios, id) -> {
                    // A row's id is its place in the offer, plus one.
                    chosen = id > 0 && id <= count ? id - 1 : -1;
                    boolean same = chosen >= 0 && "1".equals(choices[chosen * 4 + 3]);
                    link.setEnabled(chosen >= 0);
                    link.setText(Autofill.word(this,
                            same ? "autofill_link_yes" : "autofill_link_update"));
                    note.setVisibility(chosen >= 0 && !same ? View.VISIBLE : View.GONE);
                });
            });
        }
        // Out of screenshots, and no other app's overlay over the question.
        Shield.guard(dialog);
        dialog.show();
    }

    /** The list's radio buttons, made by {@link #choiceList}. */
    private RadioGroup group;

    /** What the dialog shows with several logins: the words, one row per login, the note. */
    private View choiceList(String words, String[] choices, TextView note) {
        int pad = dp(20);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(pad, dp(8), pad, 0);
        TextView text = new TextView(this);
        text.setText(words);
        column.addView(text);
        group = new RadioGroup(this);
        group.setPadding(0, dp(8), 0, dp(8));
        for (int i = 0; i < choices.length / 4; i++) {
            RadioButton row = new RadioButton(this);
            // The row's id is its place in the offer, plus one (never View.NO_ID).
            row.setId(i + 1);
            row.setText(choices[i * 4] + "\n" + choices[i * 4 + 1] + " · " + choices[i * 4 + 2]);
            row.setPadding(dp(4), dp(6), 0, dp(6));
            group.addView(row);
        }
        column.addView(group);
        column.addView(note);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(column);
        return scroll;
    }

    private int dp(int value) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value,
                getResources().getDisplayMetrics());
    }

    private void answer(String number, int choice, boolean link, boolean takePassword) {
        if (answered) {
            return;
        }
        answered = true;
        // Nothing chosen from the list: nothing is linked.
        boolean linking = link && choice >= 0;
        // The app answers on its own thread: never wait for it on this one.
        new Thread(() -> {
            int linked = Autofill.link(number, Math.max(choice, 0), linking, takePassword);
            new Handler(Looper.getMainLooper()).post(() -> {
                if (linking) {
                    Toast.makeText(this, Autofill.word(this,
                            linked == 1 ? "autofill_linked" : "autofill_not_linked"),
                            Toast.LENGTH_LONG).show();
                }
                finish();
            });
        }).start();
    }
}
