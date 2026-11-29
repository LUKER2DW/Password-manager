// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;

/**
 * Takes a copied secret back from the clipboard when the app can't: an alarm left with Android
 * right after the copy, for the seconds Settings says. The app clears the clipboard itself with
 * its own timer (and cancels this alarm then), but Android freezes an app in the background,
 * and a frozen app's timer fires only once the person comes back. The alarm's broadcast wakes
 * the app on time.
 *
 * Not exported: only the PendingIntent the app gave the alarm leads here. It clears the
 * clipboard when it still holds the clip the app made (the same time stamp), or when Android
 * won't let a background app look at it; a clip copied later in another app that it can see
 * stays.
 */
public class ClipboardClear extends BroadcastReceiver {
    private static final String STAMP = "stamp";

    /** After {@code seconds}, or never again when {@code seconds} is below zero. */
    static void schedule(Context context, int seconds) {
        AlarmManager alarms = context.getSystemService(AlarmManager.class);
        ClipboardManager clipboard = context.getSystemService(ClipboardManager.class);
        if (alarms == null || clipboard == null) {
            return;
        }
        Intent intent = new Intent(context, ClipboardClear.class);
        if (seconds < 0) {
            PendingIntent pending = PendingIntent.getBroadcast(context, 0, intent,
                    PendingIntent.FLAG_NO_CREATE | PendingIntent.FLAG_IMMUTABLE);
            if (pending != null) {
                alarms.cancel(pending);
                pending.cancel();
            }
            return;
        }
        // The app is in front now (it has just copied), so it may read the clip's description.
        ClipDescription description = clipboard.getPrimaryClipDescription();
        intent.putExtra(STAMP, description == null ? -1L : description.getTimestamp());
        PendingIntent pending = PendingIntent.getBroadcast(context, 0, intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        // Not exact (that needs a permission of its own), but within a few seconds of it.
        alarms.setWindow(AlarmManager.ELAPSED_REALTIME,
                SystemClock.elapsedRealtime() + seconds * 1000L, 5000L, pending);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        ClipboardManager clipboard = context.getSystemService(ClipboardManager.class);
        if (clipboard == null) {
            return;
        }
        long stamp = intent.getLongExtra(STAMP, -1L);
        ClipDescription description;
        try {
            description = clipboard.getPrimaryClipDescription();
        } catch (Exception e) {
            description = null;
        }
        if (description == null || description.getTimestamp() == stamp) {
            clipboard.clearPrimaryClip();
        }
    }
}
