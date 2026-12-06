// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;

/** Local alerts. Rust passes an event number, without any vault data. */
final class VaultNotifications {
    private static final String SYNC = "vault_sync";
    private static final String UPDATES = "vault_updates";
    private static final String LEAKS = "vault_leaks";
    private static final int SYNC_CHANGES = 1, SYNC_PROBLEM = 2, UPDATE = 3, NEW_LEAK = 4;

    private VaultNotifications() {}

    static boolean allowed(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        return manager != null && manager.areNotificationsEnabled()
            && (Build.VERSION.SDK_INT < 33
                || context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                    == PackageManager.PERMISSION_GRANTED);
    }

    static void register(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager == null) return;
        manager.createNotificationChannel(new NotificationChannel(
            SYNC, context.getString(R.string.notice_channel_sync), NotificationManager.IMPORTANCE_LOW));
        manager.createNotificationChannel(new NotificationChannel(
            UPDATES, context.getString(R.string.notice_channel_updates), NotificationManager.IMPORTANCE_DEFAULT));
        manager.createNotificationChannel(new NotificationChannel(
            LEAKS, context.getString(R.string.notice_channel_leaks), NotificationManager.IMPORTANCE_DEFAULT));
    }

    static void clear(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager == null) return;
        for (int id : new int[] { SYNC_CHANGES, SYNC_PROBLEM, UPDATE, NEW_LEAK }) {
            manager.cancel(id);
        }
    }

    static boolean post(Context context, int event) {
        String channel;
        int title;
        int body;
        switch (event) {
            case SYNC_CHANGES:
                channel = SYNC;
                title = R.string.notice_sync_title;
                body = R.string.notice_sync_body;
                break;
            case SYNC_PROBLEM:
                channel = SYNC;
                title = R.string.notice_sync_problem_title;
                body = R.string.notice_sync_problem_body;
                break;
            case UPDATE:
                channel = UPDATES;
                title = R.string.notice_update_title;
                body = R.string.notice_update_body;
                break;
            case NEW_LEAK:
                channel = LEAKS;
                title = R.string.notice_leak_title;
                body = R.string.notice_leak_body;
                break;
            default:
                return false;
        }

        if (!allowed(context)) return false;
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager == null) return false;
        if (manager.getNotificationChannel(channel) == null) register(context);
        NotificationChannel settings = manager.getNotificationChannel(channel);
        if (settings == null || settings.getImportance() == NotificationManager.IMPORTANCE_NONE) {
            return false;
        }
        Intent launch = new Intent(context, VaultActivity.class)
            .setAction(Intent.ACTION_MAIN)
            .addCategory(Intent.CATEGORY_LAUNCHER)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent open = PendingIntent.getActivity(context, event, launch, PendingIntent.FLAG_IMMUTABLE);
        Notification notification = new Notification.Builder(context, channel)
            .setSmallIcon(R.drawable.vault_notice)
            .setContentTitle(context.getString(title))
            .setContentText(context.getString(body))
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setContentIntent(open)
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .build();
        try {
            manager.notify(event, notification);
            return true;
        } catch (SecurityException ignored) {
            // Permission can be revoked between the check and delivery.
            return false;
        }
    }
}
