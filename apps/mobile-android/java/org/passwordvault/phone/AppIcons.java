// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.Drawable;
import java.util.Arrays;

/** Draws the Android icon of an installed app only once its saved signer is verified. */
final class AppIcons {
    static final int SIZE = 64;

    private AppIcons() {}

    static boolean signedBy(Context context, String name, byte[] signer) {
        try {
            PackageInfo info = context.getPackageManager().getPackageInfo(
                    name, PackageManager.GET_SIGNING_CERTIFICATES);
            return matchesSigner(info, signer);
        } catch (PackageManager.NameNotFoundException | RuntimeException unavailable) {
            return false;
        }
    }

    private static boolean matchesSigner(PackageInfo info, byte[] signer) {
        if (signer == null || (signer.length != 32 && signer.length != 64)) return false;
        byte[] installed = Place.signersOf(info, signer.length == 32 ? "SHA-256" : "SHA-512");
        for (int at = 0; at < installed.length; at += signer.length) {
            if (Arrays.equals(signer, Arrays.copyOfRange(installed, at, at + signer.length))) {
                return true;
            }
        }
        return false;
    }

    static Bitmap load(Context context, String name, byte[] signer) {
        try {
            PackageManager packages = context.getPackageManager();
            PackageInfo info = packages.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES);
            if (info.applicationInfo == null || info.applicationInfo.icon == 0
                    || !matchesSigner(info, signer)) return null;
            Drawable icon = packages.getApplicationIcon(info.applicationInfo);
            Bitmap pixels = Bitmap.createBitmap(SIZE, SIZE, Bitmap.Config.ARGB_8888);
            icon.setBounds(0, 0, SIZE, SIZE);
            icon.draw(new Canvas(pixels));
            return pixels;
        } catch (PackageManager.NameNotFoundException | RuntimeException unavailable) {
            // Removed, invisible to the package manager, or Android couldn't draw the icon.
        }
        return null;
    }

    static byte[] rgba(Bitmap image) {
        if (image == null) return null;
        int[] colors = new int[SIZE * SIZE];
        image.getPixels(colors, 0, SIZE, 0, 0, SIZE, SIZE);
        byte[] pixels = new byte[colors.length * 4];
        for (int i = 0; i < colors.length; i++) {
            int color = colors[i];
            pixels[4 * i] = (byte) (color >>> 16);
            pixels[4 * i + 1] = (byte) (color >>> 8);
            pixels[4 * i + 2] = (byte) color;
            pixels[4 * i + 3] = (byte) (color >>> 24);
        }
        return pixels;
    }
}
