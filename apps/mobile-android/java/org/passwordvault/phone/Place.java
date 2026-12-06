// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Bundle;
import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.util.Objects;

/**
 * Who would get what autofill fills, or whose login it saves: the app, as the system names it,
 * what it is signed with, and, when the fields are in a web page, that page's own domain and
 * scheme. It is put together from the very fields that are filled ({@link Fields}), so a domain
 * never comes from another part of the screen than they do.
 *
 * What may be offered there is decided by the app (vault_mobile::autofill::Recipient): a website
 * only when a browser known by its certificate names it, or an app only when its saved package
 * and certificate match this Android-verified signing lineage.
 */
final class Place {
    private static final String APP = "org.passwordvault.phone.APP";
    private static final String DOMAIN = "org.passwordvault.phone.DOMAIN";
    private static final String SCHEME = "org.passwordvault.phone.SCHEME";
    private static final String SIGNERS = "org.passwordvault.phone.SIGNERS";

    /** The app's package. */
    final String app;
    /** The web page's domain ("" when there is one that gives none), or null: not in a page. */
    final String domain;
    /** The web page's scheme, or null when it isn't given. */
    final String scheme;
    /**
     * SHA-256 of the app's current signing certificate first, then those Android proved it was
     * rotated from, 32 bytes each; empty when it has several signers or can't be seen.
     */
    final byte[] signers;
    /** Paired SHA-256 and SHA-512 digests from each certificate in the same verified history. */
    final byte[] autofillSigners;
    /** The app opens any https link: a browser. */
    final boolean browser;

    private Place(Context context, String app, String domain, String scheme) {
        this.app = app;
        this.domain = domain;
        this.scheme = scheme;
        PackageManager packages = context.getPackageManager();
        PackageInfo info = signingInfo(packages, app);
        signers = signersOf(info);
        byte[] longSigners = signersOf(info, "SHA-512");
        int count = signers.length / 32;
        if (longSigners.length == count * 64) {
            autofillSigners = new byte[count * 96];
            for (int i = 0; i < count; i++) {
                System.arraycopy(signers, 32 * i, autofillSigners, 96 * i, 32);
                System.arraycopy(longSigners, 64 * i, autofillSigners, 96 * i + 32, 64);
            }
        } else {
            autofillSigners = new byte[0];
        }
        browser = opensAnyLink(packages, app);
    }

    /** Where {@code fields} of {@code app} are. */
    static Place of(Context context, String app, Fields fields) {
        return new Place(context, app, fields.webDomain, fields.webScheme);
    }

    /** Puts the place away next to the request it belongs to. */
    void write(Bundle to) {
        to.putString(APP, app);
        to.putString(DOMAIN, domain);
        to.putString(SCHEME, scheme);
        to.putByteArray(SIGNERS, signers.clone());
    }

    /**
     * The place {@link #write} put away, or null. The current signing lineage is looked up again
     * and must equal the request's snapshot: a replaced app cannot take over a pending answer.
     */
    static Place read(Context context, Bundle from) {
        String app = from == null ? null : from.getString(APP);
        byte[] expectedSigners = from == null ? null : from.getByteArray(SIGNERS);
        if (app == null || expectedSigners == null) {
            return null;
        }
        Place current = new Place(context, app, from.getString(DOMAIN), from.getString(SCHEME));
        return MessageDigest.isEqual(expectedSigners, current.signers) ? current : null;
    }

    /** Whether this is the same signed app and the same page as {@code other}. */
    boolean same(Place other) {
        return other != null && app.equals(other.app) && Objects.equals(domain, other.domain)
                && Objects.equals(scheme, other.scheme)
                && MessageDigest.isEqual(signers, other.signers);
    }

    /**
     * What the prompt says the login goes to: {@code recipient}, as the app named it, and the
     * page's own word when that isn't it (a web page inside an app that isn't a browser).
     */
    String shown(String recipient) {
        return domain == null || domain.isEmpty() || domain.equalsIgnoreCase(recipient)
                ? recipient : recipient + " · " + domain;
    }

    private static PackageInfo signingInfo(PackageManager packages, String app) {
        try {
            return packages.getPackageInfo(app, PackageManager.GET_SIGNING_CERTIFICATES);
        } catch (PackageManager.NameNotFoundException | RuntimeException unavailable) {
            return null;
        }
    }

    static byte[] signersOf(PackageInfo info) {
        return signersOf(info, "SHA-256");
    }

    static byte[] signersOf(PackageInfo info, String algorithm) {
        try {
            if (info == null || info.signingInfo == null || info.signingInfo.hasMultipleSigners()) {
                return new byte[0];
            }
            MessageDigest digest = MessageDigest.getInstance(algorithm);
            Signature[] history = info.signingInfo.getSigningCertificateHistory();
            if (history == null || history.length == 0) {
                return new byte[0];
            }
            ByteArrayOutputStream digests = new ByteArrayOutputStream();
            // Android returns oldest first. New logins bind to the current certificate.
            for (int i = history.length - 1; i >= 0; i--) {
                digests.write(digest.digest(history[i].toByteArray()));
            }
            return digests.toByteArray();
        } catch (Exception e) {
            // Not there, or Android doesn't show it to this app: nothing vouches for it.
            return new byte[0];
        }
    }

    /**
     * Asked with an address no app is made for, so only what opens every https link answers.
     * When it can't be told, it counts as a browser: an unknown one gets nothing.
     */
    private static boolean opensAnyLink(PackageManager packages, String app) {
        try {
            Intent link = new Intent(Intent.ACTION_VIEW, Uri.parse("https://vault.invalid/"))
                    .addCategory(Intent.CATEGORY_BROWSABLE)
                    .setPackage(app);
            return !packages.queryIntentActivities(link, PackageManager.MATCH_ALL).isEmpty();
        } catch (Exception e) {
            return true;
        }
    }
}
