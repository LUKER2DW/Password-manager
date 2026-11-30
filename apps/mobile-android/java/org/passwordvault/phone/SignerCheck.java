// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.util.Arrays;
import java.util.List;

/**
 * Whether an update's signing certificates let it replace the app (Updates.java), decided on
 * the certificates' encoded bytes alone, so a JDK tests it without a phone (SignerCheckTest).
 *
 * An update is taken when it is signed by the very same certificates as the app, or when it is
 * signed by one certificate that rotated from the app's: APK Signature Scheme v3 carries a proof
 * of rotation (a lineage, each certificate signing the next; docs/CODE_SIGNING.md), which
 * Android checks before it reports it as the update's signing history. The app's certificate
 * has to be in that history before the update's own, the last one. Nothing else is taken: not
 * a certificate the app's never signed over to, not an older certificate after a rotation (the
 * history of an update signed by the older one alone doesn't hold the newer one), and not
 * several signers mixed.
 */
final class SignerCheck {
    private SignerCheck() {}

    /**
     * {@code installed}: the app's current signers; {@code update}: the update's; {@code history}:
     * the update's proven signing history, oldest first and its current signer last, or null when
     * it has none (no rotation, or several signers).
     */
    static boolean takes(List<byte[]> installed, List<byte[]> update, List<byte[]> history) {
        if (installed == null || update == null || installed.isEmpty() || update.isEmpty()) {
            return false;
        }
        if (sameSet(installed, update)) {
            return true;
        }
        if (installed.size() != 1 || update.size() != 1 || history == null || history.size() < 2) {
            return false;
        }
        byte[] current = update.get(0);
        if (!Arrays.equals(history.get(history.size() - 1), current)) {
            return false;
        }
        byte[] own = installed.get(0);
        for (int i = 0; i < history.size() - 1; i++) {
            if (Arrays.equals(history.get(i), own)) {
                return true;
            }
        }
        return false;
    }

    private static boolean sameSet(List<byte[]> one, List<byte[]> other) {
        return containsAll(one, other) && containsAll(other, one);
    }

    private static boolean containsAll(List<byte[]> where, List<byte[]> what) {
        for (byte[] item : what) {
            boolean found = false;
            for (byte[] candidate : where) {
                if (Arrays.equals(candidate, item)) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                return false;
            }
        }
        return true;
    }
}
