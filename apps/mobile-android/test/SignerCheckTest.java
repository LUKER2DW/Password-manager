// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.util.List;

/** Run on a JDK along with SignerCheck.java. No device or key is needed. */
public final class SignerCheckTest {
    private static final byte[] OLD = {1, 1, 1};
    private static final byte[] NEW = {2, 2, 2};
    private static final byte[] OTHER = {3, 3, 3};

    public static void main(String[] args) {
        // The same certificate, before and after the rotation.
        check(true, List.of(OLD), List.of(OLD), null);
        check(true, List.of(NEW), List.of(NEW), List.of(OLD, NEW));
        // The rotation itself: the app on the old certificate, the update on the new one with
        // the proof that the old one signed over to it.
        check(true, List.of(OLD), List.of(NEW), List.of(OLD, NEW));
        // A rotation further on (old → new → next) is still taken from the old one.
        check(true, List.of(OLD), List.of(OTHER), List.of(OLD, NEW, OTHER));
        // A certificate without a proof, or a proof that doesn't start from the app's.
        check(false, List.of(OLD), List.of(NEW), null);
        check(false, List.of(OLD), List.of(NEW), List.of(NEW));
        check(false, List.of(OLD), List.of(OTHER), List.of(NEW, OTHER));
        // A history whose last certificate isn't the update's signer.
        check(false, List.of(OLD), List.of(OTHER), List.of(OLD, NEW));
        // Back to the old certificate after the rotation.
        check(false, List.of(NEW), List.of(OLD), null);
        check(false, List.of(NEW), List.of(OLD), List.of(OLD));
        // Several signers must match exactly; nothing is taken from nothing.
        check(true, List.of(OLD, NEW), List.of(NEW, OLD), null);
        check(false, List.of(OLD, NEW), List.of(OLD), null);
        check(false, List.of(OLD), List.of(OLD, NEW), List.of(OLD, NEW));
        check(false, List.of(), List.of(OLD), null);
        check(false, List.of(OLD), List.of(), null);
        check(false, null, List.of(OLD), null);
        System.out.println("SignerCheckTest: ok");
    }

    private static void check(boolean expected, List<byte[]> installed, List<byte[]> update,
            List<byte[]> history) {
        if (SignerCheck.takes(installed, update, history) != expected) {
            throw new AssertionError("expected " + expected);
        }
    }
}
