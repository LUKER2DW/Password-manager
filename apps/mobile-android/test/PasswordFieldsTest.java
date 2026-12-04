// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.util.Arrays;
import java.util.List;

public final class PasswordFieldsTest {
    public static void main(String[] args) {
        check(PasswordFields.saveOrder(List.of(false)).equals(List.of(0)));
        check(PasswordFields.saveOrder(List.of(false, true)).equals(List.of(1)));
        check(PasswordFields.saveOrder(List.of(false, true, true)).equals(List.of(1, 2)));
        check(PasswordFields.saveOrder(List.of(false, false, false)).equals(List.of(1, 2)));
        check(PasswordFields.saveOrder(List.of(false, false)).equals(List.of(0, 1)));
        check("fixture".equals(PasswordFields.matchingValue(List.of("fixture", "fixture"))));
        check("fixture".equals(PasswordFields.matchingValue(Arrays.asList(null, "fixture"))));
        check(PasswordFields.matchingValue(List.of("fixture", "different")) == null);
        check(PasswordFields.matchingValue(List.of("")) == null);
    }

    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }
}
