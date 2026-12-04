// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.util.ArrayList;
import java.util.List;

/** Which fields contain the password being saved, in Android's form order. */
final class PasswordFields {
    private PasswordFields() {}

    static List<Integer> saveOrder(List<Boolean> markedNew) {
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < markedNew.size(); i++) {
            if (markedNew.get(i)) order.add(i);
        }
        if (!order.isEmpty()) return order;
        // One login password, a sign-up pair, or the last two of a change form.
        for (int i = Math.max(0, markedNew.size() - 2); i < markedNew.size(); i++) {
            order.add(i);
        }
        return order;
    }

    static String matchingValue(List<String> values) {
        String password = null;
        for (String value : values) {
            if (value == null || value.isEmpty()) continue;
            if (password != null && !password.equals(value)) return null;
            password = value;
        }
        return password;
    }
}
