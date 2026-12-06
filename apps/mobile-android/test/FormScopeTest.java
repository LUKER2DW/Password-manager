// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.util.List;
import java.util.Map;

public final class FormScopeTest {
    public static void main(String[] args) {
        List<String> all = List.of("login-user", "login-current", "signup-user", "signup-new", "signup-confirm");
        Map<String, String> parents = Map.of(
                "login-user", "login-label", "login-label", "login-card", "login-current", "login-card",
                "signup-user", "signup-card", "signup-new", "signup-card", "signup-confirm", "signup-card",
                "login-card", "activity", "signup-card", "activity");
        check(select(all, parents, "login-current").equals(List.of("login-user", "login-current")));
        check(select(all, parents, "login-user").equals(List.of("login-user", "login-current")));
        check(select(all, parents, "signup-new").equals(List.of("signup-user", "signup-new", "signup-confirm")));

        Map<String, String> flat = Map.of("login-user", "activity", "login-current", "activity",
                "signup-user", "activity", "signup-new", "activity", "signup-confirm", "activity");
        check(select(all, flat, "signup-user").equals(List.of("signup-user")));
        check(select(all, flat, "login-current").equals(List.of("login-current")));
        List<String> pairs = List.of("login-user", "login-current", "signup-user", "signup-new");
        check(select(pairs, flat, "login-user").equals(List.of("login-user", "login-current")));
        check(select(pairs, flat, "signup-new").equals(List.of("signup-user", "signup-new")));
        List<String> shuffled = List.of("login-user", "signup-user", "login-current", "signup-new");
        check(select(shuffled, flat, "signup-new").equals(List.of("signup-new")));
        check(select(List.of("login-user", "login-current", "signup-new", "signup-confirm"), flat, "login-current")
                .equals(List.of("login-user", "login-current", "signup-new", "signup-confirm")));
    }

    private static List<String> select(List<String> group, Map<String, String> parents, String focus) {
        return FormScope.select(group, parents, focus, field -> field.endsWith("-user"),
                field -> !field.endsWith("-user"), field -> field.endsWith("-current"));
    }

    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }
}
