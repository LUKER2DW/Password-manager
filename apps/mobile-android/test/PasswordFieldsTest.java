// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.util.Arrays;
import java.util.List;
import org.passwordvault.phone.PasswordFields.Role;

public final class PasswordFieldsTest {
    public static void main(String[] args) {
        targets(List.of(Role.PASSWORD), 0, List.of(), List.of(0));
        targets(List.of(Role.NEW), -1, List.of(0), List.of(0));
        targets(List.of(Role.PASSWORD, Role.NEW), 0, List.of(1), List.of(1));
        targets(List.of(Role.NEW, Role.CURRENT, Role.CONFIRM), 1, List.of(0, 2), List.of(0, 2));
        targets(List.of(Role.CURRENT, Role.PASSWORD, Role.CONFIRM), 0, List.of(1, 2), List.of(1, 2));
        targets(List.of(Role.PASSWORD, Role.PASSWORD, Role.PASSWORD), 0, List.of(1, 2), List.of(1, 2));
        targets(List.of(Role.PASSWORD, Role.PASSWORD), -1, List.of(0, 1), List.of(0, 1));
        targets(List.of(Role.CURRENT, Role.CURRENT), -1, List.of(), List.of());
        targets(List.of(Role.CURRENT, Role.PASSWORD), 0, List.of(), List.of());
        targets(List.of(Role.CURRENT, Role.CONFIRM), 0, List.of(), List.of());
        targets(List.of(Role.CONFIRM), -1, List.of(), List.of());

        check(PasswordFields.classify("section-login username webauthn", null, Role.EMAIL, "Contact email")
                == Role.USERNAME);
        check(PasswordFields.classify(null, new String[]{"section-signup newPassword"}, Role.TEXT) == Role.NEW);
        check(PasswordFields.classify("section-login current-password", null, Role.TEXT, "newPassword")
                == Role.CURRENT);
        check(PasswordFields.classify(null, null, Role.PASSWORD, "confirme a senha") == Role.CONFIRM);
        check(PasswordFields.classify(null, null, Role.PASSWORD, "Senha atual") == Role.CURRENT);
        check(PasswordFields.classify(null, null, Role.TEXT, "Identificador") == Role.IDENTIFIER);
        check(PasswordFields.classify("one-time-code", null, Role.PASSWORD) == Role.OTHER);
        check(PasswordFields.classify(null, new String[]{"phoneNumber"}, Role.TEXT) == Role.TEXT);
        check(PasswordFields.classify("cc-csc", null, Role.PASSWORD) == Role.OTHER);
        check(PasswordFields.classify(null, new String[]{"notPassword"}, Role.TEXT) == Role.TEXT);
        check(PasswordFields.section(null, new String[]{"section-login", "username"}).equals("section-login"));
        check(PasswordFields.section("section-A current-password", null).equals("section-a"));
        check("fixture".equals(PasswordFields.matchingValue(List.of("fixture", "fixture"))));
        check("fixture".equals(PasswordFields.matchingValue(Arrays.asList("fixture", null))));
        check(PasswordFields.matchingValue(Arrays.asList(null, "fixture")) == null);
        check(PasswordFields.matchingValue(List.of("fixture", "different")) == null);
        check(PasswordFields.matchingValue(List.of("")) == null);
    }

    private static void targets(List<Role> roles, int login, List<Integer> generate, List<Integer> save) {
        PasswordFields.Targets found = PasswordFields.targets(roles);
        check(found.login == login && found.generate.equals(generate) && found.save.equals(save));
    }

    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }
}
