// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.util.Arrays;
public final class StudentLoginTest {
    public static void main(String[] args) {
        check(StudentLogin.part(null, "Digite seu RA") == StudentLogin.Part.NUMBER);
        check(StudentLogin.part("Dígito RA") == StudentLogin.Part.DIGIT);
        check(StudentLogin.part("UF") == StudentLogin.Part.STATE);
        check(StudentLogin.part("senha", "Outro campo") == StudentLogin.Part.OTHER);
        check(Arrays.equals(StudentLogin.split("000123456xsp"), new String[]{"000123456", "x", "SP"}));
        check(StudentLogin.split("000123456") == null);
        check(StudentLogin.split("0001234567ZZ") == null);
    }
    private static void check(boolean value) { if (!value) throw new AssertionError(); }
}
