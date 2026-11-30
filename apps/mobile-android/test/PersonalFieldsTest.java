// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

/** Run on a JDK along with PersonalFields.java. No device or vault is needed. */
public final class PersonalFieldsTest {
    public static void main(String[] args) {
        check("city", false, "addressLocality", null, "ignored by native forms");
        check("card_number", false, "creditCardNumber", null);
        check(null, false, "creditCardSecurityCode", null);
        check(null, false, null, null, "passport");
        check("passport", true, null, null, "passport-number");
        check("cpf", true, null, null, "cpf");
        check(null, true, null, null, "cpf", "CPF / CNPJ");
        check(null, true, null, null, "cpf", "rg");
        check(null, true, null, "username", "iban");
        check("holder", true, null, "name", "account-holder");
        check("mobile", false, "phoneNumberDevice", null);
        check("neighbourhood", false, "dependentLocality", null);
        check("branch", true, null, null, "Agência");
        check("mobile", true, null, "shipping mobile tel");
    }

    private static void check(String expected, boolean web, String hint, String token, String... names) {
        String actual = PersonalFields.classify(web, hint == null ? null : new String[]{hint}, token, names);
        if (!java.util.Objects.equals(expected, actual)) throw new AssertionError(expected + " / " + actual);
    }
}
