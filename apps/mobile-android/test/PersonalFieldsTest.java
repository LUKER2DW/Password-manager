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
        if (!"city".equals(PersonalFields.classify(true,
                new String[]{"section-order", "shipping", "address-level2"}, null, "city"))) {
            throw new AssertionError("Chromium's autocomplete tokens carry a shipping city");
        }
        if (!"mobile".equals(PersonalFields.classify(true,
                new String[]{"billing", "mobile", "tel"}, null))) {
            throw new AssertionError("The contact qualifier distinguishes mobile phones");
        }
        check(null, true, "cc-csc", null, "cc-number");
        check(null, true, "username", null, "email");
        if (!PersonalFields.isWebControl("input", "select-one")
                || !PersonalFields.isWebControl("select", null)
                || !PersonalFields.isWebControl("input", "textarea")
                || PersonalFields.isWebControl("input", "hidden")
                || PersonalFields.isWebControl("input", "password")
                || PersonalFields.isWebControl("input", "select-multiple")) {
            throw new AssertionError("Only compatible web controls should offer personal data");
        }
        if (!PersonalFields.isEmptyOption("card_month", 0, "MM")
                || !PersonalFields.isEmptyOption("card_year", 0, "YYYY")
                || PersonalFields.isEmptyOption("card_month", 1, "01")
                || PersonalFields.isEmptyOption("country", 0, "MM")) {
            throw new AssertionError("Only matching empty options should be eligible");
        }
    }

    private static void check(String expected, boolean web, String hint, String token, String... names) {
        String actual = PersonalFields.classify(web, hint == null ? null : new String[]{hint}, token, names);
        if (!java.util.Objects.equals(expected, actual)) throw new AssertionError(expected + " / " + actual);
    }
}
