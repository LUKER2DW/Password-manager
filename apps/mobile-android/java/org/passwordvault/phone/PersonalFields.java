// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.text.Normalizer;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Android hints for native fields, and exact names for fields within HTTPS web views. */
final class PersonalFields {
    private static final Map<String, String> hints = new HashMap<>();
    private static final Map<String, String> webNames = new HashMap<>();
    static {
        add(hints, "name", "name|personName|person-name");
        add(hints, "given", "given-name|personGivenName");
        add(hints, "family", "family-name|personFamilyName");
        add(hints, "email", "email|emailAddress");
        add(hints, "phone", "tel|phoneNumber|phone");
        add(hints, "mobile", "mobile|celular|mobile-phone|phoneNumberDevice");
        add(hints, "street", "address-line1|street-address|postalAddress|streetAddress|logradouro|endereco");
        add(hints, "street_number", "house-number|address-number|street-number");
        add(hints, "complement", "address-line2|extendedAddress|complemento");
        add(hints, "neighbourhood", "address-level3|bairro|neighbourhood|dependentLocality");
        add(hints, "city", "address-level2|addressLocality|cidade");
        add(hints, "region", "address-level1|addressRegion|estado");
        add(hints, "postal", "postal-code|postalCode|cep");
        add(hints, "country", "country|country-name|addressCountry");
        add(hints, "company", "organization|companyName");
        add(hints, "card_holder", "cc-name|creditCardName|cardholderName");
        add(hints, "card_number", "cc-number|creditCardNumber|card-number");
        add(hints, "card_month", "cc-exp-month|creditCardExpirationMonth");
        add(hints, "card_year", "cc-exp-year|creditCardExpirationYear");
        add(hints, "card_expiry", "cc-exp|creditCardExpirationDate");
        add(webNames, "cpf", "cpf|numero do cpf|cadastro de pessoas fisicas");
        add(webNames, "cnpj", "cnpj|numero do cnpj");
        add(webNames, "rg", "rg|registro geral|id-card-number|numero do rg");
        add(webNames, "rg_issuer", "rg-orgao|rg-issuer|orgao emissor do rg");
        add(webNames, "rg_state", "rg-uf|rg-state|uf do rg");
        add(webNames, "licence", "cnh|drivers-license|driving-licence|numero da cnh|licence number cnh");
        add(webNames, "licence_category", "license-category|licence-category|categoria da cnh");
        add(webNames, "licence_expiry", "license-expiry|licence-expiry|validade da cnh");
        add(webNames, "passport", "passport|passport-number|passaporte|numero do passaporte");
        add(webNames, "passport_expiry", "passport-expiry|passport expiration date|validade do passaporte|passport expiry date");
        add(webNames, "iban", "iban|international bank account number");
        add(webNames, "bic", "bic|swift|swift-code|bic-swift|swift-bic");
        add(webNames, "bank_name", "bank-name|nome do banco");
        add(webNames, "bank_code", "bank-code|codigo do banco|banco");
        add(webNames, "branch", "agencia|bank-branch|branch-number");
        add(webNames, "account", "account-number|bank-account-number|conta|numero da conta");
        add(webNames, "account_type", "account-type|tipo-conta|tipo de conta");
        add(webNames, "holder", "account-holder|titular da conta");
        add(webNames, "holder_cpf", "cpf-titular|cpf do titular");
        add(webNames, "holder_cnpj", "cnpj-titular|cnpj do titular");
        add(webNames, "routing", "routing-number|aba-routing-number");
        add(webNames, "sort_code", "sort-code");
        add(webNames, "pix", "pix-key|chave-pix|chave do pix");
    }

    private static String normalize(String value) {
        return Normalizer.normalize(value, Normalizer.Form.NFD).replaceAll("\\p{M}+", "")
                .replaceAll("([a-z])([A-Z])", "$1 $2").toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9]+", " ").trim();
    }

    private static void add(Map<String, String> into, String field, String aliases) {
        for (String alias : aliases.split("\\|")) into.put(normalize(alias), field);
    }

    /** Chromium describes its virtual controls as input, including selects and textareas. */
    static boolean isWebControl(String tag, String type) {
        return tag != null && tag.toLowerCase(Locale.ROOT).matches("input|select|textarea")
                && (type == null || type.toLowerCase(Locale.ROOT).matches("|text|email|tel|number|date|month|select-one|textarea"));
    }

    /** Common placeholders for an unselected month or year in a card form. */
    static boolean isEmptyOption(String field, int index, CharSequence option) {
        if (option == null) return false;
        String label = option.toString().trim().toLowerCase(Locale.ROOT);
        return label.matches("[-—]?") || (index == 0 && ("card_month".equals(field) && label.equals("mm")
                || "card_year".equals(field) && label.matches("yy|yyyy|aa|aaaa")));
    }

    static String classify(boolean web, String[] offeredHints, String autocomplete, String... names) {
        Set<String> found = new HashSet<>();
        if (!web && offeredHints != null) {
            for (String hint : offeredHints) {
                if (hint == null) continue;
                String field = hints.get(normalize(hint));
                if (field == null) return null;
                found.add(field);
            }
        }
        if (web) {
            // Chromium passes the HTML autocomplete tokens as Android hints, without the
            // HTML attribute. Shipping, billing and section names qualify the final field.
            if (autocomplete == null && offeredHints != null) {
                autocomplete = String.join(" ", offeredHints);
            }
            String mark = null;
            if (autocomplete != null && !autocomplete.trim().isEmpty()) {
                String[] parts = autocomplete.trim().toLowerCase(Locale.ROOT).split("\\s+");
                String last = parts[parts.length - 1];
                mark = hints.get(normalize(last));
                if (mark == null && !"on".equals(last) && !"off".equals(last)) return null;
                if ("phone".equals(mark) && java.util.Arrays.asList(parts).contains("mobile")) mark = "mobile";
            }
            for (String name : names) {
                if (name == null) continue;
                String words = normalize(name);
                if (words.matches(".*\\b(password|senha|cvv|cvc|otp|username)\\b.*")) return null;
                long docs = java.util.Arrays.stream(words.split(" ")).filter(
                        w -> w.matches("cpf|cnpj|rg|cnh|passport|iban")).distinct().count();
                if (docs > 1) return null;
                String field = webNames.get(words);
                if (field == null) field = hints.get(words);
                if (field != null) found.add(field);
                else if (docs != 0) return null;
            }
            if (mark != null && !(mark.equals("name") && found.contains("holder"))) found.add(mark);
        }
        return found.size() == 1 ? found.iterator().next() : null;
    }

    private PersonalFields() {}
}
