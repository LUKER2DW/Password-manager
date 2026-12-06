// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/** Credential roles and password targets in one form's field order. */
final class PasswordFields {
    private static final Pattern CAMEL_CASE = Pattern.compile("([a-z])([A-Z])");
    private static final Pattern SEPARATORS = Pattern.compile("[_-]+");
    private static final Pattern CONFIRM_NAME = Pattern.compile("\\b(confirm\\w*|repeat|repetir|confirmation)\\b");
    private static final Pattern CURRENT_NAME = Pattern.compile("\\b(current|old|atual|antiga)\\b");
    private static final Pattern NEW_NAME = Pattern.compile("\\b(new|nova|novo)\\b");
    private static final Pattern USER_NAME = Pattern.compile("\\b(user(?:name|id)?|login|identifier|identificador|usu[aá]rio)\\b");
    private static final Pattern EMAIL_NAME = Pattern.compile("\\b(e ?mail)\\b");

    enum Role {
        OTHER, TEXT, EMAIL, IDENTIFIER, USERNAME, PASSWORD, CURRENT, NEW, CONFIRM;

        boolean isPassword() {
            return this == PASSWORD || this == CURRENT || this == NEW || this == CONFIRM;
        }

        int usernameRank() {
            if (this == USERNAME) return 3;
            if (this == EMAIL || this == IDENTIFIER) return 2;
            return this == TEXT ? 1 : 0;
        }
    }

    static final class Targets {
        final int login;
        final List<Integer> generate;
        final List<Integer> save;

        Targets(int login, List<Integer> generate, List<Integer> save) {
            this.login = login;
            this.generate = generate;
            this.save = save;
        }
    }

    private PasswordFields() {}

    static String section(String autocomplete, String[] hints) {
        String source = autocomplete != null ? autocomplete : joined(hints);
        for (String word : tokens(source)) {
            if (word.startsWith("section-") && word.length() > "section-".length()) return word;
        }
        return "";
    }

    static Role classify(String autocomplete, String[] hints, Role input, String... names) {
        Role html = marked(autocomplete);
        if (html != null) return html;
        Role platform = marked(joined(hints));
        if (platform != null && platform != Role.PASSWORD) return platform;
        if (input.isPassword() || platform == Role.PASSWORD) {
            for (String name : names) {
                if (name == null) continue;
                String words = words(name);
                if (CONFIRM_NAME.matcher(words).find()) return Role.CONFIRM;
                if (CURRENT_NAME.matcher(words).find()) return Role.CURRENT;
                if (NEW_NAME.matcher(words).find()) return Role.NEW;
            }
            return Role.PASSWORD;
        }
        if (input == Role.EMAIL) return Role.EMAIL;
        for (String name : names) {
            if (name == null) continue;
            String words = words(name);
            if (USER_NAME.matcher(words).find()) return Role.IDENTIFIER;
            if (EMAIL_NAME.matcher(words).find()) return Role.EMAIL;
        }
        return input;
    }

    private static Role marked(String source) {
        Role result = null;
        for (String token : tokens(source)) {
            if (token.startsWith("cc-") || token.startsWith("creditcard")) return Role.OTHER;
            switch (token) {
                case "username": case "newusername": return Role.USERNAME;
                case "current-password": case "currentpassword": return Role.CURRENT;
                case "new-password": case "newpassword": return Role.NEW;
                case "confirm-password": case "confirmpassword": return Role.CONFIRM;
                case "email": case "emailaddress": result = Role.EMAIL; break;
                case "tel": case "tel-national": case "phonenumber": result = Role.TEXT; break;
                case "password": result = Role.PASSWORD; break;
                case "one-time-code": case "smsotpcode": case "2faappotpcode": case "emailotpcode":
                case "postaladdress": case "postalcode": case "postal-code": case "name": case "street-address":
                case "given-name": case "family-name":
                    return Role.OTHER;
                default: break;
            }
        }
        return result;
    }

    private static String joined(String[] hints) {
        return hints == null ? "" : String.join(" ", hints);
    }

    private static String words(String source) {
        return SEPARATORS.matcher(CAMEL_CASE.matcher(source).replaceAll("$1 $2")).replaceAll(" ")
                .toLowerCase(Locale.ROOT);
    }

    private static String[] tokens(String source) {
        return source == null ? new String[0] : source.trim().toLowerCase(Locale.ROOT).split("\\s+");
    }

    static Targets targets(List<Role> roles) {
        List<Integer> current = new ArrayList<>();
        List<Integer> unmarked = new ArrayList<>();
        List<Integer> fresh = new ArrayList<>();
        List<Integer> confirmation = new ArrayList<>();
        for (int i = 0; i < roles.size(); i++) {
            switch (roles.get(i)) {
                case CURRENT: current.add(i); break;
                case PASSWORD: unmarked.add(i); break;
                case NEW: fresh.add(i); break;
                case CONFIRM: confirmation.add(i); break;
                default: break;
            }
        }
        if (current.size() > 1) return new Targets(-1, List.of(), List.of());
        int login = current.isEmpty() ? -1 : current.get(0);
        if (fresh.isEmpty() && !confirmation.isEmpty()) {
            // A named confirmation can follow a primary field whose role was left implicit.
            int before = confirmation.get(0) - 1;
            if (before >= 0 && unmarked.remove(Integer.valueOf(before))) fresh.add(before);
        }
        if (!fresh.isEmpty()) {
            if (login < 0 && unmarked.size() == 1 && unmarked.get(0) < fresh.get(0)) login = unmarked.get(0);
            fresh.addAll(confirmation);
            return new Targets(login, fresh, fresh);
        }
        if (login >= 0) {
            List<Integer> save = unmarked.isEmpty() && confirmation.isEmpty() ? List.of(login) : List.of();
            return new Targets(login, List.of(), save);
        }
        if (!confirmation.isEmpty()) return new Targets(-1, List.of(), List.of());
        // Unmarked fields in the same group follow the usual one-, two- and three-field order.
        switch (unmarked.size()) {
            case 1: return new Targets(unmarked.get(0), List.of(), unmarked);
            case 2: return new Targets(-1, unmarked, unmarked);
            case 3:
                List<Integer> lastTwo = unmarked.subList(1, 3);
                return new Targets(unmarked.get(0), lastTwo, lastTwo);
            default: return new Targets(-1, List.of(), List.of());
        }
    }

    static String matchingValue(List<String> values) {
        if (values.isEmpty() || values.get(0) == null || values.get(0).isEmpty()) return null;
        String password = values.get(0);
        for (String value : values) {
            if (value == null || value.isEmpty()) continue;
            if (!password.equals(value)) return null;
        }
        return password;
    }
}
