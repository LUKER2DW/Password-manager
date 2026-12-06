// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.text.Normalizer;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A student registry login with separate number, check digit and state controls. */
final class StudentLogin {
    enum Part { NUMBER, DIGIT, STATE, OTHER }
    private static final Pattern NUMBER = Pattern.compile("(?:ra|(?:numero|digite)(?: (?:seu|do|o))? ra)");
    private static final Pattern DIGIT = Pattern.compile("(?:digito(?: (?:do|de))? ra|ra digito)");
    private static final Pattern COMBINED = Pattern.compile("([0-9]{1,16})([0-9Xx])([a-zA-Z]{2})");
    private static final java.util.Set<String> STATES = new java.util.HashSet<>(java.util.Arrays.asList(
            "AC AL AP AM BA CE DF ES GO MA MT MS MG PA PB PR PE PI RJ RN RS RO RR SC SP SE TO".split(" ")));

    static Part part(CharSequence... names) {
        for (CharSequence name : names) {
            if (name == null) continue;
            String normalized = Normalizer.normalize(name, Normalizer.Form.NFD).replaceAll("\\p{M}", "")
                    .toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", " ").trim();
            if (DIGIT.matcher(normalized).matches()) return Part.DIGIT;
            if (NUMBER.matcher(normalized).matches()) return Part.NUMBER;
            if ("uf".equals(normalized)) return Part.STATE;
        }
        return Part.OTHER;
    }

    static String[] split(String username) {
        Matcher m = COMBINED.matcher(username);
        if (!m.matches()) return null;
        String state = m.group(3).toUpperCase(Locale.ROOT);
        return STATES.contains(state) ? new String[]{m.group(1), m.group(2), state} : null;
    }
    private StudentLogin() {}
}
