// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/** Finds a local group in a window or virtual web form that contains competing logins. */
final class FormScope {
    private FormScope() {}

    static <T> List<T> select(List<T> fields, Map<T, T> parents, T focus,
            Predicate<T> username, Predicate<T> password, Predicate<T> current) {
        if (!competes(fields, username, password, current)) return fields;
        for (T container = parents.get(focus); container != null; container = parents.get(container)) {
            List<T> local = new ArrayList<>();
            for (T field : fields) {
                if (under(field, container, parents)) local.add(field);
            }
            if (competes(local, username, password, current)) break;
            if (local.stream().anyMatch(username) && local.stream().anyMatch(password)) return local;
        }
        return orderedPair(fields, focus, username, password);
    }

    private static <T> boolean competes(List<T> group, Predicate<T> username,
            Predicate<T> password, Predicate<T> current) {
        return group.stream().filter(current).limit(2).count() > 1
                || (group.stream().anyMatch(password) && group.stream().filter(username).limit(2).count() > 1);
    }

    /** Android can omit layout containers while keeping the controls in traversal order. */
    private static <T> List<T> orderedPair(List<T> fields, T focus, Predicate<T> username,
            Predicate<T> password) {
        List<T> credentials = new ArrayList<>();
        for (T field : fields) {
            if (username.test(field) || password.test(field)) credentials.add(field);
        }
        // Use order only when every login can be paired without borrowing a field from another.
        if (credentials.size() < 4 || credentials.size() % 2 != 0) return List.of(focus);
        for (int i = 0; i < credentials.size(); i += 2) {
            if (!username.test(credentials.get(i)) || !password.test(credentials.get(i + 1))) return List.of(focus);
        }
        int index = credentials.indexOf(focus);
        if (index < 0) return List.of(focus);
        int first = index - index % 2;
        return fields.subList(fields.indexOf(credentials.get(first)), fields.indexOf(credentials.get(first + 1)) + 1);
    }

    private static <T> boolean under(T field, T container, Map<T, T> parents) {
        for (T node = field; node != null; node = parents.get(node)) {
            if (node == container) return true;
        }
        return false;
    }
}
