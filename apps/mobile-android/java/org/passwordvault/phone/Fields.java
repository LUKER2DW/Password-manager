// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.assist.AssistStructure;
import android.app.assist.AssistStructure.ViewNode;
import android.text.InputType;
import android.util.Pair;
import android.view.View;
import android.view.ViewStructure.HtmlInfo;
import android.view.autofill.AutofillId;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * A sign-in form as autofill sees it: its username and password fields, and the page they are
 * in (in a browser). Fields are recognised by what the app or page says they are (autofill
 * hints, input types, HTML attributes), then by their names; a password field with no named
 * username takes the text field just before it.
 *
 * A form may have a sign-in password, a new password and its confirmation. The password
 * targets for filling an existing login, generating a password and saving are chosen together.
 *
 * A form's fields are all of one origin: the app's own, or one web view's fields of one domain
 * and scheme. A screen may show several (a page with another site's frame in it, an app's own
 * fields next to a web page); a domain counts only for the fields under the node that gives it,
 * and fields of two origins are never one form. A form in a frame of another site than the
 * page around it ({@link #framedByAnotherSite}) gets no offer and saves nothing (AutoFail,
 * USENIX Security 2026: the person sees the page, not the frame).
 */
final class Fields {
    AutofillId username;
    AutofillId password;
    AutofillId registryNumber;
    AutofillId registryDigit;
    AutofillId registryState;
    CharSequence[] registryStates;
    String registryValue;
    String digitValue;
    String stateValue;
    /**
     * A field that takes a one-time code (Android's OTP hints, HTML's {@code one-time-code},
     * or its names; {@code Autofill.isCodeField} decides), or null.
     */
    AutofillId code;
    /** The field of this form that has the focus, or null. */
    AutofillId focusedField;
    String personalField;
    int personalType;
    String personalHtmlType;
    CharSequence[] personalOptions;

    boolean asksForPersonal() {
        // Email can also be the username of a sign-in. Preserve the login offer there.
        return personalField != null && !(hasPasswords() && "email".equals(personalField));
    }
    /**
     * The domain of the page the fields are in ("accounts.example.com"), as the web view around
     * them gives it ("" for a page with none); null for the app's own fields.
     */
    String webDomain;
    /** The page's scheme, when the web view gives it ("https"). */
    String webScheme;
    /**
     * The domain of the top page of the web view the fields are in ("" when it gives none):
     * {@link #webDomain} itself unless the fields are in a frame of another domain.
     */
    String topDomain;
    /** What the fields hold (for "Save to Vault?"). */
    String usernameValue;

    /** The password fields, in their order in this form. */
    private final List<AutofillId> passwords = new ArrayList<>();
    private final List<String> passwordValues = new ArrayList<>();
    private final List<PasswordFields.Role> passwordRoles = new ArrayList<>();
    private PasswordFields.Targets targets;

    private AutofillId lastText;
    private String lastTextValue;
    private AutofillId beforePassword;
    private String beforePasswordValue;
    private int usernameRank;
    /** The focused text field's metadata, if it might be a code field by its name alone. */
    private String[] focusedCodeNames;

    /** The partition containing the exact field that triggered the Android request. */
    static Fields find(AssistStructure structure, AutofillId focus) {
        return find(structure, focus, false);
    }

    static Fields find(AssistStructure structure, AutofillId focus, boolean readValues) {
        if (focus == null) return null;
        Fields found = new Finder(structure, focus).fields(readValues);
        return found != null && found.supportsFocus() ? found : null;
    }

    /** The form that still holds the login fields specified in the original SaveInfo. */
    static Fields holding(AssistStructure structure, AutofillId focus, AutofillId username,
            List<AutofillId> expectedPasswords) {
        Fields form = focus == null ? null : new Finder(structure, focus).fields(true);
        return form != null && Objects.equals(username, form.username)
                && form.savePasswordOrder().equals(expectedPasswords) ? form : null;
    }

    /** The nodes in one origin, or in a form or HTML autocomplete section within it. */
    private static final class Region {
        final String domain;
        final String scheme;
        final String top;
        final boolean explicit;
        final List<ViewNode> nodes = new ArrayList<>();
        final Map<String, Region> sections = new HashMap<>();

        Region(String domain, String scheme, String top) {
            this(domain, scheme, top, false);
        }

        Region(String domain, String scheme, String top, boolean explicit) {
            this.domain = domain;
            this.scheme = scheme;
            this.top = top;
            this.explicit = explicit;
        }

        Region group() {
            return new Region(domain, scheme, top, true);
        }
    }

    private static final class Finder {
        final AutofillId focus;
        final Map<ViewNode, ViewNode> parents = new IdentityHashMap<>();
        ViewNode focused;
        Region selected;

        Finder(AssistStructure structure, AutofillId focus) {
            this.focus = focus;
            for (int i = 0; i < structure.getWindowNodeCount() && focused == null; i++) {
                walk(structure.getWindowNodeAt(i).getRootViewNode(), null, new Region(null, null, null));
            }
        }

        private void walk(ViewNode node, ViewNode parent, Region around) {
            parents.put(node, parent);
            Region here = around;
            String domain = node.getWebDomain();
            String scheme = node.getWebScheme();
            if (domain != null || scheme != null) {
                String page = domain == null ? "" : domain.toLowerCase(Locale.ROOT);
                String protocol = scheme == null ? null : scheme.toLowerCase(Locale.ROOT);
                if (!page.equals(around.domain) || !Objects.equals(protocol, around.scheme)) {
                    here = new Region(page, protocol, around.top == null ? page : around.top);
                }
            }
            HtmlInfo html = node.getHtmlInfo();
            if (html != null && "form".equalsIgnoreCase(html.getTag())) here = here.group();
            if (node.getAutofillId() != null && node.isEnabled() && node.getVisibility() == View.VISIBLE
                    && (node.getAutofillType() != View.AUTOFILL_TYPE_NONE || focus.equals(node.getAutofillId()))) {
                String section = PasswordFields.section(htmlAttribute(node, "autocomplete"), node.getAutofillHints());
                Region partition = here;
                Region group = section.isEmpty() ? here
                        : partition.sections.computeIfAbsent(section, ignored -> partition.group());
                group.nodes.add(node);
                if (focus.equals(node.getAutofillId())) {
                    focused = node;
                    selected = group;
                }
            }
            for (int i = 0; i < node.getChildCount(); i++) {
                walk(node.getChildAt(i), node, here);
            }
        }

        Fields fields(boolean readValues) {
            if (selected == null) return null;
            Map<ViewNode, PasswordFields.Role> roles = new IdentityHashMap<>();
            for (ViewNode node : selected.nodes) {
                PasswordFields.Role local = role(node);
                if (selected.domain == null && (local == PasswordFields.Role.TEXT || local == PasswordFields.Role.PASSWORD)) {
                    local = wrapperRole(node, local);
                }
                roles.put(node, local);
            }
            List<ViewNode> group = selected.explicit ? selected.nodes : FormScope.select(selected.nodes, parents, focused,
                    node -> roles.get(node).usernameRank() >= 2,
                    node -> roles.get(node).isPassword(),
                    node -> roles.get(node) == PasswordFields.Role.CURRENT);
            Fields fields = new Fields();
            fields.webDomain = selected.domain;
            fields.webScheme = selected.scheme;
            fields.topDomain = selected.top;
            fields.focusedField = focus;
            for (ViewNode node : group) {
                fields.take(node, node == focused, roles.get(node), readValues);
            }
            fields.finish();
            return fields;
        }

        /** A Material wrapper can hold the hint for its one editable control. */
        private PasswordFields.Role wrapperRole(ViewNode node, PasswordFields.Role local) {
            for (ViewNode parent = parents.get(node); parent != null; parent = parents.get(parent)) {
                String name = parent.getClassName();
                if (name == null || !name.endsWith(".TextInputLayout")) continue;
                if (editorCount(parent) == 1) {
                    return PasswordFields.classify(null, parent.getAutofillHints(), local,
                            parent.getHint(), parent.getIdEntry());
                }
                break;
            }
            return local;
        }

        private static int editorCount(ViewNode node) {
            int editors = node.getAutofillType() == View.AUTOFILL_TYPE_TEXT && isTextInput(node) ? 1 : 0;
            for (int i = 0; i < node.getChildCount() && editors < 2; i++) {
                editors += editorCount(node.getChildAt(i));
            }
            return editors;
        }
    }

    /**
     * The fields are in a frame whose domain isn't the top page's, nor of the same site
     * ({@code Autofill.sameSite}: the same registrable domain, as a sign-in served from the
     * site's own accounts host). When the web view names no top page, it can't be told, and
     * the frame's own domain is all there is.
     */
    boolean framedByAnotherSite() {
        return webDomain != null && topDomain != null && !topDomain.isEmpty()
                && !topDomain.equals(webDomain) && !Autofill.sameSite(topDomain, webDomain);
    }

    private boolean supportsFocus() {
        return asksForPersonal() || asksForCode()
                || focusedField.equals(username) || focusedField.equals(password) || offersNewPassword()
                || (registryNumber != null && focusedField.equals(registryDigit));
    }

    /**
     * An offer for a code belongs to the focused code field.
     */
    boolean asksForCode() {
        return code != null && code.equals(focusedField);
    }

    private void finish() {
        targets = PasswordFields.targets(passwordRoles);
        password = targets.login < 0 ? null : passwords.get(targets.login);
        if (registryNumber != null) {
            username = registryNumber;
            usernameValue = registryValue;
            if (registryValue != null && digitValue != null && stateValue != null) {
                String combined = registryValue + digitValue + stateValue.toLowerCase(Locale.ROOT);
                if (StudentLogin.split(combined) != null) usernameValue = combined;
            }
        } else if (hasPasswords() && username == null) {
            username = beforePassword;
            usernameValue = beforePasswordValue;
        }
        // A field named only "code", in a form that signs in.
        if (focusedCodeNames != null && !focusedField.equals(username)
                && (hasPasswords() || username != null)
                && Autofill.isCodeField(focusedCodeNames[0], focusedCodeNames[1], focusedCodeNames[2], true)) {
            code = focusedField;
        }
    }

    boolean hasPasswords() {
        return !passwords.isEmpty();
    }

    /** The new password and any confirmation fields. */
    AutofillId[] newPasswords() {
        return targets.generate.stream().map(passwords::get).toArray(AutofillId[]::new);
    }

    /** A new-password suggestion belongs to a sign-up or change field. */
    boolean offersNewPassword() {
        return targets.generate.stream().anyMatch(index -> passwords.get(index).equals(focusedField));
    }

    /** The other password fields, which Android should watch for the save as well. */
    AutofillId[] otherPasswords(AutofillId required) {
        List<AutofillId> optional = new ArrayList<>(passwords);
        optional.remove(required);
        return optional.toArray(new AutofillId[0]);
    }

    /** The order in which the save prompt and the save itself pick a filled password field. */
    ArrayList<AutofillId> savePasswordOrder() {
        ArrayList<AutofillId> candidates = new ArrayList<>();
        for (int index : targets.save) {
            candidates.add(passwords.get(index));
        }
        return candidates;
    }

    /** The required password must be present, and each filled confirmation must agree. */
    String savedPassword(List<AutofillId> candidates) {
        List<String> values = new ArrayList<>();
        for (AutofillId candidate : candidates) {
            int index = passwords.indexOf(candidate);
            if (index < 0) return null;
            values.add(passwordValues.get(index));
        }
        return PasswordFields.matchingValue(values);
    }

    /** The fields found, for an offer that covers them all. */
    AutofillId[] ids() {
        List<AutofillId> ids = new ArrayList<>();
        if (username != null) {
            ids.add(username);
        }
        if (password != null) {
            ids.add(password);
        }
        if (registryNumber != null && registryDigit != null) {
            ids.add(registryDigit);
            if (registryState != null) ids.add(registryState);
        }
        return ids.toArray(new AutofillId[0]);
    }

    private static boolean empty(ViewNode node, String field) {
        android.view.autofill.AutofillValue value = node.getAutofillValue();
        if (value == null) return node.getText() == null || node.getText().length() == 0;
        if (value.isText()) return value.getTextValue().length() == 0;
        if (value.isList()) {
            int at = value.getListValue();
            CharSequence[] options = node.getAutofillOptions();
            return at < 0 || (options != null && at < options.length
                    && PersonalFields.isEmptyOption(field, at, options[at]));
        }
        return false;
    }

    /** Takes the node's field into this form, if it is one that counts. */
    private void take(ViewNode node, boolean requested, PasswordFields.Role role, boolean readValues) {
        AutofillId id = node.getAutofillId();
        StudentLogin.Part part = StudentLogin.part(node.getIdEntry(), node.getHint(), node.getContentDescription(),
                htmlAttribute(node, "autocomplete"), htmlAttribute(node, "name"), htmlAttribute(node, "id"),
                htmlAttribute(node, "aria-label"), htmlAttribute(node, "placeholder"));
        if (node.getAutofillType() == View.AUTOFILL_TYPE_TEXT && part == StudentLogin.Part.NUMBER) {
            registryNumber = id;
            if (readValues) registryValue = textOf(node);
        } else if (node.getAutofillType() == View.AUTOFILL_TYPE_TEXT && part == StudentLogin.Part.DIGIT) {
            registryDigit = id;
            if (readValues) digitValue = textOf(node);
        } else if (part == StudentLogin.Part.STATE && node.getAutofillType() == View.AUTOFILL_TYPE_LIST) {
            registryState = id;
            registryStates = node.getAutofillOptions();
            android.view.autofill.AutofillValue selected = readValues ? node.getAutofillValue() : null;
            if (registryStates != null && selected != null && selected.isList()) {
                int i = selected.getListValue();
                if (i >= 0 && i < registryStates.length) stateValue = String.valueOf(registryStates[i]);
            }
        }
        boolean takesPassword = role.isPassword();
        if (requested && !takesPassword) {
            boolean web = webDomain != null && !webDomain.isEmpty() && "https".equalsIgnoreCase(webScheme)
                    && node.getHtmlInfo() != null;
            String tag = web ? node.getHtmlInfo().getTag() : "";
            String type = htmlAttribute(node, "type");
            if (webDomain == null || (web && PersonalFields.isWebControl(tag, type))) {
                personalHtmlType = type;
                personalType = node.getAutofillType();
                personalOptions = node.getAutofillOptions();
                personalField = PersonalFields.classify(web, node.getAutofillHints(),
                        htmlAttribute(node, "autocomplete"), htmlAttribute(node, "name"),
                        htmlAttribute(node, "id"), htmlAttribute(node, "aria-label"),
                        node.getContentDescription() == null ? null : node.getContentDescription().toString());
                boolean expiryDate = personalType == View.AUTOFILL_TYPE_DATE
                        && ("card_expiry".equals(personalField) || "licence_expiry".equals(personalField)
                            || "passport_expiry".equals(personalField));
                boolean supportedType = personalType == View.AUTOFILL_TYPE_TEXT
                        || personalType == View.AUTOFILL_TYPE_LIST || expiryDate;
                if (personalField == null || !supportedType || !empty(node, personalField)) {
                    personalField = null;
                }
            }
        }
        if (node.getAutofillType() == View.AUTOFILL_TYPE_TEXT && isTextInput(node)) {
            // Numeric password fields can also be explicitly marked as authenticator codes.
            if (role != PasswordFields.Role.USERNAME && takeCode(node, id, takesPassword)) return;
            String value = readValues ? textOf(node) : null;
            if (takesPassword) {
                if (passwords.isEmpty()) {
                    beforePassword = lastText;
                    beforePasswordValue = lastTextValue;
                }
                passwords.add(id);
                passwordValues.add(value);
                passwordRoles.add(role);
            } else if (role.usernameRank() > 1) {
                if (role.usernameRank() > usernameRank || (role.usernameRank() == usernameRank && requested)) {
                    username = id;
                    usernameValue = value;
                    usernameRank = role.usernameRank();
                }
            } else if (role == PasswordFields.Role.TEXT) {
                lastText = id;
                lastTextValue = value;
            }
        }
    }

    /**
     * Whether the node is a one-time code's field by what it says of itself; one whose names
     * only say "code" is kept for {@link #finish}, which knows whether the form signs in.
     */
    private boolean takeCode(ViewNode node, AutofillId id, boolean takesPassword) {
        String[] hints = node.getAutofillHints();
        String hinted = hints == null ? "" : String.join("\n", hints);
        String complete = htmlAttribute(node, "autocomplete");
        String names = node.getIdEntry() + " " + node.getHint() + " "
                + htmlAttribute(node, "name") + " " + htmlAttribute(node, "id") + " "
                + htmlAttribute(node, "placeholder") + " " + htmlAttribute(node, "aria-label");
        complete = complete == null ? "" : complete;
        if (Autofill.isCodeField(hinted, complete, takesPassword ? "" : names, false)) {
            if (code == null || id.equals(focusedField)) {
                code = id;
            }
            return true;
        }
        if (!takesPassword && id.equals(focusedField)) {
            focusedCodeNames = new String[] {hinted, complete, names};
        }
        return false;
    }

    private static String textOf(ViewNode node) {
        android.view.autofill.AutofillValue value = node.getAutofillValue();
        return value != null && value.isText() ? value.getTextValue().toString() : null;
    }

    private static boolean isTextInput(ViewNode node) {
        HtmlInfo html = node.getHtmlInfo();
        if (html != null) {
            String type = htmlAttribute(node, "type");
            return "input".equalsIgnoreCase(html.getTag())
                    && (type == null || type.toLowerCase(Locale.ROOT).matches("|text|email|tel|number|password"));
        }
        String type = node.getClassName();
        return type == null || type.endsWith("EditText") || type.endsWith("TextField")
                || node.getAutofillHints() != null || node.getInputType() != InputType.TYPE_NULL;
    }

    private static PasswordFields.Role role(ViewNode node) {
        if (node.getAutofillType() != View.AUTOFILL_TYPE_TEXT || !isTextInput(node)) {
            return PasswordFields.Role.OTHER;
        }
        return PasswordFields.classify(htmlAttribute(node, "autocomplete"), node.getAutofillHints(), inputRole(node),
                node.getIdEntry(), htmlAttribute(node, "name"), htmlAttribute(node, "id"), node.getHint(),
                htmlAttribute(node, "placeholder"), htmlAttribute(node, "aria-label"));
    }

    private static PasswordFields.Role inputRole(ViewNode node) {
        String type = htmlAttribute(node, "type");
        if ("password".equalsIgnoreCase(type)) return PasswordFields.Role.PASSWORD;
        if ("email".equalsIgnoreCase(type)) return PasswordFields.Role.EMAIL;
        int input = node.getInputType();
        int variation = input & InputType.TYPE_MASK_VARIATION;
        int kind = input & InputType.TYPE_MASK_CLASS;
        if (kind == InputType.TYPE_CLASS_TEXT) {
            if (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD
                    || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                    || variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD) {
                return PasswordFields.Role.PASSWORD;
            }
            if (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
                    || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS) {
                return PasswordFields.Role.EMAIL;
            }
        }
        return kind == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
                ? PasswordFields.Role.PASSWORD : PasswordFields.Role.TEXT;
    }

    private static String htmlAttribute(ViewNode node, String name) {
        HtmlInfo html = node.getHtmlInfo();
        if (html == null || html.getAttributes() == null) {
            return null;
        }
        for (Pair<String, String> attribute : html.getAttributes()) {
            if (name.equalsIgnoreCase(attribute.first)) {
                return attribute.second;
            }
        }
        return null;
    }
}
